//! ボリュームの配置決定（フェーズ3）。
//!
//! DESIGN.md 第5.2節の「配置はコントローラが決める。判断材料は空き容量と
//! 同一ノード性」を、そのまま単純な規則に落としたもの：
//! - 希望ノード（使うコンテナと同ノード等）が指定され、収まるならそこ。
//! - そうでなければ、実効空き（ディスク空き − 既存ボリュームの予約合計）が
//!   一番大きい online ノード。
//! 自動最適化や再配置はしない（TODO.md の優先順位どおり、単純な決め方で十分）。

use anyhow::Result;
use liru_cluster_common::types::NodeRecord;

/// ボリューム容量の下限（バイト）。
///
/// LUKS2 のヘッダ（約16MiB）と ext4 の最小構成が収まる大きさとして置く。
/// これより小さいボリュームは、実体化の段階で必ず失敗するため先に弾く。
pub const MIN_VOLUME_BYTES: u64 = 64 * 1024 * 1024;

/// ボリューム容量が作れる範囲かを確認する。
pub fn validate_volume_size(size_bytes: u64) -> Result<()> {
    if size_bytes < MIN_VOLUME_BYTES {
        anyhow::bail!(
            "ボリューム容量が小さすぎます（下限 {} バイト）: {}",
            MIN_VOLUME_BYTES,
            size_bytes
        );
    }
    Ok(())
}

/// ノードの実効空き（ディスク空き − そのノードのボリューム予約合計）。
///
/// ディスク情報が無いノードは候補にできないため `None`。
fn effective_free(node: &NodeRecord, reserved: &[(String, u64)]) -> Option<u64> {
    if node.status != "online" {
        return None;
    }
    let free = node.disk_free_bytes?;
    let reserved_here = reserved
        .iter()
        .find(|(name, _)| name == &node.name)
        .map(|(_, bytes)| *bytes)
        .unwrap_or(0);
    Some(free.saturating_sub(reserved_here))
}

/// ボリュームの配置先ノードを決める。
///
/// `reserved` は（ノード名, 予約済みバイト数）の一覧。
/// 希望ノードが指定され、そこに収まる（実効空き ≧ 要求容量）なら希望を優先し、
/// 収まらない場合は希望を諦めて一番余裕のあるノードへ落とす。
/// どこにも収まらなければ `None`。
pub fn choose_volume_node(
    nodes: &[NodeRecord],
    reserved: &[(String, u64)],
    size_bytes: u64,
    preferred: Option<&str>,
) -> Option<String> {
    if let Some(name) = preferred {
        if let Some(node) = nodes.iter().find(|n| n.name == name) {
            if effective_free(node, reserved).map(|free| free >= size_bytes) == Some(true) {
                return Some(node.name.clone());
            }
        }
    }
    nodes
        .iter()
        .filter_map(|node| {
            effective_free(node, reserved)
                .filter(|free| *free >= size_bytes)
                .map(|free| (free, node.name.clone()))
        })
        // 実効空きが最大のノード。同点なら名前順で決め、結果を安定させる。
        .max_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)))
        .map(|(_, name)| name)
}

/// シャードボリュームの複製先ノードを決める（フェーズ3後半）。
///
/// 主ノード自身は候補から外し、それ以外は配置決定と同じ規則
/// （希望があれば優先、無ければ実効空き最大）で決める。
/// 希望が主ノード自身だった場合も候補にはならない。
pub fn choose_replica_node(
    nodes: &[NodeRecord],
    reserved: &[(String, u64)],
    size_bytes: u64,
    primary_name: &str,
    preferred: Option<&str>,
) -> Option<String> {
    let candidates: Vec<NodeRecord> = nodes
        .iter()
        .filter(|node| node.name != primary_name)
        .cloned()
        .collect();
    let preferred = preferred.filter(|name| *name != primary_name);
    choose_volume_node(&candidates, reserved, size_bytes, preferred)
}

/// 対象ノード群の指定（カンマ区切りのノード名並び）を解釈する。
///
/// 空要素は捨てる。実在チェックは呼び出し側（作成ハンドラ）が
/// 台帳のノード一覧と突き合わせて行う。
pub fn parse_node_group(text: &str) -> Vec<String> {
    text.split(',')
        .map(|part| part.trim().to_string())
        .filter(|part| !part.is_empty())
        .collect()
}

/// 対象ノード群の実効空き合計（分散配置ステージ2）。
///
/// `group` が `Some` の場合はその集合に属するノードだけ、`None`
/// の場合は online の全ノードを対象にする。各ノードの実効空きは
/// [`effective_free`]（ディスク空き − 予約合計）で、ディスク情報が
/// 無いノードは 0 として数える（候補にはならないが、合計を
/// 不当に押し上げもしない）。
pub fn group_effective_free(
    nodes: &[NodeRecord],
    reserved: &[(String, u64)],
    group: Option<&[String]>,
) -> u64 {
    nodes
        .iter()
        .filter(|node| match group {
            Some(names) => names.iter().any(|name| name == &node.name),
            None => true,
        })
        .map(|node| effective_free(node, reserved).unwrap_or(0))
        .sum()
}

/// 分散ボリュームの容量検証：対象ノード群の実効空き合計が
/// 要求容量以上なら作れる（単一ノードに収まる必要はない。
/// 分散配置ステージ2、設計 §3.2）。
pub fn group_fits(
    nodes: &[NodeRecord],
    reserved: &[(String, u64)],
    group: Option<&[String]>,
    size_bytes: u64,
) -> bool {
    group_effective_free(nodes, reserved, group) >= size_bytes
}

/// 分散ボリュームのゲートウェイを決める。
///
/// 対象ノード群の中で実効空きが最大のノード。同点なら名前順で
/// 決め、結果を安定させる。候補が無ければ `None`。
pub fn choose_gateway_node(
    nodes: &[NodeRecord],
    reserved: &[(String, u64)],
    group: Option<&[String]>,
) -> Option<String> {
    nodes
        .iter()
        .filter(|node| match group {
            Some(names) => names.iter().any(|name| name == &node.name),
            None => true,
        })
        .filter_map(|node| {
            effective_free(node, reserved).map(|free| (free, node.name.clone()))
        })
        .max_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)))
        .map(|(_, name)| name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// テスト用のノード記録を組み立てる。
    fn node(name: &str, status: &str, free: Option<u64>) -> NodeRecord {
        NodeRecord {
            id: 0,
            name: name.to_string(),
            tailscale_ip: "100.64.0.1".to_string(),
            role: "worker".to_string(),
            docker_version: None,
            cpu_cores: Some(4),
            mem_bytes: Some(4_000_000_000),
            disk_total_bytes: Some(30_000_000_000),
            disk_free_bytes: free,
            status: status.to_string(),
            cert_serial: None,
            last_seen_at: None,
            agent_port: 47610,
        }
    }

    /// 希望ノードが収まれば、空きが一番大きいノードより優先されることを確かめる。
    #[test]
    fn preferred_node_wins_when_it_fits() {
        let nodes = vec![
            node("small", "online", Some(10_000)),
            node("big", "online", Some(90_000)),
        ];
        let chosen = choose_volume_node(&nodes, &[], 5_000, Some("small"));
        assert_eq!(chosen.as_deref(), Some("small"));
    }

    /// 希望ノードに収まらなければ、一番余裕のあるノードへ落ちることを確かめる。
    #[test]
    fn falls_back_when_preferred_is_full() {
        let nodes = vec![
            node("small", "online", Some(1_000)),
            node("big", "online", Some(90_000)),
        ];
        let chosen = choose_volume_node(&nodes, &[], 5_000, Some("small"));
        assert_eq!(chosen.as_deref(), Some("big"));
    }

    /// 予約済み容量が実効空きから引かれることを確かめる。
    #[test]
    fn reserved_bytes_shrink_effective_free() {
        let nodes = vec![
            node("a", "online", Some(10_000)),
            node("b", "online", Some(9_000)),
        ];
        let reserved = vec![("a".to_string(), 8_000)];
        // a の実効空きは 2,000 しかないため、5,000 は b に置かれる。
        let chosen = choose_volume_node(&nodes, &reserved, 5_000, None);
        assert_eq!(chosen.as_deref(), Some("b"));
        // どちらにも収まらなければ None。
        assert_eq!(choose_volume_node(&nodes, &reserved, 20_000, None), None);
    }

    /// offline のノードと、ディスク情報が無いノードは候補にならないことを確かめる。
    #[test]
    fn skips_offline_and_unknown_nodes() {
        let nodes = vec![
            node("down", "offline", Some(90_000)),
            node("unknown", "online", None),
            node("ok", "online", Some(10_000)),
        ];
        let chosen = choose_volume_node(&nodes, &[], 5_000, None);
        assert_eq!(chosen.as_deref(), Some("ok"));
    }

    /// 複製先は主ノードを避け、希望と空きの規則は配置決定と同じになる。
    #[test]
    fn replica_choice_excludes_primary() {
        let nodes = vec![
            node("main", "online", Some(90_000)),
            node("sub", "online", Some(10_000)),
            node("third", "online", Some(50_000)),
        ];
        // 空き最大でも主ノード自身は選ばれない。
        let chosen = choose_replica_node(&nodes, &[], 5_000, "main", None);
        assert_eq!(chosen.as_deref(), Some("third"));
        // 希望があれば優先される。希望が主ノードなら無視される。
        let chosen = choose_replica_node(&nodes, &[], 5_000, "main", Some("sub"));
        assert_eq!(chosen.as_deref(), Some("sub"));
        let chosen = choose_replica_node(&nodes, &[], 5_000, "main", Some("main"));
        assert_eq!(chosen.as_deref(), Some("third"));
        // 候補が主ノードだけなら決まらない。
        let only = vec![node("main", "online", Some(90_000))];
        assert_eq!(choose_replica_node(&only, &[], 5_000, "main", None), None);
    }

    /// 分散ボリュームの容量検証：単一ノードには収まらない大きさでも、
    /// 対象群の実効空き合計で収まれば通ることを確かめる（ステージ2）。
    #[test]
    fn group_capacity_uses_sum_of_effective_free() {
        let nodes = vec![
            node("a", "online", Some(10_000)),
            node("b", "online", Some(9_000)),
            node("down", "offline", Some(90_000)),
        ];
        // 単一ノードでは 15,000 はどこにも収まらない。
        assert_eq!(choose_volume_node(&nodes, &[], 15_000, None), None);
        // 対象群（全ノード）合計は online の 19,000 で収まる。
        assert!(group_fits(&nodes, &[], None, 15_000));
        assert!(!group_fits(&nodes, &[], None, 19_001));
        // 予約は実効空きから引かれる（a は 2,000 しか残らない）。
        let reserved = vec![("a".to_string(), 8_000)];
        assert_eq!(group_effective_free(&nodes, &reserved, None), 11_000);
        assert!(!group_fits(&nodes, &reserved, None, 15_000));
        // 対象群を指定すれば、その集合だけが合計の対象になる。
        let group = vec!["b".to_string()];
        assert_eq!(group_effective_free(&nodes, &[], Some(&group)), 9_000);
        assert!(!group_fits(&nodes, &[], Some(&group), 15_000));
    }

    /// ゲートウェイ決定は実効空き最大、同点は名前順で決定的。
    #[test]
    fn gateway_choice_is_max_effective_free_then_name() {
        let nodes = vec![
            node("b", "online", Some(10_000)),
            node("a", "online", Some(10_000)),
            node("c", "online", Some(5_000)),
        ];
        assert_eq!(
            choose_gateway_node(&nodes, &[], None).as_deref(),
            Some("a")
        );
        let group = vec!["c".to_string()];
        assert_eq!(
            choose_gateway_node(&nodes, &[], Some(&group)).as_deref(),
            Some("c")
        );
    }

    /// 対象群の解釈：カンマ区切り・前後の空白・空要素を処理する。
    #[test]
    fn node_group_parsing() {
        assert_eq!(
            parse_node_group(" cocoa-2 ,cocoa-3,, "),
            vec!["cocoa-2".to_string(), "cocoa-3".to_string()]
        );
        assert!(parse_node_group("").is_empty());
    }

    /// 容量の下限チェック。
    #[test]
    fn size_validation() {
        assert!(validate_volume_size(MIN_VOLUME_BYTES).is_ok());
        assert!(validate_volume_size(MIN_VOLUME_BYTES - 1).is_err());
        assert!(validate_volume_size(0).is_err());
    }
}
