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

    /// 容量の下限チェック。
    #[test]
    fn size_validation() {
        assert!(validate_volume_size(MIN_VOLUME_BYTES).is_ok());
        assert!(validate_volume_size(MIN_VOLUME_BYTES - 1).is_err());
        assert!(validate_volume_size(0).is_err());
    }
}
