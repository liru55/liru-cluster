//! 分散配置の配置計算と配置記録（分散配置ステージ2、
//! DISTRIBUTED-SHARD-DESIGN.md §3・§5.3・§13.1 決定1〜5）。
//!
//! ゲートウェイが手元のノード状態で配置を決めるための純粋な
//! 計算と、その結果（配置記録）の永続化を担う。ネットワークや
//! FUSE には触らない（実体の配送は `shard.rs` 側）。
//!
//! 配置記録をジャーナルフレームには含めない判断について：
//! 配置は反映時に決め、記録はマニフェスト保存と同じ同期点で
//! fsync 付きで保存する。クラッシュ再生で別のノードが選ばれて
//! も、実体が届いてからマニフェストを進める順序（反映の3段）は
//! 従来どおり守られるため、マニフェストが指す版・ハッシュの
//! 実体は少なくとも1コピーがどこかに届いた状態でだけ前進する。
//! 余分にできたコピーは修復ループの残骸掃除で消える前提とする。

use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::path::Path;

use anyhow::{Context, Result};
use liru_cluster_common::types::{ShardNodeState, ShardPeer};
use serde::{Deserialize, Serialize};

/// 配置候補から外す実効空きの最低ライン（バイト）。
/// 設計 §13.1 決定2：実効空き 2GiB 未満は候補から外す。
pub const MIN_EFFECTIVE_FREE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// 配置候補から外す使用率の上限。設計 §13.1 決定2：
/// 使用率 95% 超は候補から外す（95% ちょうどは候補に残る）。
pub const MAX_USAGE_RATIO: f64 = 0.95;

/// 配置記録の 1 チャンク分。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlacementEntry {
    /// 保持ノード名の集合（目標コピー集合。実際に届いたかは
    /// 修復ループが保持一覧と突き合わせて判断する）。
    pub nodes: Vec<String>,
    /// チャンクの版（マニフェストと対応）。
    pub version: u64,
    /// 実体の SHA-256（16 進）。
    pub hash: String,
    /// 実体の大きさ（バイト）。保持バイト数の集計に使う。
    pub size_bytes: u64,
}

/// 配置記録ファイルの中身（ゲートウェイの状態ディレクトリに
/// JSON で永続化する）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlacementFile {
    /// 保持ノード候補（対象ノード群の全ノード）。
    pub holders: Vec<ShardPeer>,
    /// 目標コピー数（1 か 2）。
    pub copy_count: u32,
    /// 配置計算の材料（対象ノード群のノード状態）。
    #[serde(default)]
    pub node_states: Vec<ShardNodeState>,
    /// チャンクごとの配置（キーは [`chunk_key`]）。
    #[serde(default)]
    pub chunks: BTreeMap<String, PlacementEntry>,
    /// リバランスが発動済みかどうか（設計 §6.3・§13.1
    /// 決定6：発動ラインを超えて動き始めたら、収束ラインへ
    /// 収まるまで続ける）。実行側は 1 サイクル分の移動上限で
    /// 計画を区切るため、発動状態は配置記録に残してサイクル
    /// をまたぐ（第14節）。古い配置記録には無いので、読み
    /// 込み時は未発動（false）として扱う。
    #[serde(default)]
    pub rebalance_active: bool,
}

/// 配置記録のキー（`<ファイルID>/<番号>`）。
pub fn chunk_key(file_id: u64, index: u64) -> String {
    format!("{file_id}/{index}")
}

impl PlacementFile {
    /// 空の配置記録を作る（作成指示の材料で初期化する）。
    pub fn new(holders: Vec<ShardPeer>, copy_count: u32, node_states: Vec<ShardNodeState>) -> Self {
        PlacementFile {
            holders,
            copy_count,
            node_states,
            chunks: BTreeMap::new(),
            rebalance_active: false,
        }
    }

    /// ノードごとの保持バイト数（配置記録から数える）。
    ///
    /// 配置計算の「そのノードが既にどれだけ持っているか」は、
    /// ゲートウェイ自身の配置記録だけから数える（設計 §5.3：
    /// ゲートウェイが手元の情報で決める）。
    pub fn held_bytes(&self) -> HashMap<String, u64> {
        let mut held: HashMap<String, u64> = HashMap::new();
        for entry in self.chunks.values() {
            for node in &entry.nodes {
                *held.entry(node.clone()).or_default() += entry.size_bytes;
            }
        }
        held
    }

    /// 配置記録を fsync 付きで保存する。
    ///
    /// 一時ファイルへ書いて fsync し、rename で差し替えてから
    /// ディレクトリも fsync する（マニフェスト保存と同じ耐久性
    /// の考え方：電源断で「記録だけ古い」状態に戻っても、再生と
    /// 修復で正へ寄る）。
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).context("配置記録の置き場の作成に失敗")?;
        }
        let text = serde_json::to_string(self).context("配置記録の JSON 化に失敗")?;
        let tmp = path.with_extension("json.tmp");
        {
            let mut file =
                std::fs::File::create(&tmp).context("配置記録の一時ファイル作成に失敗")?;
            file.write_all(text.as_bytes())
                .context("配置記録の書き込みに失敗")?;
            file.sync_all().context("配置記録の fsync に失敗")?;
        }
        std::fs::rename(&tmp, path).context("配置記録の差し替えに失敗")?;
        if let Some(parent) = path.parent() {
            if let Ok(dir) = std::fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    }

    /// 配置記録を読み戻す。無ければ `None`。
    pub fn load(path: &Path) -> Result<Option<Self>> {
        match std::fs::read(path) {
            Ok(bytes) => {
                let parsed: PlacementFile =
                    serde_json::from_slice(&bytes).context("配置記録の解釈に失敗")?;
                Ok(Some(parsed))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).context("配置記録の読み込みに失敗"),
        }
    }
}

/// ノードが配置候補に入るか（除外ライン、設計 §13.1 決定2）。
fn is_candidate(state: &ShardNodeState) -> bool {
    state.disk_total_bytes > 0
        && state.effective_free() >= MIN_EFFECTIVE_FREE_BYTES
        && state.usage_ratio() <= MAX_USAGE_RATIO
}

/// チャンクのコピー集合を決める（配置計算の中核）。
///
/// 候補ノード（対象群 − 除外ライン該当）について、「そのノードの
/// 保持バイト数＋このチャンク」を総容量で割った projected 使用率
/// が最小のノードを選ぶ。同点は名前順で決定的に選ぶ。コピー数 2
/// では、1つ目に選んだノードを除外して同じ計算で2つ目を選ぶ
/// （コピーは必ず別ノード、設計 §4.1）。
///
/// 候補が足りなければ、決まった分だけ返す（呼び出し側は
/// 「1コピーでも届けば成功、皆無なら失敗」で扱う）。
pub fn choose_holders(
    states: &[ShardNodeState],
    held: &HashMap<String, u64>,
    chunk_len: u64,
    copy_count: usize,
) -> Vec<String> {
    let mut chosen: Vec<String> = Vec::new();
    while chosen.len() < copy_count {
        let mut best: Option<&ShardNodeState> = None;
        for state in states.iter().filter(|s| is_candidate(s)) {
            if chosen.iter().any(|name| name == &state.name) {
                continue;
            }
            best = match best {
                None => Some(state),
                Some(current) => {
                    // projected 使用率の比較は f64 を避け、
                    // (保持＋チャンク) × 相手の総容量 の u128
                    // クロス乗算で決定的に行う。
                    let lhs = (held.get(&state.name).copied().unwrap_or(0) + chunk_len) as u128
                        * current.disk_total_bytes as u128;
                    let rhs = (held.get(&current.name).copied().unwrap_or(0) + chunk_len) as u128
                        * state.disk_total_bytes as u128;
                    if lhs < rhs || (lhs == rhs && state.name < current.name) {
                        Some(state)
                    } else {
                        Some(current)
                    }
                }
            };
        }
        let Some(node) = best else {
            break;
        };
        chosen.push(node.name.clone());
    }
    chosen
}

/// 残骸掃除で 1 件のコピーを消す理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupReason {
    /// マニフェストに無い実体。
    NotInManifest,
    /// 目標集合の外にある、ハッシュの古いコピー。
    StaleCopy,
    /// 目標集合の外にある余分な良いコピー（他にも良いコピーが
    /// あるため残骸として消せる）。
    ExtraGoodCopy,
}

/// 配置記録への 1 チャンク分の登録・差し替え（修復の判断結果）。
#[derive(Debug, Clone, PartialEq)]
pub struct EntryUpsert {
    /// チャンクキー（`<ファイルID>/<番号>`）。
    pub key: String,
    /// 登録・差し替え後のエントリ。
    pub entry: PlacementEntry,
    /// もともと配置記録に無かったチャンクの新規登録か。
    pub created: bool,
}

/// 残骸掃除で消す 1 件のコピー（修復の判断結果）。
#[derive(Debug, Clone, PartialEq)]
pub struct PlannedDelete {
    /// コピーを持つノード名。
    pub node: String,
    /// ファイル ID。
    pub file_id: u64,
    /// チャンク番号。
    pub index: u64,
    /// 消す理由。
    pub reason: CleanupReason,
}

/// 修復サイクルの「寄せ＋残骸掃除」の判断結果。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SyncPlan {
    /// 配置記録へ反映する登録・差し替え。
    pub upserts: Vec<EntryUpsert>,
    /// 消すコピー。
    pub deletes: Vec<PlannedDelete>,
}

/// 修復サイクルの判断（配置記録の目標集合を実際の良いコピーへ
/// 寄せることと、残骸掃除の対象を決めること）を、入出力なしの
/// 純粋計算で行う。実行（配置記録への反映・削除の配送・保存）
/// は呼び出し側（`shard.rs` の `sync_distributed`）が担う。
///
/// - `chunks`：マニフェストのチャンク一覧
///   （ファイル ID、番号、版、ハッシュ、大きさ）。
/// - `live_files`：マニフェストにエントリがあるファイル ID の
///   集合。書き込みの反映は配送が先行しうる（並行反映が保持側
///   へ届けてから、マニフェスト前進は記録順に進む）ため、
///   生きているファイルの未前進チャンクは「マニフェストに
///   無い実体」と区別がつかない。消すと前進前の実体を失う
///   おそれがあるため、残骸掃除から外す（第10節で実測した
///   危険への手当て。ファイル自体が消えた後の残骸は、ファイル
///   が集合から外れた時点で通常どおり掃除される）。
/// - `held`：ノード名 →（ファイル ID・番号）→ 保持ハッシュの
///   一覧。配送ジョブの実行が終わった時点の状態を渡すこと。
pub fn plan_alignment_and_cleanup(
    chunks: &[(u64, u64, u64, String, u64)],
    live_files: &std::collections::HashSet<u64>,
    placement: &PlacementFile,
    held: &HashMap<String, HashMap<(u64, u64), String>>,
) -> SyncPlan {
    let copy_count = placement.copy_count as usize;
    // マニフェストの材料（所属・版・ハッシュ・大きさ）は
    // 1 つの表にまとめる。以前は所属集合・ハッシュ表・
    // メタ表を別々に全件分作っており、31 万チャンク級では
    // 表の写しだけでサイクルのピークを押し上げた
    // （ROLLOUT.md 第13.6節のメモリ切り分け）。
    let chunk_meta: HashMap<(u64, u64), (u64, &str, u64)> = chunks
        .iter()
        .map(|c| ((c.0, c.1), (c.2, c.3.as_str(), c.4)))
        .collect();
    // 良いコピー（指定ハッシュと一致する保持）を持つノードを
    // 保持候補の順で返す。
    let good_nodes = |held: &HashMap<String, HashMap<(u64, u64), String>>,
                      key: (u64, u64),
                      hash: &str|
     -> Vec<String> {
        placement
            .holders
            .iter()
            .filter(|peer| {
                held.get(&peer.name)
                    .and_then(|map| map.get(&key))
                    .map(|h| h == hash)
                    .unwrap_or(false)
            })
            .map(|peer| peer.name.clone())
            .collect()
    };
    // 作業用の目標集合は、配置記録の全体コピーではなく差分
    // だけを持つ（判断の途中で変わったエントリだけを上書き
    // として記録し、読み取りは差分→配置記録の順で引く）。
    // 全体コピーは 31 万チャンク級で大きな量になっていた
    // （同上）。
    let mut working: HashMap<String, Vec<String>> = HashMap::new();
    let target_of = |diff: &HashMap<String, Vec<String>>, key: &str| -> Option<Vec<String>> {
        diff.get(key)
            .cloned()
            .or_else(|| placement.chunks.get(key).map(|entry| entry.nodes.clone()))
    };
    // 登録・差し替えの蓄積（同じキーへの再登録は後勝ち）。
    let mut upsert_nodes: HashMap<String, (Vec<String>, bool)> = HashMap::new();
    let mut upsert_order: Vec<String> = Vec::new();
    // 配置記録の目標集合を、実際の良いコピーへ寄せる。
    // 配置記録に無いチャンクは、実保持から新規に登録する
    // （登録が無いまま残骸掃除へ進むと、目標集合が空＝全コピー
    // が目標外と判定され、良いコピーを全部消しうる。
    // DISTRIBUTED-SHARD-ROLLOUT.md 第10節の欠陥修正）。
    for (file_id, index, _, hash, _) in chunks {
        let key = chunk_key(*file_id, *index);
        let good = good_nodes(held, (*file_id, *index), hash);
        if good.is_empty() {
            continue;
        }
        let (current, created) = match target_of(&working, &key) {
            Some(nodes) => (nodes, false),
            None => (Vec::new(), true),
        };
        let mut next: Vec<String> = current
            .iter()
            .filter(|name| good.contains(name))
            .cloned()
            .collect();
        for name in &good {
            if next.len() >= copy_count {
                break;
            }
            if !next.contains(name) {
                next.push(name.clone());
            }
        }
        if created || next != current {
            working.insert(key.clone(), next.clone());
            if !upsert_nodes.contains_key(&key) {
                upsert_order.push(key.clone());
            }
            upsert_nodes.insert(key, (next, created));
        }
    }
    // 残骸掃除の対象を決める。マニフェストに無い実体と、配置
    // 記録の目標集合に無い余分なコピーが対象。ただし「唯一の
    // 良いコピー」は消さず、配置記録へ取り込む（データを守る）。
    // 削除を計画したコピーは、その場で数え上げからも除く。
    // 同じ判断の中で「他に良いコピーがある」と数え続けると、
    // 最後の 1 つまで消す計画になりうるため（同上）。以前は
    // 保持一覧の全体コピーを作ってそこから消していたが、
    // コピー自体が 31 万チャンク級で大きな量になるため、
    // 消した分だけを差分（deleted）として持つ形に替えた。
    let mut deleted: std::collections::HashSet<(&str, (u64, u64))> =
        std::collections::HashSet::new();
    let mut plan = SyncPlan::default();
    for peer in &placement.holders {
        let Some(map) = held.get(&peer.name) else {
            continue;
        };
        let mut keys: Vec<(u64, u64)> = map.keys().copied().collect();
        keys.sort();
        for key in keys {
            let held_hash = &map[&key];
            let skey = chunk_key(key.0, key.1);
            let mut planned: Option<CleanupReason> = None;
            if !chunk_meta.contains_key(&key) {
                if live_files.contains(&key.0) {
                    // 生きているファイルの未前進チャンクは
                    // 残骸と区別がつかないため消さない。
                    continue;
                }
                planned = Some(CleanupReason::NotInManifest);
            } else {
                let entry_nodes = target_of(&working, &skey).unwrap_or_default();
                if entry_nodes.contains(&peer.name) {
                    continue;
                }
                if chunk_meta.get(&key).map(|meta| meta.1) == Some(held_hash.as_str()) {
                    // 目標外の良いコピー：他に良いコピーがあれば
                    // 残骸、無ければ唯一のコピーとして配置記録へ
                    // 取り込む。他の数え上げでは、削除を計画済み
                    // のコピー（deleted）を数えない。
                    let others: Vec<String> = placement
                        .holders
                        .iter()
                        .filter(|holder| {
                            !deleted.contains(&(holder.name.as_str(), key))
                                && held
                                    .get(&holder.name)
                                    .and_then(|map| map.get(&key))
                                    .map(|h| h == held_hash)
                                    .unwrap_or(false)
                        })
                        .map(|holder| holder.name.clone())
                        .collect();
                    if others.len() > 1 {
                        planned = Some(CleanupReason::ExtraGoodCopy);
                    } else if working.contains_key(&skey)
                        || placement.chunks.contains_key(&skey)
                    {
                        let mut nodes = entry_nodes.clone();
                        nodes.push(peer.name.clone());
                        working.insert(skey.clone(), nodes.clone());
                        if !upsert_nodes.contains_key(&skey) {
                            upsert_order.push(skey.clone());
                        }
                        upsert_nodes.insert(skey, (nodes, false));
                    }
                } else {
                    // 目標外の古いコピーは残骸として消す（目標内
                    // の上書きは配送ジョブ側で済んでいる）。
                    planned = Some(CleanupReason::StaleCopy);
                }
            }
            if let Some(reason) = planned {
                plan.deletes.push(PlannedDelete {
                    node: peer.name.clone(),
                    file_id: key.0,
                    index: key.1,
                    reason,
                });
                deleted.insert((peer.name.as_str(), key));
            }
        }
    }
    for key in upsert_order {
        let (nodes, created) = upsert_nodes.remove(&key).unwrap();
        let (file_id, index) = parse_chunk_key(&key);
        let (version, hash, size) = chunk_meta[&(file_id, index)];
        plan.upserts.push(EntryUpsert {
            key,
            entry: PlacementEntry {
                nodes,
                version,
                hash: hash.to_string(),
                size_bytes: size,
            },
            created,
        });
    }
    plan
}

/// リバランスの発動ライン：プール使用率の開き（最大−最小）が
/// これを超えたら寄せ替えを始める（設計 §13.1 決定6）。
pub const REBALANCE_TRIGGER_SPREAD: f64 = 0.10;

/// リバランスの収束ライン：開きがこれ以内に収まったら寄せ替え
/// を終える（設計 §13.1 決定6）。
pub const REBALANCE_CONVERGED_SPREAD: f64 = 0.05;

/// リバランスで動かす 1 件のコピー移動（判断結果）。
#[derive(Debug, Clone, PartialEq)]
pub struct PlannedMove {
    /// チャンクキー（`<ファイルID>/<番号>`）。
    pub key: String,
    /// ファイル ID。
    pub file_id: u64,
    /// チャンク番号。
    pub index: u64,
    /// 移動元ノード（現在、良いコピーがある）。
    pub from: String,
    /// 移動先ノード（このチャンクのコピーを持っていない）。
    pub to: String,
    /// 実体の SHA-256（マニフェストと対応）。
    pub hash: String,
    /// 実体の大きさ（バイト）。
    pub size_bytes: u64,
}

/// リバランス 1 パス分の判断結果。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RebalancePlan {
    /// 実行する移動（順序どおりに実行すること。前の移動の結果が
    /// 次の移動の前提に含まれる）。
    pub moves: Vec<PlannedMove>,
    /// 判断開始時点のプール使用率の開き。物差しが揃わず判定
    /// できなかった場合は `None`。
    pub spread_before: Option<f64>,
    /// 目標使用率（対象群の保持合計 ÷ 総容量合計）。
    pub target_usage: Option<f64>,
}

/// リバランスの判断（設計 §6.3）を、入出力なしの純粋計算で行う。
///
/// 物差しはプール使用率（そのノードの shard 保持バイト合計 ÷
/// ディスク総容量、設計 §8）で、材料はコントローラが台帳から
/// 集計して渡す [`ShardNodeState::shard_held_bytes`]。保持バイト
/// が届いていない保持ノードが 1 つでもあれば、物差しが揃わない
/// ため計画は空になる（分からないまま動かさない）。
///
/// 判断の進め方：
/// - 開きが発動ライン（[`REBALANCE_TRIGGER_SPREAD`]）以下なら
///   動かさない。動き始めたら、収束ライン
///   （[`REBALANCE_CONVERGED_SPREAD`]）以内に収まるか、この
///   ボリュームのチャンクで開きを縮める移動が無くなるまで。
///   「動き始めた」状態は配置記録の
///   [`PlacementFile::rebalance_active`] が持ち、実行側の
///   サイクル区切りをまたいで保たれる（第14節）。
/// - 移動元は目標使用率より上にあるノードのうち最も上のもの、
///   移動先は目標より下にあり、受け取っても移動元の使用率を
///   超えないノードのうち、受け取り後の使用率が最も低いもの。
/// - 移動先は、そのチャンクのコピーをまだ持たないノードに限る
///   （コピーは必ず別ノード、設計 §4.1）。除外ライン（実効空き
///   2GiB 未満・使用率 95% 超、決定2）は、移動で受け取る分を
///   差し引いた見込みでも割らない。
/// - 動かせるのは、配置記録の目標集合に移動元が含まれ、かつ
///   移動元に良いコピー（マニフェストのハッシュと一致）が
///   実在するチャンクだけ。不足・不一致の是正は修復の領分で、
///   ここでは触らない。
///
/// **判断中に作業用の状態を更新すること**：計画した移動は、
/// その場で作業用の保持一覧・配置記録・プール保持量へ反映
/// する。反映しないと、同じチャンクの二重移動や、目標へ
/// 届いたノードからの過剰な移動など、古い写しを前提にした
/// 判断が残る（残骸掃除で同じ形の欠陥が良いコピーを消した
/// 前例がある。DISTRIBUTED-SHARD-ROLLOUT.md 第10節）。
/// 実行側は、計画の前提（配置記録のハッシュと保持集合）が
/// 実行時点でも成り立つことを 1 件ごとに確かめてから動かす。
pub fn plan_rebalance(
    placement: &PlacementFile,
    chunks: &[(u64, u64, u64, String, u64)],
    held: &HashMap<String, HashMap<(u64, u64), String>>,
    max_moves: usize,
) -> RebalancePlan {
    let mut plan = RebalancePlan::default();
    // 物差しの材料：保持ノード全員のノード状態（総容量と
    // プール保持バイト）が揃っていること。
    let mut states: HashMap<String, &ShardNodeState> = HashMap::new();
    for peer in &placement.holders {
        let Some(state) = placement
            .node_states
            .iter()
            .find(|s| s.name == peer.name)
        else {
            return plan;
        };
        if state.pool_usage_ratio().is_none() {
            return plan;
        }
        states.insert(peer.name.clone(), state);
    }
    if states.len() < 2 {
        return plan;
    }
    let totals: HashMap<String, u64> = states
        .iter()
        .map(|(name, s)| (name.clone(), s.disk_total_bytes))
        .collect();
    // 作業用のプール保持量・実効空き・ディスク空き。
    // 計画した移動のたびにその場で更新する（冒頭の注意書き）。
    let mut pool_held: HashMap<String, u64> = states
        .iter()
        .map(|(name, s)| (name.clone(), s.shard_held_bytes.unwrap_or(0)))
        .collect();
    let mut eff_free: HashMap<String, u64> = states
        .iter()
        .map(|(name, s)| (name.clone(), s.effective_free()))
        .collect();
    let mut disk_free: HashMap<String, u64> = states
        .iter()
        .map(|(name, s)| (name.clone(), s.disk_free_bytes))
        .collect();
    let total_sum: u64 = totals.values().sum();
    if total_sum == 0 {
        return plan;
    }
    let target = pool_held.values().sum::<u64>() as f64 / total_sum as f64;
    plan.target_usage = Some(target);
    let usage = |held_map: &HashMap<String, u64>, name: &str| -> f64 {
        held_map.get(name).copied().unwrap_or(0) as f64 / totals[name] as f64
    };
    let spread = |held_map: &HashMap<String, u64>| -> f64 {
        let mut max = f64::MIN;
        let mut min = f64::MAX;
        for name in states.keys() {
            let u = usage(held_map, name);
            max = max.max(u);
            min = min.min(u);
        }
        max - min
    };
    plan.spread_before = Some(spread(&pool_held));
    // 発動ラインは「まだ動き始めていない」場合の門番。
    // 発動済み（配置記録の rebalance_active）なら、収束
    // ラインまで続ける（設計 §6.3：動き始めたら収束まで。
    // 実行側がサイクル単位の上限で計画を区切るため、発動
    // 状態は配置記録に残してサイクルをまたぐ。第14節）。
    let gate = if placement.rebalance_active {
        REBALANCE_CONVERGED_SPREAD
    } else {
        REBALANCE_TRIGGER_SPREAD
    };
    if plan.spread_before.unwrap_or(0.0) <= gate {
        return plan;
    }
    // 作業用の目標集合と良いコピーの所在は、どちらも差分
    // だけを持つ（移動したチャンク分だけを上書きとして記録
    // し、それ以外は配置記録・保持一覧からその場で引く）。
    // 以前は配置記録の全体コピーと全チャンク分の良いコピー
    // 表を作っており、31 万チャンク級ではそれだけでサイクル
    // のピークを押し上げた（第13.6節のメモリ切り分け）。
    // マニフェストの材料（ハッシュ・大きさ）も 1 つの表に
    // まとめる。
    let chunk_meta: HashMap<(u64, u64), (&str, u64)> = chunks
        .iter()
        .map(|c| ((c.0, c.1), (c.3.as_str(), c.4)))
        .collect();
    let mut moved_entries: HashMap<&str, Vec<String>> = HashMap::new();
    let mut moved_good: HashMap<(u64, u64), Vec<String>> = HashMap::new();
    let holder_names: Vec<String> = placement
        .holders
        .iter()
        .map(|p| p.name.clone())
        .collect();
    // 候補の走査順（大きさ降順、同点はキー昇順）は計画の間
    // 変わらないため、配置記録のキーで 1 回だけ並べる。
    // 以前は移動のたびに候補一覧を作り直して並べ替えており、
    // 移動回数分の全件走査と並べ替えが走っていた。適格性
    // （目標集合に移動元を含むか・移動元に良いコピーがある
    // か）は走査の時点で差分込みの現在値で判定するため、
    // 試す候補の順序と結果は作り直しと同じになる。
    let mut scan_order: Vec<(&str, (u64, u64))> = placement
        .chunks
        .keys()
        .filter_map(|key| {
            let id = parse_chunk_key(key);
            chunk_meta.get(&id).map(|_| (key.as_str(), id))
        })
        .collect();
    scan_order.sort_by(|a, b| {
        chunk_meta[&b.1]
            .1
            .cmp(&chunk_meta[&a.1].1)
            .then_with(|| a.0.cmp(b.0))
    });
    // 現在の目標集合（差分→配置記録の順で引く）。
    let entry_nodes_of = |moved: &HashMap<&str, Vec<String>>, key: &str| -> Vec<String> {
        moved
            .get(key)
            .cloned()
            .or_else(|| placement.chunks.get(key).map(|entry| entry.nodes.clone()))
            .unwrap_or_default()
    };
    // 移動元に良いコピーがあるか（差分があれば差分で、
    // 無ければ保持一覧からその場で引く）。
    let good_contains = |moved_good: &HashMap<(u64, u64), Vec<String>>,
                         id: (u64, u64),
                         hash: &str,
                         node: &str|
     -> bool {
        if let Some(nodes) = moved_good.get(&id) {
            return nodes.iter().any(|n| n == node);
        }
        held.get(node)
            .and_then(|map| map.get(&id))
            .map(|h| h == hash)
            .unwrap_or(false)
    };
    // 現在の良いコピーの所在（移動の反映用）。
    let good_of = |moved_good: &HashMap<(u64, u64), Vec<String>>,
                   id: (u64, u64),
                   hash: &str|
     -> Vec<String> {
        if let Some(nodes) = moved_good.get(&id) {
            return nodes.clone();
        }
        let mut nodes: Vec<String> = placement
            .holders
            .iter()
            .filter(|peer| {
                held.get(&peer.name)
                    .and_then(|map| map.get(&id))
                    .map(|h| h == hash)
                    .unwrap_or(false)
            })
            .map(|peer| peer.name.clone())
            .collect();
        nodes.sort();
        nodes
    };
    while plan.moves.len() < max_moves {
        // 収束ラインに届いたら、それ以上は動かさない（決定6の
        // 完了条件）。発動直後（移動 0 件）は発動ラインで
        // 判定済みのため、この brake は掛けない。
        if !plan.moves.is_empty() && spread(&pool_held) <= REBALANCE_CONVERGED_SPREAD {
            break;
        }
        // 移動元候補：目標より上にあるノード（使用率の降順、
        // 同点は名前順で決定的に）。
        let mut sources: Vec<String> = holder_names
            .iter()
            .filter(|name| usage(&pool_held, name) > target)
            .cloned()
            .collect();
        sources.sort_by(|a, b| {
            usage(&pool_held, b)
                .partial_cmp(&usage(&pool_held, a))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.cmp(b))
        });
        let mut progressed = false;
        'source: for source in &sources {
            let source_usage = usage(&pool_held, source);
            // この移動元から動かせるチャンク（目標集合に移動元を
            // 含み、移動元に良いコピーが実在するもの）を、
            // 大きい順（同点はキー順）で決定的に選ぶ。走査順は
            // 計画の前に並べた scan_order で、適格性はその時点
            // の差分込みの現在値で判定する（マニフェストに無い
            // チャンクは scan_order の時点で除いてある。配置
            // 記録だけに残った古いエントリを動かさないため）。
            for &(key, id) in &scan_order {
                let (hash, size) = chunk_meta[&id];
                let entry_nodes = entry_nodes_of(&moved_entries, key);
                if !entry_nodes.iter().any(|n| n == source) {
                    continue;
                }
                if !good_contains(&moved_good, id, hash, source) {
                    continue;
                }
                // 移動先候補：このチャンクのコピーをまだ持たず、
                // 目標より下にあり、受け取り後のプール使用率が
                // 移動元の現在値を超えず、除外ライン（実効空き・
                // 使用率）を移動後も割らないノード。
                let mut dests: Vec<String> = holder_names
                    .iter()
                    .filter(|name| !entry_nodes.contains(name))
                    .filter(|name| usage(&pool_held, name) < target)
                    .filter(|name| {
                        let projected =
                            (pool_held.get(*name).copied().unwrap_or(0) + size) as f64
                                / totals[*name] as f64;
                        projected <= source_usage
                    })
                    .filter(|name| {
                        // 実効空き：受け取った後も最低ライン以上。
                        eff_free.get(*name).copied().unwrap_or(0)
                            >= size + MIN_EFFECTIVE_FREE_BYTES
                    })
                    .filter(|name| {
                        // ディスク全体の使用率：受け取った後も
                        // 95% を超えない。
                        let free_after = disk_free
                            .get(*name)
                            .copied()
                            .unwrap_or(0)
                            .saturating_sub(size);
                        let used_ratio = 1.0 - free_after as f64 / totals[*name] as f64;
                        used_ratio <= MAX_USAGE_RATIO
                    })
                    .cloned()
                    .collect();
                dests.sort_by(|a, b| {
                    let pa = (pool_held.get(a).copied().unwrap_or(0) + size) as f64
                        / totals[a] as f64;
                    let pb = (pool_held.get(b).copied().unwrap_or(0) + size) as f64
                        / totals[b] as f64;
                    pa.partial_cmp(&pb)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| a.cmp(b))
                });
                let Some(dest) = dests.into_iter().next() else {
                    continue;
                };
                // 移動を計画し、作業用の状態へその場で反映する
                // （差分へ上書きとして記録する）。
                plan.moves.push(PlannedMove {
                    key: key.to_string(),
                    file_id: id.0,
                    index: id.1,
                    from: source.clone(),
                    to: dest.clone(),
                    hash: hash.to_string(),
                    size_bytes: size,
                });
                *pool_held.get_mut(source).unwrap() -= size;
                *pool_held.get_mut(&dest).unwrap() += size;
                *eff_free.get_mut(source).unwrap() += size;
                *eff_free.get_mut(&dest).unwrap() -= size;
                *disk_free.get_mut(source).unwrap() += size;
                *disk_free.get_mut(&dest).unwrap() -= size;
                let mut nodes = entry_nodes;
                for node in nodes.iter_mut() {
                    if node == source {
                        *node = dest.clone();
                    }
                }
                moved_entries.insert(key, nodes);
                let mut good_nodes_now = good_of(&moved_good, id, hash);
                good_nodes_now.retain(|n| n != source);
                good_nodes_now.push(dest.clone());
                moved_good.insert(id, good_nodes_now);
                progressed = true;
                break 'source;
            }
        }
        if !progressed {
            break;
        }
    }
    plan
}

/// チャンクキーを（ファイル ID、番号）へ戻す。
fn parse_chunk_key(key: &str) -> (u64, u64) {
    let mut parts = key.split('/');
    let file_id = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let index = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    (file_id, index)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    fn state(name: &str, total: u64, free: u64) -> ShardNodeState {
        ShardNodeState {
            name: name.to_string(),
            disk_total_bytes: total,
            disk_free_bytes: free,
            effective_free_bytes: Some(free),
            shard_held_bytes: None,
        }
    }

    /// リバランス用：プール保持バイト付きのノード状態を作る。
    fn pool_state(name: &str, total: u64, free: u64, held: u64) -> ShardNodeState {
        ShardNodeState {
            name: name.to_string(),
            disk_total_bytes: total,
            disk_free_bytes: free,
            effective_free_bytes: Some(free),
            shard_held_bytes: Some(held),
        }
    }

    /// 使用率が最も遅れている（保持が総容量に対して最も少ない）
    /// ノードが選ばれることを確かめる。
    #[test]
    fn picks_node_furthest_behind_in_projected_usage() {
        // a は 100GiB 中 50GiB 保持、b は 50GiB 中 0。
        // チャンク 1GiB を置くと a は 51%、b は 2% → b が選ばれる。
        let states = vec![
            state("a", 100 * GIB, 90 * GIB),
            state("b", 50 * GIB, 40 * GIB),
        ];
        let mut held = HashMap::new();
        held.insert("a".to_string(), 50 * GIB);
        held.insert("b".to_string(), 0);
        let chosen = choose_holders(&states, &held, GIB, 1);
        assert_eq!(chosen, vec!["b".to_string()]);
        // b に 30GiB 積まれていれば b は 62% になり、a が選ばれる。
        held.insert("b".to_string(), 30 * GIB);
        let chosen = choose_holders(&states, &held, GIB, 1);
        assert_eq!(chosen, vec!["a".to_string()]);
    }

    /// 除外ライン：実効空き 2GiB 未満と使用率 95% 超は候補から
    /// 外れることを確かめる。
    #[test]
    fn exclusion_lines_remove_candidates() {
        let states = vec![
            // 空きは大きいが使用率 96%（総容量に対して）。
            state("hot", 100 * GIB, 4 * GIB),
            // 使用率は低いが実効空きが 2GiB 未満。
            state("tight", 30 * GIB, 1 * GIB),
            state("ok", 30 * GIB, 20 * GIB),
        ];
        let chosen = choose_holders(&states, &HashMap::new(), GIB, 2);
        assert_eq!(chosen, vec!["ok".to_string()]);
        // 実効空き（予約差し引き後）がラインを割る場合も外れる。
        let mut reserved = state("reserved", 30 * GIB, 20 * GIB);
        reserved.effective_free_bytes = Some(1 * GIB);
        let chosen = choose_holders(&[reserved], &HashMap::new(), GIB, 1);
        assert!(chosen.is_empty());
        // 使用率ちょうど 95% は候補に残る。
        let edge = state("edge", 100 * GIB, 5 * GIB);
        let chosen = choose_holders(&[edge], &HashMap::new(), GIB, 1);
        assert_eq!(chosen, vec!["edge".to_string()]);
    }

    /// コピー数 2 では、2つ目は必ず別ノードになることを確かめる。
    #[test]
    fn second_copy_goes_to_a_different_node() {
        let states = vec![
            state("a", 100 * GIB, 90 * GIB),
            state("b", 100 * GIB, 90 * GIB),
            state("c", 100 * GIB, 90 * GIB),
        ];
        let chosen = choose_holders(&states, &HashMap::new(), GIB, 2);
        assert_eq!(chosen.len(), 2);
        assert_ne!(chosen[0], chosen[1]);
    }

    /// 同点は名前順で決定的に選ばれることを確かめる
    /// （入力順を変えても結果が同じ）。
    #[test]
    fn ties_break_by_name_deterministically() {
        let forward = vec![
            state("b", 100 * GIB, 90 * GIB),
            state("a", 100 * GIB, 90 * GIB),
        ];
        let mut backward = forward.clone();
        backward.reverse();
        let first = choose_holders(&forward, &HashMap::new(), GIB, 1);
        let second = choose_holders(&backward, &HashMap::new(), GIB, 1);
        assert_eq!(first, vec!["a".to_string()]);
        assert_eq!(first, second);
    }

    /// 配置記録の保存→読み戻しが往復することと、保持バイト数の
    /// 集計が配置記録から数えられることを確かめる。
    #[test]
    fn placement_file_roundtrip_and_held_bytes() {
        let dir = crate::shardstore::temp_dir_for_test();
        let path = dir.join("placement.json");
        let peer = |name: &str| ShardPeer {
            name: name.to_string(),
            tailscale_ip: "100.64.0.1".to_string(),
            agent_port: 47610,
        };
        let mut file = PlacementFile::new(vec![peer("a"), peer("b")], 2, vec![]);
        file.chunks.insert(
            chunk_key(1, 0),
            PlacementEntry {
                nodes: vec!["a".to_string(), "b".to_string()],
                version: 1,
                hash: "abc".to_string(),
                size_bytes: 100,
            },
        );
        file.chunks.insert(
            chunk_key(1, 1),
            PlacementEntry {
                nodes: vec!["a".to_string()],
                version: 1,
                hash: "def".to_string(),
                size_bytes: 50,
            },
        );
        file.save(&path).unwrap();
        let loaded = PlacementFile::load(&path).unwrap().unwrap();
        assert_eq!(loaded, file);
        let held = loaded.held_bytes();
        assert_eq!(held.get("a"), Some(&150));
        assert_eq!(held.get("b"), Some(&100));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn peer3(name: &str) -> ShardPeer {
        ShardPeer {
            name: name.to_string(),
            tailscale_ip: "100.64.0.1".to_string(),
            agent_port: 47610,
        }
    }

    /// 配置記録（保持候補 a・b・c、コピー数 2）に、与えた
    /// エントリだけを入れて作る。
    fn placement_with_entries(entries: Vec<((u64, u64), Vec<&str>)>) -> PlacementFile {
        let mut file = PlacementFile::new(
            vec![peer3("a"), peer3("b"), peer3("c")],
            2,
            vec![],
        );
        for ((file_id, index), nodes) in entries {
            file.chunks.insert(
                chunk_key(file_id, index),
                PlacementEntry {
                    nodes: nodes.iter().map(|n| n.to_string()).collect(),
                    version: 1,
                    hash: "h1".to_string(),
                    size_bytes: 100,
                },
            );
        }
        file
    }

    /// 保持一覧を作る。（ノード名、ファイル ID、番号、ハッシュ）。
    fn held_with(
        spec: Vec<(&str, u64, u64, &str)>,
    ) -> HashMap<String, HashMap<(u64, u64), String>> {
        let mut held: HashMap<String, HashMap<(u64, u64), String>> = HashMap::new();
        for (node, file_id, index, hash) in spec {
            held.entry(node.to_string())
                .or_default()
                .insert((file_id, index), hash.to_string());
        }
        held
    }

    fn one_chunk() -> Vec<(u64, u64, u64, String, u64)> {
        vec![(1, 0, 1, "h1".to_string(), 100)]
    }

    /// マニフェストにエントリがあるファイル（ファイル 1）の集合。
    fn live_files() -> std::collections::HashSet<u64> {
        [1].into_iter().collect()
    }

    /// 障害の再現：配置記録にエントリが無いチャンクの良い
    /// コピーが 2 ノードにあるとき、残骸掃除が両方を消しては
    /// いけない。実保持から配置記録へ登録し、削除は無いはず。
    /// （DISTRIBUTED-SHARD-ROLLOUT.md 第9.3節の喪失 7 件の形）
    #[test]
    fn cleanup_keeps_copies_when_entry_missing() {
        let placement = placement_with_entries(vec![]);
        let held = held_with(vec![("a", 1, 0, "h1"), ("b", 1, 0, "h1")]);
        let plan = plan_alignment_and_cleanup(&one_chunk(), &live_files(), &placement, &held);
        assert!(
            plan.deletes.is_empty(),
            "エントリ無しのチャンクの良いコピーを消してはいけない: {:?}",
            plan.deletes
        );
        assert_eq!(plan.upserts.len(), 1);
        assert!(plan.upserts[0].created);
        assert_eq!(plan.upserts[0].entry.nodes, vec!["a", "b"]);
    }

    /// 配置記録にエントリが無いチャンクの唯一の良いコピーは、
    /// 実保持から配置記録へ登録されるはず（削除も無いはず）。
    #[test]
    fn cleanup_registers_single_copy_when_entry_missing() {
        let placement = placement_with_entries(vec![]);
        let held = held_with(vec![("a", 1, 0, "h1")]);
        let plan = plan_alignment_and_cleanup(&one_chunk(), &live_files(), &placement, &held);
        assert!(plan.deletes.is_empty());
        assert_eq!(plan.upserts.len(), 1);
        assert!(plan.upserts[0].created);
        assert_eq!(plan.upserts[0].entry.nodes, vec!["a"]);
    }

    /// エントリが片方の保持ノードしか指していないとき、寄せで
    /// 両保持ノードへ広がり、削除は出ないはず。
    #[test]
    fn alignment_widens_entry_to_actual_holders() {
        let placement = placement_with_entries(vec![((1, 0), vec!["a"])]);
        let held = held_with(vec![("a", 1, 0, "h1"), ("b", 1, 0, "h1")]);
        let plan = plan_alignment_and_cleanup(&one_chunk(), &live_files(), &placement, &held);
        assert!(plan.deletes.is_empty());
        assert_eq!(plan.upserts.len(), 1);
        assert!(!plan.upserts[0].created);
        assert_eq!(plan.upserts[0].entry.nodes, vec!["a", "b"]);
    }

    /// 目標集合の外にある 3 つ目の良いコピーだけが残骸掃除の
    /// 対象になるはず（同じ判断の中で、残り 2 つが巻き添えで
    /// 消えることもない）。
    #[test]
    fn cleanup_deletes_only_the_extra_good_copy() {
        let placement = placement_with_entries(vec![((1, 0), vec!["a", "b"])]);
        let held = held_with(vec![
            ("a", 1, 0, "h1"),
            ("b", 1, 0, "h1"),
            ("c", 1, 0, "h1"),
        ]);
        let plan = plan_alignment_and_cleanup(&one_chunk(), &live_files(), &placement, &held);
        assert_eq!(plan.deletes.len(), 1);
        assert_eq!(plan.deletes[0].node, "c");
        assert_eq!(plan.deletes[0].reason, CleanupReason::ExtraGoodCopy);
    }

    /// エントリが無いチャンクに良いコピーが 3 つあるとき、
    /// 2 つを登録して残り 1 つだけを消すはず（全部は消さない）。
    #[test]
    fn cleanup_with_missing_entry_keeps_copy_count_copies() {
        let placement = placement_with_entries(vec![]);
        let held = held_with(vec![
            ("a", 1, 0, "h1"),
            ("b", 1, 0, "h1"),
            ("c", 1, 0, "h1"),
        ]);
        let plan = plan_alignment_and_cleanup(&one_chunk(), &live_files(), &placement, &held);
        assert_eq!(plan.upserts.len(), 1);
        assert_eq!(plan.upserts[0].entry.nodes, vec!["a", "b"]);
        assert_eq!(plan.deletes.len(), 1);
        assert_eq!(plan.deletes[0].node, "c");
    }

    /// 生きているファイルの未前進チャンク（配送がマニフェスト
    /// 前進より先行した形）は、残骸掃除の対象にしてはいけない。
    #[test]
    fn cleanup_keeps_inflight_chunk_of_live_file() {
        let placement = placement_with_entries(vec![((1, 0), vec!["a", "b"])]);
        // (1, 99) はマニフェストのチャンク一覧に無いが、
        // ファイル 1 は生きている（書き込み反映の途中）。
        let held = held_with(vec![("a", 1, 99, "h99")]);
        let plan = plan_alignment_and_cleanup(&one_chunk(), &live_files(), &placement, &held);
        assert!(
            plan.deletes.is_empty(),
            "未前進チャンクを消してはいけない: {:?}",
            plan.deletes
        );
    }

    /// マニフェストに無い実体は残骸掃除の対象になるはず。
    #[test]
    fn cleanup_deletes_chunk_not_in_manifest() {
        let placement = placement_with_entries(vec![((1, 0), vec!["a", "b"])]);
        let held = held_with(vec![("a", 9, 9, "hx")]);
        let plan = plan_alignment_and_cleanup(&one_chunk(), &live_files(), &placement, &held);
        assert_eq!(plan.deletes.len(), 1);
        assert_eq!(plan.deletes[0].reason, CleanupReason::NotInManifest);
    }

    /// 古いコピーは残骸掃除の対象になるが、良いコピーは決して
    /// 消さないことを確かめる。b の古いコピーは、寄せで目標
    /// 集合が実保持（a のみ）へ縮んだ結果、目標外として消える
    /// （配送ジョブの上書きが届かなかった場合の後始末として
    /// 許容する。現行版のデータは a に残る）。
    #[test]
    fn cleanup_deletes_stale_copies_but_never_the_good_one() {
        let placement = placement_with_entries(vec![((1, 0), vec!["a", "b"])]);
        let held = held_with(vec![
            ("a", 1, 0, "h1"),
            ("b", 1, 0, "old"),
            ("c", 1, 0, "old"),
        ]);
        let plan = plan_alignment_and_cleanup(&one_chunk(), &live_files(), &placement, &held);
        assert!(plan.deletes.iter().all(|d| d.node != "a"));
        assert_eq!(plan.deletes.len(), 2);
        assert!(
            plan.deletes
                .iter()
                .all(|d| d.reason == CleanupReason::StaleCopy)
        );
        let deleted_nodes: Vec<&str> =
            plan.deletes.iter().map(|d| d.node.as_str()).collect();
        assert!(deleted_nodes.contains(&"b"));
        assert!(deleted_nodes.contains(&"c"));
    }

    /// 配置記録がコピー数 1 で 1 エントリだけを持つ配置記録を
    /// 作る（サイクル単位保存のクラッシュ窓テスト用）。
    fn placement_copy1(nodes: Vec<&str>) -> PlacementFile {
        let mut file = PlacementFile::new(vec![peer3("a"), peer3("b"), peer3("c")], 1, vec![]);
        file.chunks.insert(
            chunk_key(1, 0),
            PlacementEntry {
                nodes: nodes.iter().map(|n| n.to_string()).collect(),
                version: 1,
                hash: "h1".to_string(),
                size_bytes: 100,
            },
        );
        file
    }

    /// サイクル単位保存のクラッシュ窓（保存前）：リバランスの
    /// 移動先には照合済みコピーが既に届いているが、配置記録の
    /// 一括保存の前に落ちた形。再開後の修復計画は、記録が指す
    /// 移動元のコピーを決して消さず、良いコピーが最低 1 つ
    /// 残る形に収束すること（移動先の余分なコピーを消すのは
    /// 許容する）。
    #[test]
    fn deferred_save_crash_before_persist_keeps_recorded_copy() {
        // 記録はまだ移動元 a を指す。実体は a と b の両方にある。
        let placement = placement_copy1(vec!["a"]);
        let held = held_with(vec![("a", 1, 0, "h1"), ("b", 1, 0, "h1")]);
        let plan = plan_alignment_and_cleanup(&one_chunk(), &live_files(), &placement, &held);
        assert!(
            plan.deletes.iter().all(|d| d.node != "a"),
            "記録が指すコピーを消してはいけない: {:?}",
            plan.deletes
        );
        // 削除を適用しても、良いコピーが最低 1 つ残る。
        let mut remaining: Vec<&str> = vec!["a", "b"];
        for del in &plan.deletes {
            remaining.retain(|n| *n != del.node);
        }
        assert!(!remaining.is_empty(), "良いコピーが全て消える計画です");
    }

    /// サイクル単位保存のクラッシュ窓（保存後・旧コピー削除前）：
    /// 配置記録は移動先を指すよう保存済みだが、移動元の旧
    /// コピーがまだ残っている形。再開後の修復計画は、記録が
    /// 指す移動先のコピーを残し、旧コピーだけを消すこと。
    #[test]
    fn deferred_save_crash_after_persist_deletes_only_old_copy() {
        // 記録は移動先 b を指す。実体は a と b の両方にある。
        let placement = placement_copy1(vec!["b"]);
        let held = held_with(vec![("a", 1, 0, "h1"), ("b", 1, 0, "h1")]);
        let plan = plan_alignment_and_cleanup(&one_chunk(), &live_files(), &placement, &held);
        assert_eq!(plan.deletes.len(), 1);
        assert_eq!(plan.deletes[0].node, "a");
        assert_eq!(plan.deletes[0].reason, CleanupReason::ExtraGoodCopy);
    }

    /// リバランスの材料を組む：ノード状態（プール保持付き）と、
    /// チャンク仕様（ファイル ID・番号・大きさ・目標集合）から
    /// 配置記録・マニフェストのチャンク一覧・保持一覧を作る。
    /// 保持一覧は目標集合どおりに良いコピーがある状態とする。
    fn rebalance_fixture(
        states: Vec<ShardNodeState>,
        copy_count: u32,
        chunks_spec: Vec<(u64, u64, u64, Vec<&str>)>,
    ) -> (
        PlacementFile,
        Vec<(u64, u64, u64, String, u64)>,
        HashMap<String, HashMap<(u64, u64), String>>,
    ) {
        let holders: Vec<ShardPeer> = states.iter().map(|s| peer3(&s.name)).collect();
        let mut placement = PlacementFile::new(holders, copy_count, states);
        let mut chunks = Vec::new();
        let mut held: HashMap<String, HashMap<(u64, u64), String>> = HashMap::new();
        for (file_id, idx, size, nodes) in chunks_spec {
            placement.chunks.insert(
                chunk_key(file_id, idx),
                PlacementEntry {
                    nodes: nodes.iter().map(|n| n.to_string()).collect(),
                    version: 1,
                    hash: "h1".to_string(),
                    size_bytes: size,
                },
            );
            chunks.push((file_id, idx, 1, "h1".to_string(), size));
            for node in nodes {
                held.entry(node.to_string())
                    .or_default()
                    .insert((file_id, idx), "h1".to_string());
            }
        }
        (placement, chunks, held)
    }

    /// 計画を順に適用する模擬実行：各移動の前提（移動元が目標
    /// 集合に含まれ、良いコピーを持ち、移動先が目標集合に
    /// 無い）が、その時点の状態で成り立つことを確かめながら
    /// 適用し、最終的な目標集合を返す。計画が古い写しを前提に
    /// 組まれていれば、ここで前提が崩れて失敗する（第10節の
    /// 残骸掃除の欠陥と同じ形を、移動の判断でも守るための検収）。
    fn apply_moves_simulated(
        placement: &PlacementFile,
        plan: &RebalancePlan,
    ) -> HashMap<String, Vec<String>> {
        let mut entries: HashMap<String, Vec<String>> = placement
            .chunks
            .iter()
            .map(|(key, entry)| (key.clone(), entry.nodes.clone()))
            .collect();
        let mut good: HashMap<String, Vec<String>> = entries.clone();
        for mv in &plan.moves {
            let entry = entries.get(&mv.key).expect("移動対象のエントリがあるはず");
            assert!(
                entry.contains(&mv.from),
                "移動元 {} が目標集合 {:?} に無い（古い写し前提の計画）",
                mv.from,
                entry
            );
            assert!(
                !entry.contains(&mv.to),
                "移動先 {} が既に目標集合 {:?} にある",
                mv.to,
                entry
            );
            let good_nodes = good.get(&mv.key).expect("良いコピーの所在があるはず");
            assert!(
                good_nodes.contains(&mv.from),
                "移動元 {} に良いコピーが無い（古い写し前提の計画）",
                mv.from
            );
            let entry = entries.get_mut(&mv.key).unwrap();
            for node in entry.iter_mut() {
                if *node == mv.from {
                    *node = mv.to.clone();
                }
            }
            let good_nodes = good.get_mut(&mv.key).unwrap();
            good_nodes.retain(|n| n != &mv.from);
            good_nodes.push(mv.to.clone());
            let mut distinct = entry.clone();
            distinct.sort();
            distinct.dedup();
            assert_eq!(
                distinct.len(),
                entry.len(),
                "コピーは必ず別ノードに置かれるはず: {:?}",
                entry
            );
        }
        entries
    }

    /// 開きが発動ラインを超えていれば、目標より上のノードから
    /// 下のノードへ、受け取り側の使用率が低い順に寄せるはず。
    #[test]
    fn rebalance_moves_from_overloaded_to_underloaded() {
        // 全ノード 100GiB。プール保持は a に 20GiB だけ
        // （目標 5%、開き 20 ポイント）。
        let states = vec![
            pool_state("a", 100 * GIB, 80 * GIB, 20 * GIB),
            pool_state("b", 100 * GIB, 100 * GIB, 0),
            pool_state("c", 100 * GIB, 100 * GIB, 0),
            pool_state("d", 100 * GIB, 100 * GIB, 0),
        ];
        let spec = vec![
            (1, 0, 6 * GIB, vec!["a"]),
            (1, 1, 6 * GIB, vec!["a"]),
            (1, 2, 6 * GIB, vec!["a"]),
        ];
        let (placement, chunks, held) = rebalance_fixture(states, 1, spec);
        let plan = plan_rebalance(&placement, &chunks, &held, 128);
        assert_eq!(plan.moves.len(), 3);
        assert!(plan.moves.iter().all(|m| m.from == "a"));
        let dests: Vec<&str> = plan.moves.iter().map(|m| m.to.as_str()).collect();
        assert_eq!(dests, vec!["b", "c", "d"]);
        apply_moves_simulated(&placement, &plan);
    }

    /// 候補は大きい順（同点はキー順）に試すはず。走査順を
    /// 事前に並べる形へ替えた際に、並びが小さい順へ反転して
    /// 小さいチャンクばかり動く実機の誤りがあったため、
    /// サイズの違うチャンクで移動順そのものを固定する
    /// （第14節）。
    #[test]
    fn rebalance_tries_largest_chunks_first() {
        let states = vec![
            pool_state("a", 100 * GIB, 80 * GIB, 20 * GIB),
            pool_state("b", 100 * GIB, 100 * GIB, 0),
            pool_state("c", 100 * GIB, 100 * GIB, 0),
            pool_state("d", 100 * GIB, 100 * GIB, 0),
        ];
        // チャンクは収束帯より小さく置く。帯より大きい
        // チャンクは、置いた先が必ず移動元になる往復が
        // 計画内に生じる（従来実装でも同じ計画になる既存の
        // 性質で、本テストの対象ではない）。
        let spec = vec![
            (1, 0, 1 * GIB, vec!["a"]),
            (1, 1, 2 * GIB, vec!["a"]),
            (1, 2, 3 * GIB, vec!["a"]),
        ];
        let (placement, chunks, held) = rebalance_fixture(states, 1, spec);
        let plan = plan_rebalance(&placement, &chunks, &held, 128);
        let order: Vec<&str> = plan.moves.iter().map(|m| m.key.as_str()).collect();
        assert_eq!(
            order,
            vec![
                chunk_key(1, 2).as_str(),
                chunk_key(1, 1).as_str(),
                chunk_key(1, 0).as_str()
            ],
            "大きい順に動くはず: {:?}",
            plan.moves
        );
        // 上限 1 件なら、最大のチャンクだけが選ばれるはず。
        let plan = plan_rebalance(&placement, &chunks, &held, 1);
        assert_eq!(plan.moves.len(), 1);
        assert_eq!(plan.moves[0].key, chunk_key(1, 2));
        apply_moves_simulated(&placement, &plan);
    }

    /// 発動済みなら、開きが発動ライン以下でも収束ライン
    /// まで続けるはず（設計 §6.3：動き始めたら収束まで。
    /// 実行側がサイクル上限で区切るため、発動状態は配置
    /// 記録が持つ。第14節：実機で開き 8.4 ポイントまで
    /// 寄った後に再計画が止まり、収束へ届かなかった）。
    #[test]
    fn rebalance_continues_below_trigger_once_active() {
        // a 13%、他 5%（目標 7%、開き 8 ポイント）。
        let states = vec![
            pool_state("a", 100 * GIB, 87 * GIB, 13 * GIB),
            pool_state("b", 100 * GIB, 95 * GIB, 5 * GIB),
            pool_state("c", 100 * GIB, 95 * GIB, 5 * GIB),
            pool_state("d", 100 * GIB, 95 * GIB, 5 * GIB),
        ];
        let spec = vec![
            (1, 0, 2 * GIB, vec!["a"]),
            (1, 1, 2 * GIB, vec!["a"]),
        ];
        let (mut placement, chunks, held) = rebalance_fixture(states, 1, spec);
        // 未発動では、発動ライン以下なので動かさないはず。
        let plan = plan_rebalance(&placement, &chunks, &held, 128);
        assert!(plan.moves.is_empty());
        // 発動済みなら、収束（開き 4 ポイント）まで続ける
        // はず：2 件動けば a 9%・b/c 7%・d 5% で収束する。
        placement.rebalance_active = true;
        let plan = plan_rebalance(&placement, &chunks, &held, 128);
        assert_eq!(plan.moves.len(), 2, "計画: {:?}", plan.moves);
        assert!(plan.moves.iter().all(|m| m.from == "a"));
        apply_moves_simulated(&placement, &plan);
    }

    /// 発動済みでも、収束ライン以内なら動かさないはず。
    #[test]
    fn rebalance_active_stops_when_converged() {
        // a 9%、他 5%（開き 4 ポイント＝収束ライン以内）。
        let states = vec![
            pool_state("a", 100 * GIB, 91 * GIB, 9 * GIB),
            pool_state("b", 100 * GIB, 95 * GIB, 5 * GIB),
            pool_state("c", 100 * GIB, 95 * GIB, 5 * GIB),
            pool_state("d", 100 * GIB, 95 * GIB, 5 * GIB),
        ];
        let spec = vec![(1, 0, 2 * GIB, vec!["a"])];
        let (mut placement, chunks, held) = rebalance_fixture(states, 1, spec);
        placement.rebalance_active = true;
        let plan = plan_rebalance(&placement, &chunks, &held, 128);
        assert!(plan.moves.is_empty());
        let spread = plan.spread_before.expect("開きは判定できるはず");
        assert!((spread - 0.04).abs() < 0.001, "開きは 4 ポイントのはず: {spread}");
    }

    /// 開きが発動ライン（10 ポイント）以内なら動かさないはず。
    #[test]
    fn rebalance_does_not_trigger_within_10_points() {
        let states = vec![
            pool_state("a", 100 * GIB, 91 * GIB, 9 * GIB),
            pool_state("b", 100 * GIB, 99 * GIB, 1 * GIB),
            pool_state("c", 100 * GIB, 100 * GIB, 0),
            pool_state("d", 100 * GIB, 100 * GIB, 0),
        ];
        let spec = vec![(1, 0, 6 * GIB, vec!["a"])];
        let (placement, chunks, held) = rebalance_fixture(states, 1, spec);
        let plan = plan_rebalance(&placement, &chunks, &held, 128);
        assert!(plan.moves.is_empty());
        let spread = plan.spread_before.expect("開きは判定できるはず");
        assert!((spread - 0.09).abs() < 0.001, "開きは 9 ポイントのはず: {spread}");
    }

    /// 収束ライン（5 ポイント）以内に収まったら、目標より上の
    /// ノードにまだチャンクが残っていても止まるはず（決定6の
    /// 完了条件は開きであり、全量移動ではない）。
    #[test]
    fn rebalance_stops_at_converged_spread() {
        // a: 100GiB 中 25GiB（25%）、b: 1000GiB 中 100GiB（10%）、
        // c: 100GiB 中 0。目標は 125/1200 ≒ 10.4%、開き 25。
        let states = vec![
            pool_state("a", 100 * GIB, 75 * GIB, 25 * GIB),
            pool_state("b", 1000 * GIB, 900 * GIB, 100 * GIB),
            pool_state("c", 100 * GIB, 100 * GIB, 0),
        ];
        let spec = vec![
            (1, 0, 10 * GIB, vec!["a"]),
            (1, 1, 10 * GIB, vec!["a"]),
        ];
        let (placement, chunks, held) = rebalance_fixture(states, 1, spec);
        let plan = plan_rebalance(&placement, &chunks, &held, 128);
        // 1 件（a→c、10GiB）で開きが 15%−10%＝5 ポイントに
        // 収まるため、2 件目は計画されないはず。
        assert_eq!(plan.moves.len(), 1);
        assert_eq!(plan.moves[0].from, "a");
        assert_eq!(plan.moves[0].to, "c");
        apply_moves_simulated(&placement, &plan);
    }

    /// 第10節の欠陥の再現形（移動版）：判断中に保持一覧を更新
    /// しないと、同じチャンクを同じ移動元から二重に動かす
    /// 計画になりうる。唯一のコピーは 1 回だけ動くはず。
    #[test]
    fn rebalance_never_moves_the_same_chunk_twice() {
        let states = vec![
            pool_state("a", 100 * GIB, 80 * GIB, 20 * GIB),
            pool_state("b", 100 * GIB, 100 * GIB, 0),
            pool_state("c", 100 * GIB, 100 * GIB, 0),
        ];
        let spec = vec![(1, 0, 4 * GIB, vec!["a"])];
        let (placement, chunks, held) = rebalance_fixture(states, 1, spec);
        let plan = plan_rebalance(&placement, &chunks, &held, 128);
        assert_eq!(plan.moves.len(), 1);
        assert_eq!(plan.moves[0].key, chunk_key(1, 0));
        apply_moves_simulated(&placement, &plan);
    }

    /// 第10節の欠陥の再現形（使用率版）：判断中にプール保持量を
    /// 更新しないと、移動元が目標へ届いた後も動かし続け、
    /// 移動先も 1 ノードへ寄せ続ける。目標へ届いたら止まり、
    /// 移動先は受け取り後の使用率で回るはず。
    #[test]
    fn rebalance_source_accounting_is_updated() {
        // a に 40GiB（このボリュームの 4GiB×10 が全部）、
        // 他は 0。目標 10%。
        let states = vec![
            pool_state("a", 100 * GIB, 60 * GIB, 40 * GIB),
            pool_state("b", 100 * GIB, 100 * GIB, 0),
            pool_state("c", 100 * GIB, 100 * GIB, 0),
            pool_state("d", 100 * GIB, 100 * GIB, 0),
        ];
        let spec: Vec<(u64, u64, u64, Vec<&str>)> =
            (0..10).map(|i| (1, i, 4 * GIB, vec!["a"])).collect();
        let (placement, chunks, held) = rebalance_fixture(states, 1, spec);
        let plan = plan_rebalance(&placement, &chunks, &held, 128);
        // 7 件動いた時点で a は 12GiB、受け側は b 12GiB・c/d
        // 8GiB となり、開きが 4 ポイントで収束ライン（5）に
        // 届くため止まるはず。保持量の更新が無ければ、a が
        // 目標（10GiB）を割るまで動かし続け、移動先も最初の
        // 1 ノードへ寄せ続ける計画になる。
        assert_eq!(plan.moves.len(), 7, "計画: {:?}", plan.moves);
        assert!(plan.moves.iter().all(|m| m.from == "a"));
        for dest in ["b", "c", "d"] {
            let n = plan.moves.iter().filter(|m| m.to == dest).count();
            assert!(n >= 2, "移動先 {dest} が {n} 件しかない（1 ノードへ寄っている）");
        }
        apply_moves_simulated(&placement, &plan);
        // 上限を絞れば、その件数で止まるはず。
        let plan = plan_rebalance(&placement, &chunks, &held, 3);
        assert_eq!(plan.moves.len(), 3);
    }

    /// コピー数 2 のチャンクは、片方ずつ別ノードへ動き、
    /// 常に 2 つの別ノードに残るはず。
    #[test]
    fn rebalance_keeps_copies_on_distinct_nodes() {
        let states = vec![
            pool_state("a", 100 * GIB, 70 * GIB, 30 * GIB),
            pool_state("b", 100 * GIB, 80 * GIB, 20 * GIB),
            pool_state("c", 100 * GIB, 100 * GIB, 0),
            pool_state("d", 100 * GIB, 100 * GIB, 0),
        ];
        let spec = vec![(1, 0, 4 * GIB, vec!["a", "b"])];
        let (placement, chunks, held) = rebalance_fixture(states, 2, spec);
        let plan = plan_rebalance(&placement, &chunks, &held, 128);
        assert_eq!(plan.moves.len(), 2);
        let entries = apply_moves_simulated(&placement, &plan);
        let final_nodes = &entries[&chunk_key(1, 0)];
        assert_eq!(final_nodes.len(), 2);
        assert_ne!(final_nodes[0], final_nodes[1]);
    }

    /// 除外ライン：受け取り後に実効空きが 2GiB を割るノードと、
    /// ディスク使用率が 95% を超えるノードは移動先にならない
    /// はず。受け皿が無ければ動かさないはず。
    #[test]
    fn rebalance_respects_exclusion_lines() {
        let states = vec![
            pool_state("a", 100 * GIB, 80 * GIB, 20 * GIB),
            // 実効空き 3GiB：2GiB のチャンクを受けると 1GiB で割る。
            pool_state("b", 100 * GIB, 3 * GIB, 0),
            // 使用率 96%：空き自体はあるが候補から外れる。
            pool_state("d", 100 * GIB, 4 * GIB, 0),
            pool_state("c", 100 * GIB, 100 * GIB, 0),
        ];
        let spec = vec![(1, 0, 2 * GIB, vec!["a"])];
        let (placement, chunks, held) = rebalance_fixture(states, 1, spec.clone());
        let plan = plan_rebalance(&placement, &chunks, &held, 128);
        assert_eq!(plan.moves.len(), 1);
        assert_eq!(plan.moves[0].to, "c");
        // 受け皿が b と d だけなら、動かさないはず。
        let states = vec![
            pool_state("a", 100 * GIB, 80 * GIB, 20 * GIB),
            pool_state("b", 100 * GIB, 3 * GIB, 0),
            pool_state("d", 100 * GIB, 4 * GIB, 0),
        ];
        let (placement, chunks, held) = rebalance_fixture(states, 1, spec);
        let plan = plan_rebalance(&placement, &chunks, &held, 128);
        assert!(plan.moves.is_empty());
    }

    /// プール保持バイトが届いていない保持ノードがあれば、
    /// 物差しが揃わないため動かさないはず。
    #[test]
    fn rebalance_requires_pool_held_data() {
        let mut states = vec![
            pool_state("a", 100 * GIB, 80 * GIB, 20 * GIB),
            pool_state("b", 100 * GIB, 100 * GIB, 0),
        ];
        states[1].shard_held_bytes = None;
        let spec = vec![(1, 0, 4 * GIB, vec!["a"])];
        let (placement, chunks, held) = rebalance_fixture(states, 1, spec);
        let plan = plan_rebalance(&placement, &chunks, &held, 128);
        assert!(plan.moves.is_empty());
        assert!(plan.spread_before.is_none());
    }

    /// 移動元に良いコピーが実在しないチャンク（不足・不一致の
    /// 是正は修復の領分）と、配置記録に無いチャンクは、
    /// リバランスでは動かさないはず。
    #[test]
    fn rebalance_skips_chunks_without_good_copy_at_source() {
        let states = vec![
            pool_state("a", 100 * GIB, 70 * GIB, 30 * GIB),
            pool_state("b", 100 * GIB, 100 * GIB, 0),
            pool_state("c", 100 * GIB, 100 * GIB, 0),
        ];
        let spec = vec![
            (1, 0, 4 * GIB, vec!["a"]),
            (1, 1, 4 * GIB, vec!["a"]),
        ];
        let (placement, chunks, mut held) = rebalance_fixture(states, 1, spec);
        // (1, 0) は a のコピーが古い（ハッシュ不一致）形にする。
        held.get_mut("a").unwrap().insert((1, 0), "stale".to_string());
        let plan = plan_rebalance(&placement, &chunks, &held, 128);
        assert_eq!(plan.moves.len(), 1);
        assert_eq!(plan.moves[0].key, chunk_key(1, 1));
        apply_moves_simulated(&placement, &plan);
    }
}
