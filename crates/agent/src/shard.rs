//! シャードボリュームの実行時管理（DESIGN.md 第5.2節、フェーズ3後半その1）。
//!
//! シャードボリュームは「主ノード＋（任意で）複製ノード」の2箇所に実体を持ち、
//! 主ノード側では FUSE で通常のボリュームとして見せる。複製ノードは暗号化済み
//! チャンクと暗号化済みマニフェストを受け取るだけで、データ鍵は持たない
//! （複製はコントローラではなく主ノードから直接送る。ピア間も mTLS）。
//!
//! - このファイル: ランタイム状態・登録簿（永続化）・ライフサイクル
//!   （作成／開閉／削除）・ピア向けエンドポイント・修復同期。
//! - 実体の読み書き（暗号化・ハッシュ）: [`crate::shardstore`]。
//! - ファイルシステムの見せ方: [`crate::shardfs`]。
//!
//! 鍵はメモリ上だけに持ち、登録簿には書かない（登録簿は役割と相手だけ）。

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// 起動識別子を生成する（`/dev/urandom` から 16 バイト、16 進表記）。
///
/// 報告の差分チェーンがどの起動に属するかを見分けるためだけの
/// 値で、秘密ではない。
fn new_boot_id() -> String {
    use std::io::Read;
    let mut buf = [0u8; 16];
    if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
        let _ = file.read_exact(&mut buf);
    }
    let mut out = String::with_capacity(32);
    for byte in buf {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

/// 現在時刻（UNIX 秒）。報告用の壁時計として使う。
fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// FUSE マウントのカーネル側先読み幅（read_ahead_kb）を 2MiB へ広げる。
///
/// マウントポイントの st_dev から bdi を特定し、現在値より小さい
/// 場合だけ書き込む。sysfs が無い・書けない環境では何もしない
/// （既定の 128KiB 動作に落ちる）。
/// 幅は第3弾で 1MiB を採用し、第4弾で 2MiB との A/B を取って
/// 2MiB を採用した（冷えた読みの中央値 421→513 MB/s、
/// SHARD-OPTIMIZATION-4.md）。読み取り要求が 2MiB 単位になると、
/// 1MiB 区分のファイルでは 1 要求が 2 シャードにまたがり、
/// 読み取り側の並行取得も効くようになる。
fn tune_fuse_readahead(mount_path: &std::path::Path) {
    use std::os::unix::fs::MetadataExt;
    let Ok(metadata) = std::fs::metadata(mount_path) else {
        return;
    };
    // Linux の dev_t 分解（makedev(3) と同じ式）。
    let dev = metadata.dev();
    let major = ((dev >> 8) & 0x0fff) | ((dev >> 32) & 0xffff_f000);
    let minor = (dev & 0xff) | ((dev >> 12) & 0xffff_ff00);
    let knob = format!("/sys/class/bdi/{major}:{minor}/read_ahead_kb");
    let current: u64 = std::fs::read_to_string(&knob)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    if current < 2048 {
        let _ = std::fs::write(&knob, "2048");
    }
}

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};

use liru_cluster_common::config::AgentConfig;
use liru_cluster_common::http::{Request, Response};
use liru_cluster_common::identity::identity_matches;
use liru_cluster_common::types::*;

/// エラー応答を組む（共通 http 層には無いのでここで用意する）。
fn error_response(status: u16, message: &str) -> Response {
    Response::json(status, &serde_json::json!({ "error": message }))
}
use rustls::ClientConfig;

use crate::shardfs::ShardFs;
use crate::shardjournal::{DirtyStats, Journal, JournalRecord};
use crate::shardstore::{self, Manifest};
use crate::volume;

/// 登録簿の1エントリ（鍵は含めない）。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RegistryEntry {
    /// ボリューム名。
    name: String,
    /// `primary` / `replica`。
    role: String,
    /// 上限バイト数。
    size_bytes: u64,
    /// 相手ノード（主なら複製先、複製なら主）。ミラーなしなら `None`。
    #[serde(default)]
    peer: Option<ShardPeer>,
    /// 読み手として認可されたノード（分散配置ステージ1のゲートウェイ）。
    ///
    /// ピア GET（list／chunks／manifest）だけを許可する。
    /// 書き込み系（POST）は従来どおり `peer` だけに限る。
    /// 旧形式の登録簿には無いため、欠けた場合は空とみなす。
    #[serde(default)]
    readers: Vec<ShardPeer>,
}

/// 登録簿ファイルの中身。
#[derive(Debug, Default, Serialize, Deserialize)]
struct Registry {
    /// 全エントリ。
    volumes: Vec<RegistryEntry>,
}

/// 復号済みチャンクキャッシュの上限（バイト）。
///
/// よく読むシャードをメモリに置き、読み取りの復号を省くための
/// もの。ノードのメモリ（数 GB 級）に対して控えめに取る。
const CHUNK_CACHE_CAPACITY_BYTES: usize = 64 * 1024 * 1024;

/// マニフェスト書き戻しの間引き間隔。変更があっても、この間隔
/// より短い周期では保存しない（fsync・close・複製同期の前は
/// その都度即時保存する）。
const PERSIST_INTERVAL: Duration = Duration::from_millis(200);

/// 同期保存のリクエスト 1 件分の結果通知。
type FlushReply = std::sync::mpsc::Sender<std::result::Result<(), String>>;

/// ゲートウェイ（読み取り専用マウント）の読み取り先情報
/// （分散配置ステージ1、DISTRIBUTED-SHARD-DESIGN.md §5.2）。
///
/// ゲートウェイはチャンクの実体を自ノードに持たない。読み取りは
/// 「自ノードのチャンクキャッシュ→配置表の保持ノード→正本」の順で
/// 行い、保持ノードへの取得は [`ShardRuntime::remote_fetch`] の
/// フックが担う（この構造体は配置表と正本だけを持つ）。
pub struct GatewayState {
    /// 正本ノード（マニフェストの取得元・最終フォールバック）。
    pub primary: ShardPeer,
    /// 配置表：`(file_id, index)` → 保持ノードの候補（優先順）。
    pub holders: HashMap<(u64, u64), Vec<ShardPeer>>,
}

impl GatewayState {
    /// 1 チャンク分の取得先候補を、試す順に返す。
    ///
    /// 配置表の保持ノード群を先に、正本を最後に置く。正本が
    /// 保持ノードにも含まれる場合は重複させない。配置表に無い
    /// チャンクは正本だけが候補になる。
    pub fn candidates(&self, file_id: u64, index: u64) -> Vec<ShardPeer> {
        let mut out: Vec<ShardPeer> = self
            .holders
            .get(&(file_id, index))
            .cloned()
            .unwrap_or_default();
        if !out.iter().any(|p| p.name == self.primary.name) {
            out.push(self.primary.clone());
        }
        out
    }
}

/// 同期文脈（ジャーナル反映・FUSE 読み取り）からピア操作を行う
/// ための橋渡しリクエスト。
///
/// ピア呼び出しは非同期（mTLS）のため、専用スレッドが
/// リクエストを受けて実行し、結果だけを同期で返す
/// （ゲートウェイの取得スレッドと同じ橋渡しの形）。
enum BridgeRequest {
    /// JSON を POST し、成否を理由付きで返す。
    Post {
        peer: ShardPeer,
        path: String,
        body: serde_json::Value,
        reply: std::sync::mpsc::Sender<std::result::Result<(), String>>,
    },
    /// GET し、200 の場合にボディを理由付きで返す。
    Get {
        peer: ShardPeer,
        path: String,
        reply: std::sync::mpsc::Sender<std::result::Result<Vec<u8>, String>>,
    },
}

/// 橋渡しスレッド内のピアリクエストのタイムアウト。
///
/// 相手ノードが接続を受け付けたまま応答を返さない場合でも、
/// この時間で失敗として返し、単一スレッドの橋渡しが次の
/// リクエストへ進めるようにする（2026-12-13 の実機欠陥：
/// タイムアウトが無く、1件の無応答で以後すべてのピア操作・
/// ジャーナル反映・フラッシュが連鎖停止した）。
const PEER_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// 処理を制限時間付きで実行し、時間切れは失敗として返す。
///
/// 橋渡しのタイムアウトを単体で検証できるよう、小さな関数に
/// 切り出している。時間切れの場合は、相手が応答しなかった
/// ことが分かる文言を理由として返す。
async fn run_with_timeout<T>(
    timeout: Duration,
    future: impl std::future::Future<Output = T>,
) -> std::result::Result<T, String> {
    tokio::time::timeout(timeout, future)
        .await
        .map_err(|_| format!("ピアリクエストがタイムアウトしました（制限 {timeout:?}）"))
}

/// ピアリクエストを既定の制限時間（[`PEER_REQUEST_TIMEOUT`]）で実行する。
async fn run_with_peer_timeout<T>(
    future: impl std::future::Future<Output = T>,
) -> std::result::Result<T, String> {
    run_with_timeout(PEER_REQUEST_TIMEOUT, future).await
}

/// ピア橋渡しスレッドを起こし、送信側を返す。
///
/// 送信側が全部落ちると受信側が閉じてスレッドは終わる。
/// 各リクエストは [`PEER_REQUEST_TIMEOUT`] で打ち切るため、
/// 1件の無応答が橋渡し全体を止めることはない。
fn spawn_peer_bridge(tls: Arc<ClientConfig>) -> std::sync::mpsc::Sender<BridgeRequest> {
    let (tx, rx) = std::sync::mpsc::channel::<BridgeRequest>();
    std::thread::spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        while let Ok(request) = rx.recv() {
            match request {
                BridgeRequest::Post {
                    peer,
                    path,
                    body,
                    reply,
                } => {
                    let result = rt.block_on(run_with_peer_timeout(post_to_peer(
                        tls.clone(),
                        &peer,
                        &path,
                        &body,
                    )));
                    // タイムアウト（外側）とピア側の失敗（内側）を
                    // 1段の Result へ潰して返す。
                    let result = match result {
                        Ok(inner) => inner,
                        Err(reason) => Err(reason),
                    };
                    let _ = reply.send(result);
                }
                BridgeRequest::Get { peer, path, reply } => {
                    let result = rt.block_on(run_with_peer_timeout(fetch_raw_from_peer(
                        tls.clone(),
                        &peer,
                        &path,
                    )));
                    // fetch 側は Result を返す形に揃えてあるため、
                    // タイムアウト時はその理由をそのまま伝える。
                    let result = match result {
                        Ok(inner) => inner,
                        Err(reason) => Err(reason),
                    };
                    let _ = reply.send(result);
                }
            }
        }
    });
    tx
}

/// ピアへ JSON を POST する（橋渡しスレッドの中で使う）。
/// 2xx 以外・接続や応答のエラーは理由付きの失敗として返す。
async fn post_to_peer(
    tls: Arc<ClientConfig>,
    peer: &ShardPeer,
    path: &str,
    body: &serde_json::Value,
) -> std::result::Result<(), String> {
    let ip: IpAddr = peer
        .tailscale_ip
        .parse()
        .map_err(|_| format!("ピアの IP アドレスが不正です: {}", peer.tailscale_ip))?;
    let (status, _) =
        liru_cluster_common::http::post_json(tls, ip, peer.agent_port, &peer.name, path, body)
            .await
            .map_err(|e| format!("{e:#}"))?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("ピアがステータス {status} を返しました"))
    }
}

/// ピアへ GET して、200 の場合にボディそのものを返す
/// （橋渡しスレッドの中で使う）。失敗は理由付きで返す。
async fn fetch_raw_from_peer(
    tls: Arc<ClientConfig>,
    peer: &ShardPeer,
    path: &str,
) -> std::result::Result<Vec<u8>, String> {
    let ip: IpAddr = peer
        .tailscale_ip
        .parse()
        .map_err(|_| format!("ピアの IP アドレスが不正です: {}", peer.tailscale_ip))?;
    let (status, body) = liru_cluster_common::http::get(tls, ip, peer.agent_port, &peer.name, path)
        .await
        .map_err(|e| format!("{e:#}"))?;
    if status != 200 {
        return Err(format!("ピアがステータス {status} を返しました"));
    }
    Ok(body)
}

/// 分散モードの実行時状態（分散配置ステージ2）。
///
/// ゲートウェイが保持する配置記録と、配置計算の材料、同期文脈
/// からピアへ送るための橋渡しを持つ。配置記録はマニフェスト
/// 保存と同じ同期点で [`DistributedState::persist`] により
/// fsync 付きで保存する（`shardplace` の判断メモを参照）。
pub struct DistributedState {
    /// 自ノード名（ゲートウェイ自身が保持候補に含まれる判定用）。
    pub self_name: String,
    /// 配置記録。
    pub placement: Mutex<crate::shardplace::PlacementFile>,
    /// 配置記録の保存先。
    pub placement_path: std::path::PathBuf,
    /// ピア橋渡しの送信側。
    bridge: Mutex<std::sync::mpsc::Sender<BridgeRequest>>,
}

impl DistributedState {
    /// 保持ノード名から接続先を引く。
    pub fn peer_of(&self, name: &str) -> Option<ShardPeer> {
        self.placement
            .lock()
            .unwrap()
            .holders
            .iter()
            .find(|p| p.name == name)
            .cloned()
    }

    /// 配置記録を fsync 付きで保存する。
    pub fn persist(&self) -> Result<()> {
        let placement = self.placement.lock().unwrap();
        placement.save(&self.placement_path)
    }

    /// 配置を決めて配置記録へ残す（選択と記録は同じロックで
    /// 行い、並行反映でも保持バイト数の集計がずれないようにする）。
    ///
    /// 戻り値は目標コピー集合（保持ノード名）。実際に届いたかは
    /// 呼び出し側の配送結果と修復ループが扱う。
    pub fn choose_and_record(
        &self,
        file_id: u64,
        index: u64,
        version: u64,
        hash: &str,
        size_bytes: u64,
    ) -> Vec<String> {
        let mut placement = self.placement.lock().unwrap();
        let held = placement.held_bytes();
        let nodes = crate::shardplace::choose_holders(
            &placement.node_states,
            &held,
            size_bytes,
            placement.copy_count as usize,
        );
        placement.chunks.insert(
            crate::shardplace::chunk_key(file_id, index),
            crate::shardplace::PlacementEntry {
                nodes: nodes.clone(),
                version,
                hash: hash.to_string(),
                size_bytes,
            },
        );
        nodes
    }

    /// 配置記録から 1 チャンク分を消す。消える前に記録されていた
    /// 保持ノード名を返す（削除配送の宛先に使う）。
    pub fn forget(&self, file_id: u64, index: u64) -> Vec<String> {
        let mut placement = self.placement.lock().unwrap();
        placement
            .chunks
            .remove(&crate::shardplace::chunk_key(file_id, index))
            .map(|entry| entry.nodes)
            .unwrap_or_default()
    }

    /// 配置記録から 1 ファイル分を消す。対象チャンクの保持
    /// ノード名の和集合を返す（削除配送の宛先に使う）。
    pub fn forget_file(&self, file_id: u64) -> Vec<String> {
        let prefix = format!("{file_id}/");
        let mut placement = self.placement.lock().unwrap();
        let keys: Vec<String> = placement
            .chunks
            .keys()
            .filter(|key| key.starts_with(&prefix))
            .cloned()
            .collect();
        let mut nodes: Vec<String> = Vec::new();
        for key in keys {
            if let Some(entry) = placement.chunks.remove(&key) {
                for node in entry.nodes {
                    if !nodes.contains(&node) {
                        nodes.push(node);
                    }
                }
            }
        }
        nodes
    }

    /// 橋渡しで POST する。失敗（タイムアウト含む）は理由付きで返す。
    fn bridge_post(
        &self,
        peer: &ShardPeer,
        path: String,
        body: serde_json::Value,
    ) -> std::result::Result<(), String> {
        let (reply_tx, reply_rx) = std::sync::mpsc::channel();
        let request = BridgeRequest::Post {
            peer: peer.clone(),
            path,
            body,
            reply: reply_tx,
        };
        if self.bridge.lock().unwrap().send(request).is_err() {
            return Err("ピア橋渡しスレッドが終了しています".to_string());
        }
        reply_rx
            .recv()
            .unwrap_or_else(|_| Err("ピア橋渡しスレッドが終了しています".to_string()))
    }

    /// 橋渡しで GET する（200 のボディを返す）。失敗は理由付きで返す。
    fn bridge_get(&self, peer: &ShardPeer, path: String) -> std::result::Result<Vec<u8>, String> {
        let (reply_tx, reply_rx) = std::sync::mpsc::channel();
        let request = BridgeRequest::Get {
            peer: peer.clone(),
            path,
            reply: reply_tx,
        };
        if self.bridge.lock().unwrap().send(request).is_err() {
            return Err("ピア橋渡しスレッドが終了しています".to_string());
        }
        reply_rx
            .recv()
            .unwrap_or_else(|_| Err("ピア橋渡しスレッドが終了しています".to_string()))
    }

    /// 配置記録の 1 チャンク分の目標コピー集合を返す。
    pub fn entry_nodes(&self, file_id: u64, index: u64) -> Option<Vec<String>> {
        self.placement
            .lock()
            .unwrap()
            .chunks
            .get(&crate::shardplace::chunk_key(file_id, index))
            .map(|entry| entry.nodes.clone())
    }

    /// リバランスの記録切替をまとめて適用し、配置記録を
    /// 1 回だけ保存する（サイクル単位保存、
    /// DISTRIBUTED-SHARD-ROLLOUT.md 第13節の前提1）。
    ///
    /// 移動 1 件ごとに全体保存（emdash-host-archive では
    /// 約42MB）し直すのをやめるための受け口。呼び出し側は、
    /// 全移動分の「取得→照合→配送→読み戻し照合」を先に済ませ
    /// てから、このメソッドで記録を切り替える。前提（記録の
    /// ハッシュ・保持集合）が変わっていた移動は適用せずに
    /// 見送る（移動先にできたコピーは目標外の良いコピーとして
    /// 修復の残骸掃除が扱う）。
    ///
    /// 戻り値は実際に切り替えた移動。保存に失敗した場合は
    /// `Err` を返し、呼び出し側は旧コピーの削除へ進んでは
    /// いけない（ディスク上の記録はまだ移動元を指しており、
    /// 実体も移動元に残っている必要がある。メモリ上の記録は
    /// 切り替え済みだが、再起動でディスクの記録に戻り、移動先
    /// のコピーは残骸掃除で収束する）。
    pub fn apply_rebalance_switches(
        &self,
        moves: &[crate::shardplace::PlannedMove],
    ) -> Result<Vec<crate::shardplace::PlannedMove>> {
        let mut placement = self.placement.lock().unwrap();
        let mut applied: Vec<crate::shardplace::PlannedMove> = Vec::new();
        for mv in moves {
            let Some(entry) = placement.chunks.get_mut(&mv.key) else {
                continue;
            };
            if entry.hash != mv.hash
                || !entry.nodes.iter().any(|n| n == &mv.from)
                || entry.nodes.iter().any(|n| n == &mv.to)
            {
                continue;
            }
            for node in entry.nodes.iter_mut() {
                if *node == mv.from {
                    *node = mv.to.clone();
                }
            }
            applied.push(mv.clone());
        }
        if !applied.is_empty() {
            placement
                .save(&self.placement_path)
                .context("配置記録の一括保存に失敗")?;
        }
        Ok(applied)
    }

    /// 配置記録の 1 チャンク分を登録・差し替える（修復の判断
    /// 結果を反映するときに使う。配置記録に無いチャンクの新規
    /// 登録もここで行う）。
    pub fn upsert_entry(&self, key: &str, entry: crate::shardplace::PlacementEntry) {
        self.placement
            .lock()
            .unwrap()
            .chunks
            .insert(key.to_string(), entry);
    }

    /// 実在が確認できた保持ノードを、そのチャンクの配置記録へ
    /// 含める。配置記録自体が無い場合は実保持から作る（配送の
    /// 記録はマニフェスト保存と同じ同期点でしか永続化されない
    /// ため、実体が届いたのに記録だけ落ちた形がありうる。その
    /// まま修復の残骸掃除へ進むと目標集合が空として扱われ、
    /// 良いコピーを消しうる。DISTRIBUTED-SHARD-ROLLOUT.md
    /// 第10節の欠陥修正）。変えた場合はその場で保存まで済ませ、
    /// 戻り値で知らせる。
    pub fn ensure_entry_includes(
        &self,
        file_id: u64,
        index: u64,
        version: u64,
        hash: &str,
        size_bytes: u64,
        node: &str,
    ) -> bool {
        let changed = {
            let mut placement = self.placement.lock().unwrap();
            let copy_count = placement.copy_count;
            let key = crate::shardplace::chunk_key(file_id, index);
            match placement.chunks.get_mut(&key) {
                Some(entry) => {
                    if !entry.nodes.iter().any(|n| n == node)
                        && (entry.nodes.len() as u32) < copy_count
                    {
                        entry.nodes.push(node.to_string());
                        true
                    } else {
                        false
                    }
                }
                None => {
                    placement.chunks.insert(
                        key,
                        crate::shardplace::PlacementEntry {
                            nodes: vec![node.to_string()],
                            version,
                            hash: hash.to_string(),
                            size_bytes,
                        },
                    );
                    true
                }
            }
        };
        if changed {
            if let Err(e) = self.persist() {
                eprintln!(
                    "配置記録の保存に失敗（{}/{}）: {e:#}",
                    file_id, index
                );
            }
        }
        changed
    }

    /// 保持ノードへチャンク実体を送る（ピア POST chunks）。
    /// 失敗（タイムアウト含む）は、そのノードへの配送失敗として
    /// 理由付きで返す。
    pub fn post_chunk(
        &self,
        peer: &ShardPeer,
        volume: &str,
        put: &ShardChunkPut,
    ) -> std::result::Result<(), String> {
        let body = serde_json::to_value(put)
            .map_err(|e| format!("チャンク配送リクエストの生成に失敗: {e}"))?;
        self.bridge_post(peer, format!("/shards/{volume}/chunks"), body)
    }

    /// 保持ノードへ削除を送る（ピア POST delete）。
    pub fn post_delete(
        &self,
        peer: &ShardPeer,
        volume: &str,
        del: &ShardChunkDelete,
    ) -> std::result::Result<(), String> {
        let body = serde_json::to_value(del)
            .map_err(|e| format!("削除配送リクエストの生成に失敗: {e}"))?;
        self.bridge_post(peer, format!("/shards/{volume}/delete"), body)
    }

    /// 保持ノードからチャンク実体を取る（ピア GET chunks）。
    /// 読み取りのフォールバック経路のため、失敗は従来どおり
    /// `None`（次の候補へ進む）として扱う。
    pub fn get_chunk(
        &self,
        peer: &ShardPeer,
        volume: &str,
        file_id: u64,
        index: u64,
    ) -> Option<Vec<u8>> {
        let body = self
            .bridge_get(peer, format!("/shards/{volume}/chunks/{file_id}/{index}"))
            .ok()?;
        let value: serde_json::Value = serde_json::from_slice(&body).ok()?;
        let data_b64 = value.get("data_b64")?.as_str()?;
        shardstore::decode_b64(data_b64).ok()
    }
}

/// 開いているシャードボリュームの実行時状態。
pub struct ShardRuntime {
    /// ボリューム名。
    pub name: String,
    /// エージェント設定。
    pub config: AgentConfig,
    /// 移行用鍵（メモリ上のみ、任意）。
    ///
    /// 平文化（2026-12-12）以降、新規の読み書きは鍵を使わない。
    /// 移行前の暗号形式の実体・マニフェストが残っている場合に
    /// だけ、復号に使う（ENCRYPTION-REMOVAL.md §1）。
    pub legacy_key: Option<Vec<u8>>,
    /// 上限バイト数。
    pub quota_bytes: u64,
    /// 複製先（ミラーなしなら `None`）。
    pub peer: Option<ShardPeer>,
    /// 読み取り専用ランタイムか（ゲートウェイ用）。
    ///
    /// `true` の間、FUSE の変更系操作はすべて `EROFS` で弾く
    /// （[`crate::shardfs`] の `ensure_open` が見る）。
    pub read_only: bool,
    /// ゲートウェイの読み取り先情報。ゲートウェイでない場合は `None`。
    pub gateway: Option<Arc<GatewayState>>,
    /// リモートチャンク取得フック（ゲートウェイ用）。
    ///
    /// `(file_id, index)` を受け取り、そのチャンクの実体バイト列
    /// （保存形式そのまま）を返す。取得できなければ `None`。
    /// 正本ランタイムでは `None` で、読み取り経路の挙動は従来どおり
    /// （自ノードの置き場だけを見る）。
    pub remote_fetch: Option<Arc<dyn Fn(u64, u64) -> Option<Vec<u8>> + Send + Sync>>,
    /// 分散モードの状態（分散配置ステージ2）。分散ボリュームの
    /// ゲートウェイでのみ `Some`。変更点は「反映の置き先」と
    /// 「修復」だけで、FUSE・ジャーナル・マニフェスト・直接書き
    /// の機構は従来どおり使う。
    pub distributed: Option<Arc<DistributedState>>,
    /// マニフェスト（全ファイル操作はこのロックで直列化する）。
    pub manifest: Mutex<Manifest>,
    /// 現在のマニフェスト保存バイト列の SHA-256（修復判定に使う）。
    pub manifest_hash: Mutex<String>,
    /// チャンクごとの複製状態（`(file_id, index)` → `synced`/`pending`/`none`）。
    pub replica_states: Mutex<HashMap<(u64, u64), String>>,
    /// 前回同期から変更があったか。
    pub dirty: AtomicBool,
    /// FUSE セッション（閉じるときに取り出す）。
    session: Mutex<Option<fuser::BackgroundSession>>,
    /// 最後に同期を試みた時刻。
    last_sync: Mutex<Instant>,
    /// 復号済みチャンクのキャッシュ（ノード側チャンクキャッシュ）。
    pub chunk_cache: Mutex<shardstore::ChunkCache>,
    /// マニフェストの未保存変更があるか（書き戻し方式）。
    persist_pending: AtomicBool,
    /// 最後にマニフェストを保存した時刻。
    last_persist: Mutex<Instant>,
    /// 最後にマニフェストを保存した時刻（UNIX 秒、報告用）。
    last_persist_wall: Mutex<Option<i64>>,
    /// 閉鎖中か（close の入口で立てる。以後の変更系操作は弾く）。
    closing: AtomicBool,
    /// 保守中か（平文移行の実行中。変更系操作を弾き、close も止める）。
    maintenance: AtomicBool,
    /// 再生中か（open 時のジャーナル再生の反映の間だけ立てる）。
    ///
    /// 直接書き込みの反映でステージングの照合が合わない場合、
    /// 再生中なら「電源断で途中状態になった書き込みの喪失」と
    /// して落とし、通常時ならエラーとして表面化させる切り替え
    /// （SHARD-DIRECT-WRITE-DESIGN.md §5）。
    adopting: AtomicBool,
    /// 保存スレッドのハンドル（close で合流するために保持する）。
    writer_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// 同期保存の待ち行列（fsync・close・複製同期から使う）。
    flush_requests: Mutex<Vec<FlushReply>>,
    /// 保存スレッドへの起床通知。
    persist_cv: (Mutex<()>, std::sync::Condvar),
    /// 保存スレッドが生きているか。
    writer_alive: AtomicBool,
    /// 閉じられたか（保存スレッドの終了判定）。
    closed: AtomicBool,
    /// 報告の差分基準（成功した報告の明細と通し番号）。
    pub report_state: Mutex<VolumeReportState>,
    /// 先読み（プリフェッチ）実行中のシャード集合（`(file_id, index)`）。
    /// 同じシャードへの二重の先読みを防ぐためだけに使う。
    pub prefetch_inflight: Mutex<std::collections::HashSet<(u64, u64)>>,
    /// ライトバックジャーナル（SHARD-WRITEBACK.md）。
    ///
    /// 書き込みはここへ先に追記して完了を返し、実体とマニフェスト
    /// への反映はジャーナルスレッドが後から行う。
    pub journal: Arc<Journal>,
    /// フラッシュスレッドのハンドル（close で合流するために保持する）。
    journal_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// コミットスレッドのハンドル（close で合流するために保持する）。
    /// 第4弾でグループコミットと反映を別スレッドに分けた。
    commit_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// フラッシュスレッドが生きているか。
    journal_alive: AtomicBool,
    /// 反映の直列化（ジャーナルスレッドと同期フラッシュの競合防止）。
    reflect_lock: Mutex<()>,
}

impl ShardRuntime {
    /// マニフェストに変更があったことを記録する（書き戻し方式）。
    ///
    /// 以前は操作のたびにマニフェスト全体を JSON 化＋暗号化＋
    /// 書き込みしていたため、ファイル数が増えると 1 操作の費用が
    /// 全エントリ数に比例して膨らんだ（実測: 1万エントリで保存
    /// 1 回 ≈54ms。この VM 比）。今は変更の記録だけを行い、実際の
    /// 保存は専用スレッドが [`PERSIST_INTERVAL`] 間隔でまとめて
    /// 行う。永続化の同期点は fsync・close・複製同期
    /// （[`ShardRuntime::flush_manifest`]）で、そこでは即時保存する。
    ///
    /// 呼び出し側が `manifest` のロックを保持している前提
    /// （引数のマニフェスト自体はここでは触らない）。
    pub fn persist_manifest(&self, _manifest: &mut Manifest) -> Result<()> {
        self.persist_pending.store(true, Ordering::SeqCst);
        self.wake_writer();
        Ok(())
    }

    /// マニフェストを即時に保存し、完了まで待つ。
    ///
    /// 保存スレッドへ依頼して結果を受け取る。スレッドが既に
    /// 終わっている場合は、その場で直接保存する（単独で安全）。
    pub fn flush_manifest(&self) -> Result<()> {
        if !self.writer_alive.load(Ordering::SeqCst) {
            let mut manifest = self.manifest.lock().unwrap();
            return self.save_manifest_direct(&mut manifest);
        }
        let (tx, rx) = std::sync::mpsc::channel();
        self.flush_requests.lock().unwrap().push(tx);
        self.wake_writer();
        match rx.recv() {
            Ok(Ok(())) => Ok(()),
            Ok(Err(message)) => Err(anyhow!("{message}")),
            Err(_) => {
                // 通知が届かない＝保存スレッドが落ちた。直接保存に倒す。
                let mut manifest = self.manifest.lock().unwrap();
                self.save_manifest_direct(&mut manifest)
            }
        }
    }

    /// マニフェストをその場で保存する（保存スレッド不在時の経路）。
    fn save_manifest_direct(&self, manifest: &mut Manifest) -> Result<()> {
        let (_blob, hash) = shardstore::save_manifest(&self.config, &self.name, manifest)
            .context("マニフェストの保存に失敗")?;
        *self.manifest_hash.lock().unwrap() = hash;
        self.note_persisted();
        self.persist_pending.store(false, Ordering::SeqCst);
        self.dirty.store(true, Ordering::SeqCst);
        // 分散モードでは、配置記録も同じ同期点で保存する
        // （分散配置ステージ2。失敗は記録に残すだけにする：
        // 配置記録が古くても、修復と突き合わせで正へ寄る）。
        if let Some(dist) = &self.distributed {
            if let Err(e) = dist.persist() {
                eprintln!("配置記録の保存に失敗（{}）: {e:#}", self.name);
            }
        }
        Ok(())
    }

    /// マニフェスト保存の完了を時刻に残す（報告用の dirty 追跡）。
    fn note_persisted(&self) {
        *self.last_persist.lock().unwrap() = Instant::now();
        *self.last_persist_wall.lock().unwrap() = Some(now_unix_secs());
    }

    /// 閉鎖中かどうか（FUSE 側の変更系操作の入口で確認する）。
    pub fn is_closing(&self) -> bool {
        self.closing.load(Ordering::SeqCst)
    }

    /// 保守中かどうか（平文移行の実行中）。
    pub fn is_maintenance(&self) -> bool {
        self.maintenance.load(Ordering::SeqCst)
    }

    /// 再生中かどうか（open 時のジャーナル再生の反映中）。
    pub fn is_adopting(&self) -> bool {
        self.adopting.load(Ordering::SeqCst)
    }

    /// 未保存のマニフェスト変更があるか（報告用）。
    pub fn manifest_dirty(&self) -> bool {
        self.persist_pending.load(Ordering::SeqCst)
    }

    /// 最後にマニフェストを保存した時刻（UNIX 秒、報告用）。
    pub fn last_persist_unix(&self) -> Option<i64> {
        *self.last_persist_wall.lock().unwrap()
    }

    /// テスト用に、セッションなしのランタイムを組み立てる。
    #[cfg(test)]
    pub fn new_for_test(config: AgentConfig, name: &str, legacy_key: Option<Vec<u8>>) -> Arc<Self> {
        // テストではジャーナルファイルも設定の置き場に作る
        // （構築前に作るのは、設定の所有権が本体へ移るため）。
        let journal = Journal::create(&config.shard_journal_path(name), 1)
            .expect("テスト用ジャーナルを作れません");
        Arc::new(Self {
            name: name.to_string(),
            config,
            legacy_key,
            quota_bytes: 1 << 30,
            peer: None,
            read_only: false,
            gateway: None,
            remote_fetch: None,
            distributed: None,
            manifest: Mutex::new(Manifest::new_empty()),
            manifest_hash: Mutex::new(String::new()),
            replica_states: Mutex::new(HashMap::new()),
            dirty: AtomicBool::new(false),
            session: Mutex::new(None),
            last_sync: Mutex::new(Instant::now()),
            chunk_cache: Mutex::new(shardstore::ChunkCache::new(CHUNK_CACHE_CAPACITY_BYTES)),
            persist_pending: AtomicBool::new(false),
            last_persist: Mutex::new(Instant::now()),
            last_persist_wall: Mutex::new(None),
            closing: AtomicBool::new(false),
            maintenance: AtomicBool::new(false),
            adopting: AtomicBool::new(false),
            writer_handle: Mutex::new(None),
            flush_requests: Mutex::new(Vec::new()),
            persist_cv: (Mutex::new(()), std::sync::Condvar::new()),
            writer_alive: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            report_state: Mutex::new(VolumeReportState::default()),
            prefetch_inflight: Mutex::new(std::collections::HashSet::new()),
            journal,
            journal_handle: Mutex::new(None),
            commit_handle: Mutex::new(None),
            journal_alive: AtomicBool::new(false),
            reflect_lock: Mutex::new(()),
        })
    }

    /// 保存スレッドを起こす。
    fn wake_writer(&self) {
        let (lock, cv) = &self.persist_cv;
        let _guard = lock.lock().unwrap();
        cv.notify_all();
    }

    /// 保存スレッドの本体。マニフェスト保存はこのスレッドだけが
    /// 行う（単一書き手）ため、保存同士の競合や seq の逆行はない。
    ///
    /// スナップショットはマニフェストのロック下で取る。全ファイル
    /// 操作も同じロックで直列化されるため、スナップショットは
    /// 常に操作の区切りの状態になる。
    fn writer_loop(self: Arc<Self>) {
        self.writer_alive.store(true, Ordering::SeqCst);
        loop {
            // 変更か同期リクエストが来るまで待つ（25ms の見回り付き）。
            {
                let (lock, cv) = &self.persist_cv;
                let guard = lock.lock().unwrap();
                let _ = cv.wait_timeout(guard, Duration::from_millis(25)).unwrap();
            }
            if self.closed.load(Ordering::SeqCst)
                && !self.persist_pending.load(Ordering::SeqCst)
                && self.flush_requests.lock().unwrap().is_empty()
            {
                break;
            }
            // 同期リクエストはスナップショットを取る前に取り出す。
            // 要求側の変更はリクエスト登録より前に起きているため、
            // この周のスナップショットはその変更を必ず含む
            // （取り出し後に来たリクエストは次周で答える）。
            let requests: Vec<FlushReply> =
                std::mem::take(&mut *self.flush_requests.lock().unwrap());
            let has_requests = !requests.is_empty();
            if !self.persist_pending.load(Ordering::SeqCst) && !has_requests {
                continue;
            }
            // 同期リクエストが無い間は間引き間隔を守る。
            if !has_requests && self.last_persist.lock().unwrap().elapsed() < PERSIST_INTERVAL {
                continue;
            }
            // 先に pending を落としてからスナップショットを取る。
            // スナップショット後に来た変更は pending を立て直すため、
            // 次周で保存される。スナップショットは保存専用の形
            // （索引なし）で取り、ロック保持時間を短くする。
            self.persist_pending.store(false, Ordering::SeqCst);
            let mut snapshot = {
                let manifest = self.manifest.lock().unwrap();
                manifest.persistence_snapshot()
            };
            let result = shardstore::save_manifest(&self.config, &self.name, &mut snapshot);
            let reply: std::result::Result<(), String> = match result {
                Ok((_blob, hash)) => {
                    *self.manifest_hash.lock().unwrap() = hash;
                    self.note_persisted();
                    self.dirty.store(true, Ordering::SeqCst);
                    // 分散モードでは配置記録も同じ同期点で保存する。
                    if let Some(dist) = &self.distributed {
                        if let Err(e) = dist.persist() {
                            eprintln!("配置記録の保存に失敗（{}）: {e:#}", self.name);
                        }
                    }
                    // 生きているマニフェストへ seq を書き戻す
                    // （次の保存が続き番号になるように）。
                    self.manifest.lock().unwrap().seq = snapshot.seq;
                    Ok(())
                }
                Err(e) => {
                    // 失敗したら次周で再試行する。
                    self.persist_pending.store(true, Ordering::SeqCst);
                    Err(format!("マニフェストの保存に失敗: {e:#}"))
                }
            };
            for tx in requests {
                let _ = tx.send(reply.clone());
            }
        }
        self.writer_alive.store(false, Ordering::SeqCst);
    }

    /// チャンクの複製状態を「未同期」にする（ミラーなしなら `none` のまま）。
    pub fn mark_pending(&self, file_id: u64, index: u64) {
        if self.peer.is_some() {
            self.replica_states
                .lock()
                .unwrap()
                .insert((file_id, index), "pending".to_string());
        }
    }

    /// ジャーナルの未反映分の集計（報告用）。
    pub fn journal_stats(&self) -> DirtyStats {
        self.journal.stats()
    }

    /// ジャーナルをコミットする（fsync する）だけを行う。
    ///
    /// FUSE の fsync の担い手。fsync の保証は「ジャーナルに
    /// コミット済みの記録は、再 open 時の再生で必ず反映される」
    /// ことで満たせるため、その場で反映まで行う必要はない
    /// （反映は背景のフラッシュが担う）。コミット＋マニフェスト
    /// 保存の2段で済み、実体の fsync まで行う全フラッシュより
    /// fsync の応答が速い（実測：fsync 付き小ファイル書きで
    /// 全フラッシュ方式は約49件/秒まで低下した）。
    /// 反映そのものが要る同期点（close・複製同期・削除ゲート）は
    /// [`ShardRuntime::flush_journal`] を使うこと。
    pub fn commit_journal(&self) -> Result<()> {
        self.journal.commit().context("ジャーナルのコミットに失敗")
    }

    /// 平文移行の本体（ENCRYPTION-REMOVAL.md §1）。
    ///
    /// 保守フラグを立てた上で、チャンクごとに
    /// 「ハッシュ照合→分類→（暗号形式なら）復号して平文で書き直し→
    /// マニフェストのハッシュ更新」を行い、最後に全件を鍵なしで
    /// 読み直して検証する。分類できない実体（ハッシュ不一致で
    /// 平文長でもない等）に当たったら、その場で止めてエラーを返す
    /// （データは消さない。変換済みの分は平文のまま残り、再実行で
    /// 続きから進められる＝冪等）。
    pub fn migrate_plaintext(self: &Arc<Self>, status: &Mutex<MigrationStatus>) -> Result<()> {
        if self.maintenance.swap(true, Ordering::SeqCst) {
            anyhow::bail!("既に保守中です");
        }
        // 終了時は必ず保守フラグを戻す。
        struct MaintenanceGuard(Arc<ShardRuntime>);
        impl Drop for MaintenanceGuard {
            fn drop(&mut self) {
                self.0.maintenance.store(false, Ordering::SeqCst);
            }
        }
        let _guard = MaintenanceGuard(self.clone());

        // 1. 置き場とマニフェストを一致させてから始める。
        self.flush_journal()
            .context("移行前のジャーナルフラッシュに失敗")?;
        self.flush_manifest()
            .context("移行前のマニフェスト保存に失敗")?;

        // 2. 対象一覧（ファイル ID・番号・平文長・現在の記録）。
        let work: Vec<(u64, u64, u64, shardstore::ChunkMeta)> = {
            let manifest = self.manifest.lock().unwrap();
            let mut items = Vec::new();
            for entry in manifest.entries.values() {
                for (index, meta) in &entry.chunks {
                    items.push((
                        entry.id,
                        *index,
                        shardstore::chunk_plaintext_len(entry.size, *index, entry.chunk_size()),
                        meta.clone(),
                    ));
                }
            }
            items
        };
        status.lock().unwrap().total = work.len() as u64;

        let legacy_key = self.legacy_key.as_deref();
        let mut since_flush = 0u64;
        for (file_id, index, plaintext_len, meta) in &work {
            let blob = shardstore::get_chunk_raw(&self.config, &self.name, *file_id, *index)?
                .ok_or_else(|| anyhow!("実体がありません: {file_id}/{index}（移行を止めます）"))?;
            let hash_matches = shardstore::sha256_hex(&blob) == meta.hash;
            let is_plain_len = blob.len() as u64 == *plaintext_len;
            if hash_matches && is_plain_len {
                status.lock().unwrap().already_plain += 1;
                continue;
            }
            if hash_matches
                && blob.len() as u64 == *plaintext_len + shardstore::LEGACY_BLOB_OVERHEAD_BYTES
            {
                // 暗号形式：復号（AEAD のタグ検証が変換前の完全性証明）→
                // 平文で書き直し→マニフェストのハッシュを更新する。
                let key = legacy_key.ok_or_else(|| {
                    anyhow!("暗号形式のチャンク {file_id}/{index} がありますが移行用鍵がありません")
                })?;
                let plaintext =
                    shardstore::decrypt_legacy_chunk(key, &self.name, *file_id, *index, &blob)
                        .with_context(|| format!("チャンク {file_id}/{index} を復号できません"))?;
                if plaintext.len() as u64 != *plaintext_len {
                    anyhow::bail!(
                        "チャンク {file_id}/{index} の復号結果の長さが想定と違います（移行を止めます）"
                    );
                }
                let new_hash = shardstore::sha256_hex(&plaintext);
                shardstore::put_chunk_raw_hashed(
                    &self.config,
                    &self.name,
                    *file_id,
                    *index,
                    &plaintext,
                    Some(&new_hash),
                )?;
                self.update_chunk_hash(*file_id, *index, new_hash);
                status.lock().unwrap().converted += 1;
            } else if !hash_matches && is_plain_len {
                // 変換済みだがマニフェスト更新前に落ちた途中状態。
                // 変換時に検証済みの内容だけがこの形になり得るため、
                // ハッシュを登録し直して続ける。
                let new_hash = shardstore::sha256_hex(&blob);
                self.update_chunk_hash(*file_id, *index, new_hash);
                status.lock().unwrap().recovered += 1;
            } else {
                anyhow::bail!(
                    "チャンク {file_id}/{index} の実体が想定外の形です（長さ {}、ハッシュ一致 {}。移行を止めます。データは消していません）",
                    blob.len(),
                    hash_matches
                );
            }
            since_flush += 1;
            if since_flush >= 4096 {
                // クラッシュ時の「変換済み・未更新」の窓を bounded に保つ。
                self.flush_manifest()
                    .context("移行中のマニフェスト保存に失敗")?;
                since_flush = 0;
            }
        }
        self.flush_manifest()
            .context("移行後のマニフェスト保存に失敗")?;

        // 3. 全件を鍵なしで読み直して検証する（平文として読めることと
        // ハッシュ一致を全数で確認）。
        {
            let manifest = self.manifest.lock().unwrap();
            for entry in manifest.entries.values() {
                for (index, meta) in &entry.chunks {
                    let plaintext_len =
                        shardstore::chunk_plaintext_len(entry.size, *index, entry.chunk_size());
                    let plain = shardstore::get_chunk(
                        &self.config,
                        &self.name,
                        entry.id,
                        *index,
                        meta,
                        plaintext_len,
                        None,
                    )
                    .with_context(|| format!("移行後の検証読みに失敗: {}/{}", entry.id, index))?
                    .ok_or_else(|| {
                        anyhow!("移行後の検証で実体がありません: {}/{}", entry.id, index)
                    })?;
                    if plain.len() as u64 != plaintext_len {
                        anyhow::bail!("移行後の検証で長さが一致しません: {}/{}", entry.id, index);
                    }
                    status.lock().unwrap().verified += 1;
                }
            }
        }
        Ok(())
    }

    /// マニフェスト内の 1 チャンクのハッシュを差し替える（移行用）。
    fn update_chunk_hash(&self, file_id: u64, index: u64, new_hash: String) {
        let mut manifest = self.manifest.lock().unwrap();
        if let Some(entry) = manifest.entries.get_mut(&file_id) {
            if let Some(meta) = entry.chunks.get_mut(&index) {
                meta.hash = new_hash;
            }
        }
        let _ = self.persist_manifest(&mut manifest);
    }

    /// ジャーナルを全部フラッシュする（コミット＋反映まで完了を待つ）。
    ///
    /// fsync・ボリューム close・複製同期・削除ゲートの同期点。
    /// 完了時点で、未反映分は実体とマニフェストのチャンク情報へ
    /// 進んでいる（マニフェストの保存自体は呼び出し側が続けて
    /// [`ShardRuntime::flush_manifest`] で行う）。
    /// ジャーナルスレッドが既に終わっている場合は、その場で直接
    /// 反映する（保存スレッド不在時の `flush_manifest` と同じ倒し方）。
    pub fn flush_journal(&self) -> Result<()> {
        if !self.journal_alive.load(Ordering::SeqCst) {
            self.journal.commit()?;
            return self.reflect_pending();
        }
        self.journal.request_flush();
        self.journal
            .wait_empty(Duration::from_secs(60))
            .context("ジャーナルのフラッシュに失敗")?;
        Ok(())
    }

    /// 未反映分を実体とマニフェストへ反映する（二相化の後段）。
    ///
    /// 通し番号の昇順に処理し、新しい記録に上書きされた古い記録は
    /// 飛ばす。1 回の処理は3段に分ける:
    /// 1. 実体の保存／削除だけを行う（マニフェストは触らない）。
    /// 2. 書いた実体をまとめて fsync する（耐久性バリア）。
    /// 3. マニフェストのチャンク情報を進める。
    /// バリアより前にマニフェスト情報を進めないことで、fsync 付きで
    /// 保存されたマニフェストが、電源断で失われた実体を指す事態を
    /// 防ぐ。バリアをチャンクごとではなくフラッシュ単位でまとめる
    /// のは、fsync の往復が反映の律速になるため（実測で確認）。
    /// 1 件でも失敗したら、成功したところまでを反映済みにして
    /// エラーを返す（残りは次のフラッシュで再試行する）。
    /// 名前空間の情報（大きさ等）には触らない。
    pub fn reflect_pending(&self) -> Result<()> {
        let _guard = self.reflect_lock.lock().unwrap();
        loop {
            let batch = self.journal.pending_batch();
            if batch.is_empty() {
                return Ok(());
            }
            // 順序の門（SHARD-DIRECT-WRITE-DESIGN.md §2）：直接
            // 書き込みの繰り入れ（実体の差し替え）は、フレームが
            // グループコミットで fsync 済みになってからでなければ
            // 行わない。未コミットの DirectPut があれば、その
            // 手前でバッチを止める（後ろの記録も今回は扱わない。
            // コミットが進めば次の見回りで続きが流れる）。
            let committed = self.journal.committed_seq();
            let batch: Vec<_> = batch
                .into_iter()
                .take_while(|entry| {
                    !(matches!(entry.record, JournalRecord::DirectPut { .. })
                        && entry.seq > committed)
                })
                .collect();
            if batch.is_empty() {
                return Ok(());
            }
            // 第1段：実体の保存／削除（並列化は
            // [`ShardRuntime::apply_batch_effects`]。完了した分を
            // completed に積む。第2要素は「マニフェスト側の
            // 前進が要るか」）。
            let (completed, written, failure) = self.apply_batch_effects(&batch);
            let mut failure = failure;
            // 第2段：耐久性バリア（書いた実体をまとめて fsync）。
            if failure.is_none() && !written.is_empty() {
                if let Err(e) = shardstore::sync_chunk_files(&self.config, &self.name, &written) {
                    failure = Some(e);
                }
            }
            // 第3段：マニフェストのチャンク情報を進める。
            // バリアが失敗した場合は進めない（実体の耐久性が
            // 確認できていない情報を保存対象にしないため）。
            if failure.is_none() {
                for (entry, needs_advance) in &completed {
                    if *needs_advance {
                        self.advance_manifest(entry);
                    }
                }
            }
            if let Some((last, _)) = completed.last() {
                let seq = last.seq;
                self.journal.mark_reflected(seq)?;
                self.journal.note_flush();
            }
            if let Some(e) = failure {
                return Err(e);
            }
            // 反映の途中で新しい追記が来ていたら、続けて処理する
            // （pending_batch が空を返せばループを抜ける）。
        }
    }

    /// 反映の第1段（実体の保存／削除）を、耐久性の意味を変えずに
    /// 並列化して行う（第4弾）。
    ///
    /// 従来はバッチ全体を 1 本で直列に処理しており、大きい
    /// 書き込みの反映（50MiB＝100 シャード分の実体作成＋索引 DB
    /// 記録）がそのまま律速になっていた。並列化の規則は次の
    /// とおりで、第2段（fsync バリア）・第3段（マニフェスト
    /// 前進）との順序関係は従来と同一に保つ:
    /// - Put の連続区間は並列に流す。区間内では、上書きされて
    ///   不要になった記録を先に除外するため、残る Put の対象
    ///   （ファイル ID・番号）は相異なる（同じ実体への競合は
    ///   起きない）。索引 DB の記録は DB 側のロックで直列化
    ///   されるが、保持は短い。
    /// - Remove／FileDrop は「区間の柵」として前後の Put 区間と
    ///   順序を保って直列に処理する（同じファイルの破棄が、
    ///   それより前の Put の実体作成を追い越さないため）。
    /// - 失敗したら、その通し番号より前までだけを完了として
    ///   返す（従来の直列版と同じ意味）。失敗より後の記録は、
    ///   実体を書いてしまっていても前進させず、次のフラッシュで
    ///   冪等にやり直す（実体だけが先に残る形は、異常終了時の
    ///   再生でも起こる既存の形と同じ）。
    /// - `written`（第2段の fsync 対象）は、完了分以外の実体を
    ///   含みうる（多めに fsync するのは安全側で、前進の対象は
    ///   あくまで完了分だけ）。
    ///
    /// 戻り値は（完了した記録と前進要否, 書いた実体, 失敗）。
    fn apply_batch_effects<'a>(
        &self,
        batch: &'a [crate::shardjournal::PendingEntry],
    ) -> (
        Vec<(&'a crate::shardjournal::PendingEntry, bool)>,
        Vec<(u64, u64)>,
        Option<anyhow::Error>,
    ) {
        use crate::shardjournal::PendingEntry;
        let mut completed: Vec<(&PendingEntry, bool)> = Vec::new();
        let mut written: Vec<(u64, u64)> = Vec::new();
        let mut failure: Option<(u64, anyhow::Error)> = None;
        let mut i = 0;
        while i < batch.len() && failure.is_none() {
            let entry = &batch[i];
            if !is_put_like(&entry.record) {
                // 柵（Remove／FileDrop）は直列に処理する。
                if self.journal.is_superseded(entry) {
                    completed.push((entry, false));
                    i += 1;
                    continue;
                }
                match self.apply_store_effect(entry, &mut written) {
                    Ok(needs_advance) => {
                        completed.push((entry, needs_advance));
                        i += 1;
                    }
                    Err(e) => failure = Some((entry.seq, e)),
                }
                continue;
            }
            // Put の連続区間を取り出す（上書き済みの記録は、
            // 反映不要として完了側へ回す）。
            let mut run: Vec<&PendingEntry> = Vec::new();
            while i < batch.len() && is_put_like(&batch[i].record) {
                if self.journal.is_superseded(&batch[i]) {
                    // 反映不要になった直接書き込みは、ステージング
                    // だけが残るため後始末する（実体はまだ何も
                    // 書かれていない）。ただし、同じチャンクへの
                    // 最新の未反映記録が別の DirectPut の場合、その
                    // ステージングは最新の記録のものなので消さない
                    // （消すと最新の記録が照合できなくなる）。
                    if let JournalRecord::DirectPut { file_id, index, .. } = batch[i].record {
                        if !self.journal.latest_pending_is_other_direct_put(&batch[i]) {
                            shardstore::delete_staged_chunk(
                                &self.config,
                                &self.name,
                                file_id,
                                index,
                            );
                        }
                    }
                    completed.push((&batch[i], false));
                } else {
                    run.push(&batch[i]);
                }
                i += 1;
            }
            if run.is_empty() {
                continue;
            }
            // 区間を並列に流す。ワーカーごとに（記録, 結果,
            // その記録で書いた実体）を集め、最後に通し番号順へ
            // 並べ直す。
            let workers = run.len().min(APPLY_WORKERS);
            let part_len = run.len().div_ceil(workers);
            let (mut results, panicked) = std::thread::scope(|scope| {
                let handles: Vec<_> = run
                    .chunks(part_len)
                    .map(|part| {
                        scope.spawn(move || {
                            let mut local: Vec<(
                                &PendingEntry,
                                Result<bool, anyhow::Error>,
                                Vec<(u64, u64)>,
                            )> = Vec::new();
                            for e in part {
                                let mut local_written = Vec::new();
                                match self.apply_store_effect(e, &mut local_written) {
                                    Ok(needs) => local.push((e, Ok(needs), local_written)),
                                    Err(err) => {
                                        local.push((e, Err(err), local_written));
                                        break;
                                    }
                                }
                            }
                            local
                        })
                    })
                    .collect();
                let mut out = Vec::new();
                let mut panicked = false;
                for handle in handles {
                    match handle.join() {
                        Ok(local) => out.extend(local),
                        Err(_) => panicked = true,
                    }
                }
                (out, panicked)
            });
            if panicked {
                failure = Some((run[0].seq, anyhow!("反映スレッドが異常終了しました")));
            }
            results.sort_by_key(|(e, _, _)| e.seq);
            for (e, result, keys) in results {
                match result {
                    Ok(needs) => {
                        if failure.is_none() {
                            completed.push((e, needs));
                        }
                        written.extend(keys);
                    }
                    Err(err) => {
                        if failure.is_none() {
                            failure = Some((e.seq, err));
                        }
                    }
                }
            }
        }
        // 失敗がある場合、完了は「失敗した通し番号より前」だけに
        // 限る（接頭辞でなければ mark_reflected の意味が崩れる）。
        if let Some((failure_seq, _)) = &failure {
            completed.retain(|(e, _)| e.seq < *failure_seq);
        }
        completed.sort_by_key(|(e, _)| e.seq);
        (completed, written, failure.map(|(_, e)| e))
    }

    /// 分散モードの Put 反映：配置を決めて保持ノード群へ実体を
    /// 届ける（分散配置ステージ2、設計 §5.3・§13.1 決定5）。
    ///
    /// 書き込み完了条件は「1コピーへの保存＋マニフェスト更新」
    /// であるため、1つでも届けば反映成功とする。届かなかった
    /// コピーは配置記録に目標集合として残り、修復ループが後で
    /// 揃える。どの保持ノードにも届かない場合だけエラーにする
    /// （従来のジャーナルのエラー意味論：反映は止まり、記録は
    /// ジャーナルに残って再試行される）。
    /// 自ノードが選ばれた分はローカルの置き場へ置き、`written`
    /// （第2段の fsync 対象）へ積む。
    fn deliver_distributed(
        &self,
        dist: &DistributedState,
        file_id: u64,
        index: u64,
        version: u64,
        hash: &str,
        blob: &[u8],
        written: &mut Vec<(u64, u64)>,
    ) -> Result<bool> {
        let nodes = dist.choose_and_record(file_id, index, version, hash, blob.len() as u64);
        if nodes.is_empty() {
            anyhow::bail!("保持候補ノードがありません: {}/{}", file_id, index);
        }
        let mut delivered = false;
        for node in &nodes {
            if *node == dist.self_name {
                match shardstore::put_chunk_raw_hashed(
                    &self.config,
                    &self.name,
                    file_id,
                    index,
                    blob,
                    Some(hash),
                ) {
                    Ok(()) => {
                        written.push((file_id, index));
                        delivered = true;
                    }
                    Err(e) => {
                        eprintln!(
                            "分散反映: 自ノードへの保存に失敗（{}: {}/{}）: {e:#}",
                            self.name, file_id, index
                        );
                    }
                }
            } else if let Some(peer) = dist.peer_of(node) {
                let put = ShardChunkPut {
                    file_id,
                    index,
                    data_b64: shardstore::encode_b64(blob),
                };
                // タイムアウト含む失敗は「このノードへの配送失敗」
                // として記録し、次の候補へ進む。1つでも届けば
                // 成功という意味は変えない（決定5）。
                match dist.post_chunk(&peer, &self.name, &put) {
                    Ok(()) => {
                        delivered = true;
                    }
                    Err(reason) => {
                        eprintln!(
                            "分散反映: ノード {node} への配送に失敗（{}: {}/{}）: {reason}",
                            self.name, file_id, index
                        );
                    }
                }
            } else {
                eprintln!(
                    "分散反映: ノード {node} への配送に失敗（{}: {}/{}）: 接続先が配置記録にありません",
                    self.name, file_id, index
                );
            }
        }
        if delivered {
            Ok(true)
        } else {
            Err(anyhow!(
                "どの保持ノードにもチャンクを届けられませんでした: {}/{}",
                file_id,
                index
            ))
        }
    }

    /// 分散モードで、そのチャンクの実体が保持ノードのどこかに
    /// 版・ハッシュ一致で実在するかを確認する（分散配置ステージ2
    /// 欠陥修正、DISTRIBUTED-SHARD-ROLLOUT.md 第8節の修正方針1）。
    ///
    /// 確認先は、配置記録にある対象ノードを先に、次に他の保持
    /// ノードの順。自ノードは置き場から、他ノードはピア GET で
    /// 実体を取り、いずれも SHA-256 が記録のハッシュと一致した
    /// 場合だけ「実在する」とみなす。配置記録に版・ハッシュが
    /// 合う対象が無くても、保持ノード全員への確認は行う（配置
    /// 記録の保存は配送・マニフェスト保存と同じ同期点で行われる
    /// ため、記録が残っていないのに実体だけ届いている形があり
    /// うる）。
    ///
    /// 戻り値は、実在が確認できた保持ノード名（証拠として
    /// ログに残し、配置記録への取り込みにも使う）。
    fn holder_copy_exists(
        &self,
        dist: &DistributedState,
        file_id: u64,
        index: u64,
        version: u64,
        hash: &str,
    ) -> Option<String> {
        let candidates: Vec<String> = {
            let placement = dist.placement.lock().unwrap();
            let mut ordered: Vec<String> = Vec::new();
            if let Some(entry) = placement
                .chunks
                .get(&crate::shardplace::chunk_key(file_id, index))
            {
                if entry.version == version && entry.hash == hash {
                    ordered.extend(entry.nodes.iter().cloned());
                }
            }
            for peer in &placement.holders {
                if !ordered.contains(&peer.name) {
                    ordered.push(peer.name.clone());
                }
            }
            ordered
        };
        for node in &candidates {
            if *node == dist.self_name {
                if let Ok(Some(raw)) =
                    shardstore::get_chunk_raw(&self.config, &self.name, file_id, index)
                {
                    if shardstore::sha256_hex(&raw) == hash {
                        return Some(node.clone());
                    }
                }
                continue;
            }
            let Some(peer) = dist.peer_of(node) else {
                continue;
            };
            if let Some(raw) = dist.get_chunk(&peer, &self.name, file_id, index) {
                if shardstore::sha256_hex(&raw) == hash {
                    return Some(node.clone());
                }
            }
        }
        None
    }

    /// ジャーナル記録 1 件の実体側の効果だけを適用する
    /// （マニフェストには触らない）。書いたチャンクは `written` に
    /// 積み、呼び出し側がまとめて fsync する。
    ///
    /// 戻り値は「マニフェスト側の前進が要るか」。反映済みや
    /// 対象エントリなしで飛ばした Put は `false`（前進させると
    /// 複製状態が不要に pending へ戻るため）。
    fn apply_store_effect(
        &self,
        pending: &crate::shardjournal::PendingEntry,
        written: &mut Vec<(u64, u64)>,
    ) -> Result<bool> {
        let record = &pending.record;
        match record {
            JournalRecord::Put {
                file_id,
                index,
                version,
                hash,
                blob,
            } => {
                let (file_id, index) = (*file_id, *index);
                // 既に同じか新しい版がマニフェストに入っていれば、
                // 反映済みとして飛ばす（再生の冪等性のため）。
                // エントリ自体が無い場合は、削除済みファイルの
                // 記録なので捨てる（設計書 §7 の境界）。
                {
                    let manifest = self.manifest.lock().unwrap();
                    let Some(entry) = manifest.entries.get(&file_id) else {
                        return Ok(false);
                    };
                    if let Some(current) = entry.chunks.get(&index) {
                        if current.version > *version
                            || (current.version == *version && current.hash == *hash)
                        {
                            return Ok(false);
                        }
                        if current.version == *version {
                            eprintln!(
                                "ジャーナル反映: 同じ版でハッシュが異なるチャンクがあります: {}/{}",
                                file_id, index
                            );
                        }
                    }
                }
                // 分散モードでは、置き先は保持ノード群になる
                // （分散配置ステージ2。それ以外は従来どおりローカル）。
                if let Some(dist) = &self.distributed {
                    return self.deliver_distributed(
                        dist, file_id, index, *version, hash, blob, written,
                    );
                }
                shardstore::put_chunk_raw_hashed(
                    &self.config,
                    &self.name,
                    file_id,
                    index,
                    blob,
                    Some(hash),
                )
                .with_context(|| format!("チャンクの反映に失敗: {}/{}", file_id, index))?;
                written.push((file_id, index));
                Ok(true)
            }
            JournalRecord::DirectPut {
                file_id,
                index,
                version,
                hash,
                size,
            } => {
                let (file_id, index) = (*file_id, *index);
                // 冪等判定は Put と同じ（再生で二重に流れるため）。
                {
                    let manifest = self.manifest.lock().unwrap();
                    let Some(entry) = manifest.entries.get(&file_id) else {
                        // 削除済みファイルの記録は捨てる。ステージング
                        // も一緒に消す（同じチャンクへの新しい
                        // DirectPut が未反映の間は、その記録の
                        // ステージングなので消さない）。
                        if !self.journal.latest_pending_is_other_direct_put(pending) {
                            shardstore::delete_staged_chunk(
                                &self.config,
                                &self.name,
                                file_id,
                                index,
                            );
                        }
                        return Ok(false);
                    };
                    if let Some(current) = entry.chunks.get(&index) {
                        if current.version > *version
                            || (current.version == *version && current.hash == *hash)
                        {
                            // 繰り入れ済み（前回の反映がマニフェスト
                            // 前進まで済ませた後に落ちた等）。残って
                            // いるステージングは孤児なので消す
                            // （新しい DirectPut が未反映の間は
                            // その記録のものなので消さない）。
                            if !self.journal.latest_pending_is_other_direct_put(pending) {
                                shardstore::delete_staged_chunk(
                                    &self.config,
                                    &self.name,
                                    file_id,
                                    index,
                                );
                            }
                            return Ok(false);
                        }
                    }
                }
                // 照合：ステージングを読み、ハッシュがフレームと
                // 一致することを確認する。一致しなければ、その
                // 書き込みは確定できない（電源断でステージングが
                // 途中状態になった場合）。
                let verified =
                    match shardstore::get_staged_raw(&self.config, &self.name, file_id, index) {
                        Ok(Some(blob)) => crate::shardstore::sha256_hex(&blob) == *hash,
                        _ => false,
                    };
                if !verified {
                    // 分散形では、ステージングが無くても実体が
                    // 保持側へ届いていることがある（配送と後片付け
                    // が済み、マニフェスト前進だけが未了のまま
                    // 再起動した形）。破棄の前に保持側の実在を
                    // 確認し、実在すれば取り込む（分散配置
                    // ステージ2欠陥修正、修正方針1）。
                    if let Some(dist) = &self.distributed {
                        if let Some(found_node) =
                            self.holder_copy_exists(dist, file_id, index, *version, hash)
                        {
                            eprintln!(
                                "直接書き込みの再生: 保持ノードに実体が実在するため記録を取り込みます（{}: {}/{}、確認先 {}）",
                                self.name, file_id, index, found_node
                            );
                            // 取り込んだ実体の保持ノードを配置
                            // 記録へ含めておく。記録が無いまま
                            // 修復の残骸掃除へ進むと、目標集合が
                            // 空として扱われ、良いコピーを消し
                            // うる（第10節の欠陥修正）。
                            if dist.ensure_entry_includes(
                                file_id, index, *version, hash, *size, &found_node,
                            ) {
                                eprintln!(
                                    "直接書き込みの再生: 配置記録へ保持ノード {} を登録しました（{}: {}/{}）",
                                    found_node, self.name, file_id, index
                                );
                            }
                            return Ok(true);
                        }
                    }
                    if self.is_adopting() {
                        // 再生時：書き込みの喪失として落とす。実体は
                        // 旧い内容のままで、マニフェストとも一致が
                        // 保たれる（SHARD-DIRECT-WRITE-DESIGN.md §5）。
                        eprintln!(
                            "直接書き込みの再生: ステージングが不完全なため記録を落とします（{}: {}/{}）",
                            self.name, file_id, index
                        );
                        if !self.journal.latest_pending_is_other_direct_put(pending) {
                            shardstore::delete_staged_chunk(
                                &self.config,
                                &self.name,
                                file_id,
                                index,
                            );
                        }
                        return Ok(false);
                    }
                    anyhow::bail!(
                        "直接書き込みのステージングが確認できません: {}/{}",
                        file_id,
                        index
                    );
                }
                // 分散モードでは、ステージングの実体を保持
                // ノード群へ配送する（自ノードが選ばれた分だけ
                // 従来の繰り入れを行う。分散配置ステージ2）。
                if let Some(dist) = &self.distributed {
                    let staged = shardstore::get_staged_raw(
                        &self.config,
                        &self.name,
                        file_id,
                        index,
                    )
                    .ok()
                    .flatten();
                    if let Some(blob) = staged {
                        let nodes = dist.choose_and_record(
                            file_id,
                            index,
                            *version,
                            hash,
                            blob.len() as u64,
                        );
                        if nodes.is_empty() {
                            anyhow::bail!(
                                "保持候補ノードがありません: {}/{}",
                                file_id,
                                index
                            );
                        }
                        let mut delivered = false;
                        for node in &nodes {
                            if *node == dist.self_name {
                                match shardstore::sync_staged_chunk(
                                    &self.config,
                                    &self.name,
                                    file_id,
                                    index,
                                )
                                .and_then(|_| {
                                    shardstore::commit_staged_chunk(
                                        &self.config,
                                        &self.name,
                                        file_id,
                                        index,
                                        hash,
                                    )
                                }) {
                                    Ok(()) => {
                                        written.push((file_id, index));
                                        delivered = true;
                                    }
                                    Err(e) => {
                                        eprintln!(
                                            "分散反映: 自ノードへの保存に失敗（{}: {}/{}）: {e:#}",
                                            self.name, file_id, index
                                        );
                                    }
                                }
                            } else if let Some(peer) = dist.peer_of(node) {
                                let put = ShardChunkPut {
                                    file_id,
                                    index,
                                    data_b64: shardstore::encode_b64(&blob),
                                };
                                match dist.post_chunk(&peer, &self.name, &put) {
                                    Ok(()) => {
                                        delivered = true;
                                    }
                                    Err(reason) => {
                                        eprintln!(
                                            "分散反映: ノード {node} への配送に失敗（{}: {}/{}）: {reason}",
                                            self.name, file_id, index
                                        );
                                    }
                                }
                            } else {
                                eprintln!(
                                    "分散反映: ノード {node} への配送に失敗（{}: {}/{}）: 接続先が配置記録にありません",
                                    self.name, file_id, index
                                );
                            }
                        }
                        if delivered {
                            // ステージングの後片付けはマニフェスト
                            // 前進の後（advance_manifest 側）で行う。
                            // 前進前に消すと、前進未了のまま再起動
                            // したときに再生側が実体喪失と誤判定
                            // する（分散配置ステージ2欠陥修正、
                            // 修正方針2。自ノード分は繰り入れで
                            // 消費済みのため、残っていなくてもよい）。
                            return Ok(true);
                        }
                        if self.is_adopting() {
                            // 再生時：ステージングは完全なのに保持
                            // ノードへ届かない場合、記録を落とすと
                            // 確定済みの書き込みが失われる。自ノード
                            // へ繰り入れて取り込み、配置の不整合は
                            // 修復が後で揃える（ステージ2欠陥修正）。
                            eprintln!(
                                "直接書き込みの再生: 保持ノードへ届かないため自ノードへ繰り入れて取り込みます（{}: {}/{}）",
                                self.name, file_id, index
                            );
                            shardstore::sync_staged_chunk(
                                &self.config,
                                &self.name,
                                file_id,
                                index,
                            )
                            .with_context(|| {
                                format!("ステージングの fsync に失敗: {}/{}", file_id, index)
                            })?;
                            shardstore::commit_staged_chunk(
                                &self.config,
                                &self.name,
                                file_id,
                                index,
                                hash,
                            )
                            .with_context(|| {
                                format!("ステージングの繰り入れに失敗: {}/{}", file_id, index)
                            })?;
                            written.push((file_id, index));
                            // 自ノードへ繰り入れた実体も配置記録
                            // へ含めておく（取り込みと同じ理由）。
                            let self_node = dist.self_name.clone();
                            dist.ensure_entry_includes(
                                file_id, index, *version, hash, *size, &self_node,
                            );
                            return Ok(true);
                        }
                        anyhow::bail!(
                            "どの保持ノードにもチャンクを届けられませんでした: {}/{}",
                            file_id,
                            index
                        );
                    }
                    // ステージングが読めない場合は従来経路へ落とす
                    // （上の照合で弾かれているはずの形への保険）。
                }
                // 確定：ステージングを fsync してから置き場へ
                // 繰り入れる（この順序で、置き場の実体は常に
                // fsync 済みの完全な内容だけになる）。
                shardstore::sync_staged_chunk(&self.config, &self.name, file_id, index)
                    .with_context(|| {
                        format!("ステージングの fsync に失敗: {}/{}", file_id, index)
                    })?;
                shardstore::commit_staged_chunk(&self.config, &self.name, file_id, index, hash)
                    .with_context(|| {
                        format!("ステージングの繰り入れに失敗: {}/{}", file_id, index)
                    })?;
                written.push((file_id, index));
                Ok(true)
            }
            JournalRecord::Remove { file_id, index } => {
                shardstore::delete_chunk_raw(
                    &self.config,
                    &self.name,
                    &liru_cluster_common::types::ShardChunkDelete {
                        file_id: *file_id,
                        index: Some(*index),
                    },
                )
                .context("チャンク取り消しの反映に失敗")?;
                // 分散モードでは、配置記録にある全保持ノードへも
                // 削除を送る（送れなかった分は修復の残骸掃除で
                // 回収する。分散配置ステージ2、設計 §5.4）。
                if let Some(dist) = &self.distributed {
                    let nodes = dist.forget(*file_id, *index);
                    for node in &nodes {
                        if *node == dist.self_name {
                            continue;
                        }
                        if let Some(peer) = dist.peer_of(node) {
                            if let Err(reason) = dist.post_delete(
                                &peer,
                                &self.name,
                                &ShardChunkDelete {
                                    file_id: *file_id,
                                    index: Some(*index),
                                },
                            ) {
                                eprintln!(
                                    "分散反映: ノード {node} への削除配送に失敗（{}: {}/{}）: {reason}",
                                    self.name, file_id, index
                                );
                            }
                        }
                    }
                }
                Ok(true)
            }
            JournalRecord::FileDrop { file_id } => {
                shardstore::delete_chunk_raw(
                    &self.config,
                    &self.name,
                    &liru_cluster_common::types::ShardChunkDelete {
                        file_id: *file_id,
                        index: None,
                    },
                )
                .context("ファイル破棄の反映に失敗")?;
                // 直接書き込みのステージングも一緒に消す
                // （未反映分は上の superseded 判定で消えるが、
                // 順序の都合で残る分への保険）。
                shardstore::delete_staged_file(&self.config, &self.name, *file_id);
                // 分散モードでは保持ノード群へもファイル単位の
                // 削除を送る（Remove と同じ扱い）。
                if let Some(dist) = &self.distributed {
                    let nodes = dist.forget_file(*file_id);
                    for node in &nodes {
                        if *node == dist.self_name {
                            continue;
                        }
                        if let Some(peer) = dist.peer_of(node) {
                            if let Err(reason) = dist.post_delete(
                                &peer,
                                &self.name,
                                &ShardChunkDelete {
                                    file_id: *file_id,
                                    index: None,
                                },
                            ) {
                                eprintln!(
                                    "分散反映: ノード {node} への削除配送に失敗（{}: {}/-）: {reason}",
                                    self.name, file_id
                                );
                            }
                        }
                    }
                }
                Ok(true)
            }
        }
    }

    /// ジャーナル記録 1 件分、マニフェストのチャンク情報と
    /// 複製状態を進める（実体の保存と耐久性バリアの後段）。
    fn advance_manifest(&self, pending: &crate::shardjournal::PendingEntry) {
        let record = &pending.record;
        match record {
            JournalRecord::Put {
                file_id,
                index,
                version,
                hash,
                ..
            }
            | JournalRecord::DirectPut {
                file_id,
                index,
                version,
                hash,
                ..
            } => {
                let (file_id, index) = (*file_id, *index);
                let mut manifest = self.manifest.lock().unwrap();
                if let Some(entry) = manifest.entries.get_mut(&file_id) {
                    // 既に新しい版が入っていたら逆行させない。
                    let newer = entry
                        .chunks
                        .get(&index)
                        .map(|current| current.version > *version)
                        .unwrap_or(false);
                    if !newer {
                        entry.chunks.insert(
                            index,
                            shardstore::ChunkMeta {
                                version: *version,
                                hash: hash.clone(),
                            },
                        );
                        let _ = self.persist_manifest(&mut manifest);
                        drop(manifest);
                        self.mark_pending(file_id, index);
                    }
                }
                // 直接書き込みのステージングの後片付けは、
                // マニフェスト前進の後にここで行う（反映の第1段
                // では消さない。分散配置ステージ2欠陥修正、
                // 修正方針2）。同じチャンクへの新しい DirectPut
                // が未反映の間は、その記録のステージングなので
                // 消さない（消すと新しい記録が照合できなくなる）。
                if matches!(record, JournalRecord::DirectPut { .. })
                    && !self.journal.latest_pending_is_other_direct_put(pending)
                {
                    shardstore::delete_staged_chunk(&self.config, &self.name, file_id, index);
                }
            }
            JournalRecord::Remove { file_id, index } => {
                let (file_id, index) = (*file_id, *index);
                {
                    let mut manifest = self.manifest.lock().unwrap();
                    if let Some(entry) = manifest.entries.get_mut(&file_id) {
                        if entry.chunks.remove(&index).is_some() {
                            let _ = self.persist_manifest(&mut manifest);
                        }
                    }
                }
                self.chunk_cache.lock().unwrap().remove(file_id, index);
                self.replica_states
                    .lock()
                    .unwrap()
                    .remove(&(file_id, index));
            }
            JournalRecord::FileDrop { file_id } => {
                self.replica_states
                    .lock()
                    .unwrap()
                    .retain(|(f, _), _| *f != *file_id);
            }
        }
    }

    /// コミットスレッドの本体。グループコミットの発動だけを担う
    /// （SHARD-WRITEBACK.md §4）。
    ///
    /// 第4弾でフラッシュ（反映）と分けた。従来は 1 本のスレッドが
    /// コミット→反映を直列に回していたため、大きい反映の間は
    /// グループコミットが止まり、fsync の応答と追記の確定が
    /// 反映の後ろに並んでいた。分けた後は、反映の最中でも
    /// コミットは間隔どおりに進む。両者はジャーナルの内部
    /// ロックで同期し、コミット側の帳簿は世代で守る
    /// （[`Journal::commit`]）。
    /// 終了条件は「閉鎖済みで、未コミットが無い」。
    fn commit_loop(self: Arc<Self>) {
        loop {
            self.journal.wait_event(Duration::from_millis(25));
            if self.journal.commit_due() {
                if let Err(e) = self.journal.commit() {
                    eprintln!("ジャーナルのコミットに失敗（{}）: {e:#}", self.name);
                }
            }
            if self.journal.is_closed() && !self.journal.has_uncommitted() {
                break;
            }
        }
    }

    /// フラッシュスレッドの本体。フラッシュ（反映）の発動を担う
    /// （SHARD-WRITEBACK.md §4）。
    ///
    /// 閉鎖時は未反映を全部反映してから終わる。反映に失敗し続ける
    /// 場合は、閉鎖時だけは諦めて終わる（記録はジャーナルファイルに
    /// 残り、次回 open の再生で戻る。黙って捨てることはしない）。
    /// `journal_alive` はこのスレッドの生存を指す（同期フラッシュ
    /// の経路が「スレッドが居なければその場で反映する」判断に
    /// 使うため）。
    fn flush_loop(self: Arc<Self>) {
        self.journal_alive.store(true, Ordering::SeqCst);
        let mut close_failures = 0u32;
        loop {
            self.journal.wait_event(Duration::from_millis(25));
            let closed = self.journal.is_closed();
            if self.journal.flush_due() {
                match self.reflect_pending() {
                    Ok(()) => {
                        close_failures = 0;
                    }
                    Err(e) => {
                        eprintln!("ジャーナルの反映に失敗（{}）: {e:#}", self.name);
                        if closed {
                            close_failures += 1;
                            if close_failures >= 3 {
                                eprintln!(
                                    "ジャーナルの反映を諦めて閉じます（{}）。未反映分はジャーナルファイルに残っています",
                                    self.name
                                );
                                break;
                            }
                        }
                    }
                }
            }
            if closed && !self.journal.has_pending() {
                break;
            }
        }
        self.journal_alive.store(false, Ordering::SeqCst);
    }
}

/// 反映の並列区間に含められる記録か（実体を置く系の記録）。
///
/// Put と DirectPut は、どちらも「1チャンク分の実体を置き場へ
/// 確定させる」記録で、対象（ファイル ID・番号）が相異なれば
/// 並列に流せる。Remove／FileDrop は順序の柵として直列に扱う。
fn is_put_like(record: &JournalRecord) -> bool {
    matches!(
        record,
        JournalRecord::Put { .. } | JournalRecord::DirectPut { .. }
    )
}

/// 反映の第1段を並列に流すワーカー数の上限（第4弾）。
///
/// 実体の保存はファイル作成＋索引 DB 記録で、CPU より手続きの
/// 往復が中心。ノードの vCPU 数（2〜3）より少し多めにし、
/// 索引 DB のロック待ちで空転しすぎない範囲に留める。
const APPLY_WORKERS: usize = 4;

/// シャードボリューム全体の管理者。
/// 全件報告を送る間隔（報告回数）。差分チェーンが静かに壊れていても、
/// この周期で全件に戻ることで台帳が正へ収束する保険。
const FULL_REPORT_EVERY: u64 = 60;

/// ボリュームごとの報告状態（差分報告の基準）。
///
/// `baseline` は「前回、報告が成功した時点の明細」。差分はこれと
/// 現在の明細の比較で作る。基準は報告成功時にだけ進める
/// （失敗した報告の差分を持ち越すため。CHUNK-DB-DESIGN.md §2）。
#[derive(Debug, Default)]
pub struct VolumeReportState {
    /// 最後に成功した報告の通し番号。
    pub seq: u64,
    /// 最後に成功した報告の明細（(file_id, index) → 明細）。
    pub baseline: Option<BTreeMap<(u64, u64), ShardReportEntry>>,
    /// 次回を全件にする（コントローラから再送要求があった場合）。
    pub force_full: bool,
}

/// 送信済みで、成否の確定を待っている報告の基準候補。
struct PendingBaseline {
    /// その報告の通し番号。
    seq: u64,
    /// その報告に載せた明細全体（成功したら基準になる）。
    entries: BTreeMap<(u64, u64), ShardReportEntry>,
}

/// ピア経路の認可判定（分散配置ステージ1）。
///
/// - GET 系（list／chunks／manifest）：相手ノード（peer）本人、
///   または登録簿の `readers` に含まれる読み手（ゲートウェイ）に許可。
/// - POST 系（chunks／manifest／delete）：従来どおり peer 本人だけ。
///
/// 判定は証明書 CN（`peer_name`）と登録簿の名前の一致だけで行う。
/// ゲートウェイ open 時に登録簿へ `role = "gateway"` の登録が
/// 要るかどうか。登録が無い場合は要る。既に gateway として
/// 登録済みなら冪等に不要。分散形の保持側（holder／replica）
/// として登録済みの場合も、保持側の登録がゲートウェイ読み取り
/// の土台を兼ねるため不要（登録は1ボリューム1役割しか持てない）。
/// それ以外の役割（primary／distributed）やサイズ違いは、
/// 従来どおり競合として弾く。
fn gateway_registration_needed(
    entry: Option<&RegistryEntry>,
    name: &str,
    size_bytes: u64,
) -> Result<bool> {
    let conflict = || {
        anyhow!(
            "シャードボリューム {} は役割／サイズの異なる登録が既にあります",
            name
        )
    };
    match entry {
        None => Ok(true),
        Some(existing) if existing.size_bytes != size_bytes => Err(conflict()),
        Some(existing) => match existing.role.as_str() {
            "gateway" | "holder" | "replica" => Ok(false),
            _ => Err(conflict()),
        },
    }
}

/// 一括転送の 1 リクエストあたりの件数上限（前提3）。
const BATCH_MAX_ITEMS: usize = 128;

/// 一括転送の 1 リクエストあたりの大きさ上限（材料の大きさ
/// の合計。チャンク実体は最大でも 2MiB＋Base64 の膨らみ程度
/// で、HTTP 層の上限 256MiB には十分な余裕を持たせる）。
const BATCH_MAX_BYTES: usize = 32 * 1024 * 1024;

/// 一括転送の窓割り：材料の大きさ列を、件数上限と大きさ
/// 上限の両方を守る [開始, 終了) の窓へ切る純粋関数。
/// 1 件が大きさ上限を超える場合は、その 1 件だけで窓を作る
/// （落とさずに送るため）。
fn batch_windows(sizes: &[usize]) -> Vec<(usize, usize)> {
    let mut windows = Vec::new();
    let mut start = 0usize;
    let mut bytes = 0usize;
    for (i, size) in sizes.iter().enumerate() {
        let count = i - start;
        if count > 0 && (count >= BATCH_MAX_ITEMS || bytes + size > BATCH_MAX_BYTES) {
            windows.push((start, i));
            start = i;
            bytes = 0;
        }
        bytes += size;
    }
    if start < sizes.len() {
        windows.push((start, sizes.len()));
    }
    windows
}

fn peer_request_allowed(entry: &RegistryEntry, peer_name: Option<&str>, method: &str) -> bool {
    let is_peer = entry
        .peer
        .as_ref()
        .map(|p| identity_matches(peer_name, &p.name))
        .unwrap_or(false);
    if method == "GET" {
        is_peer
            || entry
                .readers
                .iter()
                .any(|r| identity_matches(peer_name, &r.name))
    } else {
        is_peer
    }
}

/// ゲートウェイの取得スレッドへのリクエスト 1 件分。
///
/// FUSE の読み取りは同期だが、ピア GET は非同期（mTLS）のため、
/// ゲートウェイ専用の取得スレッドが橋渡しする。
struct FetchRequest {
    /// 取得先ノード。
    peer: ShardPeer,
    /// ピア経路のパス。
    path: String,
    /// 結果の返し先（実体バイト列。失敗は `None`）。
    reply: std::sync::mpsc::Sender<Option<Vec<u8>>>,
}

/// ピアへ GET して `data_b64` の実体バイト列を取り出す
/// （取得スレッドの中で使う、非同期の実体）。
async fn fetch_chunk_from_peer(
    tls: Arc<ClientConfig>,
    peer: &ShardPeer,
    path: &str,
) -> Option<Vec<u8>> {
    let ip: IpAddr = peer.tailscale_ip.parse().ok()?;
    let (status, body) = liru_cluster_common::http::get(tls, ip, peer.agent_port, &peer.name, path)
        .await
        .ok()?;
    if status != 200 {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(&body).ok()?;
    let data_b64 = value.get("data_b64")?.as_str()?;
    shardstore::decode_b64(data_b64).ok()
}

pub struct ShardManager {
    /// エージェント設定。
    config: AgentConfig,
    /// ピア呼び出し用の mTLS クライアント設定。
    client_tls: Arc<ClientConfig>,
    /// 登録簿。
    registry: Mutex<Registry>,
    /// 開いているボリューム。
    runtimes: Mutex<HashMap<String, Arc<ShardRuntime>>>,
    /// 起動識別子（プロセス起動ごとに生成。報告の差分チェーン用）。
    boot_id: String,
    /// 送信済み・未確定の報告の基準候補（ボリューム名→候補）。
    pending_reports: Mutex<HashMap<String, PendingBaseline>>,
    /// 平文移行の進捗（ボリューム名→状態）。移行は背景で走るため、
    /// 開始と状態確認を分ける（ENCRYPTION-REMOVAL.md §1）。
    migrations: Mutex<HashMap<String, Arc<Mutex<MigrationStatus>>>>,
}

/// 平文移行の進捗と結果。
#[derive(Debug, Clone, Default, Serialize)]
pub struct MigrationStatus {
    /// 状態（`running` / `done` / `error`）。
    pub state: String,
    /// 対象チャンクの総数。
    pub total: u64,
    /// 暗号形式から平文へ変換した数。
    pub converted: u64,
    /// 既に平文だった数。
    pub already_plain: u64,
    /// 「変換済みだがマニフェスト未更新」の途中状態から復旧した数。
    pub recovered: u64,
    /// 最終検証（鍵なし全件読み）で一致した数。
    pub verified: u64,
    /// 失敗時の理由（`state = "error"` のときだけ）。
    pub error: Option<String>,
}

impl ShardManager {
    /// 登録簿を読み込んで管理者を作る。
    pub fn new(config: AgentConfig, client_tls: Arc<ClientConfig>) -> Result<Arc<Self>> {
        let registry = load_registry(&config)?;
        Ok(Arc::new(Self {
            config,
            client_tls,
            registry: Mutex::new(registry),
            runtimes: Mutex::new(HashMap::new()),
            boot_id: new_boot_id(),
            pending_reports: Mutex::new(HashMap::new()),
            migrations: Mutex::new(HashMap::new()),
        }))
    }

    /// 起動識別子（報告に載せる）。
    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    /// 報告の成否を確定させる（`main` の報告送信後に呼ぶ）。
    ///
    /// 成功した報告の基準候補を、各ランタイムの基準へ進める。
    /// コントローラから再送要求が来たボリュームは、基準を捨てて
    /// 次回を全件にする（通し番号は維持し、チェーンの物差しは
    /// 全件報告で作り直す）。
    pub fn note_report_outcome(&self, resync_volumes: &[String]) {
        let pending = {
            let mut guard = self.pending_reports.lock().unwrap();
            std::mem::take(&mut *guard)
        };
        if pending.is_empty() && resync_volumes.is_empty() {
            return;
        }
        let runtimes = self.runtimes.lock().unwrap();
        for (name, candidate) in pending {
            let Some(runtime) = runtimes.get(&name) else {
                continue;
            };
            let mut state = runtime.report_state.lock().unwrap();
            if resync_volumes.iter().any(|v| v == &name) {
                state.baseline = None;
                state.force_full = true;
            } else {
                state.seq = candidate.seq;
                state.baseline = Some(candidate.entries);
                state.force_full = false;
            }
        }
        // 候補が無かったボリュームへの再送要求（チェーン不一致で
        // 台帳側が明細を取り込まなかった場合）も、次回全件に倒す。
        for name in resync_volumes {
            if let Some(runtime) = runtimes.get(name) {
                let mut state = runtime.report_state.lock().unwrap();
                state.baseline = None;
                state.force_full = true;
            }
        }
    }

    /// 登録簿エントリを引く。
    fn entry(&self, name: &str) -> Option<RegistryEntry> {
        self.registry
            .lock()
            .unwrap()
            .volumes
            .iter()
            .find(|v| v.name == name)
            .cloned()
    }

    /// 主ボリュームを作成（または既存を開く）。
    pub async fn create_primary(&self, op: &ShardCreateOp) -> Result<VolumeInfo> {
        self.register(RegistryEntry {
            name: op.name.clone(),
            role: "primary".to_string(),
            size_bytes: op.size_bytes,
            peer: op.replica.clone(),
            readers: Vec::new(),
        })?;
        // 鍵は任意（平文化以降は新規ボリュームに鍵は要らない。
        // 渡されれば移行用鍵として保持する）。
        let key = match op.key_b64.as_deref() {
            Some(b64) if !b64.is_empty() => {
                Some(shardstore::decode_b64(b64).context("データ鍵のデコードに失敗")?)
            }
            _ => None,
        };
        self.open_runtime(&op.name, key).await
    }

    /// 複製ボリュームを作成する（実体の置き場だけ用意する。鍵は受け取らない）。
    pub fn create_replica(&self, op: &ShardReplicaCreateOp) -> Result<()> {
        self.register(RegistryEntry {
            name: op.name.clone(),
            role: "replica".to_string(),
            size_bytes: op.size_bytes,
            peer: Some(op.primary.clone()),
            readers: Vec::new(),
        })?;
        // 実体の置き場を作る（チャンク置き場。マニフェストは主から届く）。
        let dir = self.config.shard_store_dir(&op.name);
        std::fs::create_dir_all(&dir).context("シャード置き場の作成に失敗")?;
        Ok(())
    }

    /// 分散ボリュームの保持側を作成する（分散配置ステージ2）。
    ///
    /// 登録簿は `role = "holder"`、相手（peer）はゲートウェイ。
    /// 実体の置き場だけを用意し、チャンクとマニフェストの写しは
    /// ゲートウェイから届く（複製の受け入れと同じ形）。
    pub fn create_holder(&self, op: &ShardHolderCreateOp) -> Result<()> {
        // 既存ボリュームの分散化（ステージ3）では、変換対象の
        // 複製として既に登録されているノードが保持側を兼ねる。
        // 複製の登録は「相手＝ゲートウェイ本人」で、チャンク・
        // マニフェスト・削除の受け取りと保持一覧の提示が全て
        // 揃っているため、同じゲートウェイからの保持側登録は
        // そのまま満たされているものとして受ける（登録は変えない）。
        {
            let registry = self.registry.lock().unwrap();
            if let Some(existing) =
                registry.volumes.iter().find(|v| v.name == op.name)
            {
                if existing.role == "replica"
                    && existing.size_bytes == op.size_bytes
                    && existing
                        .peer
                        .as_ref()
                        .map(|peer| peer.name == op.gateway.name)
                        .unwrap_or(false)
                {
                    let dir = self.config.shard_store_dir(&op.name);
                    std::fs::create_dir_all(&dir)
                        .context("シャード置き場の作成に失敗")?;
                    return Ok(());
                }
            }
        }
        self.register(RegistryEntry {
            name: op.name.clone(),
            role: "holder".to_string(),
            size_bytes: op.size_bytes,
            peer: Some(op.gateway.clone()),
            readers: Vec::new(),
        })?;
        let dir = self.config.shard_store_dir(&op.name);
        std::fs::create_dir_all(&dir).context("シャード置き場の作成に失敗")?;
        Ok(())
    }

    /// 既存の主ボリュームを分散形へ変換する（分散配置ステージ3、
    /// 設計 §9.1 のモード切替）。登録簿の役割を primary から
    /// distributed へ書き換え、配置記録の初期値を作成指示の材料で
    /// 作る。実体（チャンク・マニフェスト）には触らない：既存
    /// チャンクの配置記録への登録と、コピー数の充足は、open 後の
    /// 修復（sync_distributed）が実保持から行う。
    ///
    /// 順序：配置記録を先に用意してから役割を書き換える。途中で
    /// 止まっても「primary のまま配置記録だけがある」状態にしか
    /// ならず、その配置記録は primary では読まれないため無害。
    /// 既に distributed の場合は冪等に成功する（配置記録が無ければ
    /// 作る）。
    pub fn convert_distributed(&self, op: &ShardDistributedCreateOp) -> Result<()> {
        if self.runtimes.lock().unwrap().contains_key(&op.name) {
            return Err(anyhow!(
                "シャードボリューム {} は開いているため変換できません",
                op.name
            ));
        }
        let placement_path = self.config.shard_placement_path(&op.name);
        if crate::shardplace::PlacementFile::load(&placement_path)?.is_none() {
            let placement = crate::shardplace::PlacementFile::new(
                op.holders.clone(),
                op.copy_count,
                op.node_states.clone(),
            );
            placement
                .save(&placement_path)
                .context("配置記録の初期保存に失敗")?;
        }
        let mut registry = self.registry.lock().unwrap();
        let entry = registry
            .volumes
            .iter_mut()
            .find(|v| v.name == op.name)
            .ok_or_else(|| anyhow!("シャードボリューム {} は未登録です", op.name))?;
        if entry.size_bytes != op.size_bytes {
            return Err(anyhow!(
                "シャードボリューム {} のサイズが登録と一致しません",
                op.name
            ));
        }
        match entry.role.as_str() {
            "distributed" => Ok(()),
            "primary" => {
                entry.role = "distributed".to_string();
                entry.peer = None;
                save_registry(&self.config, &registry)
            }
            other => Err(anyhow!(
                "役割 {other} のボリューム {} は分散形へ変換できません",
                op.name
            )),
        }
    }

    /// 分散ボリュームのゲートウェイを作成する（分散配置ステージ2）。
    ///
    /// 登録簿は `role = "distributed"`（相手は固定しない：保持先は
    /// 配置記録が持つ）。配置記録の初期値を作成指示の材料で作って
    /// 保存してから、ランタイムを分散モードで開く。
    pub async fn create_distributed(&self, op: &ShardDistributedCreateOp) -> Result<VolumeInfo> {
        self.register(RegistryEntry {
            name: op.name.clone(),
            role: "distributed".to_string(),
            size_bytes: op.size_bytes,
            peer: None,
            readers: Vec::new(),
        })?;
        let dir = self.config.shard_store_dir(&op.name);
        std::fs::create_dir_all(&dir).context("シャード置き場の作成に失敗")?;
        // 配置記録は初回だけ作る（再作成の指示が来ても、既存の
        // 配置を初期化で潰さない）。
        let placement_path = self.config.shard_placement_path(&op.name);
        if crate::shardplace::PlacementFile::load(&placement_path)?.is_none() {
            let placement = crate::shardplace::PlacementFile::new(
                op.holders.clone(),
                op.copy_count,
                op.node_states.clone(),
            );
            placement
                .save(&placement_path)
                .context("配置記録の初期保存に失敗")?;
        }
        self.open_runtime(&op.name, None).await
    }

    /// 登録簿へ冪等に登録する（矛盾する再登録はエラー）。
    fn register(&self, entry: RegistryEntry) -> Result<()> {
        let mut registry = self.registry.lock().unwrap();
        if let Some(existing) = registry.volumes.iter().find(|v| v.name == entry.name) {
            if existing.role != entry.role || existing.size_bytes != entry.size_bytes {
                return Err(anyhow!(
                    "シャードボリューム {} は役割／サイズの異なる登録が既にあります",
                    entry.name
                ));
            }
            return Ok(());
        }
        registry.volumes.push(entry);
        save_registry(&self.config, &registry)
    }

    /// ボリュームを開く（FUSE マウントする）。主ボリューム専用。
    ///
    /// `key_b64` は移行用鍵（任意）。空なら鍵なしで開く
    /// （平文ボリュームは鍵を一切使わない）。
    pub async fn open(&self, name: &str, key_b64: &str) -> Result<VolumeInfo> {
        let key = if key_b64.is_empty() {
            None
        } else {
            Some(shardstore::decode_b64(key_b64).context("データ鍵のデコードに失敗")?)
        };
        self.open_runtime(name, key).await
    }

    /// ランタイムを構築してマウントする（既に開いていればそのまま返す）。
    async fn open_runtime(&self, name: &str, key: Option<Vec<u8>>) -> Result<VolumeInfo> {
        if self.runtimes.lock().unwrap().contains_key(name) {
            return Ok(self.volume_info(name));
        }
        let entry = self
            .entry(name)
            .ok_or_else(|| anyhow!("シャードボリューム {name} は未登録です"))?;
        if entry.role != "primary" && entry.role != "distributed" {
            return Err(anyhow!(
                "複製ボリューム {name} は開けません（複製は実体の保持専用です）"
            ));
        }
        // 分散モードの状態（分散配置ステージ2）：配置記録を
        // 読み戻して立てる。再 open でも作成時と同じ配置記録を
        // 使うため、保持先と材料はディスクの記録が正になる。
        let distributed_state = if entry.role == "distributed" {
            let path = self.config.shard_placement_path(name);
            let placement = crate::shardplace::PlacementFile::load(&path)?
                .ok_or_else(|| anyhow!("分散ボリューム {name} の配置記録がありません"))?;
            Some(Arc::new(DistributedState {
                self_name: self.config.name.clone(),
                placement: Mutex::new(placement),
                placement_path: path,
                bridge: Mutex::new(spawn_peer_bridge(self.client_tls.clone())),
            }))
        } else {
            None
        };
        // 分散モードの読み取りフック：ローカルに無いチャンクは
        // 配置記録の保持ノードから取る（ステージ1のゲートウェイ
        // 読み取りフックと同じ仕組みを、配置記録で一般化したもの）。
        let dist_fetch: Option<Arc<dyn Fn(u64, u64) -> Option<Vec<u8>> + Send + Sync>> =
            distributed_state.as_ref().map(|dist| {
                let dist = dist.clone();
                let volume = name.to_string();
                let fetch: Arc<dyn Fn(u64, u64) -> Option<Vec<u8>> + Send + Sync> =
                    Arc::new(move |file_id: u64, index: u64| {
                        let nodes = {
                            let placement = dist.placement.lock().unwrap();
                            placement
                                .chunks
                                .get(&crate::shardplace::chunk_key(file_id, index))
                                .map(|entry| entry.nodes.clone())
                                .unwrap_or_default()
                        };
                        for node in nodes {
                            if node == dist.self_name {
                                continue;
                            }
                            if let Some(peer) = dist.peer_of(&node) {
                                if let Some(raw) = dist.get_chunk(&peer, &volume, file_id, index)
                                {
                                    return Some(raw);
                                }
                            }
                        }
                        None
                    });
                fetch
            });
        // マニフェストを読み込む（実体が無ければ空を作って保存する）。
        let existed = shardstore::get_manifest_raw(&self.config, name)?.is_some();
        let mut manifest = shardstore::load_manifest(&self.config, name, key.as_deref())?;
        if !existed {
            shardstore::save_manifest(&self.config, name, &mut manifest)
                .context("マニフェストの初期化に失敗")?;
        }
        // ライトバックジャーナルの再生（SHARD-WRITEBACK.md §8）。
        // 前回の異常終了で未反映のまま残った記録を、新しい
        // ジャーナルへ取り込んでから反映する。マウントより前に
        // 完了させるため、open は再生が終わるまで返らない。
        // 末尾が不完全な場合は「fsync 前の追記が失われた」境界
        // として切り捨て、記録に残す。
        let journal_path = self.config.shard_journal_path(name);
        let (epoch, replayed, truncated) = Journal::replay(&journal_path)?;
        if truncated {
            eprintln!("ジャーナル {name} の末尾が不完全でした（fsync 前の追記分を切り捨てます）");
        }
        let journal = Journal::create(&journal_path, epoch + 1)?;
        if !replayed.is_empty() {
            eprintln!("ジャーナル {name} を再生します（{} 件）", replayed.len());
            journal.adopt(replayed)?;
        }
        // 生マニフェストのハッシュ（修復判定用）。
        let manifest_hash = match std::fs::read(self.config.shard_manifest_path(name)) {
            Ok(raw) => shardstore::sha256_hex(&raw),
            Err(_) => String::new(),
        };
        // チャンクの複製状態の初期値。
        let initial_state = if entry.peer.is_some() {
            "pending"
        } else {
            "none"
        };
        let mut states = HashMap::new();
        for file in manifest.entries.values() {
            for index in file.chunks.keys() {
                states.insert((file.id, *index), initial_state.to_string());
            }
        }
        let runtime = Arc::new(ShardRuntime {
            name: name.to_string(),
            config: self.config.clone(),
            legacy_key: key,
            quota_bytes: entry.size_bytes,
            peer: entry.peer.clone(),
            read_only: false,
            gateway: None,
            remote_fetch: dist_fetch,
            distributed: distributed_state,
            manifest: Mutex::new(manifest),
            manifest_hash: Mutex::new(manifest_hash),
            replica_states: Mutex::new(states),
            dirty: AtomicBool::new(true),
            session: Mutex::new(None),
            last_sync: Mutex::new(Instant::now() - Duration::from_secs(3600)),
            chunk_cache: Mutex::new(shardstore::ChunkCache::new(CHUNK_CACHE_CAPACITY_BYTES)),
            persist_pending: AtomicBool::new(false),
            last_persist: Mutex::new(Instant::now()),
            last_persist_wall: Mutex::new(None),
            closing: AtomicBool::new(false),
            maintenance: AtomicBool::new(false),
            adopting: AtomicBool::new(false),
            writer_handle: Mutex::new(None),
            flush_requests: Mutex::new(Vec::new()),
            persist_cv: (Mutex::new(()), std::sync::Condvar::new()),
            writer_alive: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            report_state: Mutex::new(VolumeReportState::default()),
            prefetch_inflight: Mutex::new(std::collections::HashSet::new()),
            journal,
            journal_handle: Mutex::new(None),
            commit_handle: Mutex::new(None),
            journal_alive: AtomicBool::new(false),
            reflect_lock: Mutex::new(()),
        });
        // 再生した記録を反映し、マニフェストへ確定させる
        // （マウント前に行うため、この時点では保存スレッドは
        // まだ無く、flush_manifest は直接保存に倒れる）。
        // 再生中フラグは、直接書き込みの照合不整合を「喪失として
        // 落とす」側に倒すために立てる（§5 の損失境界）。
        runtime.adopting.store(true, Ordering::SeqCst);
        if runtime.journal.has_pending() {
            let reflected = runtime.reflect_pending();
            runtime.adopting.store(false, Ordering::SeqCst);
            reflected.context("ジャーナル再生の反映に失敗")?;
            runtime
                .flush_manifest()
                .context("ジャーナル再生後のマニフェスト保存に失敗")?;
        } else {
            runtime.adopting.store(false, Ordering::SeqCst);
        }
        // ステージングの孤児回収（SHARD-DIRECT-WRITE-DESIGN.md
        // §8）：再生と反映が終わった時点で残っているステージング
        // は、フレームを失った書き込みの分と一時ファイルだけで、
        // 正規のデータは存在しない。
        shardstore::clear_staging(&self.config, name);
        // マウントポイントを用意する。死んだセッションの残骸があれば片付ける。
        let mount_path = self.config.volume_mount_path(name);
        if volume::is_mounted(&mount_path) {
            let _ = std::process::Command::new("umount")
                .arg("-l")
                .arg(&mount_path)
                .status();
        }
        std::fs::create_dir_all(&mount_path).context("マウントポイントの作成に失敗")?;
        let fs = ShardFs {
            runtime: runtime.clone(),
        };
        let mut fuser_config = fuser::Config::default();
        // コンテナ側の別 uid からも触れるようにする（DESIGN.md 第5.2節）。
        fuser_config.acl = fuser::SessionACL::All;
        // FUSE セッションを複数スレッドにする（第3弾）。既定は単一
        // スレッドで、全要求が 1 本の処理に直列化され、コールドな
        // 読み取りのディスク待ち・復号がそのまま全体の天井になって
        // いた。各ハンドラは従来からマニフェスト等の Mutex 越しに
        // 動いており、書き込み同士はマニフェストのロックで直列化
        // される（意味は従来どおり）。読み取りは記録の複製を取って
        // ロックを離してから実体を取得するため、要求同士が並行に
        // 進む。clone_fd でスレッドごとに /dev/fuse の複製を持ち、
        // 受け付けの競合も避ける。
        fuser_config.n_threads = Some(2);
        fuser_config.clone_fd = true;
        let session = fuser::spawn_mount(fs, &mount_path, &fuser_config)
            .context("FUSE マウントに失敗（fuse3 の fusermount3 が必要です）")?;
        *runtime.session.lock().unwrap() = Some(session);
        // カーネル側の先読み幅を広げる（第3弾）。FUSE の INIT 交渉では
        // カーネル提示の上限（128KiB）に塞がれて広げられないが、
        // マウント後の bdi（/sys/class/bdi/<major>:<minor>）の
        // read_ahead_kb は効くことを実機で確認した（読み取り要求
        // 128KiB×約400回 → 1MiB×約50回、コールド読み 134→217MB/s）。
        // 失敗しても既定動作に落ちるだけなので、成否は問わない。
        tune_fuse_readahead(&mount_path);
        self.runtimes
            .lock()
            .unwrap()
            .insert(name.to_string(), runtime);
        // マニフェスト保存スレッドを起こす（書き戻し方式の担い手）。
        // ハンドルはランタイムに保持し、close で合流する。
        let me = self.runtimes.lock().unwrap().get(name).cloned().unwrap();
        {
            let writer_target = me.clone();
            let handle = std::thread::spawn(move || writer_target.writer_loop());
            *me.writer_handle.lock().unwrap() = Some(handle);
        }
        // ジャーナルのスレッドを起こす。第4弾で、グループ
        // コミットの担い手（コミットスレッド）とフラッシュの
        // 担い手（フラッシュスレッド）に分けた（反映の最中でも
        // コミットが止まらないようにするため）。
        {
            let journal_target = me.clone();
            let handle = std::thread::spawn(move || journal_target.flush_loop());
            *me.journal_handle.lock().unwrap() = Some(handle);
        }
        {
            let commit_target = me.clone();
            let handle = std::thread::spawn(move || commit_target.commit_loop());
            *me.commit_handle.lock().unwrap() = Some(handle);
        }
        // 開いた直後に一度同期を試みる。
        self.sync_volume(&me).await;
        Ok(self.volume_info(name))
    }

    /// ボリュームを閉じる（FUSE を外す）。
    ///
    /// 順序は固定する（第1弾で観測された「開閉と書き込みが重なった
    /// ときの消失」への対策。ジャーナル込みでも骨格は変えない）:
    /// 1. 閉鎖中を立て、以後は変更系の FUSE 操作を受け付けない。
    /// 2. アンマウントして合流する（カーネル側の dirty の書き戻しと
    ///    進行中の操作はここで終わる）。
    /// 3. ジャーナルを全フラッシュする（未反映分を実体と
    ///    マニフェストのチャンク情報へ進める）。
    /// 4. マニフェストを最終保存する（この時点で変更はもう入らない）。
    /// 5. ジャーナルスレッド、続いて保存スレッドを止めて合流する
    ///    （旧スレッドが再 open 後の処理と競合することは、もう起きない）。
    /// 6. 実行時表から外す。再 open はこの後にだけ可能になる。
    ///
    /// 以前の順序（マウントしたまま最終保存→アンマウント）では、
    /// 最終保存の後・アンマウント完了前の書き込みが保存されない
    /// まま残り、保存スレッドも合流しないため、再 open した新しい
    /// 実行時と旧スレッドの保存が競合しうる穴があった。
    pub fn close(&self, name: &str) -> Result<VolumeInfo> {
        let runtime = self.runtimes.lock().unwrap().get(name).cloned();
        if let Some(runtime) = runtime {
            if runtime.is_maintenance() {
                anyhow::bail!("シャードボリューム {name} は保守中（平文移行）のため閉じられません");
            }
            if !runtime.closing.swap(true, Ordering::SeqCst) {
                // 2. アンマウント（ブロッキングなので別スレッドで待つ）。
                if let Some(session) = runtime.session.lock().unwrap().take() {
                    let handle = std::thread::spawn(move || session.umount_and_join());
                    let _ = handle.join();
                }
                // 3. ジャーナルの全フラッシュ（未反映分を実体と
                // マニフェストのチャンク情報へ進める）。失敗しても
                // 閉じる自体は続けるが、記録には残す（未反映分は
                // ジャーナルファイルに残り、次回 open で再生される）。
                if let Err(e) = runtime.flush_journal() {
                    eprintln!("シャードボリューム {name} のジャーナル最終フラッシュに失敗: {e:#}");
                }
                // 4. マニフェストの最終保存（反映で進んだチャンク
                // 情報を含む。この時点で変更はもう入らない）。
                if let Err(e) = runtime.flush_manifest() {
                    eprintln!("シャードボリューム {name} の最終保存に失敗: {e:#}");
                }
                // 5. ジャーナルのスレッド（フラッシュ→コミット）の
                // 終了と合流。
                runtime.journal.close();
                if let Some(handle) = runtime.journal_handle.lock().unwrap().take() {
                    let _ = handle.join();
                }
                if let Some(handle) = runtime.commit_handle.lock().unwrap().take() {
                    let _ = handle.join();
                }
                // 6. 保存スレッドの終了と合流。
                runtime.closed.store(true, Ordering::SeqCst);
                runtime.wake_writer();
                if let Some(handle) = runtime.writer_handle.lock().unwrap().take() {
                    let _ = handle.join();
                }
            }
            // 6. 実行時表から外す。
            self.runtimes.lock().unwrap().remove(name);
        }
        Ok(self.volume_info(name))
    }

    /// 読み手を認可する（分散配置ステージ1）。
    ///
    /// 対象ボリュームの登録簿エントリの `readers` へ読み手を加える
    /// （重複は入れない）。登録簿に無いボリュームはエラー。
    /// 認可された読み手はピア GET（list／chunks／manifest）だけが
    /// でき、POST は従来どおり相手ノードだけに限る
    /// （[`peer_request_allowed`]）。
    pub fn authorize_reader(&self, op: &ShardAuthorizeReaderOp) -> Result<()> {
        let mut registry = self.registry.lock().unwrap();
        let Some(entry) = registry.volumes.iter_mut().find(|v| v.name == op.name) else {
            return Err(anyhow!(
                "シャードボリューム {} は未登録のため読み手を認可できません",
                op.name
            ));
        };
        if !entry.readers.iter().any(|r| r.name == op.reader.name) {
            entry.readers.push(op.reader.clone());
        }
        save_registry(&self.config, &registry)
    }

    /// ゲートウェイとして読み取り専用で開く（分散配置ステージ1）。
    ///
    /// 登録簿に `role = "gateway"` のエントリを作り（相手は正本）、
    /// 正本からマニフェストを取得してランタイムを立てる。実体は
    /// 自ノードに置かない：チャンク読み取りはチャンクキャッシュ→
    /// 配置表の保持ノード→正本の順（[`GatewayState::candidates`] と
    /// 取得フック）で行う。マウントはカーネル側も読み取り専用
    /// （`ro`）にし、FUSE の変更系操作は `read_only` で弾く。
    pub async fn open_gateway(&self, op: &ShardGatewayOpenOp) -> Result<VolumeInfo> {
        let name = &op.name;
        if self.runtimes.lock().unwrap().contains_key(name) {
            return Ok(self.volume_info(name));
        }
        // 正本からマニフェストを取得する（ピア GET manifest。
        // 呼び出し側＝コントローラが先に保持ノード全員へ読み手
        // 認可を済ませている前提）。
        let raw = self.fetch_peer_manifest(&op.primary, name).await?;
        let manifest = shardstore::parse_manifest_raw(name, &raw, None)
            .context("ゲートウェイ用マニフェストの解釈に失敗")?;
        let manifest_hash = shardstore::sha256_hex(&raw);
        // 登録簿への gateway 登録は、同じボリュームの登録が無い
        // ときだけ行う。分散形の保持側（holder／replica）として
        // 登録済みのノードでもゲートウェイ読み取りは開ける必要が
        // あるため（ステージ3）、その場合は登録を兼ねたまま
        // ランタイムだけを立てる。close_gateway は gateway の
        // 登録だけを消すので、保持側の登録は残る。
        if gateway_registration_needed(self.entry(name).as_ref(), name, op.size_bytes)? {
            self.register(RegistryEntry {
                name: name.clone(),
                role: "gateway".to_string(),
                size_bytes: op.size_bytes,
                peer: Some(op.primary.clone()),
                readers: Vec::new(),
            })?;
        }
        // 配置表を引ける形にする。
        let mut holders: HashMap<(u64, u64), Vec<ShardPeer>> = HashMap::new();
        for holder in &op.holders {
            holders.insert((holder.file_id, holder.index), holder.nodes.clone());
        }
        let gateway = Arc::new(GatewayState {
            primary: op.primary.clone(),
            holders,
        });
        // 同期 FUSE 読み取りから非同期ピア GET へ橋渡しする取得
        // スレッド（このゲートウェイ専用）。ランタイムが落ちて
        // 送信側が消えると、受信側が閉じてスレッドは終わる。
        let (fetch_tx, fetch_rx) = std::sync::mpsc::channel::<FetchRequest>();
        {
            let tls = self.client_tls.clone();
            std::thread::spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                while let Ok(request) = fetch_rx.recv() {
                    // 橋渡しと同じく制限時間を設ける：応答しない
                    // 保持ノードで取得スレッドが止まり続けると、
                    // 以後の読み取りがすべて連鎖停止するため。
                    let result = rt
                        .block_on(run_with_peer_timeout(fetch_chunk_from_peer(
                            tls.clone(),
                            &request.peer,
                            &request.path,
                        )))
                        .ok()
                        .flatten();
                    let _ = request.reply.send(result);
                }
            });
        }
        let fetch_tx = Mutex::new(fetch_tx);
        let fetch_state = gateway.clone();
        let fetch_name = name.clone();
        let remote_fetch: Arc<dyn Fn(u64, u64) -> Option<Vec<u8>> + Send + Sync> =
            Arc::new(move |file_id: u64, index: u64| {
                for peer in fetch_state.candidates(file_id, index) {
                    let (reply_tx, reply_rx) = std::sync::mpsc::channel();
                    let request = FetchRequest {
                        peer,
                        path: format!("/shards/{fetch_name}/chunks/{file_id}/{index}"),
                        reply: reply_tx,
                    };
                    if fetch_tx.lock().unwrap().send(request).is_err() {
                        return None;
                    }
                    if let Ok(Some(raw)) = reply_rx.recv() {
                        return Some(raw);
                    }
                }
                None
            });
        // ジャーナルは読み取りでも参照経路（未反映分の確認）が
        // 通るため、空のものを用意する。書き込みは read_only で
        // 弾かれるため、記録が積まれることはない。
        let journal = Journal::create(&self.config.shard_journal_path(name), 1)?;
        let runtime = Arc::new(ShardRuntime {
            name: name.clone(),
            config: self.config.clone(),
            legacy_key: None,
            quota_bytes: op.size_bytes,
            peer: Some(op.primary.clone()),
            read_only: true,
            gateway: Some(gateway),
            remote_fetch: Some(remote_fetch),
            distributed: None,
            manifest: Mutex::new(manifest),
            manifest_hash: Mutex::new(manifest_hash),
            replica_states: Mutex::new(HashMap::new()),
            dirty: AtomicBool::new(false),
            session: Mutex::new(None),
            last_sync: Mutex::new(Instant::now()),
            chunk_cache: Mutex::new(shardstore::ChunkCache::new(CHUNK_CACHE_CAPACITY_BYTES)),
            persist_pending: AtomicBool::new(false),
            last_persist: Mutex::new(Instant::now()),
            last_persist_wall: Mutex::new(None),
            closing: AtomicBool::new(false),
            maintenance: AtomicBool::new(false),
            adopting: AtomicBool::new(false),
            writer_handle: Mutex::new(None),
            flush_requests: Mutex::new(Vec::new()),
            persist_cv: (Mutex::new(()), std::sync::Condvar::new()),
            writer_alive: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            report_state: Mutex::new(VolumeReportState::default()),
            prefetch_inflight: Mutex::new(std::collections::HashSet::new()),
            journal,
            journal_handle: Mutex::new(None),
            commit_handle: Mutex::new(None),
            journal_alive: AtomicBool::new(false),
            reflect_lock: Mutex::new(()),
        });
        // マウントポイントを用意し、読み取り専用でマウントする。
        let mount_path = self.config.volume_mount_path(name);
        if volume::is_mounted(&mount_path) {
            let _ = std::process::Command::new("umount")
                .arg("-l")
                .arg(&mount_path)
                .status();
        }
        std::fs::create_dir_all(&mount_path).context("マウントポイントの作成に失敗")?;
        let fs = ShardFs {
            runtime: runtime.clone(),
        };
        let mut fuser_config = fuser::Config::default();
        fuser_config.acl = fuser::SessionACL::All;
        fuser_config.mount_options.push(fuser::MountOption::RO);
        fuser_config.n_threads = Some(2);
        fuser_config.clone_fd = true;
        let session = fuser::spawn_mount(fs, &mount_path, &fuser_config)
            .context("FUSE マウントに失敗（fuse3 の fusermount3 が必要です）")?;
        *runtime.session.lock().unwrap() = Some(session);
        tune_fuse_readahead(&mount_path);
        self.runtimes.lock().unwrap().insert(name.clone(), runtime);
        Ok(self.volume_info(name))
    }

    /// ゲートウェイを閉じる（分散配置ステージ1）。
    ///
    /// マウントを外し、ランタイムと登録簿エントリを消す。
    /// ゲートウェイは実体もマニフェストの正も持たないため、
    /// 通常の close のような最終保存は行わない。読み手認可の
    /// 取り消しはステージ1では行わない（保持ノード側の
    /// `readers` には残る）。
    pub fn close_gateway(&self, name: &str) -> Result<VolumeInfo> {
        let runtime = self.runtimes.lock().unwrap().get(name).cloned();
        if let Some(runtime) = runtime {
            if runtime.gateway.is_none() {
                return Err(anyhow!(
                    "シャードボリューム {name} はゲートウェイとして開いていません"
                ));
            }
            runtime.closing.store(true, Ordering::SeqCst);
            if let Some(session) = runtime.session.lock().unwrap().take() {
                let handle = std::thread::spawn(move || session.umount_and_join());
                let _ = handle.join();
            }
            self.runtimes.lock().unwrap().remove(name);
        }
        let mut registry = self.registry.lock().unwrap();
        let before = registry.volumes.len();
        registry
            .volumes
            .retain(|v| !(v.name == name && v.role == "gateway"));
        if registry.volumes.len() != before {
            save_registry(&self.config, &registry)?;
        }
        drop(registry);
        Ok(self.volume_info(name))
    }

    /// 正本からマニフェスト実体を取得する（ピア GET manifest）。
    async fn fetch_peer_manifest(&self, peer: &ShardPeer, name: &str) -> Result<Vec<u8>> {
        let value = self
            .peer_get::<serde_json::Value>(peer, &format!("/shards/{name}/manifest"))
            .await?;
        let data_b64 = value
            .get("data_b64")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("ピア応答に data_b64 がありません"))?;
        shardstore::decode_b64(data_b64).context("マニフェストデータが不正です")
    }

    /// ゲートウェイのマニフェスト鮮度を確認し、進んでいれば
    /// 取り直して差し替える（設計 §13.1 決定12：報告周期での突合）。
    ///
    /// 正本の GET list の `manifest_hash` と手元のハッシュを比べ、
    /// 違えば GET manifest で取り直す。差し替えはマニフェストの
    /// ロックの下で丸ごと入れ替える：読み取り側はロックを取って
    /// 記録を複製してから実体を読むため、差し替えの前後どちらかの
    /// 一貫した内容だけが見える。チャンクキャッシュはハッシュを
    /// 鍵に照合するため、古い版のキャッシュが誤って当たることはない。
    pub async fn refresh_gateway_manifest(&self, runtime: &Arc<ShardRuntime>) {
        let Some(gateway) = &runtime.gateway else {
            return;
        };
        let base = format!("/shards/{}", runtime.name);
        let Ok(list) = self
            .peer_get::<ShardListResponse>(&gateway.primary, &format!("{base}/list"))
            .await
        else {
            return; // 正本が落ちている。手元の写しで縮退継続。
        };
        let Some(remote_hash) = list.manifest_hash else {
            return;
        };
        if remote_hash == *runtime.manifest_hash.lock().unwrap() {
            return;
        }
        let Ok(raw) = self
            .fetch_peer_manifest(&gateway.primary, &runtime.name)
            .await
        else {
            return;
        };
        let Ok(new_manifest) = shardstore::parse_manifest_raw(&runtime.name, &raw, None) else {
            return;
        };
        let new_hash = shardstore::sha256_hex(&raw);
        *runtime.manifest.lock().unwrap() = new_manifest;
        *runtime.manifest_hash.lock().unwrap() = new_hash;
    }

    /// ボリュームを削除する（実体と登録を消す）。
    pub fn remove(&self, name: &str) -> Result<()> {
        let _ = self.close(name);
        shardstore::remove_store(&self.config, name)?;
        // 分散ボリュームの配置記録も一緒に消す（残すと同名の
        // 再作成時に古い配置を掴むため）。
        let _ = std::fs::remove_file(self.config.shard_placement_path(name));
        let mut registry = self.registry.lock().unwrap();
        registry.volumes.retain(|v| v.name != name);
        save_registry(&self.config, &registry)
    }

    /// バックアップ用に実体一式を tar へ固める（フェーズ4）。
    ///
    /// 退避単位は「チャンク置き場＋暗号化マニフェスト」の組。
    /// 開いているボリュームは整合性のため固められない。
    pub fn backup_prepare(&self, name: &str) -> Result<BackupEntityInfo> {
        if self.runtimes.lock().unwrap().contains_key(name) {
            return Err(anyhow!(
                "開いているシャードボリュームはバックアップできません（先に閉じてください）"
            ));
        }
        if self.entry(name).is_none() {
            return Err(anyhow!("シャードボリュームが登録されていません: {}", name));
        }
        let manifest_path = self.config.shard_manifest_path(name);
        if !manifest_path.exists() {
            return Err(anyhow!(
                "シャードボリューム {} のマニフェストがありません",
                name
            ));
        }
        std::fs::create_dir_all(self.config.backup_work_dir())
            .context("バックアップ作業ディレクトリの作成に失敗")?;
        let archive = self.config.shard_backup_archive_path(name);
        if archive.exists() {
            std::fs::remove_file(&archive).context("古い退避 tar の削除に失敗")?;
        }
        // tar の基点は volumes_dir（実体の置き場はその配下の .shards / .shardmeta）。
        let status = std::process::Command::new("tar")
            .arg("-cf")
            .arg(&archive)
            .arg("-C")
            .arg(self.config.volumes_dir())
            .arg(format!(".shards/{}", name))
            .arg(format!(".shardmeta/{}.enc", name))
            .status()
            .context("tar の起動に失敗しました")?;
        if !status.success() {
            return Err(anyhow!("tar による退避の固めに失敗しました"));
        }
        let meta = std::fs::metadata(&archive).context("退避 tar の情報を取得できません")?;
        Ok(BackupEntityInfo {
            size_bytes: meta.len(),
        })
    }

    /// 退避 tar の一部を読む。
    pub fn backup_read(&self, name: &str, offset: u64, len: u64) -> Result<Vec<u8>> {
        use std::io::{Read, Seek, SeekFrom};
        let archive = self.config.shard_backup_archive_path(name);
        let mut file = std::fs::File::open(&archive).context("退避 tar を開けません")?;
        file.seek(SeekFrom::Start(offset))
            .context("退避 tar のシークに失敗しました")?;
        let mut buffer = vec![0u8; len as usize];
        file.read_exact(&mut buffer)
            .context("退避 tar の読み取りに失敗しました")?;
        Ok(buffer)
    }

    /// 退避 tar を片付ける。
    pub fn backup_cleanup(&self, name: &str) -> Result<()> {
        let archive = self.config.shard_backup_archive_path(name);
        if archive.exists() {
            std::fs::remove_file(&archive).context("退避 tar の削除に失敗")?;
        }
        Ok(())
    }

    /// リストア先として登録する（鍵は受け取らない。実体は commit で入る）。
    pub fn backup_register(&self, name: &str, req: &ShardBackupRegisterRequest) -> Result<()> {
        self.register(RegistryEntry {
            name: name.to_string(),
            role: req.role.clone(),
            size_bytes: req.size_bytes,
            peer: req.peer.clone(),
            readers: Vec::new(),
        })?;
        // 実体の置き場だけ先に用意する（create_replica と同じ形）。
        let dir = self.config.shard_store_dir(name);
        std::fs::create_dir_all(&dir).context("シャード置き場の作成に失敗")?;
        Ok(())
    }

    /// リストア用に、受け側の一時 tar へ書き込む。
    pub fn backup_write(&self, name: &str, offset: u64, bytes: &[u8]) -> Result<()> {
        use std::io::{Seek, SeekFrom, Write};
        if self.runtimes.lock().unwrap().contains_key(name) {
            return Err(anyhow!(
                "開いているシャードボリュームへはリストアできません（先に閉じてください）"
            ));
        }
        std::fs::create_dir_all(self.config.backup_work_dir())
            .context("バックアップ作業ディレクトリの作成に失敗")?;
        let path = self.config.shard_backup_incoming_path(name);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .context("リストア用一時 tar を開けません")?;
        file.seek(SeekFrom::Start(offset))
            .context("一時 tar のシークに失敗しました")?;
        file.write_all(bytes)
            .context("一時 tar への書き込みに失敗しました")?;
        Ok(())
    }

    /// リストアを確定する：一時 tar の照合をしてから実体へ展開する。
    ///
    /// 既存の実体は展開前に消す（古いチャンクが残らないように）。
    pub fn backup_commit(&self, name: &str, req: &BackupCommitRequest) -> Result<()> {
        if self.runtimes.lock().unwrap().contains_key(name) {
            return Err(anyhow!(
                "開いているシャードボリュームへはリストアできません（先に閉じてください）"
            ));
        }
        if self.entry(name).is_none() {
            return Err(anyhow!(
                "リストア先が登録されていません（先に backup-register が必要です）: {}",
                name
            ));
        }
        let incoming = self.config.shard_backup_incoming_path(name);
        let meta = std::fs::metadata(&incoming).context("リストア用一時 tar がありません")?;
        if meta.len() != req.size_bytes {
            return Err(anyhow!(
                "一時 tar の大きさが合いません（期待 {} バイト、実際 {} バイト）",
                req.size_bytes,
                meta.len()
            ));
        }
        let digest = crate::volume::sha256_file(&incoming)?;
        if digest != req.sha256_hex {
            return Err(anyhow!("一時 tar のハッシュが一致しません"));
        }
        shardstore::remove_store(&self.config, name)?;
        // 展開先も volumes_dir（prepare と対になる基点）。
        let status = std::process::Command::new("tar")
            .arg("-xf")
            .arg(&incoming)
            .arg("-C")
            .arg(self.config.volumes_dir())
            .status()
            .context("tar の起動に失敗しました")?;
        if !status.success() {
            return Err(anyhow!("tar によるリストアの展開に失敗しました"));
        }
        // 展開はこの層を通らない差し替えなので、保持索引を捨てて
        // 次回参照時に実態から組み直させる（展開の途中で一覧が
        // 呼ばれて空の索引が残る競合への備え）。
        shardstore::invalidate_held_chunks(&self.config, name);
        std::fs::remove_file(&incoming).context("一時 tar の削除に失敗")?;
        Ok(())
    }

    /// リストアを中止する：一時 tar を消す（実体には触らない）。
    pub fn backup_abort(&self, name: &str) -> Result<()> {
        let path = self.config.shard_backup_incoming_path(name);
        if path.exists() {
            std::fs::remove_file(&path).context("一時 tar の削除に失敗")?;
        }
        Ok(())
    }

    /// 平文移行を開始する（背景実行）。進捗は
    /// [`ShardManager::migration_status`] で確認する。
    ///
    /// 対象ボリュームが open の状態でだけ開始できる。移行中は
    /// ランタイムの保守フラグが立ち、FUSE の変更系操作と close が
    /// 止まる（読み取りは両形式対応のまま通る）。
    pub fn start_migrate_plaintext(&self, name: &str) -> Result<MigrationStatus> {
        let runtime = self
            .runtimes
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .ok_or_else(|| anyhow!("シャードボリューム {name} は開いていません"))?;
        if runtime.is_closing() {
            anyhow::bail!("シャードボリューム {name} は閉鎖中です");
        }
        let status = Arc::new(Mutex::new(MigrationStatus {
            state: "running".to_string(),
            ..Default::default()
        }));
        {
            let mut migrations = self.migrations.lock().unwrap();
            if let Some(previous) = migrations.get(name) {
                if previous.lock().unwrap().state == "running" {
                    anyhow::bail!("シャードボリューム {name} の平文移行は実行中です");
                }
            }
            migrations.insert(name.to_string(), status.clone());
        }
        let status_thread = status.clone();
        std::thread::spawn(move || {
            let result = runtime.migrate_plaintext(&status_thread);
            let mut guard = status_thread.lock().unwrap();
            match result {
                Ok(()) => {
                    guard.state = "done".to_string();
                }
                Err(e) => {
                    guard.state = "error".to_string();
                    guard.error = Some(format!("{e:#}"));
                }
            }
        });
        let snapshot = status.lock().unwrap().clone();
        Ok(snapshot)
    }

    /// 平文移行の進捗・結果を返す（未開始なら `None`）。
    pub fn migration_status(&self, name: &str) -> Option<MigrationStatus> {
        self.migrations
            .lock()
            .unwrap()
            .get(name)
            .map(|status| status.lock().unwrap().clone())
    }

    /// 登録済みシャードボリューム全部の `VolumeInfo`（報告用）。
    pub fn volume_infos(&self) -> Vec<VolumeInfo> {
        let names: Vec<String> = self
            .registry
            .lock()
            .unwrap()
            .volumes
            .iter()
            .map(|v| v.name.clone())
            .collect();
        names.iter().map(|n| self.volume_info(n)).collect()
    }

    /// 1ボリューム分の `VolumeInfo` を組む。
    pub fn volume_info(&self, name: &str) -> VolumeInfo {
        let entry = self.entry(name);
        let mount_path = self.config.volume_mount_path(name);
        let open = self.runtimes.lock().unwrap().contains_key(name);
        let temp_path = self.config.volume_temp_mount_path(name);
        let temp_mount = volume::mount_options(&temp_path).map(|options| TempMountInfo {
            path: temp_path.to_string_lossy().into_owned(),
            read_only: options.split(',').any(|opt| opt == "ro"),
        });
        VolumeInfo {
            name: name.to_string(),
            size_bytes: entry.as_ref().map(|e| e.size_bytes).unwrap_or(0),
            usage_bytes: Some(shardstore::stored_bytes(&self.config, name)),
            entity_state: if open { "open" } else { "closed" }.to_string(),
            path: mount_path.to_string_lossy().into_owned(),
            temp_mount,
        }
    }

    /// コントローラ報告用のシャード明細。
    ///
    /// 開いている主ボリュームについては、open 後の最初の報告と、
    /// 再送要求・周期（[`FULL_REPORT_EVERY`] 回ごと）の報告は全件、
    /// それ以外は前回成功した報告との差分だけを送る
    /// （CHUNK-DB-DESIGN.md §2）。差分の基準は報告成功時にだけ
    /// 進めるため、ここで組み立てた明細全体は「基準候補」として
    /// 保持し、[`ShardManager::note_report_outcome`] で確定させる。
    ///
    /// ステージ0以降、主ボリュームの各エントリは「自ノードの
    /// コピー」として報告する：状態は常に `synced`（自分のコピーは
    /// マニフェストそのもの）、集計も自ノード分（total = synced、
    /// pending／none は 0）に再定義した。
    /// あわせて、登録簿の複製ボリューム（開閉によらず）についても
    /// 自ノード分の全件報告を作る
    /// （[`ShardManager::replica_shard_report`]）。
    pub fn shard_reports(&self) -> Vec<ShardVolumeReport> {
        let runtimes: Vec<Arc<ShardRuntime>> =
            self.runtimes.lock().unwrap().values().cloned().collect();
        let mut reports = Vec::new();
        let mut pending = self.pending_reports.lock().unwrap();
        for runtime in runtimes {
            if runtime.gateway.is_some() {
                // ゲートウェイはコピーを持たないため、所在報告には
                // 載せない（載せると台帳に「ゲートウェイが全チャンク
                // を保持する」という偽のコピー行が生まれる）。
                continue;
            }
            let journal_stats = runtime.journal_stats();
            let manifest = runtime.manifest.lock().unwrap();
            // 現在の明細全体と集計を組む。ステージ0以降は自ノードの
            // コピーとしての報告であり、複製状態（replica_states）は
            // 報告生成では使わない（同期処理側では従来どおり使う）。
            // 自分のコピーはマニフェストそのものなので状態は常に
            // synced で、集計も synced = total、pending／none = 0。
            //
            // 分散モード（ステージ2）は例外で、ゲートウェイ自身が
            // 保持していないチャンクもありうる。その場合の約束：
            // 自ノードが保持しているチャンクは "synced"、保持して
            // いないチャンクは "manifest" とする（台帳側の導出
            // では "manifest" 行をコピーとして数えない。台帳側の
            // `shard_sync_summary` の説明と対になる）。集計は
            // 自ノード行と一致させる：total = 全チャンク、
            // synced = 自ノード保持数、pending = 残り、none = 0。
            let distributed_held: Option<HashMap<(u64, u64), String>> =
                if runtime.distributed.is_some() {
                    Some(
                        shardstore::list_chunks(&runtime.config, &runtime.name)
                            .into_iter()
                            .map(|chunk| ((chunk.file_id, chunk.index), chunk.hash))
                            .collect(),
                    )
                } else {
                    None
                };
            let mut current: BTreeMap<(u64, u64), ShardReportEntry> = BTreeMap::new();
            let mut summary = ShardReportSummary::default();
            for file in manifest.entries.values() {
                let path = manifest.full_path(file.id);
                for (index, meta) in &file.chunks {
                    // 実体の大きさはマニフェストのファイルサイズから
                    // 正確に導出できる（分布表示の集計用）。
                    let size_bytes =
                        shardstore::chunk_stored_len(file.size, *index, file.chunk_size());
                    summary.size_bytes += size_bytes;
                    let state = match &distributed_held {
                        Some(held) => {
                            if held.get(&(file.id, *index)) == Some(&meta.hash) {
                                "synced"
                            } else {
                                "manifest"
                            }
                        }
                        None => "synced",
                    };
                    if state == "synced" {
                        summary.synced += 1;
                    }
                    current.insert(
                        (file.id, *index),
                        ShardReportEntry {
                            file_path: path.clone(),
                            file_id: file.id,
                            index: *index,
                            version: meta.version,
                            replica_state: state.to_string(),
                            size_bytes,
                            hash: meta.hash.clone(),
                        },
                    );
                }
            }
            summary.total = current.len() as u64;
            if distributed_held.is_some() {
                summary.pending = summary.total - summary.synced;
                summary.none = 0;
            } else {
                summary.synced = summary.total;
                summary.pending = 0;
                summary.none = 0;
            }
            // 差分か全件かを決め、載せる分を取り出す。
            let state = runtime.report_state.lock().unwrap();
            let next_seq = state.seq + 1;
            let periodic_full = next_seq % FULL_REPORT_EVERY == 0;
            let (entries, deletes, delta, base_seq) = match &state.baseline {
                Some(baseline) if !state.force_full && !periodic_full => {
                    let mut upserts = Vec::new();
                    for (key, entry) in &current {
                        if baseline.get(key) != Some(entry) {
                            upserts.push(entry.clone());
                        }
                    }
                    let mut deletes = Vec::new();
                    for key in baseline.keys() {
                        if !current.contains_key(key) {
                            deletes.push(ShardReportDelete {
                                file_id: key.0,
                                index: key.1,
                            });
                        }
                    }
                    (upserts, deletes, true, state.seq)
                }
                _ => (current.values().cloned().collect(), Vec::new(), false, 0),
            };
            drop(state);
            pending.insert(
                runtime.name.clone(),
                PendingBaseline {
                    seq: next_seq,
                    entries: current,
                },
            );
            reports.push(ShardVolumeReport {
                volume: runtime.name.clone(),
                role: "primary".to_string(),
                entries,
                report_seq: next_seq,
                base_seq,
                delta,
                deletes,
                summary: Some(summary),
                manifest_dirty: runtime.manifest_dirty(),
                last_persist_unix: runtime.last_persist_unix(),
                dirty_chunks: journal_stats.chunks,
                dirty_bytes: journal_stats.bytes,
                oldest_dirty_age_secs: journal_stats.oldest_age_secs,
                last_flush_unix: journal_stats.last_flush_unix,
            });
        }
        drop(pending);
        // 複製ボリュームの報告（ステージ0で新設）：登録簿の
        // role = "replica" のエントリすべてについて、開閉によらず
        // 自ノード分の全件報告を作る。
        // 分散ボリュームの保持側（role = "holder"、ステージ2）も
        // 同じ自ノード全件報告を出す（ワイヤ上の role は互換の
        // ため "replica" のまま）。
        let replica_names: Vec<String> = self
            .registry
            .lock()
            .unwrap()
            .volumes
            .iter()
            .filter(|entry| entry.role == "replica" || entry.role == "holder")
            .map(|entry| entry.name.clone())
            .collect();
        for name in replica_names {
            reports.push(self.replica_shard_report(&name));
        }
        reports
    }

    /// 複製ボリューム 1 件分の報告を、自ノードの保持一覧から作る
    /// （分散配置ステージ0で新設）。
    ///
    /// 保持一覧（[`shardstore::list_chunks`]）が明細の材料。
    /// ローカルマニフェストの写し（平文のため鍵なしで解ける）を
    /// 引けた場合は、保持チャンクのハッシュがマニフェストと
    /// 一致すれば `synced`、しなければ `pending` とし、版・
    /// パス・大きさはマニフェストから埋める。マニフェストが
    /// 解けない／無い場合は全件 `pending` で、版は 0、パスは
    /// 空文字、大きさは 0 とする（分からない分を埋めない）。
    /// 集計は自ノード分：total は明細件数、synced／pending は
    /// 状態別件数、none は 0、大きさは明細の合計。
    /// 差分は使わない（常に全件。台帳側も複製の差分は取り込まず
    /// 再送要求に回す）。dirty 系の欄はすべて既定値。
    fn replica_shard_report(&self, name: &str) -> ShardVolumeReport {
        let held = shardstore::list_chunks(&self.config, name);
        // (file_id, idx) → (ハッシュ, 版, パス, 大きさ) の対応。
        // マニフェストの実体が無い場合は load_manifest が空を返す
        // ため、その場合も対応は空になり、全件 pending 側に倒れる。
        let mut manifest_chunks: HashMap<(u64, u64), (String, u64, String, u64)> = HashMap::new();
        if let Ok(manifest) = shardstore::load_manifest(&self.config, name, None) {
            for file in manifest.entries.values() {
                let path = manifest.full_path(file.id);
                for (index, meta) in &file.chunks {
                    let size_bytes =
                        shardstore::chunk_stored_len(file.size, *index, file.chunk_size());
                    manifest_chunks.insert(
                        (file.id, *index),
                        (meta.hash.clone(), meta.version, path.clone(), size_bytes),
                    );
                }
            }
        }
        let mut entries = Vec::new();
        let mut summary = ShardReportSummary::default();
        for chunk in held {
            let key = (chunk.file_id, chunk.index);
            let (state, version, file_path, size_bytes) = match manifest_chunks.get(&key) {
                Some((hash, version, path, size)) if *hash == chunk.hash => {
                    ("synced".to_string(), *version, path.clone(), *size)
                }
                Some((_, version, path, size)) => {
                    ("pending".to_string(), *version, path.clone(), *size)
                }
                None => ("pending".to_string(), 0, String::new(), 0),
            };
            match state.as_str() {
                "synced" => summary.synced += 1,
                _ => summary.pending += 1,
            }
            summary.size_bytes += size_bytes;
            entries.push(ShardReportEntry {
                file_path,
                file_id: chunk.file_id,
                index: chunk.index,
                version,
                replica_state: state,
                size_bytes,
                hash: chunk.hash,
            });
        }
        summary.total = entries.len() as u64;
        ShardVolumeReport {
            volume: name.to_string(),
            role: "replica".to_string(),
            entries,
            report_seq: 0,
            base_seq: 0,
            delta: false,
            deletes: Vec::new(),
            summary: Some(summary),
            manifest_dirty: false,
            last_persist_unix: None,
            dirty_chunks: 0,
            dirty_bytes: 0,
            oldest_dirty_age_secs: None,
            last_flush_unix: None,
        }
    }

    // ---- ピア向けエンドポイント（相手ノードからの呼び出し） ----

    /// `/shards/<volume>/<op...>` を処理する。認証は登録簿の相手名と
    /// 証明書 CN の一致で担保する（コントローラとは別の経路）。
    pub async fn route_peer(&self, req: &Request) -> Response {
        let rest = req.path.strip_prefix("/shards/").unwrap_or("");
        let mut parts = rest.splitn(2, '/');
        let volume_name = parts.next().unwrap_or("");
        let tail = parts.next().unwrap_or("");
        let Some(entry) = self.entry(volume_name) else {
            return error_response(404, "シャードボリュームがありません");
        };
        if entry.peer.is_none() && entry.readers.is_empty() {
            return error_response(409, "このボリュームに相手ノードはいません");
        }
        if !peer_request_allowed(&entry, req.peer_name.as_deref(), &req.method) {
            return error_response(403, "相手ノードの証明書ではありません");
        }
        match (req.method.as_str(), tail) {
            ("POST", "chunks") => {
                // チャンクの受け取りは保持側（複製／保持ノード）だけ
                // （主は受け取らない）。相手の突合は
                // peer_request_allowed が登録された相手で済ませている
                // （replica なら正本、holder ならゲートウェイ）。
                if entry.role != "replica" && entry.role != "holder" {
                    return error_response(409, "主ボリュームはチャンクを受け取りません");
                }
                let Ok(put) = serde_json::from_slice::<ShardChunkPut>(&req.body) else {
                    return error_response(400, "リクエストボディが不正です");
                };
                let Ok(raw) = shardstore::decode_b64(&put.data_b64) else {
                    return error_response(400, "チャンクデータが不正です");
                };
                match shardstore::put_chunk_raw(
                    &self.config,
                    volume_name,
                    put.file_id,
                    put.index,
                    &raw,
                ) {
                    Ok(()) => Response::json(200, &serde_json::json!({ "ok": true })),
                    Err(e) => error_response(500, &format!("チャンクの保存に失敗: {e:#}")),
                }
            }
            ("POST", "manifest") => {
                if entry.role != "replica" && entry.role != "holder" {
                    return error_response(409, "主ボリュームはマニフェストを受け取りません");
                }
                let Ok(body) = serde_json::from_slice::<serde_json::Value>(&req.body) else {
                    return error_response(400, "リクエストボディが不正です");
                };
                let Some(data_b64) = body.get("data_b64").and_then(|v| v.as_str()) else {
                    return error_response(400, "data_b64 がありません");
                };
                let Ok(raw) = shardstore::decode_b64(data_b64) else {
                    return error_response(400, "マニフェストデータが不正です");
                };
                match shardstore::put_manifest_raw(&self.config, volume_name, &raw) {
                    Ok(()) => Response::json(200, &serde_json::json!({ "ok": true })),
                    Err(e) => error_response(500, &format!("マニフェストの保存に失敗: {e:#}")),
                }
            }
            ("POST", "delete") => {
                if entry.role != "replica" && entry.role != "holder" {
                    return error_response(409, "主ボリュームは削除指示を受け取りません");
                }
                let Ok(del) = serde_json::from_slice::<ShardChunkDelete>(&req.body) else {
                    return error_response(400, "リクエストボディが不正です");
                };
                match shardstore::delete_chunk_raw(&self.config, volume_name, &del) {
                    Ok(()) => Response::json(200, &serde_json::json!({ "ok": true })),
                    Err(e) => error_response(500, &format!("チャンクの削除に失敗: {e:#}")),
                }
            }
            ("POST", "chunks-batch") => {
                // 一括保存（前提3）。受け取りの可否は 1 件版と
                // 同じ（保持側だけ）。1 件の失敗で全体を落とさず、
                // 保存できたキーだけを返す（呼び出し側は返らな
                // かった分を未達として扱う）。
                if entry.role != "replica" && entry.role != "holder" {
                    return error_response(409, "主ボリュームはチャンクを受け取りません");
                }
                let Ok(batch) = serde_json::from_slice::<ShardChunkBatchPut>(&req.body) else {
                    return error_response(400, "リクエストボディが不正です");
                };
                let mut stored = Vec::new();
                for put in &batch.chunks {
                    let Ok(raw) = shardstore::decode_b64(&put.data_b64) else {
                        eprintln!(
                            "一括保存: チャンクデータが不正です（{}: {}/{}）",
                            volume_name, put.file_id, put.index
                        );
                        continue;
                    };
                    match shardstore::put_chunk_raw(
                        &self.config,
                        volume_name,
                        put.file_id,
                        put.index,
                        &raw,
                    ) {
                        Ok(()) => stored.push(ShardChunkKey {
                            file_id: put.file_id,
                            index: put.index,
                        }),
                        Err(e) => {
                            eprintln!(
                                "一括保存: チャンクの保存に失敗（{}: {}/{}）: {e:#}",
                                volume_name, put.file_id, put.index
                            );
                        }
                    }
                }
                Response::json(200, &ShardChunkBatchPutResult { stored })
            }
            ("POST", "chunks-fetch") => {
                // 一括取得（前提3）。読み取りのため、役割の制限は
                // 1 件版の GET と同じにしない（認可は
                // peer_request_allowed が POST＝登録された相手
                // 本人に限っている。まとめ転送の利用側はすべて
                // 相手本人として届く経路だけ）。
                let Ok(fetch) = serde_json::from_slice::<ShardChunksFetch>(&req.body) else {
                    return error_response(400, "リクエストボディが不正です");
                };
                let mut chunks = Vec::new();
                for key in &fetch.keys {
                    match shardstore::get_chunk_raw(
                        &self.config,
                        volume_name,
                        key.file_id,
                        key.index,
                    ) {
                        Ok(Some(raw)) => chunks.push(ShardChunkPut {
                            file_id: key.file_id,
                            index: key.index,
                            data_b64: shardstore::encode_b64(&raw),
                        }),
                        Ok(None) => {}
                        Err(e) => {
                            eprintln!(
                                "一括取得: チャンクの読込に失敗（{}: {}/{}）: {e:#}",
                                volume_name, key.file_id, key.index
                            );
                        }
                    }
                }
                Response::json(200, &ShardChunksFetchResult { chunks })
            }
            ("POST", "delete-batch") => {
                // 一括削除（前提3）。可否は 1 件版と同じ。削除は
                // 冪等なため、個別の失敗はログに残して処理を
                // 続け、全体としては成功を返す（残った分は次の
                // 同期サイクルの計画に再び載る）。
                if entry.role != "replica" && entry.role != "holder" {
                    return error_response(409, "主ボリュームは削除指示を受け取りません");
                }
                let Ok(batch) = serde_json::from_slice::<ShardChunkBatchDelete>(&req.body) else {
                    return error_response(400, "リクエストボディが不正です");
                };
                for del in &batch.deletes {
                    if let Err(e) = shardstore::delete_chunk_raw(&self.config, volume_name, del)
                    {
                        eprintln!(
                            "一括削除: チャンクの削除に失敗（{}: {}/{:?}）: {e:#}",
                            volume_name, del.file_id, del.index
                        );
                    }
                }
                Response::json(200, &serde_json::json!({ "ok": true }))
            }
            ("GET", "list") => {
                // 保持一覧は主・複製の両方が出す（修復で主が自分の欠けを
                // 複製から埋めるためにも使う）。
                let chunks = shardstore::list_chunks(&self.config, volume_name);
                let manifest_hash =
                    match std::fs::read(self.config.shard_manifest_path(volume_name)) {
                        Ok(raw) => Some(shardstore::sha256_hex(&raw)),
                        Err(_) => None,
                    };
                Response::json(
                    200,
                    &ShardListResponse {
                        chunks,
                        manifest_hash,
                    },
                )
            }
            ("GET", "manifest") => {
                // マニフェスト実体の取得（分散配置ステージ1）。
                // ゲートウェイが open 時と鮮度確認の差し替えで使う。
                // 正本・複製どちらの役割でも、自分の写しを返す。
                match shardstore::get_manifest_raw(&self.config, volume_name) {
                    Ok(Some(raw)) => Response::json(
                        200,
                        &serde_json::json!({ "data_b64": shardstore::encode_b64(&raw) }),
                    ),
                    Ok(None) => error_response(404, "マニフェストがありません"),
                    Err(e) => error_response(500, &format!("マニフェストの読込に失敗: {e:#}")),
                }
            }
            ("GET", _) if tail.starts_with("chunks/") => {
                // 生チャンクの取得（修復時の埋め戻し用）。
                let mut seg = tail.trim_start_matches("chunks/").split('/');
                let file_id: u64 = seg.next().and_then(|s| s.parse().ok()).unwrap_or(u64::MAX);
                let index: u64 = seg.next().and_then(|s| s.parse().ok()).unwrap_or(u64::MAX);
                if file_id == u64::MAX || index == u64::MAX {
                    return error_response(400, "パスが不正です");
                }
                match shardstore::get_chunk_raw(&self.config, volume_name, file_id, index) {
                    Ok(Some(raw)) => Response::json(
                        200,
                        &serde_json::json!({ "data_b64": shardstore::encode_b64(&raw) }),
                    ),
                    Ok(None) => error_response(404, "チャンクがありません"),
                    Err(e) => error_response(500, &format!("チャンクの読込に失敗: {e:#}")),
                }
            }
            _ => error_response(404, "シャード操作がありません"),
        }
    }

    // ---- 修復同期（主ノード側） ----

    /// 定期同期タスク（dirty か前回から間が空いたら同期を試みる）。
    pub async fn sync_loop(self: Arc<Self>) {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let runtimes: Vec<Arc<ShardRuntime>> =
                self.runtimes.lock().unwrap().values().cloned().collect();
            for runtime in runtimes {
                if runtime.gateway.is_some() {
                    // ゲートウェイは複製同期の対象ではない。代わりに
                    // 報告周期（約60秒）でマニフェストの鮮度を確認
                    // する（設計 §13.1 決定12）。
                    let due = {
                        let last = runtime.last_sync.lock().unwrap();
                        last.elapsed() > Duration::from_secs(60)
                    };
                    if due {
                        *runtime.last_sync.lock().unwrap() = Instant::now();
                        self.refresh_gateway_manifest(&runtime).await;
                    }
                    continue;
                }
                if runtime.distributed.is_some() {
                    // 分散モードの修復（分散配置ステージ2）：
                    // 配置記録と保持一覧の突き合わせで揃える。
                    if runtime.is_maintenance() {
                        continue;
                    }
                    let due = {
                        let last = runtime.last_sync.lock().unwrap();
                        runtime.dirty.load(Ordering::SeqCst)
                            || last.elapsed() > Duration::from_secs(30)
                    };
                    if due {
                        self.sync_distributed(&runtime).await;
                    }
                    continue;
                }
                if runtime.peer.is_none() || runtime.is_maintenance() {
                    // 保守中（平文移行）は同期を止める。移行の完了後に
                    // 呼び出し側が明示的に同期を回す。
                    continue;
                }
                let due = {
                    let last = runtime.last_sync.lock().unwrap();
                    runtime.dirty.load(Ordering::SeqCst) || last.elapsed() > Duration::from_secs(30)
                };
                if due {
                    self.sync_volume(&runtime).await;
                }
            }
        }
    }

    /// ピアへ GET して JSON を読む（共通 http 層の形に合わせた薄いラッパ）。
    ///
    /// 橋渡しスレッドと同じ制限時間（[`PEER_REQUEST_TIMEOUT`]）を
    /// 掛ける。修復・複製同期の経路でも、接続を受け付けたまま
    /// 応答しない相手に無期限で止まらないため（2026-12-13 の
    /// 実機欠陥の対処を、非同期経路にも揃える）。
    async fn peer_get<T: serde::de::DeserializeOwned>(
        &self,
        peer: &ShardPeer,
        path: &str,
    ) -> Result<T> {
        let ip: IpAddr = peer
            .tailscale_ip
            .parse()
            .context("ピアの IP アドレスが不正です")?;
        let response = run_with_peer_timeout(liru_cluster_common::http::get(
            self.client_tls.clone(),
            ip,
            peer.agent_port,
            &peer.name,
            path,
        ))
        .await
        .map_err(|reason| anyhow!(reason))?;
        let (status, body) = response?;
        if status != 200 {
            return Err(anyhow!(
                "ピアがステータス {status} を返しました: {}",
                String::from_utf8_lossy(&body)
            ));
        }
        serde_json::from_slice(&body).context("ピア応答の解析に失敗しました")
    }

    /// ピアへ JSON を POST する（2xx 以外はエラー）。
    /// GET と同じ制限時間を掛ける（[`ShardManager::peer_get`] 参照）。
    async fn peer_post<T: Serialize>(&self, peer: &ShardPeer, path: &str, value: &T) -> Result<()> {
        let ip: IpAddr = peer
            .tailscale_ip
            .parse()
            .context("ピアの IP アドレスが不正です")?;
        let response = run_with_peer_timeout(liru_cluster_common::http::post_json(
            self.client_tls.clone(),
            ip,
            peer.agent_port,
            &peer.name,
            path,
            value,
        ))
        .await
        .map_err(|reason| anyhow!(reason))?;
        let (status, body) = response?;
        if !(200..300).contains(&status) {
            return Err(anyhow!(
                "ピアがステータス {status} を返しました: {}",
                String::from_utf8_lossy(&body)
            ));
        }
        Ok(())
    }

    /// ピアへ JSON を POST し、ステータスとボディをそのまま
    /// 返す（一括転送の互換判定用：旧版の相手は 404 を返す）。
    /// 制限時間は [`ShardManager::peer_get`] と同じ。
    async fn peer_post_status<T: Serialize>(
        &self,
        peer: &ShardPeer,
        path: &str,
        value: &T,
    ) -> Result<(u16, Vec<u8>)> {
        let ip: IpAddr = peer
            .tailscale_ip
            .parse()
            .context("ピアの IP アドレスが不正です")?;
        let response = run_with_peer_timeout(liru_cluster_common::http::post_json(
            self.client_tls.clone(),
            ip,
            peer.agent_port,
            &peer.name,
            path,
            value,
        ))
        .await
        .map_err(|reason| anyhow!(reason))?;
        response.context("ピアへの POST に失敗しました")
    }

    /// チャンクをまとめて保存する（前提3）。戻り値は保存できた
    /// キーの集合（返らなかった分は未達として扱う）。
    ///
    /// 旧版の相手（一括エンドポイントが無い＝404）には 1 件
    /// ずつの配送へ倒す（配備の過渡期の互換）。それ以外の失敗
    /// は、その窓分を丸ごと未達として扱う（次のサイクルで
    /// 計画に再び載る）。
    async fn peer_put_chunks(
        &self,
        peer: &ShardPeer,
        base: &str,
        puts: &[ShardChunkPut],
    ) -> std::collections::HashSet<(u64, u64)> {
        let sizes: Vec<usize> = puts.iter().map(|p| p.data_b64.len()).collect();
        let mut stored = std::collections::HashSet::new();
        for (start, end) in batch_windows(&sizes) {
            let window = &puts[start..end];
            let batch = ShardChunkBatchPut {
                chunks: window.to_vec(),
            };
            match self
                .peer_post_status(peer, &format!("{base}/chunks-batch"), &batch)
                .await
            {
                Ok((200, body)) => {
                    if let Ok(result) =
                        serde_json::from_slice::<ShardChunkBatchPutResult>(&body)
                    {
                        for key in result.stored {
                            stored.insert((key.file_id, key.index));
                        }
                    }
                }
                Ok((404, _)) => {
                    // 旧版の相手：一括が無いため 1 件ずつ送る。
                    for put in window {
                        if self
                            .peer_post(peer, &format!("{base}/chunks"), put)
                            .await
                            .is_ok()
                        {
                            stored.insert((put.file_id, put.index));
                        }
                    }
                }
                Ok((status, body)) => {
                    eprintln!(
                        "一括保存: ピア {} がステータス {} を返しました: {}",
                        peer.name,
                        status,
                        String::from_utf8_lossy(&body)
                    );
                }
                Err(e) => {
                    eprintln!("一括保存: ピア {} への配送に失敗: {e:#}", peer.name);
                }
            }
        }
        stored
    }

    /// チャンクをまとめて取得する（前提3）。戻り値は取れた分
    /// だけの対応表（キーが無い＝取れなかった）。
    ///
    /// 旧版の相手には 1 件ずつの取得へ倒す。
    async fn peer_fetch_chunks(
        &self,
        peer: &ShardPeer,
        base: &str,
        keys: &[(u64, u64)],
    ) -> HashMap<(u64, u64), Vec<u8>> {
        let sizes: Vec<usize> = keys.iter().map(|_| 64usize).collect();
        let mut found: HashMap<(u64, u64), Vec<u8>> = HashMap::new();
        for (start, end) in batch_windows(&sizes) {
            let window = &keys[start..end];
            let fetch = ShardChunksFetch {
                keys: window
                    .iter()
                    .map(|(file_id, index)| ShardChunkKey {
                        file_id: *file_id,
                        index: *index,
                    })
                    .collect(),
            };
            match self
                .peer_post_status(peer, &format!("{base}/chunks-fetch"), &fetch)
                .await
            {
                Ok((200, body)) => {
                    if let Ok(result) =
                        serde_json::from_slice::<ShardChunksFetchResult>(&body)
                    {
                        for chunk in result.chunks {
                            if let Ok(raw) = shardstore::decode_b64(&chunk.data_b64) {
                                found.insert((chunk.file_id, chunk.index), raw);
                            }
                        }
                    }
                }
                Ok((404, _)) => {
                    // 旧版の相手：一括が無いため 1 件ずつ取る。
                    for (file_id, index) in window {
                        let path = format!("{base}/chunks/{}/{}", file_id, index);
                        if let Ok(value) =
                            self.peer_get::<serde_json::Value>(peer, &path).await
                        {
                            if let Some(raw) = value
                                .get("data_b64")
                                .and_then(|v| v.as_str())
                                .and_then(|text| shardstore::decode_b64(text).ok())
                            {
                                found.insert((*file_id, *index), raw);
                            }
                        }
                    }
                }
                Ok((status, body)) => {
                    eprintln!(
                        "一括取得: ピア {} がステータス {} を返しました: {}",
                        peer.name,
                        status,
                        String::from_utf8_lossy(&body)
                    );
                }
                Err(e) => {
                    eprintln!("一括取得: ピア {} からの取得に失敗: {e:#}", peer.name);
                }
            }
        }
        found
    }

    /// チャンクをまとめて削除する（前提3）。旧版の相手には
    /// 1 件ずつへ倒す。
    async fn peer_delete_chunks(
        &self,
        peer: &ShardPeer,
        base: &str,
        deletes: &[ShardChunkDelete],
    ) -> Result<()> {
        let sizes: Vec<usize> = deletes.iter().map(|_| 64usize).collect();
        for (start, end) in batch_windows(&sizes) {
            let window = &deletes[start..end];
            let batch = ShardChunkBatchDelete {
                deletes: window.to_vec(),
            };
            match self
                .peer_post_status(peer, &format!("{base}/delete-batch"), &batch)
                .await
            {
                Ok((200, _)) => {}
                Ok((404, _)) => {
                    for del in window {
                        self.peer_post(peer, &format!("{base}/delete"), del).await?;
                    }
                }
                Ok((status, body)) => {
                    return Err(anyhow!(
                        "ピアがステータス {status} を返しました: {}",
                        String::from_utf8_lossy(&body)
                    ));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// 1ボリューム分の同期: 自分の欠けを複製から埋め、差分を複製へ送り、
    /// 最後に状態を取り直す。相手が落ちていれば静かに諦める（縮退継続）。
    pub async fn sync_volume(&self, runtime: &Arc<ShardRuntime>) {
        let Some(peer) = &runtime.peer else {
            return;
        };
        // 同期は実体を置き場から読んで送るため、ジャーナルの
        // 未反映分を先に反映しておく（反映されていないチャンクは
        // 置き場にまだ無い）。続いてマニフェストを保存する
        // （永続化の同期点）。
        if let Err(e) = runtime.flush_journal() {
            eprintln!(
                "複製同期前のジャーナルフラッシュに失敗（{}）: {e:#}",
                runtime.name
            );
            return;
        }
        let _ = runtime.flush_manifest();
        *runtime.last_sync.lock().unwrap() = Instant::now();
        let base = format!("/shards/{}", runtime.name);
        // 自分のチャンクの欠け・破損を複製から埋める。
        self.restore_missing_local(runtime, peer, &base).await;
        // 相手の保持一覧を取り、差分を送る。
        let Ok(list) = self
            .peer_get::<ShardListResponse>(peer, &format!("{base}/list"))
            .await
        else {
            return; // 相手が落ちている。状態は pending のまま縮退継続。
        };
        let (manifest_snapshot, local_hash) = {
            let manifest = runtime.manifest.lock().unwrap();
            let hash = runtime.manifest_hash.lock().unwrap().clone();
            (manifest.clone(), hash)
        };
        let plan = shardstore::plan_sync(&manifest_snapshot, &local_hash, &list);
        // 送りはまとめて行う（前提3）。実体が読めない分は
        // 今回は見送る（従来どおり）。未達があれば、状態を
        // 確定させずに次回へ回す（従来は配送失敗で打ち切り）。
        let mut puts: Vec<ShardChunkPut> = Vec::new();
        for (file_id, index) in &plan.pushes {
            let Ok(Some(raw)) =
                shardstore::get_chunk_raw(&runtime.config, &runtime.name, *file_id, *index)
            else {
                continue;
            };
            puts.push(ShardChunkPut {
                file_id: *file_id,
                index: *index,
                data_b64: shardstore::encode_b64(&raw),
            });
        }
        if !puts.is_empty() {
            let stored = self.peer_put_chunks(peer, &base, &puts).await;
            if stored.len() < puts.len() {
                return; // 未達がある。残りは次回。
            }
        }
        if !plan.deletes.is_empty()
            && self.peer_delete_chunks(peer, &base, &plan.deletes).await.is_err()
        {
            return;
        }
        if plan.push_manifest {
            if let Ok(raw) = std::fs::read(runtime.config.shard_manifest_path(&runtime.name)) {
                let body = serde_json::json!({ "data_b64": shardstore::encode_b64(&raw) });
                if self
                    .peer_post(peer, &format!("{base}/manifest"), &body)
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
        // 最終状態を取り直して複製状態を確定させる。
        if let Ok(final_list) = self
            .peer_get::<ShardListResponse>(peer, &format!("{base}/list"))
            .await
        {
            let held: std::collections::HashSet<(u64, u64, String)> = final_list
                .chunks
                .iter()
                .map(|c| (c.file_id, c.index, c.hash.clone()))
                .collect();
            let manifest = runtime.manifest.lock().unwrap();
            let mut states = runtime.replica_states.lock().unwrap();
            for file in manifest.entries.values() {
                for (index, meta) in &file.chunks {
                    let synced = held.contains(&(file.id, *index, meta.hash.clone()));
                    states.insert(
                        (file.id, *index),
                        if synced { "synced" } else { "pending" }.to_string(),
                    );
                }
            }
        }
        runtime.dirty.store(false, Ordering::SeqCst);
    }

    /// コントローラの報告応答で届いたノード状態を取り込み、
    /// 分散ランタイムの配置計算の材料を更新する
    /// （分散配置ステージ2）。
    pub fn update_distributed_node_states(&self, updates: &[ShardVolumeNodeStates]) {
        if updates.is_empty() {
            return;
        }
        let runtimes = self.runtimes.lock().unwrap();
        for update in updates {
            let Some(runtime) = runtimes.get(&update.volume) else {
                continue;
            };
            let Some(dist) = &runtime.distributed else {
                continue;
            };
            {
                let mut placement = dist.placement.lock().unwrap();
                placement.node_states = update.nodes.clone();
            }
            if let Err(e) = dist.persist() {
                eprintln!("配置記録の保存に失敗（{}）: {e:#}", update.volume);
            }
        }
    }

    /// 分散モードの修復同期（分散配置ステージ2、設計 §6.2）。
    ///
    /// 配置記録と各保持ノードの保持一覧（GET list）を突き合わせ、
    /// 優先順位「コピー不足→版・ハッシュ不一致の上書き→残骸掃除」
    /// の順に揃える。あわせてマニフェストの写しを保持ノードへ
    /// 配る。届かない保持ノードは次回に回す（縮退継続）。
    pub async fn sync_distributed(&self, runtime: &Arc<ShardRuntime>) {
        let Some(dist) = &runtime.distributed else {
            return;
        };
        // 修復は置き場と保持一覧を材料にするため、先にジャーナル
        // を反映し、マニフェストを保存しておく（複製同期と同じ）。
        if let Err(e) = runtime.flush_journal() {
            eprintln!(
                "分散修復前のジャーナルフラッシュに失敗（{}）: {e:#}",
                runtime.name
            );
            return;
        }
        let _ = runtime.flush_manifest();
        *runtime.last_sync.lock().unwrap() = Instant::now();
        let base = format!("/shards/{}", runtime.name);
        // マニフェストのチャンク一覧（file_id, index, version, hash, size）。
        let (chunks, local_manifest_hash) = {
            let manifest = runtime.manifest.lock().unwrap();
            let hash = runtime.manifest_hash.lock().unwrap().clone();
            let mut chunks = Vec::new();
            for file in manifest.entries.values() {
                for (index, meta) in &file.chunks {
                    chunks.push((
                        file.id,
                        *index,
                        meta.version,
                        meta.hash.clone(),
                        shardstore::chunk_stored_len(file.size, *index, file.chunk_size()),
                    ));
                }
            }
            (chunks, hash)
        };
        let (holders, copy_count) = {
            let placement = dist.placement.lock().unwrap();
            (placement.holders.clone(), placement.copy_count as usize)
        };
        // 保持一覧を集める（自ノードは置き場から、他は GET list）。
        let mut held: HashMap<String, HashMap<(u64, u64), String>> = HashMap::new();
        let mut remote_manifest_hash: HashMap<String, Option<String>> = HashMap::new();
        for peer in &holders {
            if peer.name == dist.self_name {
                let map = shardstore::list_chunks(&runtime.config, &runtime.name)
                    .into_iter()
                    .map(|c| ((c.file_id, c.index), c.hash))
                    .collect();
                held.insert(peer.name.clone(), map);
                remote_manifest_hash
                    .insert(peer.name.clone(), Some(local_manifest_hash.clone()));
            } else {
                match self
                    .peer_get::<ShardListResponse>(peer, &format!("{base}/list"))
                    .await
                {
                    Ok(list) => {
                        let map = list
                            .chunks
                            .iter()
                            .map(|c| ((c.file_id, c.index), c.hash.clone()))
                            .collect();
                        held.insert(peer.name.clone(), map);
                        remote_manifest_hash.insert(peer.name.clone(), list.manifest_hash);
                    }
                    Err(e) => {
                        // 取得できないノードは保持一覧から抜け、
                        // その分だけ配置の判断材料が欠ける。無言で
                        // 進むと「コピーが無い」ことと区別できなく
                        // なるため、証拠として残す（第10節の計装）。
                        eprintln!(
                            "分散修復: ノード {} の保持一覧の取得に失敗（{}）: {e:#}",
                            peer.name, runtime.name
                        );
                    }
                }
            }
        }
        // 良いコピー（マニフェストのハッシュと一致する保持）の数え上げ。
        let good_nodes = |held: &HashMap<String, HashMap<(u64, u64), String>>,
                          key: (u64, u64),
                          hash: &str|
         -> Vec<String> {
            holders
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
        // 配送ジョブ（key, hash, 宛先ノード）を優先順位順に組む。
        let mut jobs: Vec<((u64, u64), String, String)> = Vec::new();
        let mut shortage_keys: Vec<(u64, u64)> = Vec::new();
        for (file_id, index, version, hash, size) in &chunks {
            let key = (*file_id, *index);
            let good = good_nodes(&held, key, hash);
            if good.is_empty() {
                // 良いコピーがどこにも無いチャンクは復元材料が
                // 無く、この先のどの判断でも救えない。喪失の
                // 証拠として残す（第10節の計装）。
                eprintln!(
                    "分散修復: 良いコピーがどこにも無いチャンクがあります（{}: {}/{}）",
                    runtime.name, file_id, index
                );
            }
            if good.len() >= copy_count {
                continue;
            }
            shortage_keys.push(key);
            // 目標集合：配置記録があればそれ、無ければ今決める。
            let targets = match dist.entry_nodes(*file_id, *index) {
                Some(nodes) => nodes,
                None => dist.choose_and_record(*file_id, *index, *version, hash, *size),
            };
            let mut planned = good.len();
            let mut seen: Vec<String> = Vec::new();
            for target in targets.iter().chain(holders.iter().map(|p| &p.name)) {
                if planned >= copy_count {
                    break;
                }
                if seen.contains(target) || good.contains(target) {
                    continue;
                }
                seen.push(target.clone());
                jobs.push((key, hash.clone(), target.clone()));
                planned += 1;
            }
        }
        // 第2優先：コピー数は足りているが、目標集合内のコピーが
        // 版・ハッシュ不一致のものは上書きする。
        for (file_id, index, _, hash, _) in &chunks {
            let key = (*file_id, *index);
            if shortage_keys.contains(&key) {
                continue;
            }
            let Some(targets) = dist.entry_nodes(*file_id, *index) else {
                continue;
            };
            for target in &targets {
                let held_hash = held.get(target).and_then(|map| map.get(&key));
                if held_hash.map(|h| h != hash).unwrap_or(false) {
                    jobs.push((key, hash.clone(), target.clone()));
                }
            }
        }
        // ジョブの実行。実体の出所は「良いコピーを持つノード」
        // （自ノード優先）。取得・配送とも、出所・宛先ごとに
        // まとめて行う（前提3）。良いコピーがどこにも無い
        // チャンクは復元材料が無いため今回は諦める。材料は
        // 使う段で必ずハッシュを照合する（保持一覧の申告を
        // 信じない）。
        let mut placement_changed = false;
        // 取得段：キーごとに出所を決め、出所ノードごとに
        // まとめて取る。自ノードが出所なら置き場から読む。
        let mut raws: HashMap<(u64, u64), Vec<u8>> = HashMap::new();
        {
            let mut fetch_groups: HashMap<String, Vec<(u64, u64)>> = HashMap::new();
            let mut fetch_hash: HashMap<(u64, u64), String> = HashMap::new();
            let mut seen_keys = std::collections::HashSet::new();
            for (key, hash, _) in &jobs {
                if !seen_keys.insert(*key) {
                    continue;
                }
                let good = good_nodes(&held, *key, hash);
                if good.iter().any(|name| name == &dist.self_name) {
                    if let Ok(Some(raw)) =
                        shardstore::get_chunk_raw(&runtime.config, &runtime.name, key.0, key.1)
                    {
                        if shardstore::sha256_hex(&raw) == *hash {
                            raws.insert(*key, raw);
                        }
                    }
                } else if let Some(source_name) = good.first() {
                    fetch_groups
                        .entry(source_name.clone())
                        .or_default()
                        .push(*key);
                    fetch_hash.insert(*key, hash.clone());
                }
            }
            for (source_name, keys) in &fetch_groups {
                let Some(source) = holders.iter().find(|p| &p.name == source_name) else {
                    continue;
                };
                let fetched = self.peer_fetch_chunks(source, &base, keys).await;
                for (key, raw) in fetched {
                    if fetch_hash
                        .get(&key)
                        .map(|hash| shardstore::sha256_hex(&raw) == *hash)
                        .unwrap_or(false)
                    {
                        raws.insert(key, raw);
                    }
                }
            }
        }
        // 配送段：宛先ごとにまとめて送る。自ノード宛はその場
        // で置く。届いた分だけ保持一覧の写しへ反映する（後の
        // 残骸掃除の判断材料を実態へ寄せるため）。
        {
            let mut put_groups: HashMap<String, Vec<ShardChunkPut>> = HashMap::new();
            let mut put_hash: HashMap<String, HashMap<(u64, u64), String>> = HashMap::new();
            for (key, hash, target) in &jobs {
                let Some(raw) = raws.get(key) else {
                    continue;
                };
                if *target == dist.self_name {
                    if shardstore::put_chunk_raw(&runtime.config, &runtime.name, key.0, key.1, raw)
                        .is_ok()
                    {
                        held.entry(target.clone())
                            .or_default()
                            .insert(*key, hash.clone());
                    }
                } else {
                    put_groups
                        .entry(target.clone())
                        .or_default()
                        .push(ShardChunkPut {
                            file_id: key.0,
                            index: key.1,
                            data_b64: shardstore::encode_b64(raw),
                        });
                    put_hash
                        .entry(target.clone())
                        .or_default()
                        .insert(*key, hash.clone());
                }
            }
            for (target, puts) in &put_groups {
                let Some(peer) = holders.iter().find(|p| &p.name == target) else {
                    continue;
                };
                let stored = self.peer_put_chunks(peer, &base, puts).await;
                for key in stored {
                    if let Some(hash) = put_hash.get(target).and_then(|m| m.get(&key)) {
                        held.entry(target.clone())
                            .or_default()
                            .insert(key, hash.clone());
                    }
                }
            }
        }
        // 配置記録の目標集合を実際の良いコピーへ寄せ、残骸掃除
        // の対象を決める（判断は shardplace の純粋計算、実行は
        // ここ。判断と実行を分けたのは、喪失の再現テストを
        // 入出力なしで書けるようにするため。第10節）。
        let plan = {
            let live_files: std::collections::HashSet<u64> = {
                let manifest = runtime.manifest.lock().unwrap();
                manifest.entries.keys().copied().collect()
            };
            let placement = dist.placement.lock().unwrap();
            crate::shardplace::plan_alignment_and_cleanup(
                &chunks,
                &live_files,
                &placement,
                &held,
            )
        };
        for upsert in &plan.upserts {
            if upsert.created {
                eprintln!(
                    "分散修復: 配置記録に無いチャンクを実保持で登録します（{}: {}）",
                    runtime.name, upsert.key
                );
            }
            dist.upsert_entry(&upsert.key, upsert.entry.clone());
            placement_changed = true;
        }
        // 残骸掃除の実行：自ノード分はその場で消し、他ノード
        // 分はノードごとにまとめて消す（前提3）。削除の判断
        // ログは従来どおり 1 件ずつ残す（証拠性のため）。
        let mut remote_deletes: HashMap<String, Vec<ShardChunkDelete>> = HashMap::new();
        for del in &plan.deletes {
            eprintln!(
                "分散修復: 残骸掃除でコピーを消します（{}: {}/{}、ノード {}、理由 {:?}）",
                runtime.name, del.file_id, del.index, del.node, del.reason
            );
            if del.node == dist.self_name {
                if let Err(e) = shardstore::delete_chunk_raw(
                    &runtime.config,
                    &runtime.name,
                    &ShardChunkDelete {
                        file_id: del.file_id,
                        index: Some(del.index),
                    },
                ) {
                    eprintln!(
                        "分散修復: 自ノードの残骸掃除に失敗（{}: {}/{}）: {e:#}",
                        runtime.name, del.file_id, del.index
                    );
                }
            } else {
                remote_deletes
                    .entry(del.node.clone())
                    .or_default()
                    .push(ShardChunkDelete {
                        file_id: del.file_id,
                        index: Some(del.index),
                    });
            }
        }
        for (node, deletes) in &remote_deletes {
            let Some(peer) = holders.iter().find(|p| &p.name == node) else {
                continue;
            };
            if let Err(e) = self.peer_delete_chunks(peer, &base, deletes).await {
                eprintln!(
                    "分散修復: ノード {} の残骸掃除に失敗（{}: {} 件）: {e:#}",
                    node,
                    runtime.name,
                    deletes.len()
                );
            }
        }
        // 残骸掃除で消えたコピーを保持一覧からも除き、判断
        // 材料を実態へ寄せる（リバランスへ渡す前に、この
        // サイクルの材料である held 自体へ反映する。以前は
        // リバランス側で保持一覧の全体コピーを作って除いて
        // いたが、31 万チャンク級ではコピー自体が大きな量に
        // なるため、第13.6節のメモリ切り分けで改めた）。
        for del in &plan.deletes {
            if let Some(map) = held.get_mut(&del.node) {
                map.remove(&(del.file_id, del.index));
            }
        }
        // リバランス（設計 §6.3）：修復で実態が揃った後に、
        // プール使用率の開きを縮めるコピー移動を行う。判断は
        // shardplace の純粋計算、実行はここ（移動の順序と
        // 前提確認は prepare_rebalance_move と
        // apply_rebalance_switches が担う）。
        self.rebalance_distributed(runtime, dist, &chunks, &held)
            .await;
        // マニフェストの写しを保持ノードへ配る（ハッシュが違う
        // ノードだけ。複製同期と同じ順序で最後に行う）。
        if let Ok(raw) = std::fs::read(runtime.config.shard_manifest_path(&runtime.name)) {
            for peer in &holders {
                if peer.name == dist.self_name {
                    continue;
                }
                if remote_manifest_hash.get(&peer.name) == Some(&Some(local_manifest_hash.clone()))
                {
                    continue;
                }
                let body = serde_json::json!({ "data_b64": shardstore::encode_b64(&raw) });
                let _ = self
                    .peer_post(peer, &format!("{base}/manifest"), &body)
                    .await;
            }
        }
        if placement_changed {
            if let Err(e) = dist.persist() {
                eprintln!("配置記録の保存に失敗（{}）: {e:#}", runtime.name);
            }
        }
        runtime.dirty.store(false, Ordering::SeqCst);
    }

    /// 分散モードのリバランス（設計 §6.3、ステージ3の移動
    /// エンジン）。修復サイクルの後段で、プール使用率の開きを
    /// 縮めるコピー移動を計画・実行する。
    ///
    /// 判断材料の保持一覧は、修復の残骸掃除で消えたコピーを
    /// 呼び出し側（`sync_distributed`）が除いてから渡す
    /// （判断材料を実態へ寄せる。第10節の欠陥は、判断中に
    /// 一覧を更新しないことが原因だった）。移動は直列に
    /// 実行するため、同時に動く移動は常に 1 件で、決定7の
    /// 上限（最大 2 件）の内側に収まる。1 サイクル分の上限を
    /// 設け、残りは次のサイクルで計画し直す（材料が新しい
    /// 状態で判断し直すためでもある）。
    async fn rebalance_distributed(
        &self,
        runtime: &Arc<ShardRuntime>,
        dist: &Arc<DistributedState>,
        chunks: &[(u64, u64, u64, String, u64)],
        held: &HashMap<String, HashMap<(u64, u64), String>>,
    ) {
        // 1 サイクル分の移動上限（実行側のバッチ量。計画の
        // 意味＝発動・収束・除外ライン・移動順序の保証は
        // plan_rebalance 側にあり、この値は変えない）。
        // 31 万チャンク級の寄せ替え完走にはサイクル数が
        // 現実的でなくなるため 128 から引き上げた（第14節）。
        // 前提確認は準備段と適用段で移動ごとに掛かり、
        // 実体の同時保持は準備段の窓（128 件）で従来量に
        // 抑えてある。
        const MAX_MOVES_PER_CYCLE: usize = 1024;
        let plan = {
            let placement = dist.placement.lock().unwrap();
            crate::shardplace::plan_rebalance(
                &placement,
                chunks,
                held,
                MAX_MOVES_PER_CYCLE,
            )
        };
        if plan.moves.is_empty() {
            // 計画が空で、発動済みだった場合の後始末：開きが
            // 判定できている（材料不足でない）なら、収束
            // ライン以内に収まったか、開きを縮める移動が
            // もう無い形であり、発動状態を解いて配置記録へ
            // 残す。材料不足で開きが分からない場合は、状態
            // を保って次のサイクルで判断し直す。
            let was_active = {
                let placement = dist.placement.lock().unwrap();
                placement.rebalance_active
            };
            if was_active && plan.spread_before.is_some() {
                {
                    let mut placement = dist.placement.lock().unwrap();
                    placement.rebalance_active = false;
                }
                if let Err(e) = dist.persist() {
                    eprintln!(
                        "分散リバランス: 発動状態の解除の保存に失敗（{}）: {e:#}",
                        runtime.name
                    );
                } else {
                    eprintln!(
                        "分散リバランス: 寄せ替えを終えます（{}、開き {:.1} ポイント）",
                        runtime.name,
                        plan.spread_before.unwrap_or(0.0) * 100.0
                    );
                }
            }
            return;
        }
        // 動き始めたら発動状態を配置記録に残す（収束まで
        // サイクルをまたいで続けるため。切替の一括保存と
        // 一緒に永続化される）。
        {
            let mut placement = dist.placement.lock().unwrap();
            placement.rebalance_active = true;
        }
        eprintln!(
            "分散リバランス: {} 件の移動を計画（{}、開き {:.1} ポイント、目標使用率 {:.1}%）",
            plan.moves.len(),
            runtime.name,
            plan.spread_before.unwrap_or(0.0) * 100.0,
            plan.target_usage.unwrap_or(0.0) * 100.0
        );
        let holders = {
            let placement = dist.placement.lock().unwrap();
            placement.holders.clone()
        };
        let base = format!("/shards/{}", runtime.name);
        // 段1：全移動分の準備（取得→照合→配送→読み戻し照合を、
        // 出所・宛先ごとにまとめて行う。前提3）。この段では
        // 配置記録も旧コピーも触らないため、途中で止まっても
        // 記録が指すコピーは無事で、移動先にできたコピーは
        // 目標外の良いコピーとして残骸掃除が収束させる。
        let prepared = self
            .prepare_rebalance_moves(runtime, dist, &holders, &base, &plan.moves)
            .await;
        if prepared.is_empty() {
            // 切替まで進まなかったため、発動状態だけでも
            // 配置記録へ残す（失敗してもメモリ上の状態は
            // 保たれるため、致命的ではない）。
            let _ = dist.persist();
            return;
        }
        // 段2：記録の切替をまとめて適用し、配置記録を 1 回だけ
        // 保存する（サイクル単位保存。第12.6節の前提1：従来は
        // 移動 1 件ごとに全体保存していた）。保存に失敗したら
        // 旧コピーは消さない（ディスク上の記録は移動元を指し
        // 続けており、実体も移動元に残っているのが安全側）。
        let applied = match dist.apply_rebalance_switches(&prepared) {
            Ok(applied) => applied,
            Err(e) => {
                eprintln!(
                    "分散リバランス: 配置記録の一括保存に失敗（{}）。旧コピーは消さずに終えます: {e:#}",
                    runtime.name
                );
                return;
            }
        };
        // 段3：切り替えが保存できた移動についてだけ、旧コピー
        // を消す（移動元ごとにまとめて。前提3）。失敗しても、
        // 残った旧コピーは次のサイクルの残骸掃除が目標外の
        // 良いコピーとして消す（記録は照合済みの移動先を指し
        // ているため安全側）。
        let peer_of = |name: &str| holders.iter().find(|p| p.name == name);
        let mut remote_old: HashMap<String, Vec<ShardChunkDelete>> = HashMap::new();
        for mv in &applied {
            let del = ShardChunkDelete {
                file_id: mv.file_id,
                index: Some(mv.index),
            };
            if mv.from == dist.self_name {
                if let Err(e) = shardstore::delete_chunk_raw(&runtime.config, &runtime.name, &del)
                {
                    eprintln!(
                        "分散リバランス: 旧コピーの削除に失敗（{}: {}、{}）: {e:#}",
                        runtime.name, mv.key, mv.from
                    );
                }
            } else {
                remote_old.entry(mv.from.clone()).or_default().push(del);
            }
            eprintln!(
                "分散リバランス: 移動しました（{}: {}、{}→{}、{} バイト）",
                runtime.name, mv.key, mv.from, mv.to, mv.size_bytes
            );
        }
        for (node, deletes) in &remote_old {
            let Some(peer) = peer_of(node) else {
                continue;
            };
            if let Err(e) = self.peer_delete_chunks(peer, &base, deletes).await {
                eprintln!(
                    "分散リバランス: ノード {} の旧コピー削除に失敗（{}: {} 件）: {e:#}",
                    node,
                    runtime.name,
                    deletes.len()
                );
            }
        }
        if !applied.is_empty() {
            eprintln!(
                "分散リバランス: {}/{} 件の移動を完了（{}）",
                applied.len(),
                plan.moves.len(),
                runtime.name
            );
        }
    }

    /// リバランスの準備段を、移動の組ごとにまとめて行う
    /// （前提3）：前提確認→出所ごとにまとめて取得→宛先ごとに
    /// まとめて配送→宛先ごとにまとめて読み戻し照合、までを
    /// 行う。配置記録の切替と旧コピーの削除は、呼び出し側が
    /// 全移動分をまとめて行う（サイクル単位保存、
    /// [`DistributedState::apply_rebalance_switches`] 参照）。
    /// この段では記録も旧コピーも触らないため、途中で止まって
    /// も良いコピーが最低 1 つ残る。
    ///
    /// 戻り値：準備ができた移動（前提が変わった移動・材料が
    /// 揃わなかった移動・照合に失敗した移動は含まない）。
    ///
    /// 材料（移動元の実体）は窓ごとに抱える（1 窓＝128 件
    /// まで）。1 サイクルの移動上限を引き上げても、実体の
    /// 同時保持が従来（上限 128 件時代）の量を超えないよう
    /// にするため（第13.6節のメモリ切り分けへの配慮）。
    /// 窓を分けても、この段が配置記録と旧コピーに触らない
    /// ことに変わりはない（前提確認は窓ごとに掛かる分、
    /// むしろ新しい状態で見直す）。
    async fn prepare_rebalance_moves(
        &self,
        runtime: &Arc<ShardRuntime>,
        dist: &Arc<DistributedState>,
        holders: &[ShardPeer],
        base: &str,
        moves: &[crate::shardplace::PlannedMove],
    ) -> Vec<crate::shardplace::PlannedMove> {
        const PREPARE_WINDOW: usize = 128;
        let mut prepared = Vec::new();
        for window in moves.chunks(PREPARE_WINDOW) {
            prepared.extend(
                self.prepare_rebalance_window(runtime, dist, holders, base, window)
                    .await,
            );
        }
        prepared
    }

    /// 準備段の 1 窓分（前提確認→出所ごとにまとめて取得→
    /// 宛先ごとにまとめて配送→宛先ごとにまとめて読み戻し
    /// 照合）。
    async fn prepare_rebalance_window(
        &self,
        runtime: &Arc<ShardRuntime>,
        dist: &Arc<DistributedState>,
        holders: &[ShardPeer],
        base: &str,
        moves: &[crate::shardplace::PlannedMove],
    ) -> Vec<crate::shardplace::PlannedMove> {
        let peer_of = |name: &str| holders.iter().find(|p| p.name == name);
        // 前提の確認：計画の後に配置記録が書き換えられていたら、
        // その移動は古い前提なので見送る（記録は触らない）。
        let mut candidates: Vec<crate::shardplace::PlannedMove> = Vec::new();
        {
            let placement = dist.placement.lock().unwrap();
            for mv in moves {
                let ok = placement
                    .chunks
                    .get(&mv.key)
                    .map(|entry| {
                        entry.hash == mv.hash
                            && entry.nodes.iter().any(|n| n == &mv.from)
                            && !entry.nodes.iter().any(|n| n == &mv.to)
                    })
                    .unwrap_or(false);
                if ok {
                    candidates.push(mv.clone());
                } else {
                    eprintln!(
                        "分散リバランス: 前提が変わったため移動を見送ります（{}: {}、{}→{}）",
                        runtime.name, mv.key, mv.from, mv.to
                    );
                }
            }
        }
        // 1. 移動元の実体を、出所ごとにまとめて取り、ハッシュ
        // を照合する（取れたものだけを材料にする）。
        let mut raws: HashMap<(u64, u64), Vec<u8>> = HashMap::new();
        {
            let mut fetch_groups: HashMap<String, Vec<(u64, u64)>> = HashMap::new();
            let mut fetch_hash: HashMap<(u64, u64), String> = HashMap::new();
            for mv in &candidates {
                let key = (mv.file_id, mv.index);
                if mv.from == dist.self_name {
                    if let Ok(Some(raw)) =
                        shardstore::get_chunk_raw(&runtime.config, &runtime.name, key.0, key.1)
                    {
                        if shardstore::sha256_hex(&raw) == mv.hash {
                            raws.insert(key, raw);
                        }
                    }
                } else {
                    fetch_groups
                        .entry(mv.from.clone())
                        .or_default()
                        .push(key);
                    fetch_hash.insert(key, mv.hash.clone());
                }
            }
            for (source_name, keys) in &fetch_groups {
                let Some(source) = peer_of(source_name) else {
                    continue;
                };
                let fetched = self.peer_fetch_chunks(source, base, keys).await;
                for (key, raw) in fetched {
                    if fetch_hash
                        .get(&key)
                        .map(|hash| shardstore::sha256_hex(&raw) == *hash)
                        .unwrap_or(false)
                    {
                        raws.insert(key, raw);
                    }
                }
            }
        }
        let mut fetched_moves: Vec<crate::shardplace::PlannedMove> = Vec::new();
        for mv in &candidates {
            if raws.contains_key(&(mv.file_id, mv.index)) {
                fetched_moves.push(mv.clone());
            } else {
                eprintln!(
                    "分散リバランス: 移動元の実体が取れないか照合しません（{}: {}、{}）",
                    runtime.name, mv.key, mv.from
                );
            }
        }
        // 2. 移動先に実体を、宛先ごとにまとめて作る。
        let mut delivered_moves: Vec<crate::shardplace::PlannedMove> = Vec::new();
        {
            let mut put_groups: HashMap<String, Vec<ShardChunkPut>> = HashMap::new();
            let mut put_moves: HashMap<String, Vec<crate::shardplace::PlannedMove>> =
                HashMap::new();
            for mv in &fetched_moves {
                let raw = &raws[&(mv.file_id, mv.index)];
                if mv.to == dist.self_name {
                    if shardstore::put_chunk_raw(
                        &runtime.config,
                        &runtime.name,
                        mv.file_id,
                        mv.index,
                        raw,
                    )
                    .is_ok()
                    {
                        delivered_moves.push(mv.clone());
                    } else {
                        eprintln!(
                            "分散リバランス: 移動先への配送に失敗（{}: {}、→{}）",
                            runtime.name, mv.key, mv.to
                        );
                    }
                } else {
                    put_groups
                        .entry(mv.to.clone())
                        .or_default()
                        .push(ShardChunkPut {
                            file_id: mv.file_id,
                            index: mv.index,
                            data_b64: shardstore::encode_b64(raw),
                        });
                    put_moves
                        .entry(mv.to.clone())
                        .or_default()
                        .push(mv.clone());
                }
            }
            for (target, puts) in &put_groups {
                let Some(peer) = peer_of(target) else {
                    continue;
                };
                let stored = self.peer_put_chunks(peer, base, puts).await;
                for mv in &put_moves[target] {
                    if stored.contains(&(mv.file_id, mv.index)) {
                        delivered_moves.push(mv.clone());
                    } else {
                        eprintln!(
                            "分散リバランス: 移動先への配送に失敗（{}: {}、→{}）",
                            runtime.name, mv.key, mv.to
                        );
                    }
                }
            }
        }
        // 3. 移動先で読み戻して照合する（宛先ごとにまとめて）。
        // 合わなければ、作った実体を消して見送る（配置記録は
        // まだ移動元を指しているため、データは無事）。
        let mut prepared: Vec<crate::shardplace::PlannedMove> = Vec::new();
        {
            let mut verify_groups: HashMap<String, Vec<crate::shardplace::PlannedMove>> =
                HashMap::new();
            for mv in &delivered_moves {
                if mv.to == dist.self_name {
                    let verified = shardstore::get_chunk_raw(
                        &runtime.config,
                        &runtime.name,
                        mv.file_id,
                        mv.index,
                    )
                    .ok()
                    .flatten()
                    .map(|bytes| shardstore::sha256_hex(&bytes) == mv.hash)
                    .unwrap_or(false);
                    if verified {
                        prepared.push(mv.clone());
                    } else {
                        eprintln!(
                            "分散リバランス: 移動先の照合に失敗（{}: {}、→{}）。作った実体を消して見送ります",
                            runtime.name, mv.key, mv.to
                        );
                        let _ = shardstore::delete_chunk_raw(
                            &runtime.config,
                            &runtime.name,
                            &ShardChunkDelete {
                                file_id: mv.file_id,
                                index: Some(mv.index),
                            },
                        );
                    }
                } else {
                    verify_groups
                        .entry(mv.to.clone())
                        .or_default()
                        .push(mv.clone());
                }
            }
            for (target, group) in &verify_groups {
                let Some(peer) = peer_of(target) else {
                    continue;
                };
                let keys: Vec<(u64, u64)> =
                    group.iter().map(|mv| (mv.file_id, mv.index)).collect();
                let fetched_back = self.peer_fetch_chunks(peer, base, &keys).await;
                let mut failed: Vec<ShardChunkDelete> = Vec::new();
                for mv in group {
                    let verified = fetched_back
                        .get(&(mv.file_id, mv.index))
                        .map(|bytes| shardstore::sha256_hex(bytes) == mv.hash)
                        .unwrap_or(false);
                    if verified {
                        prepared.push(mv.clone());
                    } else {
                        eprintln!(
                            "分散リバランス: 移動先の照合に失敗（{}: {}、→{}）。作った実体を消して見送ります",
                            runtime.name, mv.key, mv.to
                        );
                        failed.push(ShardChunkDelete {
                            file_id: mv.file_id,
                            index: Some(mv.index),
                        });
                    }
                }
                if !failed.is_empty() {
                    let _ = self.peer_delete_chunks(peer, base, &failed).await;
                }
            }
        }
        prepared
    }

    /// 自分のチャンクが欠け・破損していたら、複製の生チャンクで埋め戻す。
    ///
    /// 欠けの収集は自ノードの実体確認（ハッシュ照合まで）が
    /// 材料で、取得はまとめて行う（前提3）。受け取った実体は
    /// 置く前に必ずハッシュを照合する（索引・相手の申告を
    /// 信じない。従来どおり）。
    async fn restore_missing_local(
        &self,
        runtime: &Arc<ShardRuntime>,
        peer: &ShardPeer,
        base: &str,
    ) {
        let manifest = {
            let guard = runtime.manifest.lock().unwrap();
            guard.clone()
        };
        let mut missing: Vec<(u64, u64, String)> = Vec::new();
        for file in manifest.entries.values() {
            for (index, meta) in &file.chunks {
                let local_ok = match shardstore::get_chunk_raw(
                    &runtime.config,
                    &runtime.name,
                    file.id,
                    *index,
                ) {
                    Ok(Some(raw)) => shardstore::sha256_hex(&raw) == meta.hash,
                    _ => false,
                };
                if !local_ok {
                    missing.push((file.id, *index, meta.hash.clone()));
                }
            }
        }
        if missing.is_empty() {
            return;
        }
        let keys: Vec<(u64, u64)> = missing.iter().map(|(f, i, _)| (*f, *i)).collect();
        let fetched = self.peer_fetch_chunks(peer, base, &keys).await;
        for (file_id, index, hash) in &missing {
            let Some(raw) = fetched.get(&(*file_id, *index)) else {
                continue;
            };
            if shardstore::sha256_hex(raw) == *hash {
                let _ = shardstore::put_chunk_raw(
                    &runtime.config,
                    &runtime.name,
                    *file_id,
                    *index,
                    raw,
                );
            }
        }
    }

    /// コントローラ向け操作の振り分け（`/shard-volumes/...`）。
    pub async fn route_controller(&self, req: &Request) -> Response {
        let rest = req
            .path
            .strip_prefix("/shard-volumes")
            .unwrap_or("")
            .trim_start_matches('/');
        match (req.method.as_str(), rest) {
            ("POST", "create") => match serde_json::from_slice::<ShardCreateOp>(&req.body) {
                Ok(op) => match self.create_primary(&op).await {
                    Ok(info) => Response::json(201, &info),
                    Err(e) => error_response(500, &format!("{e:#}")),
                },
                Err(_) => error_response(400, "リクエストボディが不正です"),
            },
            ("POST", "create-replica") => {
                match serde_json::from_slice::<ShardReplicaCreateOp>(&req.body) {
                    Ok(op) => match self.create_replica(&op) {
                        Ok(()) => Response::json(200, &serde_json::json!({ "ok": true })),
                        Err(e) => error_response(500, &format!("{e:#}")),
                    },
                    Err(_) => error_response(400, "リクエストボディが不正です"),
                }
            }
            ("POST", "create-holder") => {
                match serde_json::from_slice::<ShardHolderCreateOp>(&req.body) {
                    Ok(op) => match self.create_holder(&op) {
                        Ok(()) => Response::json(200, &serde_json::json!({ "ok": true })),
                        Err(e) => error_response(500, &format!("{e:#}")),
                    },
                    Err(_) => error_response(400, "リクエストボディが不正です"),
                }
            }
            ("POST", "convert-distributed") => {
                match serde_json::from_slice::<ShardDistributedCreateOp>(&req.body) {
                    Ok(op) => match self.convert_distributed(&op) {
                        Ok(()) => Response::json(200, &serde_json::json!({ "ok": true })),
                        Err(e) => error_response(500, &format!("{e:#}")),
                    },
                    Err(_) => error_response(400, "リクエストボディが不正です"),
                }
            }
            ("POST", "create-distributed") => {
                match serde_json::from_slice::<ShardDistributedCreateOp>(&req.body) {
                    Ok(op) => match self.create_distributed(&op).await {
                        Ok(info) => Response::json(201, &info),
                        Err(e) => error_response(500, &format!("{e:#}")),
                    },
                    Err(_) => error_response(400, "リクエストボディが不正です"),
                }
            }
            ("POST", "authorize-reader") => {
                match serde_json::from_slice::<ShardAuthorizeReaderOp>(&req.body) {
                    Ok(op) => match self.authorize_reader(&op) {
                        Ok(()) => Response::json(200, &serde_json::json!({ "ok": true })),
                        Err(e) => error_response(500, &format!("{e:#}")),
                    },
                    Err(_) => error_response(400, "リクエストボディが不正です"),
                }
            }
            ("POST", "gateway-open") => {
                match serde_json::from_slice::<ShardGatewayOpenOp>(&req.body) {
                    Ok(op) => match self.open_gateway(&op).await {
                        Ok(info) => Response::json(200, &info),
                        Err(e) => error_response(500, &format!("{e:#}")),
                    },
                    Err(_) => error_response(400, "リクエストボディが不正です"),
                }
            }
            ("GET", other) => {
                let mut parts = other.splitn(2, '/');
                let name = parts.next().unwrap_or("");
                let action = parts.next().unwrap_or("");
                if !valid_volume_name(name) {
                    return error_response(400, "ボリューム名が不正です");
                }
                match action {
                    "backup-read" => {
                        let offset = query_u64(&req.query, "offset").unwrap_or(0);
                        let len = query_u64(&req.query, "len").unwrap_or(0);
                        match self.backup_read(name, offset, len) {
                            Ok(bytes) => Response {
                                status: 200,
                                body: bytes,
                            },
                            Err(e) => error_response(500, &format!("{e:#}")),
                        }
                    }
                    _ => error_response(404, "シャード操作がありません"),
                }
            }
            ("POST", other) => {
                let mut parts = other.splitn(2, '/');
                let name = parts.next().unwrap_or("");
                let action = parts.next().unwrap_or("");
                if !valid_volume_name(name) {
                    return error_response(400, "ボリューム名が不正です");
                }
                match action {
                    "open" => match serde_json::from_slice::<VolumeOpenOp>(&req.body) {
                        Ok(op) => match self.open(name, &op.key_b64).await {
                            Ok(info) => Response::json(200, &info),
                            Err(e) => error_response(500, &format!("{e:#}")),
                        },
                        Err(_) => error_response(400, "リクエストボディが不正です"),
                    },
                    "close" => match self.close(name) {
                        Ok(info) => Response::json(200, &info),
                        Err(e) => error_response(500, &format!("{e:#}")),
                    },
                    "gateway-close" => match self.close_gateway(name) {
                        Ok(info) => Response::json(200, &info),
                        Err(e) => error_response(500, &format!("{e:#}")),
                    },
                    "flush" => {
                        // 削除ゲートの受け口（SHARD-WRITEBACK.md §6）：
                        // ジャーナルの全フラッシュ＋マニフェストの
                        // 即時保存を行い、保存済み世代と未反映分を返す。
                        // dirty が 0 で返ることが「この時点までの
                        // 書き込みは実体＋マニフェストへ反映済み」の
                        // 意味になる。
                        let runtime = self.runtimes.lock().unwrap().get(name).cloned();
                        match runtime {
                            None => error_response(
                                409,
                                "ボリュームが開いていません（フラッシュできません）",
                            ),
                            Some(runtime) => {
                                let result = runtime
                                    .flush_journal()
                                    .and_then(|_| runtime.flush_manifest());
                                match result {
                                    Ok(()) => {
                                        let stats = runtime.journal_stats();
                                        let seq = runtime.manifest.lock().unwrap().seq;
                                        Response::json(
                                            200,
                                            &serde_json::json!({
                                                "ok": true,
                                                "volume": name,
                                                "manifest_seq": seq,
                                                "dirty_chunks": stats.chunks,
                                                "dirty_bytes": stats.bytes,
                                            }),
                                        )
                                    }
                                    Err(e) => error_response(500, &format!("{e:#}")),
                                }
                            }
                        }
                    }
                    "migrate-plaintext" => {
                        // 平文移行の開始（ENCRYPTION-REMOVAL.md §1）。
                        // 背景で走るため、開始の応答は即時に返す。
                        match self.start_migrate_plaintext(name) {
                            Ok(status) => Response::json(
                                200,
                                &serde_json::json!({
                                    "ok": true,
                                    "started": true,
                                    "migration": status,
                                }),
                            ),
                            Err(e) => error_response(409, &format!("{e:#}")),
                        }
                    }
                    "migrate-status" => match self.migration_status(name) {
                        Some(status) => Response::json(
                            200,
                            &serde_json::json!({ "ok": true, "migration": status }),
                        ),
                        None => error_response(404, "平文移行は開始されていません"),
                    },
                    "remove" => match self.remove(name) {
                        Ok(()) => Response::json(200, &serde_json::json!({ "ok": true })),
                        Err(e) => error_response(500, &format!("{e:#}")),
                    },
                    "repair-index" => {
                        // 明示的な修復操作：チャンク索引 DB を完全走査で
                        // 作り直す。通常経路からは呼ばれない
                        // （CHUNK-DB-DESIGN.md §1）。
                        match shardstore::repair_chunk_index(&self.config, name) {
                            Ok((count, total)) => {
                                let (state, _, _) =
                                    shardstore::chunk_index_state(&self.config, name)
                                        .unwrap_or_else(|| ("unknown".to_string(), 0, 0));
                                Response::json(
                                    200,
                                    &serde_json::json!({
                                        "ok": true,
                                        "volume": name,
                                        "chunks": count,
                                        "bytes": total,
                                        "index_state": state,
                                    }),
                                )
                            }
                            Err(e) => error_response(500, &format!("{e:#}")),
                        }
                    }
                    "backup-prepare" => match self.backup_prepare(name) {
                        Ok(info) => Response::json(200, &info),
                        Err(e) => error_response(500, &format!("{e:#}")),
                    },
                    "backup-cleanup" => match self.backup_cleanup(name) {
                        Ok(()) => Response::json(200, &serde_json::json!({ "ok": true })),
                        Err(e) => error_response(500, &format!("{e:#}")),
                    },
                    "backup-register" => {
                        match serde_json::from_slice::<ShardBackupRegisterRequest>(&req.body) {
                            Ok(register_req) => match self.backup_register(name, &register_req) {
                                Ok(()) => Response::json(200, &serde_json::json!({ "ok": true })),
                                Err(e) => error_response(500, &format!("{e:#}")),
                            },
                            Err(_) => error_response(400, "リクエストボディが不正です"),
                        }
                    }
                    "backup-write" => {
                        let offset = query_u64(&req.query, "offset").unwrap_or(0);
                        match self.backup_write(name, offset, &req.body) {
                            Ok(()) => Response::json(200, &serde_json::json!({ "ok": true })),
                            Err(e) => error_response(500, &format!("{e:#}")),
                        }
                    }
                    "backup-commit" => {
                        match serde_json::from_slice::<BackupCommitRequest>(&req.body) {
                            Ok(commit_req) => match self.backup_commit(name, &commit_req) {
                                Ok(()) => Response::json(200, &serde_json::json!({ "ok": true })),
                                Err(e) => error_response(500, &format!("{e:#}")),
                            },
                            Err(_) => error_response(400, "リクエストボディが不正です"),
                        }
                    }
                    "backup-abort" => match self.backup_abort(name) {
                        Ok(()) => Response::json(200, &serde_json::json!({ "ok": true })),
                        Err(e) => error_response(500, &format!("{e:#}")),
                    },
                    _ => error_response(404, "シャード操作がありません"),
                }
            }
            _ => error_response(404, "シャード操作がありません"),
        }
    }
}

/// クエリ文字列から数値パラメータを取り出す。
fn query_u64(query: &str, key: &str) -> Option<u64> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return v.parse().ok();
            }
        }
    }
    None
}

/// 登録簿を読む（無ければ空）。
fn load_registry(config: &AgentConfig) -> Result<Registry> {
    let path = config.shard_registry_path();
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).context("シャード登録簿の解析に失敗"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Registry::default()),
        Err(e) => Err(e).context("シャード登録簿の読込に失敗"),
    }
}

/// 登録簿を書く（0600、鍵は含まない）。
fn save_registry(config: &AgentConfig, registry: &Registry) -> Result<()> {
    let path = config.shard_registry_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).context("状態ディレクトリの作成に失敗")?;
    }
    let text = serde_json::to_string_pretty(registry).context("シャード登録簿の直列化に失敗")?;
    std::fs::write(&path, text).context("シャード登録簿の書込に失敗")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ピア認可の判定材料になる登録簿エントリを作る。
    fn entry_with_peer_and_reader() -> RegistryEntry {
        RegistryEntry {
            name: "vol-auth".to_string(),
            role: "primary".to_string(),
            size_bytes: 1024,
            peer: Some(ShardPeer {
                name: "node-peer".to_string(),
                tailscale_ip: "100.64.0.2".to_string(),
                agent_port: 47610,
            }),
            readers: vec![ShardPeer {
                name: "node-gateway".to_string(),
                tailscale_ip: "100.64.0.3".to_string(),
                agent_port: 47610,
            }],
        }
    }

    /// readers 認可の判定：peer は GET／POST とも可、reader は
    /// GET だけ可、第三者はどちらも不可（分散配置ステージ1）。
    #[test]
    fn peer_request_allowed_peer_reader_stranger() {
        let entry = entry_with_peer_and_reader();
        // peer 本人：全許可。
        assert!(peer_request_allowed(&entry, Some("node-peer"), "GET"));
        assert!(peer_request_allowed(&entry, Some("node-peer"), "POST"));
        // reader（ゲートウェイ）：GET だけ許可。
        assert!(peer_request_allowed(&entry, Some("node-gateway"), "GET"));
        assert!(!peer_request_allowed(&entry, Some("node-gateway"), "POST"));
        // 第三者：全拒否。
        assert!(!peer_request_allowed(&entry, Some("node-other"), "GET"));
        assert!(!peer_request_allowed(&entry, Some("node-other"), "POST"));
        // 証明書なし：全拒否。
        assert!(!peer_request_allowed(&entry, None, "GET"));
        assert!(!peer_request_allowed(&entry, None, "POST"));
    }

    /// 一括転送の窓割り：件数上限・大きさ上限の両方を守り、
    /// 上限超の 1 件は単独の窓になること。
    #[test]
    fn batch_windows_respect_count_and_bytes() {
        // 空は空。
        assert!(batch_windows(&[]).is_empty());
        // 件数上限で切れる。
        let sizes = vec![10usize; BATCH_MAX_ITEMS + 1];
        assert_eq!(
            batch_windows(&sizes),
            vec![(0, BATCH_MAX_ITEMS), (BATCH_MAX_ITEMS, BATCH_MAX_ITEMS + 1)]
        );
        // 大きさ上限で切れる（16MiB×3 → 2件＋1件）。
        let sizes = vec![16 * 1024 * 1024usize; 3];
        assert_eq!(batch_windows(&sizes), vec![(0, 2), (2, 3)]);
        // 上限超の 1 件は単独で送る（落とさない）。
        let sizes = vec![BATCH_MAX_BYTES + 1, 10];
        assert_eq!(batch_windows(&sizes), vec![(0, 1), (1, 2)]);
    }

    /// ゲートウェイの取得順：配置表の保持ノード群→正本の順で、
    /// 正本が保持ノードに含まれれば重複しない。配置表に無い
    /// チャンクは正本だけが候補（分散配置ステージ1）。
    #[test]
    fn gateway_candidates_order_and_fallback() {
        let peer = |name: &str| ShardPeer {
            name: name.to_string(),
            tailscale_ip: "100.64.0.9".to_string(),
            agent_port: 47610,
        };
        let mut holders = HashMap::new();
        holders.insert((7, 0), vec![peer("node-b"), peer("node-a")]);
        holders.insert((7, 1), vec![peer("node-a")]);
        let state = GatewayState {
            primary: peer("node-a"),
            holders,
        };
        let names = |v: Vec<ShardPeer>| v.iter().map(|p| p.name.clone()).collect::<Vec<_>>();
        // 保持ノード群の順を保ち、正本は最後（既に含まれれば追加しない）。
        assert_eq!(names(state.candidates(7, 0)), vec!["node-b", "node-a"]);
        assert_eq!(names(state.candidates(7, 1)), vec!["node-a"]);
        // 配置表に無いチャンクは正本フォールバックだけ。
        assert_eq!(names(state.candidates(9, 3)), vec!["node-a"]);
    }

    /// ピアタイムアウト：応答しない処理（無期限に終わらない
    /// future）が、制限時間内に失敗として返ること。実機欠陥
    /// （無応答ピアで橋渡しが無期限に止まる）の回帰試験。
    #[test]
    fn peer_timeout_unresponsive_future_fails_in_time() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let started = Instant::now();
        let result: std::result::Result<(), String> = rt
            .block_on(run_with_timeout(
                Duration::from_millis(50),
                std::future::pending::<()>(),
            ))
            .map(|_| ());
        let elapsed = started.elapsed();
        let reason = result.expect_err("時間切れは失敗として返るはずです");
        assert!(reason.contains("タイムアウト"), "理由: {reason}");
        assert!(
            elapsed < Duration::from_secs(2),
            "制限時間を大きく超えて返りました: {elapsed:?}"
        );
    }

    /// ピアタイムアウト：制限時間内に終わる処理はそのまま通り、
    /// タイムアウトの直後でも次の処理が実行できること（橋渡しが
    /// 次のリクエストへ進めることの土台）。
    #[test]
    fn peer_timeout_fast_future_passes_and_next_call_proceeds() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // 速い処理はそのまま返る。
            let fast = run_with_timeout(Duration::from_secs(5), async { 42 }).await;
            assert_eq!(fast, Ok(42));
            // 応答しない処理が時間切れになった後でも…
            let slow: std::result::Result<(), String> =
                run_with_timeout(Duration::from_millis(50), std::future::pending::<()>())
                    .await
                    .map(|_| ());
            assert!(slow.is_err());
            // …次の処理は止まらずに実行できる。
            let next = run_with_timeout(Duration::from_secs(5), async { 7 }).await;
            assert_eq!(next, Ok(7));
            // 既定の制限時間は要件どおり 30 秒。
            assert_eq!(PEER_REQUEST_TIMEOUT, Duration::from_secs(30));
        });
    }

    /// テスト用のエージェント設定とデータ鍵。
    fn temp_config() -> (std::path::PathBuf, AgentConfig) {
        let dir = shardstore::temp_dir_for_test();
        std::fs::create_dir_all(&dir).expect("一時ディレクトリを作れません");
        let config = AgentConfig {
            name: "node-test".to_string(),
            state_dir: dir.clone(),
            bind_ip: "100.64.0.1".to_string(),
            port: 47610,
            controller_ip: "100.64.0.2".to_string(),
            controller_port: 47620,
            report_interval_secs: 60,
            volumes_dir: None,
            cloudflared_path: None,
        };
        (dir, config)
    }

    /// 保存スレッドの生命周期: 変更→同期保存で dirty が落ちて
    /// 保存時刻が残り、閉鎖→終了でスレッドが合流できること
    /// （close の順序固定の土台）。
    #[test]
    fn writer_lifecycle_flush_and_join() {
        let (dir, config) = temp_config();
        let runtime = ShardRuntime::new_for_test(config.clone(), "vol-life", None);
        let writer = {
            let target = runtime.clone();
            std::thread::spawn(move || target.writer_loop())
        };
        // 変更を入れて同期保存する。
        {
            let mut manifest = runtime.manifest.lock().unwrap();
            manifest.entries.insert(
                1,
                shardstore::ManifestEntry {
                    id: 1,
                    parent: shardstore::ROOT_FILE_ID,
                    name: "f".to_string(),
                    kind: shardstore::EntryKind::File,
                    size: 3,
                    mtime: 1,
                    chunks: Default::default(),
                    link_target: None,
                    chunk_bytes: 0,
                    uid: 0,
                    gid: 0,
                    mode: None,
                },
            );
            runtime.persist_manifest(&mut manifest).unwrap();
        }
        assert!(runtime.manifest_dirty());
        runtime.flush_manifest().unwrap();
        assert!(!runtime.manifest_dirty());
        assert!(runtime.last_persist_unix().is_some());
        assert!(config.shard_manifest_path("vol-life").exists());
        // 閉鎖→終了→合流（close の 4〜5 段目に相当）。
        runtime.closed.store(true, Ordering::SeqCst);
        runtime.wake_writer();
        writer.join().expect("保存スレッドが終わるはずです");
        assert!(!runtime.writer_alive.load(Ordering::SeqCst));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 直接書き込みの反映：ステージングの照合が合わない場合、
    /// 再生中（adopting）は書き込みの喪失として落とし、通常時は
    /// エラーとして表面化すること（SHARD-DIRECT-WRITE-DESIGN.md §5）。
    #[test]
    fn direct_reflect_torn_staging_drop_or_error() {
        let (dir, config) = temp_config();
        let data = vec![3u8; 1024 * 1024];
        let hash = shardstore::sha256_hex(&data);
        for adopting in [true, false] {
            let name = if adopting { "vol-torn-a" } else { "vol-torn-b" };
            let runtime = ShardRuntime::new_for_test(config.clone(), name, None);
            {
                let mut manifest = runtime.manifest.lock().unwrap();
                manifest.entries.insert(
                    1,
                    shardstore::ManifestEntry {
                        id: 1,
                        parent: shardstore::ROOT_FILE_ID,
                        name: "f".to_string(),
                        kind: shardstore::EntryKind::File,
                        size: data.len() as u64,
                        mtime: 1,
                        chunks: Default::default(),
                        link_target: None,
                        chunk_bytes: 1024 * 1024,
                        uid: 0,
                        gid: 0,
                        mode: None,
                    },
                );
            }
            // ステージングには壊れた内容（ハッシュ不一致）を置く。
            shardstore::stage_chunk(&config, name, 1, 0, b"torn-staging").unwrap();
            runtime
                .journal
                .append(JournalRecord::DirectPut {
                    file_id: 1,
                    index: 0,
                    version: 1,
                    hash: hash.clone(),
                    size: data.len() as u64,
                })
                .unwrap();
            runtime.journal.commit().unwrap();
            runtime.adopting.store(adopting, Ordering::SeqCst);
            let result = runtime.reflect_pending();
            if adopting {
                // 落として前へ進む：マニフェストは進まず、未反映も残らない。
                result.unwrap();
                let manifest = runtime.manifest.lock().unwrap();
                assert!(manifest.entries[&1].chunks.is_empty());
                assert!(!runtime.journal.has_pending());
            } else {
                // 通常時はエラーになり、記録は未反映のまま残る。
                assert!(result.is_err());
                assert!(runtime.journal.has_pending());
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 直接書き込みの上書き：同じチャンクへの2回目の直接書き込みが
    /// 反映前にステージングを上書きした場合、古い記録は飛ばされ、
    /// 新しい記録の内容がそのまま実体になること。古い記録の後始末で
    /// ステージングを消してしまうと、新しい記録が照合できずに反映が
    /// 永久に止まる（2026-12-12 の MariaDB 受け入れ試験で発生した
    /// 不具合の回帰試験）。
    #[test]
    fn direct_reflect_overwritten_staging_uses_latest() {
        let (dir, config) = temp_config();
        let runtime = ShardRuntime::new_for_test(config.clone(), "vol-dbl", None);
        let data_a = vec![1u8; 1024 * 1024];
        let data_b = vec![2u8; 1024 * 1024];
        let hash_a = shardstore::sha256_hex(&data_a);
        let hash_b = shardstore::sha256_hex(&data_b);
        {
            let mut manifest = runtime.manifest.lock().unwrap();
            manifest.entries.insert(
                1,
                shardstore::ManifestEntry {
                    id: 1,
                    parent: shardstore::ROOT_FILE_ID,
                    name: "f".to_string(),
                    kind: shardstore::EntryKind::File,
                    size: data_b.len() as u64,
                    mtime: 1,
                    chunks: Default::default(),
                    link_target: None,
                    chunk_bytes: 1024 * 1024,
                    uid: 0,
                    gid: 0,
                    mode: None,
                },
            );
        }
        // 1回目の直接書き込み（ステージングは data_a）。
        shardstore::stage_chunk(&config, "vol-dbl", 1, 0, &data_a).unwrap();
        runtime
            .journal
            .append(JournalRecord::DirectPut {
                file_id: 1,
                index: 0,
                version: 1,
                hash: hash_a,
                size: data_a.len() as u64,
            })
            .unwrap();
        // 2回目：反映が走る前にステージングを data_b へ上書きする。
        shardstore::stage_chunk(&config, "vol-dbl", 1, 0, &data_b).unwrap();
        runtime
            .journal
            .append(JournalRecord::DirectPut {
                file_id: 1,
                index: 0,
                version: 2,
                hash: hash_b.clone(),
                size: data_b.len() as u64,
            })
            .unwrap();
        runtime.journal.commit().unwrap();
        // 反映が通り、マニフェストは版2・data_b のハッシュへ進む。
        runtime.reflect_pending().unwrap();
        {
            let manifest = runtime.manifest.lock().unwrap();
            let chunk = &manifest.entries[&1].chunks[&0];
            assert_eq!(chunk.version, 2);
            assert_eq!(chunk.hash, hash_b);
        }
        let stored = shardstore::get_chunk_raw(&config, "vol-dbl", 1, 0)
            .unwrap()
            .expect("実体があるはずです");
        assert_eq!(stored, data_b);
        assert!(!runtime.journal.has_pending());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 平文移行：暗号形式の実体が平文へ置き換わり、マニフェストの
    /// ハッシュが追随し、鍵なしで読めること。再実行は冪等
    /// （2 回目は「平文済み」と数えるだけ）なこと。
    #[test]
    fn migrate_plaintext_converts_legacy_chunks() {
        let (dir, config) = temp_config();
        let key: Vec<u8> = (0u8..32).collect();
        let name = "vol-mig";
        let plaintext = b"migrate-me-please".repeat(50);
        let legacy = shardstore::encrypt_legacy_chunk_for_test(&key, name, 1, 0, &plaintext);
        let legacy_meta = shardstore::ChunkMeta {
            version: 2,
            hash: shardstore::sha256_hex(&legacy),
        };
        shardstore::put_chunk_raw_hashed(&config, name, 1, 0, &legacy, Some(&legacy_meta.hash))
            .unwrap();
        let runtime = ShardRuntime::new_for_test(config.clone(), name, Some(key));
        {
            let mut manifest = runtime.manifest.lock().unwrap();
            let mut chunks = BTreeMap::new();
            chunks.insert(0, legacy_meta);
            manifest.entries.insert(
                1,
                shardstore::ManifestEntry {
                    id: 1,
                    parent: shardstore::ROOT_FILE_ID,
                    name: "f.bin".to_string(),
                    kind: shardstore::EntryKind::File,
                    size: plaintext.len() as u64,
                    mtime: 1,
                    chunks,
                    link_target: None,
                    chunk_bytes: 0,
                    uid: 0,
                    gid: 0,
                    mode: None,
                },
            );
        }
        let status = Mutex::new(MigrationStatus::default());
        runtime.migrate_plaintext(&status).unwrap();
        {
            let status = status.lock().unwrap();
            assert_eq!(status.total, 1);
            assert_eq!(status.converted, 1);
            assert_eq!(status.verified, 1);
        }
        // 実体は平文そのものになり、マニフェストのハッシュも追随する。
        let raw = shardstore::get_chunk_raw(&config, name, 1, 0)
            .unwrap()
            .unwrap();
        assert_eq!(raw, plaintext);
        let meta = {
            let manifest = runtime.manifest.lock().unwrap();
            manifest.entries[&1].chunks[&0].clone()
        };
        assert_eq!(meta.hash, shardstore::sha256_hex(&plaintext));
        assert_eq!(meta.version, 2);
        // ディスク上のマニフェストは平文 JSON。
        let raw_manifest = std::fs::read(config.shard_manifest_path(name)).unwrap();
        assert_eq!(raw_manifest.first(), Some(&b'{'));
        // 再実行は冪等。
        let status2 = Mutex::new(MigrationStatus::default());
        runtime.migrate_plaintext(&status2).unwrap();
        let status2 = status2.lock().unwrap();
        assert_eq!(status2.converted, 0);
        assert_eq!(status2.already_plain, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// テスト用のファイルエントリ（チャンク情報は空）。
    fn test_file_entry(size: u64, chunk_bytes: u64) -> shardstore::ManifestEntry {
        shardstore::ManifestEntry {
            id: 1,
            parent: shardstore::ROOT_FILE_ID,
            name: "f".to_string(),
            kind: shardstore::EntryKind::File,
            size,
            mtime: 1,
            chunks: Default::default(),
            link_target: None,
            chunk_bytes,
            uid: 0,
            gid: 0,
            mode: None,
        }
    }

    /// テスト用の ShardManager（TLS は使わない経路だけを触る）。
    fn test_manager(config: &AgentConfig) -> Arc<ShardManager> {
        liru_cluster_common::http::install_crypto_provider();
        let tls = rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        ShardManager::new(config.clone(), Arc::new(tls)).expect("管理者を作れません")
    }

    fn conv_peer(name: &str) -> ShardPeer {
        ShardPeer {
            name: name.to_string(),
            tailscale_ip: "100.64.0.9".to_string(),
            agent_port: 47610,
        }
    }

    /// 既存ボリュームの分散化（ステージ3）：primary の登録が
    /// distributed へ書き換わり、配置記録が種まきされ、再変換は
    /// 冪等で、複製の登録は変換できないこと。
    #[test]
    fn convert_distributed_rewrites_primary_and_seeds_placement() {
        let (dir, config) = temp_config();
        let manager = test_manager(&config);
        // primary を直接登録する（作成経路は非同期マウントを伴う
        // ため、登録だけを模す）。
        {
            let mut registry = manager.registry.lock().unwrap();
            registry.volumes.push(RegistryEntry {
                name: "vol-conv".to_string(),
                role: "primary".to_string(),
                size_bytes: 1024,
                peer: Some(conv_peer("node-replica")),
                readers: Vec::new(),
            });
            save_registry(&manager.config, &registry).unwrap();
        }
        let op = ShardDistributedCreateOp {
            name: "vol-conv".to_string(),
            size_bytes: 1024,
            copy_count: 2,
            holders: vec![conv_peer("node-test"), conv_peer("node-replica")],
            node_states: Vec::new(),
        };
        manager.convert_distributed(&op).unwrap();
        {
            let registry = manager.registry.lock().unwrap();
            let entry = registry
                .volumes
                .iter()
                .find(|v| v.name == "vol-conv")
                .unwrap();
            assert_eq!(entry.role, "distributed");
            assert!(entry.peer.is_none());
        }
        let placement =
            crate::shardplace::PlacementFile::load(&config.shard_placement_path("vol-conv"))
                .unwrap()
                .expect("配置記録が作られているはずです");
        assert_eq!(placement.copy_count, 2);
        assert_eq!(placement.holders.len(), 2);
        // 再変換は冪等（配置記録も潰さない）。
        manager.convert_distributed(&op).unwrap();
        // サイズ不一致は弾く。
        let bad = ShardDistributedCreateOp {
            size_bytes: 2048,
            ..op.clone()
        };
        assert!(manager.convert_distributed(&bad).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// テスト用の移動（配置記録の切替材料）。
    fn test_move(file_id: u64, index: u64, from: &str, to: &str, hash: &str) -> crate::shardplace::PlannedMove {
        crate::shardplace::PlannedMove {
            key: crate::shardplace::chunk_key(file_id, index),
            file_id,
            index,
            from: from.to_string(),
            to: to.to_string(),
            hash: hash.to_string(),
            size_bytes: 100,
        }
    }

    /// テスト用の配置エントリを仕込む。
    fn seed_entry(dist: &DistributedState, file_id: u64, index: u64, nodes: &[&str], hash: &str) {
        dist.placement.lock().unwrap().chunks.insert(
            crate::shardplace::chunk_key(file_id, index),
            crate::shardplace::PlacementEntry {
                nodes: nodes.iter().map(|n| n.to_string()).collect(),
                version: 1,
                hash: hash.to_string(),
                size_bytes: 100,
            },
        );
    }

    /// サイクル単位保存：複数移動の切替がまとめて適用され、
    /// ディスクの配置記録にも一括で反映されること。
    #[test]
    fn rebalance_switches_apply_and_persist_together() {
        let (dir, config) = temp_config();
        let name = "vol-switch-a";
        let dist = test_distributed(
            &config,
            name,
            vec![test_peer("node-test"), test_peer("node-peer")],
            vec![],
            1,
            true,
            None,
        );
        seed_entry(&dist, 1, 0, &["node-test"], "h1");
        seed_entry(&dist, 1, 1, &["node-test"], "h2");
        let moves = vec![
            test_move(1, 0, "node-test", "node-peer", "h1"),
            test_move(1, 1, "node-test", "node-peer", "h2"),
        ];
        let applied = dist.apply_rebalance_switches(&moves).unwrap();
        assert_eq!(applied.len(), 2);
        // ディスクの記録も切り替わっている（＝保存まで済んだ）。
        let on_disk = crate::shardplace::PlacementFile::load(&dist.placement_path)
            .unwrap()
            .expect("配置記録が保存されているはずです");
        for key in ["1/0", "1/1"] {
            assert_eq!(on_disk.chunks[key].nodes, vec!["node-peer".to_string()]);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// サイクル単位保存：前提が変わっていた移動は見送り、
    /// 適用できた分だけがディスクにも反映されること。
    #[test]
    fn rebalance_switches_skip_changed_preconditions() {
        let (dir, config) = temp_config();
        let name = "vol-switch-b";
        let dist = test_distributed(
            &config,
            name,
            vec![test_peer("node-test"), test_peer("node-peer")],
            vec![],
            1,
            true,
            None,
        );
        seed_entry(&dist, 1, 0, &["node-test"], "h1");
        seed_entry(&dist, 1, 1, &["node-test"], "h2");
        let moves = vec![
            test_move(1, 0, "node-test", "node-peer", "h1"),
            // ハッシュが記録と違う＝前提が変わっている。
            test_move(1, 1, "node-test", "node-peer", "stale"),
        ];
        let applied = dist.apply_rebalance_switches(&moves).unwrap();
        assert_eq!(applied.len(), 1);
        assert_eq!(applied[0].key, "1/0");
        let on_disk = crate::shardplace::PlacementFile::load(&dist.placement_path)
            .unwrap()
            .expect("配置記録が保存されているはずです");
        assert_eq!(on_disk.chunks["1/0"].nodes, vec!["node-peer".to_string()]);
        assert_eq!(on_disk.chunks["1/1"].nodes, vec!["node-test".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// サイクル単位保存：保存に失敗したら Err を返し、呼び出し
    /// 側が旧コピー削除へ進まない形になること（ディスクの記録
    /// は切り替わっていない）。
    #[test]
    fn rebalance_switches_persist_failure_is_an_error() {
        let (dir, config) = temp_config();
        let name = "vol-switch-c";
        // 保存先の親をファイルで塞ぎ、保存が必ず失敗する形にする。
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"x").unwrap();
        let (tx, _rx) = std::sync::mpsc::channel::<BridgeRequest>();
        let dist = DistributedState {
            self_name: "node-test".to_string(),
            placement: Mutex::new(crate::shardplace::PlacementFile::new(
                vec![test_peer("node-test"), test_peer("node-peer")],
                1,
                vec![],
            )),
            placement_path: blocker.join("placement.json"),
            bridge: Mutex::new(tx),
        };
        seed_entry(&dist, 1, 0, &["node-test"], "h1");
        let moves = vec![test_move(1, 0, "node-test", "node-peer", "h1")];
        assert!(dist.apply_rebalance_switches(&moves).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 保持側の登録：変換対象の複製として登録済みのノードは、
    /// 同じゲートウェイからの保持側登録をそのまま受ける（登録は
    /// replica のまま）。別のゲートウェイからは受けない。
    #[test]
    fn create_holder_accepts_existing_replica_of_same_gateway() {
        let (dir, config) = temp_config();
        let manager = test_manager(&config);
        manager
            .create_replica(&ShardReplicaCreateOp {
                name: "vol-hold".to_string(),
                size_bytes: 1024,
                primary: conv_peer("node-gw"),
            })
            .unwrap();
        manager
            .create_holder(&ShardHolderCreateOp {
                name: "vol-hold".to_string(),
                size_bytes: 1024,
                gateway: conv_peer("node-gw"),
            })
            .unwrap();
        {
            let registry = manager.registry.lock().unwrap();
            let entry = registry
                .volumes
                .iter()
                .find(|v| v.name == "vol-hold")
                .unwrap();
            assert_eq!(entry.role, "replica");
        }
        // 別のゲートウェイからの保持側登録は役割が競合して失敗する。
        assert!(manager
            .create_holder(&ShardHolderCreateOp {
                name: "vol-hold".to_string(),
                size_bytes: 1024,
                gateway: conv_peer("node-other"),
            })
            .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// ゲートウェイ登録の要否：未登録なら要る、gateway／holder／
    /// replica の同サイズ登録があれば不要、primary やサイズ違い
    /// は競合として弾く（ステージ3で保持側ノードからゲートウェイ
    /// 読み取りを開くための判定）。
    #[test]
    fn gateway_registration_needed_cases() {
        let entry = |role: &str, size: u64| RegistryEntry {
            name: "vol-gw".to_string(),
            role: role.to_string(),
            size_bytes: size,
            peer: None,
            readers: Vec::new(),
        };
        assert_eq!(gateway_registration_needed(None, "vol-gw", 1024).unwrap(), true);
        for role in ["gateway", "holder", "replica"] {
            assert_eq!(
                gateway_registration_needed(Some(&entry(role, 1024)), "vol-gw", 1024).unwrap(),
                false,
                "role={role}"
            );
        }
        for role in ["primary", "distributed"] {
            assert!(
                gateway_registration_needed(Some(&entry(role, 1024)), "vol-gw", 1024).is_err(),
                "role={role}"
            );
        }
        assert!(
            gateway_registration_needed(Some(&entry("holder", 2048)), "vol-gw", 1024).is_err()
        );
    }

    /// テスト用の分散状態を作る。橋渡しは偽物スレッドで差し替え、
    /// ネットワークには触らない。POST は `post_ok` の成否を返し、
    /// GET は `get_body`（あればそのバイト列、無ければ失敗）を返す。
    fn test_distributed(
        config: &AgentConfig,
        volume: &str,
        holders: Vec<ShardPeer>,
        node_states: Vec<liru_cluster_common::types::ShardNodeState>,
        copy_count: u32,
        post_ok: bool,
        get_body: Option<Vec<u8>>,
    ) -> Arc<DistributedState> {
        let (tx, rx) = std::sync::mpsc::channel::<BridgeRequest>();
        std::thread::spawn(move || {
            while let Ok(request) = rx.recv() {
                match request {
                    BridgeRequest::Post { reply, .. } => {
                        let _ = reply.send(if post_ok {
                            Ok(())
                        } else {
                            Err("テスト用ピアが配送を拒否しました".to_string())
                        });
                    }
                    BridgeRequest::Get { reply, .. } => {
                        let _ = reply.send(match &get_body {
                            Some(body) => Ok(body.clone()),
                            None => Err("テスト用ピアには実体がありません".to_string()),
                        });
                    }
                }
            }
        });
        Arc::new(DistributedState {
            self_name: config.name.clone(),
            placement: Mutex::new(crate::shardplace::PlacementFile::new(
                holders,
                copy_count,
                node_states,
            )),
            placement_path: config.shard_placement_path(volume),
            bridge: Mutex::new(tx),
        })
    }

    /// テスト用ランタイムへ分散状態を取り付ける。
    fn attach_distributed(runtime: &mut Arc<ShardRuntime>, dist: Arc<DistributedState>) {
        Arc::get_mut(runtime)
            .expect("テスト用ランタイムは単独所有のはずです")
            .distributed = Some(dist);
    }

    fn test_peer(name: &str) -> ShardPeer {
        ShardPeer {
            name: name.to_string(),
            tailscale_ip: "100.64.0.2".to_string(),
            agent_port: 47610,
        }
    }

    /// 分散 DirectPut の再生（ステージ2欠陥の再現）：
    /// 反映で保持ノードへ配送済み・ステージング片付け済みだが、
    /// マニフェスト前進の前に再起動した形。ステージングは無く、
    /// 実体は自ノード（保持側）にだけある。再生は記録を落とさず
    /// 取り込み、マニフェストが前進すること。
    #[test]
    fn direct_distributed_replay_adopts_self_held_copy() {
        let (dir, config) = temp_config();
        let name = "vol-dist-a";
        let data = vec![7u8; 1024 * 1024];
        let hash = shardstore::sha256_hex(&data);
        let dist = test_distributed(
            &config,
            name,
            vec![test_peer("node-test"), test_peer("node-peer")],
            vec![],
            2,
            true,
            None,
        );
        // 配置記録：このチャンクは自ノードが保持する想定だった。
        dist.placement
            .lock()
            .unwrap()
            .chunks
            .insert(
                crate::shardplace::chunk_key(1, 0),
                crate::shardplace::PlacementEntry {
                    nodes: vec!["node-test".to_string()],
                    version: 1,
                    hash: hash.clone(),
                    size_bytes: data.len() as u64,
                },
            );
        let mut runtime = ShardRuntime::new_for_test(config.clone(), name, None);
        attach_distributed(&mut runtime, dist);
        {
            let mut manifest = runtime.manifest.lock().unwrap();
            manifest
                .entries
                .insert(1, test_file_entry(data.len() as u64, 1024 * 1024));
        }
        // 配送済みの実体（自ノードの置き場にある）。ステージングは
        // 片付け済みで存在しない。マニフェストは未前進。
        shardstore::put_chunk_raw_hashed(&config, name, 1, 0, &data, Some(&hash)).unwrap();
        runtime
            .journal
            .append(JournalRecord::DirectPut {
                file_id: 1,
                index: 0,
                version: 1,
                hash: hash.clone(),
                size: data.len() as u64,
            })
            .unwrap();
        runtime.journal.commit().unwrap();
        runtime.adopting.store(true, Ordering::SeqCst);
        runtime.reflect_pending().unwrap();
        // 記録は落とされず、マニフェストが前進する。
        {
            let manifest = runtime.manifest.lock().unwrap();
            let chunk = &manifest.entries[&1].chunks[&0];
            assert_eq!(chunk.version, 1);
            assert_eq!(chunk.hash, hash);
        }
        assert!(!runtime.journal.has_pending());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 分散 DirectPut の再生：実体が他ノード（保持側）にだけ
    /// ある形。ピア GET で版・ハッシュ一致を確認できれば、
    /// 記録を落とさず取り込むこと。
    #[test]
    fn direct_distributed_replay_adopts_peer_held_copy() {
        let (dir, config) = temp_config();
        let name = "vol-dist-b";
        let data = vec![8u8; 1024 * 1024];
        let hash = shardstore::sha256_hex(&data);
        let get_body = serde_json::to_vec(&serde_json::json!({
            "data_b64": shardstore::encode_b64(&data),
        }))
        .unwrap();
        let dist = test_distributed(
            &config,
            name,
            vec![test_peer("node-peer")],
            vec![],
            2,
            true,
            Some(get_body),
        );
        dist.placement
            .lock()
            .unwrap()
            .chunks
            .insert(
                crate::shardplace::chunk_key(1, 0),
                crate::shardplace::PlacementEntry {
                    nodes: vec!["node-peer".to_string()],
                    version: 1,
                    hash: hash.clone(),
                    size_bytes: data.len() as u64,
                },
            );
        let mut runtime = ShardRuntime::new_for_test(config.clone(), name, None);
        attach_distributed(&mut runtime, dist);
        {
            let mut manifest = runtime.manifest.lock().unwrap();
            manifest
                .entries
                .insert(1, test_file_entry(data.len() as u64, 1024 * 1024));
        }
        // 自ノードの置き場にもステージングにも実体は無い。
        runtime
            .journal
            .append(JournalRecord::DirectPut {
                file_id: 1,
                index: 0,
                version: 1,
                hash: hash.clone(),
                size: data.len() as u64,
            })
            .unwrap();
        runtime.journal.commit().unwrap();
        runtime.adopting.store(true, Ordering::SeqCst);
        runtime.reflect_pending().unwrap();
        {
            let manifest = runtime.manifest.lock().unwrap();
            let chunk = &manifest.entries[&1].chunks[&0];
            assert_eq!(chunk.version, 1);
            assert_eq!(chunk.hash, hash);
        }
        assert!(!runtime.journal.has_pending());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 分散 DirectPut の再生：実体が保持側のどこにも無い場合は、
    /// 従来どおり未完了の書き込みとして落とすこと（実在確認が
    /// 「何でも取り込む」に化けないことの担保）。
    #[test]
    fn direct_distributed_replay_drops_when_copy_nowhere() {
        let (dir, config) = temp_config();
        let name = "vol-dist-c";
        let data = vec![9u8; 1024 * 1024];
        let hash = shardstore::sha256_hex(&data);
        let dist = test_distributed(
            &config,
            name,
            vec![test_peer("node-peer")],
            vec![],
            2,
            true,
            None,
        );
        let mut runtime = ShardRuntime::new_for_test(config.clone(), name, None);
        attach_distributed(&mut runtime, dist);
        {
            let mut manifest = runtime.manifest.lock().unwrap();
            manifest
                .entries
                .insert(1, test_file_entry(data.len() as u64, 1024 * 1024));
        }
        runtime
            .journal
            .append(JournalRecord::DirectPut {
                file_id: 1,
                index: 0,
                version: 1,
                hash: hash.clone(),
                size: data.len() as u64,
            })
            .unwrap();
        runtime.journal.commit().unwrap();
        runtime.adopting.store(true, Ordering::SeqCst);
        runtime.reflect_pending().unwrap();
        // 落として前へ進む：マニフェストは進まず、未反映も残らない。
        {
            let manifest = runtime.manifest.lock().unwrap();
            assert!(manifest.entries[&1].chunks.is_empty());
        }
        assert!(!runtime.journal.has_pending());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 分散 DirectPut の反映：ステージングの後片付けは
    /// マニフェスト前進の後であること（修正2）。反映の第1段
    /// （配送）だけでは消えず、前進まで済んで初めて消える。
    #[test]
    fn direct_distributed_staging_cleaned_after_manifest_advance() {
        let (dir, config) = temp_config();
        let name = "vol-dist-d";
        let data = vec![5u8; 1024 * 1024];
        let hash = shardstore::sha256_hex(&data);
        // 配置計算の材料：ピアだけを候補にする（総容量が大きく
        // 空きも十分なノード状態を1件だけ置く）。
        let peer_state = liru_cluster_common::types::ShardNodeState {
            name: "node-peer".to_string(),
            disk_total_bytes: 100 * 1024 * 1024 * 1024,
            disk_free_bytes: 90 * 1024 * 1024 * 1024,
            effective_free_bytes: None,
            shard_held_bytes: None,
        };
        let dist = test_distributed(
            &config,
            name,
            vec![test_peer("node-peer")],
            vec![peer_state],
            1,
            true,
            None,
        );
        let mut runtime = ShardRuntime::new_for_test(config.clone(), name, None);
        attach_distributed(&mut runtime, dist);
        {
            let mut manifest = runtime.manifest.lock().unwrap();
            manifest
                .entries
                .insert(1, test_file_entry(data.len() as u64, 1024 * 1024));
        }
        shardstore::stage_chunk(&config, name, 1, 0, &data).unwrap();
        let record = JournalRecord::DirectPut {
            file_id: 1,
            index: 0,
            version: 1,
            hash: hash.clone(),
            size: data.len() as u64,
        };
        runtime.journal.append(record.clone()).unwrap();
        runtime.journal.commit().unwrap();
        // 第1段（実体の配送）だけを行う。
        let entry = crate::shardjournal::PendingEntry {
            seq: 1,
            at: Instant::now(),
            record: record.clone(),
        };
        let mut written = Vec::new();
        let needs_advance = runtime.apply_store_effect(&entry, &mut written).unwrap();
        assert!(needs_advance);
        // 配送は済んだが、マニフェスト前進前なのでステージングは
        // まだ残っている（前進前に消すと、再起動時の再生が実体
        // 喪失と誤判定する）。
        let staged = shardstore::get_staged_raw(&config, name, 1, 0).unwrap();
        assert_eq!(staged.as_deref(), Some(data.as_slice()));
        {
            let manifest = runtime.manifest.lock().unwrap();
            assert!(manifest.entries[&1].chunks.is_empty());
        }
        // 残りの反映（前進まで）を流すと、ステージングが消える。
        runtime.reflect_pending().unwrap();
        let staged = shardstore::get_staged_raw(&config, name, 1, 0).unwrap();
        assert!(staged.is_none());
        {
            let manifest = runtime.manifest.lock().unwrap();
            let chunk = &manifest.entries[&1].chunks[&0];
            assert_eq!(chunk.version, 1);
            assert_eq!(chunk.hash, hash);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 分散 DirectPut の再生：ステージングは完全だが保持ノードへ
    /// 届かない場合、記録を落とさず自ノードへ繰り入れて取り込む
    /// こと（データは守り、配置の不整合は修復が後で揃える）。
    #[test]
    fn direct_distributed_replay_keeps_data_locally_when_delivery_fails() {
        let (dir, config) = temp_config();
        let name = "vol-dist-e";
        let data = vec![6u8; 1024 * 1024];
        let hash = shardstore::sha256_hex(&data);
        let peer_state = liru_cluster_common::types::ShardNodeState {
            name: "node-peer".to_string(),
            disk_total_bytes: 100 * 1024 * 1024 * 1024,
            disk_free_bytes: 90 * 1024 * 1024 * 1024,
            effective_free_bytes: None,
            shard_held_bytes: None,
        };
        // POST は常に失敗する偽ピア（保持ノードへ届かない形）。
        let dist = test_distributed(
            &config,
            name,
            vec![test_peer("node-peer")],
            vec![peer_state],
            1,
            false,
            None,
        );
        let mut runtime = ShardRuntime::new_for_test(config.clone(), name, None);
        attach_distributed(&mut runtime, dist);
        {
            let mut manifest = runtime.manifest.lock().unwrap();
            manifest
                .entries
                .insert(1, test_file_entry(data.len() as u64, 1024 * 1024));
        }
        shardstore::stage_chunk(&config, name, 1, 0, &data).unwrap();
        runtime
            .journal
            .append(JournalRecord::DirectPut {
                file_id: 1,
                index: 0,
                version: 1,
                hash: hash.clone(),
                size: data.len() as u64,
            })
            .unwrap();
        runtime.journal.commit().unwrap();
        runtime.adopting.store(true, Ordering::SeqCst);
        runtime.reflect_pending().unwrap();
        // 落とされず、自ノードの置き場へ繰り入れられて前進する。
        {
            let manifest = runtime.manifest.lock().unwrap();
            let chunk = &manifest.entries[&1].chunks[&0];
            assert_eq!(chunk.version, 1);
            assert_eq!(chunk.hash, hash);
        }
        let stored = shardstore::get_chunk_raw(&config, name, 1, 0)
            .unwrap()
            .expect("実体が自ノードにあるはずです");
        assert_eq!(stored, data);
        assert!(!runtime.journal.has_pending());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
