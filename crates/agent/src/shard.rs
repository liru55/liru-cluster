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

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
}

/// 登録簿ファイルの中身。
#[derive(Debug, Default, Serialize, Deserialize)]
struct Registry {
    /// 全エントリ。
    volumes: Vec<RegistryEntry>,
}

/// 開いているシャードボリュームの実行時状態。
pub struct ShardRuntime {
    /// ボリューム名。
    pub name: String,
    /// エージェント設定。
    pub config: AgentConfig,
    /// データ鍵（メモリ上のみ）。
    pub key: Vec<u8>,
    /// 上限バイト数。
    pub quota_bytes: u64,
    /// 複製先（ミラーなしなら `None`）。
    pub peer: Option<ShardPeer>,
    /// マニフェスト（全ファイル操作はこのロックで直列化する）。
    pub manifest: Mutex<Manifest>,
    /// 現在の暗号化マニフェストの SHA-256（修復判定に使う）。
    pub manifest_hash: Mutex<String>,
    /// チャンクごとの複製状態（`(file_id, index)` → `synced`/`pending`/`none`）。
    pub replica_states: Mutex<HashMap<(u64, u64), String>>,
    /// 前回同期から変更があったか。
    pub dirty: AtomicBool,
    /// FUSE セッション（閉じるときに取り出す）。
    session: Mutex<Option<fuser::BackgroundSession>>,
    /// 最後に同期を試みた時刻。
    last_sync: Mutex<Instant>,
}

impl ShardRuntime {
    /// マニフェストを保存し、ハッシュと dirty を更新する。
    ///
    /// 呼び出し側が `manifest` のロックを保持している前提。
    pub fn persist_manifest(&self, manifest: &mut Manifest) -> Result<()> {
        let (_blob, hash) = shardstore::save_manifest(&self.config, &self.name, &self.key, manifest)
            .context("マニフェストの保存に失敗")?;
        *self.manifest_hash.lock().unwrap() = hash;
        self.dirty.store(true, Ordering::SeqCst);
        Ok(())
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
}

/// シャードボリューム全体の管理者。
pub struct ShardManager {
    /// エージェント設定。
    config: AgentConfig,
    /// ピア呼び出し用の mTLS クライアント設定。
    client_tls: Arc<ClientConfig>,
    /// 登録簿。
    registry: Mutex<Registry>,
    /// 開いているボリューム。
    runtimes: Mutex<HashMap<String, Arc<ShardRuntime>>>,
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
        }))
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
        })?;
        let key_b64 = op
            .key_b64
            .as_deref()
            .ok_or_else(|| anyhow!("データ鍵が指定されていません"))?;
        let key = shardstore::decode_b64(key_b64).context("データ鍵のデコードに失敗")?;
        self.open_runtime(&op.name, key).await
    }

    /// 複製ボリュームを作成する（実体の置き場だけ用意する。鍵は受け取らない）。
    pub fn create_replica(&self, op: &ShardReplicaCreateOp) -> Result<()> {
        self.register(RegistryEntry {
            name: op.name.clone(),
            role: "replica".to_string(),
            size_bytes: op.size_bytes,
            peer: Some(op.primary.clone()),
        })?;
        // 実体の置き場を作る（チャンク置き場。マニフェストは主から届く）。
        let dir = self.config.shard_store_dir(&op.name);
        std::fs::create_dir_all(&dir).context("シャード置き場の作成に失敗")?;
        Ok(())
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
    pub async fn open(&self, name: &str, key_b64: &str) -> Result<VolumeInfo> {
        let key = shardstore::decode_b64(key_b64).context("データ鍵のデコードに失敗")?;
        self.open_runtime(name, key).await
    }

    /// ランタイムを構築してマウントする（既に開いていればそのまま返す）。
    async fn open_runtime(&self, name: &str, key: Vec<u8>) -> Result<VolumeInfo> {
        if self.runtimes.lock().unwrap().contains_key(name) {
            return Ok(self.volume_info(name));
        }
        let entry = self
            .entry(name)
            .ok_or_else(|| anyhow!("シャードボリューム {name} は未登録です"))?;
        if entry.role != "primary" {
            return Err(anyhow!(
                "複製ボリューム {name} は開けません（鍵を持たないため）"
            ));
        }
        // マニフェストを読み込む（実体が無ければ空を作って保存する）。
        let existed = shardstore::get_manifest_raw(&self.config, name)?.is_some();
        let mut manifest = shardstore::load_manifest(&self.config, name, &key)?;
        if !existed {
            shardstore::save_manifest(&self.config, name, &key, &mut manifest)
                .context("マニフェストの初期化に失敗")?;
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
            key,
            quota_bytes: entry.size_bytes,
            peer: entry.peer.clone(),
            manifest: Mutex::new(manifest),
            manifest_hash: Mutex::new(manifest_hash),
            replica_states: Mutex::new(states),
            dirty: AtomicBool::new(true),
            session: Mutex::new(None),
            last_sync: Mutex::new(Instant::now() - Duration::from_secs(3600)),
        });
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
        let session = fuser::spawn_mount(fs, &mount_path, &fuser_config)
            .context("FUSE マウントに失敗（fuse3 の fusermount3 が必要です）")?;
        *runtime.session.lock().unwrap() = Some(session);
        self.runtimes
            .lock()
            .unwrap()
            .insert(name.to_string(), runtime);
        // 開いた直後に一度同期を試みる。
        let me = self.runtimes.lock().unwrap().get(name).cloned().unwrap();
        self.sync_volume(&me).await;
        Ok(self.volume_info(name))
    }

    /// ボリュームを閉じる（FUSE を外し、鍵を破棄する）。
    pub fn close(&self, name: &str) -> Result<VolumeInfo> {
        let runtime = self.runtimes.lock().unwrap().remove(name);
        if let Some(runtime) = runtime {
            if let Some(session) = runtime.session.lock().unwrap().take() {
                // アンマウントはブロッキングなので別スレッドで待つ。
                let handle = std::thread::spawn(move || session.umount_and_join());
                let _ = handle.join();
            }
        }
        Ok(self.volume_info(name))
    }

    /// ボリュームを削除する（実体と登録を消す）。
    pub fn remove(&self, name: &str) -> Result<()> {
        let _ = self.close(name);
        shardstore::remove_store(&self.config, name)?;
        let mut registry = self.registry.lock().unwrap();
        registry.volumes.retain(|v| v.name != name);
        save_registry(&self.config, &registry)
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

    /// コントローラ報告用のシャード明細（開いている主ボリュームのみ）。
    pub fn shard_reports(&self) -> Vec<ShardVolumeReport> {
        let runtimes: Vec<Arc<ShardRuntime>> =
            self.runtimes.lock().unwrap().values().cloned().collect();
        let mut reports = Vec::new();
        for runtime in runtimes {
            let manifest = runtime.manifest.lock().unwrap();
            let states = runtime.replica_states.lock().unwrap();
            let mut entries = Vec::new();
            for file in manifest.entries.values() {
                let path = manifest.full_path(file.id);
                for (index, meta) in &file.chunks {
                    let state = states
                        .get(&(file.id, *index))
                        .cloned()
                        .unwrap_or_else(|| {
                            if runtime.peer.is_some() {
                                "pending".to_string()
                            } else {
                                "none".to_string()
                            }
                        });
                    entries.push(ShardReportEntry {
                        file_path: path.clone(),
                        file_id: file.id,
                        index: *index,
                        version: meta.version,
                        replica_state: state,
                    });
                }
            }
            reports.push(ShardVolumeReport {
                volume: runtime.name.clone(),
                role: "primary".to_string(),
                entries,
            });
        }
        reports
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
        let Some(peer) = &entry.peer else {
            return error_response(409, "このボリュームに相手ノードはいません");
        };
        if !identity_matches(req.peer_name.as_deref(), &peer.name) {
            return error_response(403, "相手ノードの証明書ではありません");
        }
        match (req.method.as_str(), tail) {
            ("POST", "chunks") => {
                // チャンクの受け取りは複製側だけ（主は受け取らない）。
                if entry.role != "replica" {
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
                if entry.role != "replica" {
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
                    Err(e) => {
                        error_response(500, &format!("マニフェストの保存に失敗: {e:#}"))
                    }
                }
            }
            ("POST", "delete") => {
                if entry.role != "replica" {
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
            ("GET", "list") => {
                // 保持一覧は主・複製の両方が出す（修復で主が自分の欠けを
                // 複製から埋めるためにも使う）。
                let chunks = shardstore::list_chunks(&self.config, volume_name);
                let manifest_hash = match std::fs::read(self.config.shard_manifest_path(volume_name))
                {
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
                if runtime.peer.is_none() {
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
    async fn peer_get<T: serde::de::DeserializeOwned>(
        &self,
        peer: &ShardPeer,
        path: &str,
    ) -> Result<T> {
        let ip: IpAddr = peer
            .tailscale_ip
            .parse()
            .context("ピアの IP アドレスが不正です")?;
        let (status, body) =
            liru_cluster_common::http::get(self.client_tls.clone(), ip, peer.agent_port, &peer.name, path)
                .await?;
        if status != 200 {
            return Err(anyhow!(
                "ピアがステータス {status} を返しました: {}",
                String::from_utf8_lossy(&body)
            ));
        }
        serde_json::from_slice(&body).context("ピア応答の解析に失敗しました")
    }

    /// ピアへ JSON を POST する（2xx 以外はエラー）。
    async fn peer_post<T: Serialize>(&self, peer: &ShardPeer, path: &str, value: &T) -> Result<()> {
        let ip: IpAddr = peer
            .tailscale_ip
            .parse()
            .context("ピアの IP アドレスが不正です")?;
        let (status, body) = liru_cluster_common::http::post_json(
            self.client_tls.clone(),
            ip,
            peer.agent_port,
            &peer.name,
            path,
            value,
        )
        .await?;
        if !(200..300).contains(&status) {
            return Err(anyhow!(
                "ピアがステータス {status} を返しました: {}",
                String::from_utf8_lossy(&body)
            ));
        }
        Ok(())
    }

    /// 1ボリューム分の同期: 自分の欠けを複製から埋め、差分を複製へ送り、
    /// 最後に状態を取り直す。相手が落ちていれば静かに諦める（縮退継続）。
    pub async fn sync_volume(&self, runtime: &Arc<ShardRuntime>) {
        let Some(peer) = &runtime.peer else {
            return;
        };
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
        for (file_id, index) in &plan.pushes {
            let Ok(Some(raw)) =
                shardstore::get_chunk_raw(&runtime.config, &runtime.name, *file_id, *index)
            else {
                continue;
            };
            let put = ShardChunkPut {
                file_id: *file_id,
                index: *index,
                data_b64: shardstore::encode_b64(&raw),
            };
            if self.peer_post(peer, &format!("{base}/chunks"), &put).await.is_err() {
                return; // 途中で落ちた。残りは次回。
            }
        }
        for delete in &plan.deletes {
            if self.peer_post(peer, &format!("{base}/delete"), delete).await.is_err() {
                return;
            }
        }
        if plan.push_manifest {
            if let Ok(raw) = std::fs::read(runtime.config.shard_manifest_path(&runtime.name)) {
                let body = serde_json::json!({ "data_b64": shardstore::encode_b64(&raw) });
                if self.peer_post(peer, &format!("{base}/manifest"), &body).await.is_err() {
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

    /// 自分のチャンクが欠け・破損していたら、複製の生チャンクで埋め戻す。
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
                if local_ok {
                    continue;
                }
                let path = format!("{base}/chunks/{}/{}", file.id, index);
                let Ok(value) = self.peer_get::<serde_json::Value>(peer, &path).await else {
                    continue;
                };
                let Some(data_b64) = value.get("data_b64").and_then(|v| v.as_str()) else {
                    continue;
                };
                let Ok(raw) = shardstore::decode_b64(data_b64) else {
                    continue;
                };
                if shardstore::sha256_hex(&raw) == meta.hash {
                    let _ = shardstore::put_chunk_raw(
                        &runtime.config,
                        &runtime.name,
                        file.id,
                        *index,
                        &raw,
                    );
                }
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
            ("POST", "create-replica") => match serde_json::from_slice::<ShardReplicaCreateOp>(&req.body) {
                Ok(op) => match self.create_replica(&op) {
                    Ok(()) => Response::json(200, &serde_json::json!({ "ok": true })),
                    Err(e) => error_response(500, &format!("{e:#}")),
                },
                Err(_) => error_response(400, "リクエストボディが不正です"),
            },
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
                    "remove" => match self.remove(name) {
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
