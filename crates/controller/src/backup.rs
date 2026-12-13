//! バックアップと復旧（フェーズ4、DESIGN.md 第5節・第6節）。
//!
//! 退避対象は「台帳スナップショット」「鍵ストア（マスター鍵＋ラップ済み
//! ボリューム鍵＋バックアップ鍵）」「CA」「各ボリュームの実体」で、
//! 1 回の実行を 1 世代（run）として Wasabi へ送る。
//!
//! 暗号化の約束（DESIGN.md 第5節）:
//! - 送る前に、こちら側で必ず暗号化する。平文は Wasabi に置かない。
//! - 暗号化はバックアップ鍵（マスター鍵でラップして保管し、スレーブへも
//!   複製される。鍵ストア側の管理は [`crate::keys`]）による
//!   XChaCha20-Poly1305、4MiB チャンク単位。AAD に世代・コンポーネント・
//!   チャンク番号を結び付け、差し替えを検出できるようにする。
//! - オブジェクトキーは不透明にする（`objects/<連番>.enc`）。
//!   ボリューム名などの対応関係は、暗号化されたマニフェストの中だけにある。
//! - 鍵そのものは台帳にもログにも出さない（従来の約束どおり）。
//!
//! コントローラ喪失への備え:
//! - 通常の復旧経路はスレーブ昇格（フェーズ2/3で実証済み）。
//!   バックアップ鍵も鍵束でスレーブへ渡るため、昇格後のマスターは
//!   過去の世代をそのまま読める。
//! - 設定でパスフレーズファイルが指定されている場合、各世代に
//!   復旧エンベロープ（マスター鍵とバックアップ鍵を、パスフレーズ由来の
//!   鍵で暗号化した包み）を付ける。これがあると、コントローラ系を
//!   全部失っても、パスフレーズだけで Wasabi から立て直せる
//!   （手順は PHASE4.md の復旧手順書）。
//!
//! 実行の形:
//! - バックアップとリストアは、稼働中コントローラのプロセス内で動く
//!   （台帳を別プロセスから直接開く事故を避けるため。PHASE3.md 参照）。
//!   起動は API 経由（CLI の `backup-run` / `backup-restore`）。
//! - ボリューム実体はエージェントからチャンク単位で読み、
//!   暗号化しながら S3 のマルチパートへ流す（コントローラに
//!   実体全体を溜めない）。リストアは逆向きに流し、エージェント側で
//!   SHA-256 を照合してから実体へ差し替える。
//! - 整合性のため、対象ボリュームは閉じた状態で退避する。
//!   開いていたボリュームは閉じてから退避し、終わったら開き直す。
//!   配置が使っている等で閉じられないボリュームは、その世代では
//!   エラーとして記録し、残りは続行する（世代は partial になる）。

use anyhow::{anyhow, Context, Result};
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use liru_cluster_common::config::{BackupConfig, ControllerConfig};
use liru_cluster_common::http;
use liru_cluster_common::types::{
    BackupCommitRequest, KeyBundle, KeyStoreBundle, NodeRecord, ShardBackupRegisterRequest,
    ShardPeer, VolumeRecord, VOLUME_KIND_SHARD,
};

use crate::keys::KeyStore;
use crate::ledger::Ledger;
use crate::s3::{hmac_sha256, sha256_hex, S3Client};

/// 暗号化チャンク 1 個分の平文の大きさ（バイト）。
const CHUNK_PLAIN_BYTES: usize = 4 * 1024 * 1024;
/// XChaCha20-Poly1305 のノンス長（バイト）。
const NONCE_BYTES: usize = 24;
/// AEAD の認証タグ長（バイト）。
const TAG_BYTES: usize = 16;
/// S3 マルチパートのパート大きさ（バイト）。
const PART_BYTES: usize = 8 * 1024 * 1024;
/// マニフェストの形式版。
const MANIFEST_VERSION: u32 = 1;

/// チャンクの追加認証データ（AAD）。暗号文と位置を結び付ける。
fn chunk_aad(run_id: &str, component: &str, index: u64) -> Vec<u8> {
    format!("liru-cluster-backup:v1:{}:{}:{}", run_id, component, index).into_bytes()
}

/// 1 チャンクを暗号化し、「ノンス＋暗号文」を返す。
fn encrypt_chunk(key: &[u8], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| anyhow!("バックアップ鍵の長さが不正です"))?;
    let mut nonce_bytes = vec![0u8; NONCE_BYTES];
    {
        use std::io::Read;
        std::fs::File::open("/dev/urandom")
            .context("乱数源を開けません")?
            .read_exact(&mut nonce_bytes)
            .context("乱数の読み取りに失敗しました")?;
    }
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload { msg: plain, aad },
        )
        .map_err(|_| anyhow!("チャンクの暗号化に失敗しました"))?;
    let mut blob = nonce_bytes;
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

/// [`encrypt_chunk`] で暗号化した 1 チャンクを開封する。
fn decrypt_chunk(key: &[u8], aad: &[u8], blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < NONCE_BYTES + TAG_BYTES {
        anyhow::bail!("暗号化チャンクが短すぎます");
    }
    let (nonce_bytes, ciphertext) = blob.split_at(NONCE_BYTES);
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| anyhow!("バックアップ鍵の長さが不正です"))?;
    cipher
        .decrypt(
            XNonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| anyhow!("チャンクの開封に失敗しました（改ざんか鍵違い）"))
}

/// 平文全体をチャンク列に暗号化する（メモリに載る小さなコンポーネント用）。
fn encrypt_bytes(key: &[u8], run_id: &str, component: &str, plain: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    if plain.is_empty() {
        // 空のコンポーネントも 1 チャンクとして残す（有無を曖昧にしない）。
        out.extend_from_slice(&encrypt_chunk(key, &chunk_aad(run_id, component, 0), &[])?);
        return Ok(out);
    }
    for (index, chunk) in plain.chunks(CHUNK_PLAIN_BYTES).enumerate() {
        out.extend_from_slice(&encrypt_chunk(
            key,
            &chunk_aad(run_id, component, index as u64),
            chunk,
        )?);
    }
    Ok(out)
}

/// [`encrypt_bytes`] の出力（または同じ並びのチャンク列）を開封する。
fn decrypt_bytes(
    key: &[u8],
    run_id: &str,
    component: &str,
    blob: &[u8],
    plain_len: usize,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(plain_len);
    let enc_chunk = NONCE_BYTES + CHUNK_PLAIN_BYTES + TAG_BYTES;
    let mut rest = blob;
    let mut index: u64 = 0;
    while !rest.is_empty() {
        let take = rest.len().min(enc_chunk);
        let plain = decrypt_chunk(key, &chunk_aad(run_id, component, index), &rest[..take])?;
        out.extend_from_slice(&plain);
        rest = &rest[take..];
        index += 1;
    }
    if out.len() != plain_len {
        anyhow::bail!(
            "開封後の大きさが合いません（期待 {} バイト、実際 {} バイト）",
            plain_len,
            out.len()
        );
    }
    Ok(out)
}

/// 平文の大きさから、暗号化後の総バイト数を計算する。
fn encrypted_len(plain_len: u64) -> u64 {
    if plain_len == 0 {
        return (NONCE_BYTES + TAG_BYTES) as u64;
    }
    let chunks = plain_len.div_ceil(CHUNK_PLAIN_BYTES as u64);
    plain_len + chunks * (NONCE_BYTES + TAG_BYTES) as u64
}

/// HKDF-SHA256（復旧エンベロープの鍵導出用）。
fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let prk = hmac_sha256(salt, ikm);
    let mut out = Vec::new();
    let mut previous: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < len {
        let mut data = previous.clone();
        data.extend_from_slice(info);
        data.push(counter);
        previous = hmac_sha256(&prk, &data);
        out.extend_from_slice(&previous);
        counter += 1;
    }
    out.truncate(len);
    out
}

/// 現在時刻の世代 ID（`YYYYMMDDTHHMMSSZ`、UTC）。
fn new_run_id() -> String {
    let now = time::OffsetDateTime::now_utc();
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        now.year(),
        now.month() as u8,
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

/// 現在時刻の RFC 3339 表記（UTC）。
fn now_rfc3339() -> String {
    let now = time::OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        now.year(),
        now.month() as u8,
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

/// 世代マニフェスト（暗号化して Wasabi へ置く）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifest {
    /// 形式版。
    pub version: u32,
    /// 世代 ID。
    pub run_id: String,
    /// 作成時刻（RFC 3339）。
    pub created_at: String,
    /// 作成したコントローラのノード名。
    pub controller_name: Option<String>,
    /// 復旧エンベロープが付いているか。
    pub recovery_envelope: bool,
    /// コンポーネント（台帳・鍵ストア・CA・マニフェスト自身は除く）。
    pub components: Vec<ManifestComponent>,
    /// ボリュームごとの結果。
    pub volumes: Vec<ManifestVolume>,
}

/// マニフェスト内のコンポーネント 1 件。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestComponent {
    /// 論理名（`ledger` / `keystore` / `ca` / `volume:<名前>`）。
    pub name: String,
    /// 世代ディレクトリ内のオブジェクト名（不透明）。
    pub object: String,
    /// 平文の大きさ（バイト）。
    pub plain_size: u64,
    /// 平文全体の SHA-256（16 進文字列）。
    pub plain_sha256: String,
}

/// マニフェスト内のボリューム 1 件。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestVolume {
    /// ボリューム名。
    pub name: String,
    /// 方式（`local` / `shard`）。
    pub kind: String,
    /// 主ノード名。
    pub node: String,
    /// 複製先ノード名（あれば）。
    pub replica_node: Option<String>,
    /// 台帳上の容量（バイト）。
    pub size_bytes: u64,
    /// 鍵識別子。
    pub key_id: Option<String>,
    /// 実体のコンポーネント名。退避できなかった場合は `None`。
    pub component: Option<String>,
    /// 退避できなかった理由（あれば）。
    pub error: Option<String>,
    /// 注意書き（再オープン失敗など。退避自体は成功）。
    #[serde(default)]
    pub note: Option<String>,
}

/// バックアップ実行の記録（コントローラのローカル台帳代わり）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRunRecord {
    /// 世代 ID。
    pub run_id: String,
    /// 開始時刻（RFC 3339）。
    pub started_at: String,
    /// 終了時刻。実行中は `None`。
    pub finished_at: Option<String>,
    /// `running` / `ok` / `partial` / `failed`。
    pub status: String,
    /// 補足（失敗理由など）。
    pub detail: String,
    /// 退避できたボリューム名。
    pub volumes_ok: Vec<String>,
    /// 退避できなかったボリューム名。
    pub volumes_failed: Vec<String>,
}

/// リストア作業の記録。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreJobRecord {
    /// 作業 ID。
    pub job_id: String,
    /// 世代 ID。
    pub run_id: String,
    /// 対象ボリューム名。
    pub volume: String,
    /// 開始時刻（RFC 3339）。
    pub started_at: String,
    /// 終了時刻。実行中は `None`。
    pub finished_at: Option<String>,
    /// `running` / `ok` / `failed`。
    pub status: String,
    /// 補足（失敗理由など）。
    pub detail: String,
}

/// ローカルの実行記録ファイルの中身。
#[derive(Debug, Default, Serialize, Deserialize)]
struct BackupIndex {
    /// バックアップ実行の記録（新しい順に保つ）。
    runs: Vec<BackupRunRecord>,
    /// リストア作業の記録（新しい順に保つ）。
    restores: Vec<RestoreJobRecord>,
}

/// バックアップエンジン。稼働中コントローラの状態を共有して動く。
pub struct BackupEngine {
    /// コントローラ設定（状態ディレクトリや台帳パスの解決用）。
    controller_config: ControllerConfig,
    /// バックアップ設定。
    backup_config: BackupConfig,
    /// S3 クライアント。
    s3: S3Client,
    /// 台帳（serve と共有）。
    ledger: Arc<Mutex<Ledger>>,
    /// 鍵ストア（serve と共有）。
    keys: Arc<Mutex<KeyStore>>,
    /// エージェント接続用 TLS。
    client_tls: Arc<rustls::ClientConfig>,
    /// 実行記録。
    index: Mutex<BackupIndex>,
    /// 実行中の世代 ID（二重起動防止）。
    active_run: Mutex<Option<String>>,
    /// 実行中のリストア作業 ID。
    active_restore: Mutex<Option<String>>,
}

impl BackupEngine {
    /// エンジンを用意する。バックアップ設定が無い場合はエラー。
    pub fn new(
        controller_config: ControllerConfig,
        ledger: Arc<Mutex<Ledger>>,
        keys: Arc<Mutex<KeyStore>>,
        client_tls: Arc<rustls::ClientConfig>,
    ) -> Result<Arc<Self>> {
        let backup_config = controller_config
            .backup
            .clone()
            .context("バックアップ設定（[backup]）がありません")?;
        let s3 = S3Client::from_config(&backup_config)?;
        let index = match std::fs::read_to_string(index_path(&controller_config)) {
            Ok(text) => serde_json::from_str(&text).unwrap_or_default(),
            Err(_) => BackupIndex::default(),
        };
        Ok(Arc::new(Self {
            controller_config,
            backup_config,
            s3,
            ledger,
            keys,
            client_tls,
            index: Mutex::new(index),
            active_run: Mutex::new(None),
            active_restore: Mutex::new(None),
        }))
    }

    /// 世代内のオブジェクトキー（接頭辞込み）を組み立てる。
    fn run_key(&self, run_id: &str, object: &str) -> String {
        format!(
            "{}/runs/{}/{}",
            self.backup_config.prefix.trim_matches('/'),
            run_id,
            object
        )
    }

    /// 実行記録をファイルへ保存する（呼び出し側がロック保持中の前提）。
    fn save_index(&self, index: &BackupIndex) -> Result<()> {
        let path = index_path(&self.controller_config);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).context("記録ディレクトリを作れません")?;
        }
        let text =
            serde_json::to_string_pretty(index).context("実行記録の JSON 化に失敗しました")?;
        crate::ca::write_secret(&path, &text)
    }

    /// 状態の要約（API の応答用）。
    pub fn status_json(&self) -> serde_json::Value {
        let index = self
            .index
            .lock()
            .expect("バックアップ記録ロックが壊れています");
        serde_json::json!({
            "bucket": self.backup_config.bucket,
            "prefix": self.backup_config.prefix,
            "keep_runs": self.backup_config.keep_runs,
            "active_run": self.active_run.lock().expect("実行中ロックが壊れています").clone(),
            "active_restore": self.active_restore.lock().expect("実行中ロックが壊れています").clone(),
            "runs": index.runs,
            "restores": index.restores,
        })
    }

    /// バックアップ鍵（平文）を鍵ストアから取り出す。
    fn backup_key(&self) -> Vec<u8> {
        let keys = self.keys.lock().expect("鍵ストアロックが壊れています");
        keys.backup_key().to_vec()
    }

    // ---- エージェント呼び出し（main.rs の helper と同じ形の最小版） ----

    /// ノードを台帳から引く。
    fn node(&self, name: &str) -> Result<NodeRecord> {
        let ledger = self.ledger.lock().expect("台帳ロックが壊れています");
        ledger
            .get_node(name)?
            .with_context(|| format!("ノードが台帳にありません: {}", name))
    }

    /// エージェントへ JSON を POST し、JSON 応答を返す。
    async fn agent_post_json<T: Serialize>(
        &self,
        node: &NodeRecord,
        path: &str,
        body: &T,
    ) -> Result<serde_json::Value> {
        let ip: IpAddr = node
            .tailscale_ip
            .parse()
            .context("ノードの IP が不正です")?;
        let (status, raw) = http::post_json(
            self.client_tls.clone(),
            ip,
            node.agent_port,
            &node.name,
            path,
            body,
        )
        .await
        .with_context(|| format!("エージェントへ届きません: {}", node.name))?;
        agent_response_json(status, &raw)
    }

    /// エージェントへバイト列を POST する（書き戻しのチャンク用）。
    async fn agent_post_bytes(&self, node: &NodeRecord, path: &str, body: &[u8]) -> Result<()> {
        let ip: IpAddr = node
            .tailscale_ip
            .parse()
            .context("ノードの IP が不正です")?;
        let (status, raw) = http::post_bytes(
            self.client_tls.clone(),
            ip,
            node.agent_port,
            &node.name,
            path,
            body,
        )
        .await
        .with_context(|| format!("エージェントへ届きません: {}", node.name))?;
        agent_response_json(status, &raw).map(|_| ())
    }

    /// エージェントからバイト列を GET する（退避のチャンク読み用）。
    async fn agent_get_bytes(&self, node: &NodeRecord, path: &str) -> Result<Vec<u8>> {
        let ip: IpAddr = node
            .tailscale_ip
            .parse()
            .context("ノードの IP が不正です")?;
        let (status, raw) = http::get(
            self.client_tls.clone(),
            ip,
            node.agent_port,
            &node.name,
            path,
        )
        .await
        .with_context(|| format!("エージェントへ届きません: {}", node.name))?;
        if (200..300).contains(&status) {
            Ok(raw)
        } else {
            Err(agent_error(status, &raw))
        }
    }

    /// ボリュームのデータ鍵を Base64 で取り出す（open の再配送用）。
    fn volume_key_b64(&self, volume: &VolumeRecord) -> Result<String> {
        let key_id = volume
            .encryption_key_id
            .clone()
            .context("ボリュームに鍵識別子がありません")?;
        let keys = self.keys.lock().expect("鍵ストアロックが壊れています");
        match keys.volume_key(&key_id)? {
            Some(data_key) => Ok(base64::engine::general_purpose::STANDARD.encode(data_key)),
            None => anyhow::bail!("鍵ストアにボリューム鍵がありません: {}", volume.name),
        }
    }

    /// ボリュームを閉じる（エージェント指示）。
    async fn agent_close_volume(&self, node: &NodeRecord, volume: &VolumeRecord) -> Result<()> {
        let path = if volume.kind == VOLUME_KIND_SHARD {
            format!("/shard-volumes/{}/close", volume.name)
        } else {
            format!("/volumes/{}/close", volume.name)
        };
        self.agent_post_json(node, &path, &serde_json::json!({}))
            .await
            .map(|_| ())
    }

    /// ボリュームを開く（エージェント指示）。戻り値は実体情報。
    async fn agent_open_volume(
        &self,
        node: &NodeRecord,
        volume: &VolumeRecord,
    ) -> Result<serde_json::Value> {
        // shard 方式は平文化（2026-12-12）以降、鍵なしで開ける。
        // 鍵がある既存ボリュームは移行用鍵として渡し、無ければ空で送る。
        let key_b64 = match self.volume_key_b64(volume) {
            Ok(key) => key,
            Err(err) => {
                if volume.kind == VOLUME_KIND_SHARD {
                    String::new()
                } else {
                    return Err(err);
                }
            }
        };
        let path = if volume.kind == VOLUME_KIND_SHARD {
            format!("/shard-volumes/{}/open", volume.name)
        } else {
            format!("/volumes/{}/open", volume.name)
        };
        self.agent_post_json(node, &path, &serde_json::json!({ "key_b64": key_b64 }))
            .await
    }

    // ---- バックアップ実行 ----

    /// バックアップを開始する（背景タスク）。戻り値は世代 ID。
    pub fn trigger_run(self: &Arc<Self>) -> Result<String> {
        let run_id = new_run_id();
        {
            let mut active = self.active_run.lock().expect("実行中ロックが壊れています");
            if active.is_some() {
                anyhow::bail!("バックアップが既に実行中です");
            }
            *active = Some(run_id.clone());
        }
        {
            let mut index = self
                .index
                .lock()
                .expect("バックアップ記録ロックが壊れています");
            index.runs.insert(
                0,
                BackupRunRecord {
                    run_id: run_id.clone(),
                    started_at: now_rfc3339(),
                    finished_at: None,
                    status: "running".to_string(),
                    detail: String::new(),
                    volumes_ok: Vec::new(),
                    volumes_failed: Vec::new(),
                },
            );
            let _ = self.save_index(&index);
        }
        let engine = self.clone();
        let spawned_run = run_id.clone();
        tokio::spawn(async move {
            engine.execute_run(&spawned_run).await;
        });
        Ok(run_id)
    }

    /// バックアップ本体。結果は実行記録へ反映する。
    async fn execute_run(&self, run_id: &str) {
        let result = self.execute_run_inner(run_id).await;
        let (status, detail, ok, failed) = match result {
            Ok((ok, failed, notes)) => {
                let status = if failed.is_empty() { "ok" } else { "partial" };
                (status.to_string(), notes.join(" / "), ok, failed)
            }
            Err(err) => (
                "failed".to_string(),
                format!("{:#}", err),
                Vec::new(),
                Vec::new(),
            ),
        };
        {
            let mut index = self
                .index
                .lock()
                .expect("バックアップ記録ロックが壊れています");
            if let Some(record) = index.runs.iter_mut().find(|r| r.run_id == run_id) {
                record.finished_at = Some(now_rfc3339());
                record.status = status;
                record.detail = detail;
                record.volumes_ok = ok;
                record.volumes_failed = failed;
            }
            let _ = self.save_index(&index);
        }
        *self.active_run.lock().expect("実行中ロックが壊れています") = None;
    }

    /// バックアップの実処理。戻り値は（成功ボリューム, 失敗ボリューム, 注記）。
    async fn execute_run_inner(
        &self,
        run_id: &str,
    ) -> Result<(Vec<String>, Vec<String>, Vec<String>)> {
        let bk = self.backup_key();
        let mut components: Vec<ManifestComponent> = Vec::new();
        let mut object_seq = 0u32;
        let mut next_object = || {
            object_seq += 1;
            format!("objects/{:03}.enc", object_seq)
        };

        // 1. ボリューム実体（台帳にある全ボリューム）。
        let volumes = {
            let ledger = self.ledger.lock().expect("台帳ロックが壊れています");
            ledger.list_volumes()?
        };
        let mut manifest_volumes: Vec<ManifestVolume> = Vec::new();
        let mut volumes_ok: Vec<String> = Vec::new();
        let mut volumes_failed: Vec<String> = Vec::new();
        for volume in &volumes {
            let object = next_object();
            match self.backup_volume(run_id, &bk, volume, &object).await {
                Ok((entry, component, note)) => {
                    volumes_ok.push(volume.name.clone());
                    if let Some(component) = component {
                        components.push(component);
                    }
                    let mut entry = entry;
                    entry.note = note;
                    manifest_volumes.push(entry);
                }
                Err(err) => {
                    volumes_failed.push(volume.name.clone());
                    manifest_volumes.push(ManifestVolume {
                        name: volume.name.clone(),
                        kind: volume.kind.clone(),
                        node: volume.node_name.clone().unwrap_or_default(),
                        replica_node: volume.replica_node_name.clone(),
                        size_bytes: volume.size_bytes.unwrap_or(0),
                        key_id: volume.encryption_key_id.clone(),
                        component: None,
                        error: Some(format!("{:#}", err)),
                        note: None,
                    });
                }
            }
        }

        // 2. 台帳スナップショット（チェックポイントしてから本体を読む。
        //    レプリケーションのスナップショットと同じ手順）。
        let ledger_bytes = {
            let mut ledger = self.ledger.lock().expect("台帳ロックが壊れています");
            ledger.checkpoint_truncate()?;
            std::fs::read(self.controller_config.ledger_path())
                .context("台帳ファイルを読めません")?
        };
        components.push(
            self.upload_bytes_component(run_id, &bk, "ledger", &next_object(), &ledger_bytes)
                .await?,
        );

        // 3. 鍵ストア（マスター鍵＋ラップ済み鍵＋バックアップ鍵）。
        let keystore_bytes = {
            let keys = self.keys.lock().expect("鍵ストアロックが壊れています");
            let bundle = keys.export_bundle()?;
            serde_json::to_vec(&bundle).context("鍵束の JSON 化に失敗しました")?
        };
        components.push(
            self.upload_bytes_component(run_id, &bk, "keystore", &next_object(), &keystore_bytes)
                .await?,
        );

        // 4. CA（証明書と鍵）。サーバ／クライアント証明書は CA から
        //    起動時に再発行されるため、退避は CA だけで足りる。
        let ca_bytes = {
            let bundle = KeyBundle {
                ca_cert_pem: std::fs::read_to_string(self.controller_config.ca_cert_path())
                    .context("CA 証明書を読めません")?,
                ca_key_pem: std::fs::read_to_string(self.controller_config.ca_key_path())
                    .context("CA 鍵を読めません")?,
            };
            serde_json::to_vec(&bundle).context("CA 鍵束の JSON 化に失敗しました")?
        };
        components.push(
            self.upload_bytes_component(run_id, &bk, "ca", &next_object(), &ca_bytes)
                .await?,
        );

        // 5. 復旧エンベロープ（パスフレーズファイルがある場合だけ）。
        let mut notes: Vec<String> = Vec::new();
        let has_envelope = match self.put_recovery_envelope(run_id, &bk).await {
            Ok(present) => present,
            Err(err) => {
                notes.push(format!("復旧エンベロープを付けられませんでした: {:#}", err));
                false
            }
        };

        // 6. マニフェスト（世代の完成印）。暗号化して最後に置く。
        let manifest = BackupManifest {
            version: MANIFEST_VERSION,
            run_id: run_id.to_string(),
            created_at: now_rfc3339(),
            controller_name: self.controller_config.self_name.clone(),
            recovery_envelope: has_envelope,
            components,
            volumes: manifest_volumes,
        };
        let manifest_plain =
            serde_json::to_vec(&manifest).context("マニフェストの JSON 化に失敗しました")?;
        let manifest_enc = encrypt_bytes(&bk, run_id, "manifest", &manifest_plain)?;
        self.s3
            .put_object(&self.run_key(run_id, "manifest.enc"), &manifest_enc)
            .await
            .context("マニフェストの送信に失敗しました")?;

        // 7. 保持ポリシー（古い世代の掃除）。失敗しても世代自体は成功扱い。
        if let Err(err) = self.apply_retention(run_id).await {
            notes.push(format!("保持ポリシーの適用に失敗しました: {:#}", err));
        }

        Ok((volumes_ok, volumes_failed, notes))
    }

    /// メモリ上のコンポーネントを暗号化して置き、マニフェスト項目を返す。
    async fn upload_bytes_component(
        &self,
        run_id: &str,
        bk: &[u8],
        name: &str,
        object: &str,
        plain: &[u8],
    ) -> Result<ManifestComponent> {
        let enc = encrypt_bytes(bk, run_id, name, plain)?;
        self.s3
            .put_object(&self.run_key(run_id, object), &enc)
            .await
            .with_context(|| format!("コンポーネント {} の送信に失敗しました", name))?;
        Ok(ManifestComponent {
            name: name.to_string(),
            object: object.to_string(),
            plain_size: plain.len() as u64,
            plain_sha256: sha256_hex(plain),
        })
    }

    /// 1 ボリューム分の実体を退避する。
    ///
    /// 戻り値は（マニフェストのボリューム項目, コンポーネント, 注記）。
    async fn backup_volume(
        &self,
        run_id: &str,
        bk: &[u8],
        volume: &VolumeRecord,
        object: &str,
    ) -> Result<(ManifestVolume, Option<ManifestComponent>, Option<String>)> {
        // 配置が使っているボリュームは閉じられない（使っているサービスを
        // 止めないため）。この世代では退避対象から外し、理由を記録する。
        if !volume.used_by.is_empty() {
            anyhow::bail!(
                "配置が使用中のため退避しませんでした（使用中は閉じられない）: {}",
                volume.used_by.join(", ")
            );
        }
        let node_name = volume
            .node_name
            .clone()
            .context("ボリュームに配置先ノードがありません")?;
        let node = self.node(&node_name)?;
        let is_shard = volume.kind == VOLUME_KIND_SHARD;

        // 閉じた状態で退避する。開いていたら閉じて、終わったら開き直す。
        let was_open = volume.entity_state == "open";
        if was_open {
            self.agent_close_volume(&node, volume)
                .await
                .context("ボリュームを閉じられませんでした")?;
        }
        let backup_result = self
            .backup_volume_entity(run_id, bk, volume, &node, is_shard, object)
            .await;
        if is_shard {
            // 退避用 tar の後片付け（成否によらない）。
            let cleanup = format!("/shard-volumes/{}/backup-cleanup", volume.name);
            let _ = self
                .agent_post_json(&node, &cleanup, &serde_json::json!({}))
                .await;
        }
        let mut note = None;
        if was_open {
            match self.agent_open_volume(&node, volume).await {
                Ok(info) => {
                    if let Some(path) = info.get("path").and_then(|p| p.as_str()) {
                        let mut ledger = self.ledger.lock().expect("台帳ロックが壊れています");
                        let _ = ledger.set_volume_path(volume.id, path);
                    }
                }
                Err(err) => {
                    note = Some(format!(
                        "退避後の再オープンに失敗しました（ボリュームは閉じたままです）: {:#}",
                        err
                    ));
                }
            }
        }
        let (entry, component) = backup_result?;
        Ok((entry, Some(component), note))
    }

    /// ボリューム実体の読み出し→暗号化→送信の本体。
    async fn backup_volume_entity(
        &self,
        run_id: &str,
        bk: &[u8],
        volume: &VolumeRecord,
        node: &NodeRecord,
        is_shard: bool,
        object: &str,
    ) -> Result<(ManifestVolume, ManifestComponent)> {
        // 実体の大きさを確定する（shard は退避用 tar の用意も兼ねる）。
        let info_path = if is_shard {
            format!("/shard-volumes/{}/backup-prepare", volume.name)
        } else {
            format!("/volumes/{}/backup-info", volume.name)
        };
        let info = if is_shard {
            self.agent_post_json(node, &info_path, &serde_json::json!({}))
                .await
        } else {
            // backup-info は GET 経路。
            let ip: IpAddr = node
                .tailscale_ip
                .parse()
                .context("ノードの IP が不正です")?;
            let (status, raw) = http::get(
                self.client_tls.clone(),
                ip,
                node.agent_port,
                &node.name,
                &info_path,
            )
            .await
            .with_context(|| format!("エージェントへ届きません: {}", node.name))?;
            agent_response_json(status, &raw)
        }
        .context("実体の情報を取得できませんでした")?;
        let size = info
            .get("size_bytes")
            .and_then(|v| v.as_u64())
            .context("実体の大きさが応答にありません")?;

        let component_name = format!("volume:{}", volume.name);
        let key = self.run_key(run_id, object);
        let mut uploader = MultipartWriter::new(&self.s3, &key);
        let mut hasher = Sha256::new();
        let mut offset: u64 = 0;
        let mut chunk_index: u64 = 0;
        let read_path_base = if is_shard {
            format!("/shard-volumes/{}/backup-read", volume.name)
        } else {
            format!("/volumes/{}/backup-read", volume.name)
        };
        while offset < size {
            let want = ((size - offset) as usize).min(CHUNK_PLAIN_BYTES);
            let path = format!("{}?offset={}&len={}", read_path_base, offset, want);
            let plain = self.agent_get_bytes(node, &path).await?;
            if plain.len() != want {
                anyhow::bail!(
                    "エージェントからの読み取りが短いです（{} バイト期待、{} バイト）",
                    want,
                    plain.len()
                );
            }
            hasher.update(&plain);
            let enc = encrypt_chunk(bk, &chunk_aad(run_id, &component_name, chunk_index), &plain)?;
            uploader.push(&enc).await?;
            offset += want as u64;
            chunk_index += 1;
        }
        if size == 0 {
            // 空の実体も 1 チャンク残す（コンポーネントの有無を明確にする）。
            let enc = encrypt_chunk(bk, &chunk_aad(run_id, &component_name, 0), &[])?;
            uploader.push(&enc).await?;
        }
        uploader.finish().await?;
        let entry = ManifestVolume {
            name: volume.name.clone(),
            kind: volume.kind.clone(),
            node: node.name.clone(),
            replica_node: volume.replica_node_name.clone(),
            size_bytes: volume.size_bytes.unwrap_or(size),
            key_id: volume.encryption_key_id.clone(),
            component: Some(component_name.clone()),
            error: None,
            note: None,
        };
        let component = ManifestComponent {
            name: component_name,
            object: object.to_string(),
            plain_size: size,
            plain_sha256: format!("{:x}", hasher.finalize()),
        };
        Ok((entry, component))
    }

    /// 復旧エンベロープを用意し、置けたら `true` を返す。
    ///
    /// パスフレーズファイルが未設定／不在なら付けない（`false`）。
    async fn put_recovery_envelope(&self, run_id: &str, bk: &[u8]) -> Result<bool> {
        let Some(path) = &self.backup_config.recovery_passphrase_file else {
            return Ok(false);
        };
        if !path.exists() {
            return Ok(false);
        }
        let passphrase = read_passphrase_file(path)?;
        let master_key_b64 = {
            let keys = self.keys.lock().expect("鍵ストアロックが壊れています");
            keys.master_key_b64()
        };
        let envelope = build_recovery_envelope(&passphrase, run_id, &master_key_b64, bk)?;
        self.s3
            .put_object(&self.run_key(run_id, "recovery-envelope.json"), &envelope)
            .await
            .context("復旧エンベロープの送信に失敗しました")?;
        Ok(true)
    }

    /// 保持ポリシーの適用：完成した世代を新しい順に keep_runs 世代だけ残す。
    ///
    /// マニフェストの無い不完全な世代は、最新の 1 件（切り分け用）を
    /// 残して消す。現在の世代はどちらでも消さない。
    async fn apply_retention(&self, current_run: &str) -> Result<()> {
        let prefix = format!("{}/runs/", self.backup_config.prefix.trim_matches('/'));
        let objects = self.s3.list_objects(&prefix).await?;
        let mut by_run: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut complete: Vec<String> = Vec::new();
        for (key, _size) in &objects {
            let Some(rest) = key.strip_prefix(&prefix) else {
                continue;
            };
            let Some((run_id, _object)) = rest.split_once('/') else {
                continue;
            };
            by_run
                .entry(run_id.to_string())
                .or_default()
                .push(key.clone());
            if key.ends_with("/manifest.enc") {
                complete.push(run_id.to_string());
            }
        }
        complete.sort();
        complete.reverse();
        let keep = self.backup_config.keep_runs.max(1);
        let mut to_delete: Vec<String> = Vec::new();
        for (position, run_id) in complete.iter().enumerate() {
            if position >= keep && run_id != current_run {
                if let Some(keys) = by_run.get(run_id) {
                    to_delete.extend(keys.iter().cloned());
                }
            }
        }
        // 不完全な世代は、最新の 1 件以外を消す。
        let incomplete: Vec<&String> = by_run
            .keys()
            .filter(|run_id| !complete.contains(run_id))
            .collect();
        for run_id in incomplete.iter().skip(1) {
            if *run_id != current_run {
                if let Some(keys) = by_run.get(*run_id) {
                    to_delete.extend(keys.iter().cloned());
                }
            }
        }
        for key in to_delete {
            self.s3.delete_object(&key).await?;
        }
        Ok(())
    }

    // ---- リストア ----

    /// ボリュームのリストアを開始する（背景タスク）。戻り値は作業 ID。
    pub fn trigger_restore(self: &Arc<Self>, run_id: &str, volume_name: &str) -> Result<String> {
        let job_id = format!("restore-{}-{}", new_run_id(), volume_name);
        {
            let mut active = self
                .active_restore
                .lock()
                .expect("実行中ロックが壊れています");
            if active.is_some() {
                anyhow::bail!("リストアが既に実行中です");
            }
            *active = Some(job_id.clone());
        }
        {
            let mut index = self
                .index
                .lock()
                .expect("バックアップ記録ロックが壊れています");
            index.restores.insert(
                0,
                RestoreJobRecord {
                    job_id: job_id.clone(),
                    run_id: run_id.to_string(),
                    volume: volume_name.to_string(),
                    started_at: now_rfc3339(),
                    finished_at: None,
                    status: "running".to_string(),
                    detail: String::new(),
                },
            );
            let _ = self.save_index(&index);
        }
        let engine = self.clone();
        let run = run_id.to_string();
        let volume = volume_name.to_string();
        let job = job_id.clone();
        tokio::spawn(async move {
            engine.execute_restore(&job, &run, &volume).await;
        });
        Ok(job_id)
    }

    /// リストア本体。結果は作業記録へ反映する。
    async fn execute_restore(&self, job_id: &str, run_id: &str, volume_name: &str) {
        let result = self.restore_volume_inner(run_id, volume_name).await;
        let (status, detail) = match result {
            Ok(detail) => ("ok".to_string(), detail),
            Err(err) => ("failed".to_string(), format!("{:#}", err)),
        };
        {
            let mut index = self
                .index
                .lock()
                .expect("バックアップ記録ロックが壊れています");
            if let Some(record) = index.restores.iter_mut().find(|r| r.job_id == job_id) {
                record.finished_at = Some(now_rfc3339());
                record.status = status;
                record.detail = detail;
            }
            let _ = self.save_index(&index);
        }
        *self
            .active_restore
            .lock()
            .expect("実行中ロックが壊れています") = None;
    }

    /// 世代マニフェストを取得して開封する。
    async fn fetch_manifest(&self, run_id: &str, bk: &[u8]) -> Result<BackupManifest> {
        let enc = self
            .s3
            .get_object(&self.run_key(run_id, "manifest.enc"))
            .await
            .context("マニフェストを取得できませんでした")?;
        // マニフェストの平文長は不明なので、大きさの照合なしで開封する。
        let plain = decrypt_bytes_unchecked(bk, run_id, "manifest", &enc)?;
        let manifest: BackupManifest =
            serde_json::from_slice(&plain).context("マニフェストの形式が不正です")?;
        if manifest.run_id != run_id {
            anyhow::bail!("マニフェストの世代 ID が一致しません");
        }
        Ok(manifest)
    }

    /// コンポーネントを取得して開封する（平文を返す）。
    async fn fetch_component(
        &self,
        run_id: &str,
        bk: &[u8],
        component: &ManifestComponent,
    ) -> Result<Vec<u8>> {
        let enc = self
            .s3
            .get_object(&self.run_key(run_id, &component.object))
            .await
            .with_context(|| format!("コンポーネント {} を取得できませんでした", component.name))?;
        let plain = decrypt_bytes(
            bk,
            run_id,
            &component.name,
            &enc,
            component.plain_size as usize,
        )?;
        if sha256_hex(&plain) != component.plain_sha256 {
            anyhow::bail!("コンポーネント {} のハッシュが一致しません", component.name);
        }
        Ok(plain)
    }

    /// ボリューム 1 件のリストア本体。
    async fn restore_volume_inner(&self, run_id: &str, volume_name: &str) -> Result<String> {
        let bk = self.backup_key();
        let manifest = self.fetch_manifest(run_id, &bk).await?;
        let entry = manifest
            .volumes
            .iter()
            .find(|v| v.name == volume_name)
            .with_context(|| format!("その世代にボリューム {} は含まれていません", volume_name))?;
        if let Some(error) = &entry.error {
            anyhow::bail!(
                "その世代ではボリューム {} は退避できていません: {}",
                volume_name,
                error
            );
        }
        let component_name = entry
            .component
            .clone()
            .context("マニフェストにコンポーネントがありません")?;
        let component = manifest
            .components
            .iter()
            .find(|c| c.name == component_name)
            .context("マニフェストにコンポーネント項目がありません")?;

        // 台帳の記録を用意する（無ければ鍵ごと復元して作る）。
        let volume = self
            .ensure_volume_record(run_id, &bk, &manifest, entry)
            .await?;
        if !volume.used_by.is_empty() {
            anyhow::bail!(
                "配置が使っているボリュームはリストアできません: {}",
                volume.used_by.join(", ")
            );
        }
        let node = self.node(&entry.node)?;
        let is_shard = entry.kind == VOLUME_KIND_SHARD;

        // 開いていたら閉じる（実体の差し替えのため）。
        if volume.entity_state == "open" {
            self.agent_close_volume(&node, &volume)
                .await
                .context("ボリュームを閉じられませんでした")?;
        }

        // シャード方式は、書き戻し先の登録を先に用意する。
        if is_shard {
            self.register_shard_for_restore(entry, &volume).await?;
        }

        // 受け側の一時ファイルを掃除してから、チャンクを流し込む。
        let write_base = if is_shard {
            format!("/shard-volumes/{}/backup-write", volume_name)
        } else {
            format!("/volumes/{}/backup-write", volume_name)
        };
        let abort_path = if is_shard {
            format!("/shard-volumes/{}/backup-abort", volume_name)
        } else {
            format!("/volumes/{}/backup-abort", volume_name)
        };
        let _ = self
            .agent_post_json(&node, &abort_path, &serde_json::json!({}))
            .await;

        let object_key = self.run_key(run_id, &component.object);
        let total_enc = encrypted_len(component.plain_size);
        let enc_chunk = (NONCE_BYTES + CHUNK_PLAIN_BYTES + TAG_BYTES) as u64;
        let chunks = component.plain_size.div_ceil(CHUNK_PLAIN_BYTES as u64);
        let mut hasher = Sha256::new();
        for index in 0..chunks {
            let start = index * enc_chunk;
            let len = (total_enc - start).min(enc_chunk);
            let enc = self.s3.get_range(&object_key, start, len).await?;
            let plain = decrypt_chunk(&bk, &chunk_aad(run_id, &component_name, index), &enc)?;
            hasher.update(&plain);
            let path = format!("{}?offset={}", write_base, index * CHUNK_PLAIN_BYTES as u64);
            self.agent_post_bytes(&node, &path, &plain).await?;
        }
        if component.plain_size == 0 {
            // 空の実体は 1 チャンクだけの形。受け側には空の一時ファイルが要る。
            let enc = self.s3.get_range(&object_key, 0, total_enc).await?;
            let plain = decrypt_chunk(&bk, &chunk_aad(run_id, &component_name, 0), &enc)?;
            if !plain.is_empty() {
                anyhow::bail!("空のはずの実体に中身があります");
            }
            let path = format!("{}?offset=0", write_base);
            self.agent_post_bytes(&node, &path, &[]).await?;
        }
        let digest = format!("{:x}", hasher.finalize());
        if digest != component.plain_sha256 {
            anyhow::bail!("リストアした実体のハッシュがマニフェストと一致しません");
        }
        let commit_path = if is_shard {
            format!("/shard-volumes/{}/backup-commit", volume_name)
        } else {
            format!("/volumes/{}/backup-commit", volume_name)
        };
        let commit = BackupCommitRequest {
            size_bytes: component.plain_size,
            sha256_hex: digest,
        };
        self.agent_post_json(&node, &commit_path, &commit)
            .await
            .context("実体の確定に失敗しました")?;

        // 開いて鍵と実体の整合を確認し、台帳のパスを揃えてから閉じる。
        let info = self
            .agent_open_volume(&node, &volume)
            .await
            .context("リストア後の open 確認に失敗しました")?;
        if let Some(path) = info.get("path").and_then(|p| p.as_str()) {
            let mut ledger = self.ledger.lock().expect("台帳ロックが壊れています");
            let _ = ledger.set_volume_path(volume.id, path);
        }
        self.agent_close_volume(&node, &volume)
            .await
            .context("リストア後の close に失敗しました")?;
        Ok(format!(
            "世代 {} から {} バイトをリストアしました",
            run_id, component.plain_size
        ))
    }

    /// リストア先の台帳記録を用意する。
    ///
    /// 記録があればそのまま返す。無ければ、その世代の鍵ストアから
    /// ボリューム鍵を取り込んでから、記録を作る（完全な喪失からの復元）。
    async fn ensure_volume_record(
        &self,
        run_id: &str,
        bk: &[u8],
        manifest: &BackupManifest,
        entry: &ManifestVolume,
    ) -> Result<VolumeRecord> {
        {
            let ledger = self.ledger.lock().expect("台帳ロックが壊れています");
            if let Some(record) = ledger.get_volume_by_name(&entry.name)? {
                if record.kind != entry.kind
                    || record.node_name.as_deref() != Some(entry.node.as_str())
                {
                    anyhow::bail!(
                        "台帳の既存ボリューム {} と世代の記録（方式／ノード）が一致しません",
                        entry.name
                    );
                }
                return Ok(record);
            }
        }
        // 鍵ストアを取り込んでからでないと、開くこともできない。
        let keystore_component = manifest
            .components
            .iter()
            .find(|c| c.name == "keystore")
            .context("マニフェストに鍵ストアがありません")?;
        let keystore_plain = self.fetch_component(run_id, bk, keystore_component).await?;
        let bundle: KeyStoreBundle =
            serde_json::from_slice(&keystore_plain).context("鍵束の形式が不正です")?;
        let key_id = entry
            .key_id
            .clone()
            .context("マニフェストに鍵識別子がありません")?;
        let wrapped = find_wrapped_key(&bundle, &entry.name, &key_id)?;
        {
            let mut keys = self.keys.lock().expect("鍵ストアロックが壊れています");
            keys.import_entry(&key_id, &entry.name, &wrapped)?;
        }
        let record = {
            let mut ledger = self.ledger.lock().expect("台帳ロックが壊れています");
            let record = ledger.create_volume_record(
                &entry.name,
                entry.size_bytes,
                &entry.node,
                Some(&key_id),
                None,
                &entry.kind,
                entry.replica_node.as_deref(),
            )?;
            ledger.set_volume_state(record.id, "active")?;
            record
        };
        Ok(record)
    }

    /// シャード方式のリストア先登録（主と複製の両ノード）。
    async fn register_shard_for_restore(
        &self,
        entry: &ManifestVolume,
        volume: &VolumeRecord,
    ) -> Result<()> {
        let primary_node = self.node(&entry.node)?;
        let primary_peer = ShardPeer {
            name: primary_node.name.clone(),
            tailscale_ip: primary_node.tailscale_ip.clone(),
            agent_port: primary_node.agent_port,
        };
        let replica_peer = match &entry.replica_node {
            Some(replica_name) => {
                let replica_node = self.node(replica_name)?;
                Some(ShardPeer {
                    name: replica_node.name.clone(),
                    tailscale_ip: replica_node.tailscale_ip.clone(),
                    agent_port: replica_node.agent_port,
                })
            }
            None => None,
        };
        let size = volume.size_bytes.unwrap_or(entry.size_bytes);
        let primary_req = ShardBackupRegisterRequest {
            role: "primary".to_string(),
            size_bytes: size,
            peer: replica_peer.clone(),
        };
        self.agent_post_json(
            &primary_node,
            &format!("/shard-volumes/{}/backup-register", entry.name),
            &primary_req,
        )
        .await
        .context("主ノードへの登録に失敗しました")?;
        if let (Some(replica_name), Some(_)) = (&entry.replica_node, &replica_peer) {
            let replica_node = self.node(replica_name)?;
            let replica_req = ShardBackupRegisterRequest {
                role: "replica".to_string(),
                size_bytes: size,
                peer: Some(primary_peer),
            };
            self.agent_post_json(
                &replica_node,
                &format!("/shard-volumes/{}/backup-register", entry.name),
                &replica_req,
            )
            .await
            .context("複製ノードへの登録に失敗しました")?;
        }
        Ok(())
    }
}

/// 実行記録ファイルのパス（状態ディレクトリ配下の `backups/index.json`）。
fn index_path(config: &ControllerConfig) -> PathBuf {
    config.state_dir.join("backups").join("index.json")
}

/// エージェント応答を JSON として解釈する（エラーは文言を取り出す）。
fn agent_response_json(status: u16, raw: &[u8]) -> Result<serde_json::Value> {
    if (200..300).contains(&status) {
        serde_json::from_slice(raw).context("エージェント応答の解析に失敗しました")
    } else {
        Err(agent_error(status, raw))
    }
}

/// エージェントのエラー応答からエラー値を組む。
fn agent_error(status: u16, raw: &[u8]) -> anyhow::Error {
    let message = serde_json::from_slice::<serde_json::Value>(raw)
        .ok()
        .and_then(|v| {
            v.get("error")
                .and_then(|e| e.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| String::from_utf8_lossy(raw).into_owned());
    anyhow!(
        "エージェントがステータス {} を返しました: {}",
        status,
        message
    )
}

/// S3 マルチパートへの暗号化済みバイト列の流し込み。
///
/// パート大きさに満たない間はメモリに貯め、最後まで単品で済む場合は
/// PUT 1 回で置く（小さな実体向け）。失敗時はアップロードを中止する。
struct MultipartWriter<'a> {
    /// S3 クライアント。
    s3: &'a S3Client,
    /// オブジェクトキー。
    key: String,
    /// アップロード ID（開始後に付く）。
    upload_id: Option<String>,
    /// 未送信分のバッファ。
    buffer: Vec<u8>,
    /// 送信済みパート（番号, ETag）。
    parts: Vec<(u32, String)>,
}

impl<'a> MultipartWriter<'a> {
    /// 書き込み器を用意する。
    fn new(s3: &'a S3Client, key: &str) -> Self {
        Self {
            s3,
            key: key.to_string(),
            upload_id: None,
            buffer: Vec::new(),
            parts: Vec::new(),
        }
    }

    /// 暗号化済みバイト列を追加する。パートが満ちたら送信する。
    async fn push(&mut self, bytes: &[u8]) -> Result<()> {
        self.buffer.extend_from_slice(bytes);
        while self.buffer.len() >= PART_BYTES {
            if self.upload_id.is_none() {
                self.upload_id = Some(
                    self.s3
                        .create_multipart_upload(&self.key)
                        .await
                        .context("マルチパートの開始に失敗しました")?,
                );
            }
            let part: Vec<u8> = self.buffer.drain(..PART_BYTES).collect();
            let number = self.parts.len() as u32 + 1;
            let upload_id = self.upload_id.clone().expect("開始済みです");
            match self
                .s3
                .upload_part(&self.key, &upload_id, number, &part)
                .await
            {
                Ok(etag) => self.parts.push((number, etag)),
                Err(err) => {
                    let _ = self.s3.abort_multipart_upload(&self.key, &upload_id).await;
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    /// 書き込みを確定する。
    async fn finish(mut self) -> Result<()> {
        match self.upload_id.take() {
            None => {
                // 1 パートにも満たなかった分は単品 PUT で置く。
                self.s3.put_object(&self.key, &self.buffer).await
            }
            Some(upload_id) => {
                if !self.buffer.is_empty() {
                    let number = self.parts.len() as u32 + 1;
                    let rest = std::mem::take(&mut self.buffer);
                    match self
                        .s3
                        .upload_part(&self.key, &upload_id, number, &rest)
                        .await
                    {
                        Ok(etag) => self.parts.push((number, etag)),
                        Err(err) => {
                            let _ = self.s3.abort_multipart_upload(&self.key, &upload_id).await;
                            return Err(err);
                        }
                    }
                }
                match self
                    .s3
                    .complete_multipart_upload(&self.key, &upload_id, &self.parts)
                    .await
                {
                    Ok(()) => Ok(()),
                    Err(err) => {
                        let _ = self.s3.abort_multipart_upload(&self.key, &upload_id).await;
                        Err(err)
                    }
                }
            }
        }
    }
}

/// パスフレーズファイルを読む（末尾の改行は取り除く）。
fn read_passphrase_file(path: &Path) -> Result<String> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("パスフレーズファイルを読めません: {}", path.display()))?;
    let passphrase = text.trim_end_matches(['\n', '\r']).to_string();
    if passphrase.is_empty() {
        anyhow::bail!("パスフレーズファイルが空です");
    }
    Ok(passphrase)
}

/// 復旧エンベロープを組み立てる（平文 JSON を返す）。
///
/// 中身は、マスター鍵とバックアップ鍵をパスフレーズ由来の鍵で
/// 暗号化した包み。パスフレーズ自体はここには現れない。
fn build_recovery_envelope(
    passphrase: &str,
    run_id: &str,
    master_key_b64: &str,
    backup_key: &[u8],
) -> Result<Vec<u8>> {
    let recovery_key = hkdf_sha256(
        run_id.as_bytes(),
        passphrase.as_bytes(),
        b"liru-cluster-backup/recovery-envelope/v1",
        32,
    );
    let payload = serde_json::json!({
        "master_key_b64": master_key_b64,
        "backup_key_b64": base64::engine::general_purpose::STANDARD.encode(backup_key),
    });
    let plain = serde_json::to_vec(&payload).context("エンベロープ中身の JSON 化に失敗しました")?;
    let aad = format!("liru-cluster-backup:recovery-envelope:{}", run_id).into_bytes();
    let blob = encrypt_chunk(&recovery_key, &aad, &plain)?;
    let envelope = serde_json::json!({
        "version": 1,
        "kdf": "hkdf-sha256",
        "run_id": run_id,
        "blob_b64": base64::engine::general_purpose::STANDARD.encode(blob),
    });
    serde_json::to_vec(&envelope).context("エンベロープの JSON 化に失敗しました")
}

/// 復旧エンベロープを開け、（マスター鍵 Base64, バックアップ鍵）を返す。
pub fn open_recovery_envelope(
    passphrase: &str,
    run_id: &str,
    envelope_bytes: &[u8],
) -> Result<(String, Vec<u8>)> {
    let envelope: serde_json::Value =
        serde_json::from_slice(envelope_bytes).context("エンベロープの形式が不正です")?;
    if envelope.get("run_id").and_then(|v| v.as_str()) != Some(run_id) {
        anyhow::bail!("エンベロープの世代 ID が一致しません");
    }
    let blob_b64 = envelope
        .get("blob_b64")
        .and_then(|v| v.as_str())
        .context("エンベロープに中身がありません")?;
    let blob = base64::engine::general_purpose::STANDARD
        .decode(blob_b64)
        .context("エンベロープの中身の形式が不正です")?;
    let recovery_key = hkdf_sha256(
        run_id.as_bytes(),
        passphrase.as_bytes(),
        b"liru-cluster-backup/recovery-envelope/v1",
        32,
    );
    let aad = format!("liru-cluster-backup:recovery-envelope:{}", run_id).into_bytes();
    let plain = decrypt_chunk(&recovery_key, &aad, &blob)
        .context("エンベロープを開けませんでした（パスフレーズ違いの可能性）")?;
    let payload: serde_json::Value =
        serde_json::from_slice(&plain).context("エンベロープ中身の形式が不正です")?;
    let master_key_b64 = payload
        .get("master_key_b64")
        .and_then(|v| v.as_str())
        .context("エンベロープにマスター鍵がありません")?
        .to_string();
    let backup_key_b64 = payload
        .get("backup_key_b64")
        .and_then(|v| v.as_str())
        .context("エンベロープにバックアップ鍵がありません")?;
    let backup_key = base64::engine::general_purpose::STANDARD
        .decode(backup_key_b64)
        .context("エンベロープのバックアップ鍵の形式が不正です")?;
    Ok((master_key_b64, backup_key))
}

/// 鍵束（鍵ストアの中身）から、対象ボリュームのラップ済み鍵を取り出す。
fn find_wrapped_key(bundle: &KeyStoreBundle, volume_name: &str, key_id: &str) -> Result<String> {
    let text = bundle
        .key_store_text
        .as_deref()
        .context("その世代の鍵ストアにボリューム鍵が含まれていません")?;
    let file: serde_json::Value = serde_json::from_str(text).context("鍵ストアの形式が不正です")?;
    let entry = file
        .get("keys")
        .and_then(|keys| keys.get(key_id))
        .with_context(|| format!("鍵ストアに鍵 {} がありません", key_id))?;
    if entry.get("volume").and_then(|v| v.as_str()) != Some(volume_name) {
        anyhow::bail!("鍵 {} の対象ボリュームが一致しません", key_id);
    }
    entry
        .get("wrapped_b64")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .context("鍵エントリの形式が不正です")
}

/// 大きさ照合なしの開封（マニフェスト用。チャンク列を最後まで開ける）。
fn decrypt_bytes_unchecked(
    key: &[u8],
    run_id: &str,
    component: &str,
    blob: &[u8],
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let enc_chunk = NONCE_BYTES + CHUNK_PLAIN_BYTES + TAG_BYTES;
    let mut rest = blob;
    let mut index: u64 = 0;
    while !rest.is_empty() {
        let take = rest.len().min(enc_chunk);
        let plain = decrypt_chunk(key, &chunk_aad(run_id, component, index), &rest[..take])?;
        out.extend_from_slice(&plain);
        rest = &rest[take..];
        index += 1;
    }
    Ok(out)
}

/// ファイルを 0600 で書く（復旧時の書き出し用）。
fn write_file_600(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("ディレクトリを作れません: {}", parent.display()))?;
    }
    std::fs::write(path, bytes)
        .with_context(|| format!("ファイルへ書けません: {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("パーミッションを設定できません: {}", path.display()))?;
    Ok(())
}

/// コントローラ状態（台帳・鍵ストア・CA）を 1 世代から取り出す。
///
/// コントローラが動いていない状態で使う、立て直しの材料集め。
/// バックアップ鍵の入手経路は 2 つ:
/// - `passphrase_file`: 世代の復旧エンベロープをパスフレーズで開ける。
/// - `source_state_dir`: 既存のコントローラ状態（スレーブ等）から
///   マスター鍵とバックアップ鍵を借りる。
/// どちらも無ければエラーにする（鍵なしでは何も開けない）。
/// 戻り値は書き出したファイル名の一覧。
pub async fn fetch_controller_state(
    config: &ControllerConfig,
    run_id: &str,
    out_dir: &Path,
    passphrase_file: Option<&Path>,
    source_state_dir: Option<&Path>,
) -> Result<Vec<String>> {
    let backup_config = config
        .backup
        .clone()
        .context("バックアップ設定（[backup]）がありません")?;
    let s3 = S3Client::from_config(&backup_config)?;
    let prefix = backup_config.prefix.trim_matches('/');
    let run_key = |object: &str| format!("{}/runs/{}/{}", prefix, run_id, object);

    // バックアップ鍵とマスター鍵を用意する。
    let (master_key_b64, bk): (String, Vec<u8>) = if let Some(path) = passphrase_file {
        let passphrase = read_passphrase_file(path)?;
        let envelope = s3
            .get_object(&run_key("recovery-envelope.json"))
            .await
            .context("復旧エンベロープを取得できませんでした（その世代には付いていません）")?;
        open_recovery_envelope(&passphrase, run_id, &envelope)?
    } else if let Some(source) = source_state_dir {
        let mut source_config = config.clone();
        source_config.state_dir = source.to_path_buf();
        let store = KeyStore::open(&source_config)
            .context("借り元の状態ディレクトリから鍵ストアを開けませんでした")?;
        (store.master_key_b64(), store.backup_key().to_vec())
    } else {
        anyhow::bail!(
            "バックアップ鍵の入手経路がありません（--passphrase-file か --state-dir が必要です）"
        );
    };

    // マニフェスト→コンポーネントの順で取り出す。
    let manifest_enc = s3
        .get_object(&run_key("manifest.enc"))
        .await
        .context("マニフェストを取得できませんでした")?;
    let manifest_plain = decrypt_bytes_unchecked(&bk, run_id, "manifest", &manifest_enc)?;
    let manifest: BackupManifest =
        serde_json::from_slice(&manifest_plain).context("マニフェストの形式が不正です")?;
    let mut written: Vec<String> = Vec::new();
    let ledger_plain = {
        let component = manifest
            .components
            .iter()
            .find(|c| c.name == "ledger")
            .context("マニフェストに台帳がありません")?;
        let enc = s3.get_object(&run_key(&component.object)).await?;
        let plain = decrypt_bytes(&bk, run_id, "ledger", &enc, component.plain_size as usize)?;
        if sha256_hex(&plain) != component.plain_sha256 {
            anyhow::bail!("台帳のハッシュが一致しません");
        }
        plain
    };
    write_file_600(&out_dir.join("ledger.db"), &ledger_plain)?;
    written.push("ledger.db".to_string());

    let keystore_plain = {
        let component = manifest
            .components
            .iter()
            .find(|c| c.name == "keystore")
            .context("マニフェストに鍵ストアがありません")?;
        let enc = s3.get_object(&run_key(&component.object)).await?;
        let plain = decrypt_bytes(&bk, run_id, "keystore", &enc, component.plain_size as usize)?;
        if sha256_hex(&plain) != component.plain_sha256 {
            anyhow::bail!("鍵ストアのハッシュが一致しません");
        }
        plain
    };
    let bundle: KeyStoreBundle =
        serde_json::from_slice(&keystore_plain).context("鍵束の形式が不正です")?;
    if bundle.master_key_b64 != master_key_b64 {
        anyhow::bail!("鍵束のマスター鍵が、鍵の入手経路と一致しません");
    }
    write_file_600(
        &out_dir.join("master.key"),
        bundle.master_key_b64.trim().as_bytes(),
    )?;
    written.push("master.key".to_string());
    if let Some(text) = &bundle.key_store_text {
        write_file_600(&out_dir.join("volume-keys.json"), text.as_bytes())?;
        written.push("volume-keys.json".to_string());
    }
    if let Some(wrapped) = &bundle.backup_key_wrapped_b64 {
        let text = serde_json::to_string_pretty(&serde_json::json!({ "wrapped_b64": wrapped }))?;
        write_file_600(&out_dir.join("backup-key.json"), text.as_bytes())?;
        written.push("backup-key.json".to_string());
    }

    let ca_plain = {
        let component = manifest
            .components
            .iter()
            .find(|c| c.name == "ca")
            .context("マニフェストに CA がありません")?;
        let enc = s3.get_object(&run_key(&component.object)).await?;
        let plain = decrypt_bytes(&bk, run_id, "ca", &enc, component.plain_size as usize)?;
        if sha256_hex(&plain) != component.plain_sha256 {
            anyhow::bail!("CA のハッシュが一致しません");
        }
        plain
    };
    let ca_bundle: KeyBundle =
        serde_json::from_slice(&ca_plain).context("CA 鍵束の形式が不正です")?;
    write_file_600(&out_dir.join("ca.crt"), ca_bundle.ca_cert_pem.as_bytes())?;
    written.push("ca.crt".to_string());
    write_file_600(&out_dir.join("ca.key"), ca_bundle.ca_key_pem.as_bytes())?;
    written.push("ca.key".to_string());
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// テスト用の鍵（固定長 32 バイト）。
    fn test_key() -> Vec<u8> {
        (0u8..32).collect()
    }

    /// 暗号化→開封の往復（複数チャンクと空を含む）。
    #[test]
    fn encrypt_decrypt_roundtrip() -> Result<()> {
        let key = test_key();
        let plain: Vec<u8> = (0..(CHUNK_PLAIN_BYTES + 123))
            .map(|i| (i % 251) as u8)
            .collect();
        let enc = encrypt_bytes(&key, "run1", "ledger", &plain)?;
        assert_eq!(enc.len() as u64, encrypted_len(plain.len() as u64));
        let back = decrypt_bytes(&key, "run1", "ledger", &enc, plain.len())?;
        assert_eq!(back, plain);
        // 空も往復する。
        let enc_empty = encrypt_bytes(&key, "run1", "ledger", &[])?;
        assert_eq!(
            decrypt_bytes(&key, "run1", "ledger", &enc_empty, 0)?,
            Vec::<u8>::new()
        );
        Ok(())
    }

    /// AAD が違う（別コンポーネント・別世代）と開封できないこと。
    #[test]
    fn aad_mismatch_rejected() -> Result<()> {
        let key = test_key();
        let enc = encrypt_bytes(&key, "run1", "ledger", b"hello")?;
        assert!(decrypt_bytes(&key, "run1", "keystore", &enc, 5).is_err());
        assert!(decrypt_bytes(&key, "run2", "ledger", &enc, 5).is_err());
        Ok(())
    }

    /// 暗号文の改ざんが検出されること。
    #[test]
    fn tampered_chunk_rejected() -> Result<()> {
        let key = test_key();
        let mut enc = encrypt_bytes(&key, "run1", "ledger", b"hello world")?;
        let last = enc.len() - 1;
        enc[last] ^= 0xff;
        assert!(decrypt_bytes(&key, "run1", "ledger", &enc, 11).is_err());
        Ok(())
    }

    /// 復旧エンベロープの往復と、パスフレーズ違いの拒否。
    #[test]
    fn recovery_envelope_roundtrip() -> Result<()> {
        let bk = test_key();
        let envelope = build_recovery_envelope("correct horse", "run9", "bWFzdGVy", &bk)?;
        let (master, key) = open_recovery_envelope("correct horse", "run9", &envelope)?;
        assert_eq!(master, "bWFzdGVy");
        assert_eq!(key, bk);
        assert!(open_recovery_envelope("wrong", "run9", &envelope).is_err());
        assert!(open_recovery_envelope("correct horse", "runX", &envelope).is_err());
        Ok(())
    }

    /// HKDF の決定性と長さ。
    #[test]
    fn hkdf_is_deterministic() {
        let a = hkdf_sha256(b"salt", b"ikm", b"info", 32);
        let b = hkdf_sha256(b"salt", b"ikm", b"info", 32);
        assert_eq!(a, b);
        assert_eq!(a.len(), 32);
        let c = hkdf_sha256(b"salt", b"ikm", b"other", 32);
        assert_ne!(a, c);
    }
}
