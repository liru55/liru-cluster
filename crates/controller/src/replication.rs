//! 台帳レプリケーション（マスター→スレーブ）の実装。
//!
//! 方式は PHASE1.md「コントローラのマスター／スレーブ配置案」の採用案：
//! **WAL 配送＋定期スナップショット**。マスターの台帳を WAL モードで持ち、
//! 配送ループが新しい WAL フレームをスレーブへ送る。WAL がしきい値を
//! 超えた場合と、配送の世代がずれた場合は、チェックポイント済みの
//! 台帳ファイルごと送り直して再同期する。
//!
//! 正しさの要点：
//! - マスターの台帳への書き込みは、すべて単一接続＋Mutex の内側で起きる。
//!   配送側も同じ Mutex を取ってから WAL を読むため、読む範囲は常に
//!   コミット済みフレームの境界で切れている（中途半端なフレームを送らない）。
//! - チェックポイントは配送側だけが実行する（台帳側の自動チェックポイントは
//!   切ってある）。未配送フレームが先に畳まれて消えることはない。
//! - スナップショットは「チェックポイント直後の DB ファイルの複写」であり、
//!   VACUUM のような再構築はしない。WAL フレームはページ番号で本体ファイルを
//!   指すため、本体の物理配置がマスターと一致していることが前提になる。
//! - スレーブは複製ファイルへ SQLite 接続を直接開かない。読み取りは
//!   一時コピー経由で行い、本体ファイルは追記（WAL）と置換（スナップショット）
//!   だけで触る。開いた接続が閉じるときの自動チェックポイントで
//!   複製 WAL が消え、オフセット管理が壊れるのを防ぐため。
//! - 鍵束（CA 証明書と鍵）は台帳とは別に、同じ mTLS チャネルで複製する
//!   （PHASE1.md「鍵の置き場」）。平文の鍵を台帳・ログには出さない。
//!
//! 自動フェイルオーバーは範囲外。切替は手動（`promote` サブコマンドと
//! PHASE2.md の手順）で行う。

use anyhow::{Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use liru_cluster_common::config::ControllerConfig;
use liru_cluster_common::http;
use liru_cluster_common::identity::CONTROLLER_NAME;
use liru_cluster_common::types::{KeyBundle, KeyStoreBundle, SnapshotData, WalChunk};

use crate::ca;
use crate::keys::KeyStore;
use crate::ledger::Ledger;

/// 配送ループの 1 回分の判断。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShipPlan {
    /// 送るものは無い。
    Idle,
    /// WAL の未配送分を送る。
    ShipWal {
        /// 開始オフセット（バイト）。
        offset: u64,
        /// 送る長さ（バイト）。
        len: u64,
    },
    /// スナップショットで再同期する。
    Snapshot,
}

/// WAL の現在サイズと配送済みオフセットから、次の配送方法を決める純粋関数。
///
/// - 再同期が要求されている、WAL が配送済み位置より縮んだ（想定外の
///   チェックポイントが起きた）、WAL がしきい値を超えた場合は Snapshot。
/// - それ以外で未配送分があれば ShipWal、無ければ Idle。
pub fn plan_ship(
    wal_size: u64,
    shipped_offset: u64,
    force_snapshot: bool,
    threshold_bytes: u64,
) -> ShipPlan {
    if force_snapshot || wal_size < shipped_offset || wal_size > threshold_bytes {
        return ShipPlan::Snapshot;
    }
    if wal_size > shipped_offset {
        return ShipPlan::ShipWal {
            offset: shipped_offset,
            len: wal_size - shipped_offset,
        };
    }
    ShipPlan::Idle
}

/// ファイルのバイト数を返す。無い場合は 0。
fn file_len(path: &std::path::Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// ファイルの指定範囲を読む。
fn read_range(path: &std::path::Path, offset: u64, len: u64) -> Result<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("ファイルを開けません: {}", path.display()))?;
    file.seek(SeekFrom::Start(offset))
        .context("WAL の読み取り位置を移せません")?;
    let mut buf = vec![0u8; len as usize];
    file.read_exact(&mut buf)
        .context("WAL の読み取りに失敗しました")?;
    Ok(buf)
}

/// マスター側の配送状態。
struct Shipper {
    /// 現在の複製世代。スナップショットを取り直すたびに増える。
    generation: u64,
    /// 現在の WAL で配送済みのオフセット。
    shipped_offset: u64,
    /// 次回はスナップショットで再同期すべきか。
    force_snapshot: bool,
    /// 配送済みの鍵束（JSON 文字列）。内容が変わったら送り直す。
    shipped_keystore_json: Option<String>,
}

/// 配送ループ本体。マスターの `serve` から tokio タスクとして起動する。
///
/// スレーブへ届かない間はログを出して間隔を置いて再試行するだけで、
/// マスター本来の処理（報告の受け付けや配置操作）は止めない。
pub async fn run_shipper(
    ledger: Arc<Mutex<Ledger>>,
    keys: Arc<Mutex<KeyStore>>,
    client_tls: Arc<rustls::ClientConfig>,
    config: ControllerConfig,
) {
    let mut shipper = Shipper {
        generation: 0,
        shipped_offset: 0,
        force_snapshot: true,
        shipped_keystore_json: None,
    };
    let interval = Duration::from_secs(config.replication_interval_secs.max(1));
    let mut ticker = tokio::time::interval(interval);
    loop {
        ticker.tick().await;
        if let Err(err) = shipper.tick(&ledger, &keys, &client_tls, &config).await {
            eprintln!(
                "liru-cluster-controller: レプリケーション配送に失敗しました: {:#}",
                err
            );
        }
    }
}

impl Shipper {
    /// 配送を 1 回分進める。
    async fn tick(
        &mut self,
        ledger: &Arc<Mutex<Ledger>>,
        keys: &Arc<Mutex<KeyStore>>,
        client_tls: &Arc<rustls::ClientConfig>,
        config: &ControllerConfig,
    ) -> Result<()> {
        // 鍵束（ボリューム鍵ストア）は台帳とは独立に、内容が変わった
        // ときだけ送る。初回は必ず送る（スレーブ側の初期状態を揃える）。
        self.ship_keystore_if_changed(keys, client_tls, config)
            .await?;
        let wal_size = file_len(&config.ledger_wal_path());
        match plan_ship(
            wal_size,
            self.shipped_offset,
            self.force_snapshot,
            config.wal_threshold_bytes,
        ) {
            ShipPlan::Idle => Ok(()),
            ShipPlan::ShipWal { offset, len } => {
                // 台帳ロックを持ったまま WAL を読む。書き込みはすべて
                // 同じロックの内側で起きるため、ここで読む範囲には
                // 書きかけのフレームが混ざらない。
                let data = {
                    let _guard = ledger.lock().expect("台帳ロックが壊れています");
                    read_range(&config.ledger_wal_path(), offset, len)?
                };
                let chunk = WalChunk {
                    generation: self.generation,
                    offset,
                    data_b64: BASE64.encode(&data),
                };
                let status =
                    post_to_slave(client_tls, config, "/api/replication/wal", &chunk).await?;
                match status {
                    200 => {
                        self.shipped_offset = offset + len;
                        Ok(())
                    }
                    // 世代・オフセットの不一致。次回スナップショットで合わせ直す。
                    409 => {
                        self.force_snapshot = true;
                        Ok(())
                    }
                    other => Err(anyhow::anyhow!(
                        "スレーブが WAL 配送にステータス {} を返しました",
                        other
                    )),
                }
            }
            ShipPlan::Snapshot => {
                let generation = self.generation + 1;
                // チェックポイント→本体ファイル読み→鍵読みを、台帳ロックの
                // 内側でまとめて行う（この間の書き込みは無い）。
                let (db_bytes, keys) = {
                    let mut guard = ledger.lock().expect("台帳ロックが壊れています");
                    guard.checkpoint_truncate()?;
                    let db_bytes =
                        std::fs::read(config.ledger_path()).context("台帳ファイルを読めません")?;
                    let keys = KeyBundle {
                        ca_cert_pem: std::fs::read_to_string(config.ca_cert_path())
                            .context("CA 証明書を読めません")?,
                        ca_key_pem: std::fs::read_to_string(config.ca_key_path())
                            .context("CA 鍵を読めません")?,
                    };
                    (db_bytes, keys)
                };
                // 鍵→スナップショットの順で送る。どちらも冪等で、
                // 途中で失敗したら次回まとめて送り直す。
                let status =
                    post_to_slave(client_tls, config, "/api/replication/keys", &keys).await?;
                if status != 200 {
                    return Err(anyhow::anyhow!(
                        "スレーブが鍵複製にステータス {} を返しました",
                        status
                    ));
                }
                let snapshot = SnapshotData {
                    generation,
                    data_b64: BASE64.encode(&db_bytes),
                };
                let status =
                    post_to_slave(client_tls, config, "/api/replication/snapshot", &snapshot)
                        .await?;
                if status != 200 {
                    return Err(anyhow::anyhow!(
                        "スレーブがスナップショットにステータス {} を返しました",
                        status
                    ));
                }
                self.generation = generation;
                self.shipped_offset = 0;
                self.force_snapshot = false;
                Ok(())
            }
        }
    }
}

impl Shipper {
    /// 鍵束の内容が前回配送分から変わっていたら、スレーブへ送る。
    ///
    /// 鍵束には平文のデータ鍵は含まれない（マスター鍵とラップ済み鍵のみ）。
    /// 配送は冪等で、失敗したら次回また送り直す。
    async fn ship_keystore_if_changed(
        &mut self,
        keys: &Arc<Mutex<KeyStore>>,
        client_tls: &Arc<rustls::ClientConfig>,
        config: &ControllerConfig,
    ) -> Result<()> {
        let bundle = {
            let guard = keys.lock().expect("鍵ストアロックが壊れています");
            guard.export_bundle()?
        };
        let json = serde_json::to_string(&bundle).context("鍵束の JSON 化に失敗しました")?;
        if self.shipped_keystore_json.as_deref() == Some(json.as_str()) {
            return Ok(());
        }
        let status =
            post_to_slave(client_tls, config, "/api/replication/keystore", &bundle).await?;
        if status != 200 {
            return Err(anyhow::anyhow!(
                "スレーブが鍵束配送にステータス {} を返しました",
                status
            ));
        }
        self.shipped_keystore_json = Some(json);
        Ok(())
    }
}

/// スレーブへ JSON を POST し、ステータスを返す。
async fn post_to_slave<T: Serialize>(
    client_tls: &Arc<rustls::ClientConfig>,
    config: &ControllerConfig,
    path: &str,
    body: &T,
) -> Result<u16> {
    let ip_text = config
        .slave_ip
        .as_deref()
        .context("スレーブの IP が設定されていません")?;
    let ip: IpAddr = ip_text
        .parse()
        .with_context(|| format!("スレーブの IP が不正です: {}", ip_text))?;
    // スレーブのサーバ証明書は CN / SAN が `liru-controller` と自 IP で
    // 発行される（マスター自身の証明書と同じ決め）。検証名はそちらに合わせる。
    let port = config.slave_port.unwrap_or(47620);
    let (status, _body) =
        http::post_json(client_tls.clone(), ip, port, CONTROLLER_NAME, path, body)
            .await
            .context("スレーブへ届きません")?;
    Ok(status)
}

/// WAL 適用時の失敗の切り分け。
#[derive(Debug)]
pub enum ApplyError {
    /// 世代やオフセットが合わない。マスターはスナップショットで再同期すべき。
    Conflict(String),
    /// それ以外の失敗。
    Other(anyhow::Error),
}

impl std::fmt::Display for ApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApplyError::Conflict(message) => write!(f, "複製の状態が合いません: {}", message),
            ApplyError::Other(err) => write!(f, "{:#}", err),
        }
    }
}

impl std::error::Error for ApplyError {}

impl From<anyhow::Error> for ApplyError {
    fn from(err: anyhow::Error) -> Self {
        ApplyError::Other(err)
    }
}

/// スレーブ側の複製状態ファイル（世代と適用済み WAL 長）。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReplicaStateFile {
    /// 現在の複製世代。
    generation: u64,
    /// 適用済み WAL の長さ（バイト）。
    wal_len: u64,
}

/// スレーブ側の複製ストア。
///
/// 複製ファイル（台帳 DB とその WAL）への変更はすべてこの型の
/// Mutex の内側で行う。読み取りは一時コピー経由（[`ReplicaStore::with_read_ledger`]）。
pub struct ReplicaStore {
    /// パス解決用のコントローラ設定（state_dir を使う）。
    config: ControllerConfig,
    /// 世代と適用済み WAL 長。ファイル操作と常に一緒に更新する。
    inner: Mutex<ReplicaStateFile>,
}

impl ReplicaStore {
    /// 複製ストアを開く。状態ファイルがあれば読み、WAL 長は実ファイルに合わせる。
    pub fn open(config: &ControllerConfig) -> Result<Self> {
        std::fs::create_dir_all(&config.state_dir).context("状態ディレクトリを作れません")?;
        let mut state = std::fs::read_to_string(config.replication_state_path())
            .ok()
            .and_then(|text| serde_json::from_str::<ReplicaStateFile>(&text).ok())
            .unwrap_or(ReplicaStateFile {
                generation: 0,
                wal_len: 0,
            });
        // WAL の実長が正。状態ファイル側だけ進んでいる（書込み途中の
        // クラッシュ等）場合は、実長に合わせてマスターへ再同期させる。
        state.wal_len = file_len(&config.ledger_wal_path());
        Ok(ReplicaStore {
            config: config.clone(),
            inner: Mutex::new(state),
        })
    }

    /// 状態ファイルを書き出す（呼び出し側でロック保持済みの前提）。
    fn persist(&self, state: &ReplicaStateFile) -> Result<()> {
        let text = serde_json::to_string(state).context("複製状態の JSON 化に失敗しました")?;
        let tmp = self.config.state_dir.join("replication-state.json.tmp");
        std::fs::write(&tmp, text).context("複製状態を書けません")?;
        std::fs::rename(&tmp, self.config.replication_state_path())
            .context("複製状態の置き換えに失敗しました")?;
        Ok(())
    }

    /// スナップショットを適用する（複製 DB の置き換え＋WAL の初期化）。
    pub fn apply_snapshot(&self, generation: u64, db_bytes: &[u8]) -> Result<()> {
        let mut state = self.inner.lock().expect("複製ロックが壊れています");
        let tmp = self.config.state_dir.join("ledger.db.ship-tmp");
        std::fs::write(&tmp, db_bytes).context("スナップショットを書けません")?;
        std::fs::rename(&tmp, self.config.ledger_path())
            .context("複製台帳の置き換えに失敗しました")?;
        // 旧世代の WAL と共有メモリは捨てる（新しい本体とは対応しない）。
        let _ = std::fs::remove_file(self.config.ledger_wal_path());
        let _ = std::fs::remove_file(self.config.state_dir.join("ledger.db-shm"));
        state.generation = generation;
        state.wal_len = 0;
        self.persist(&state)?;
        Ok(())
    }

    /// WAL フレーム列を複製 WAL の末尾へ追加する。
    ///
    /// 世代とオフセットが現在の複製状態と一致する場合だけ適用する。
    /// ずれている場合は [`ApplyError::Conflict`] を返し、
    /// マスター側にスナップショットでの再同期を促す。
    pub fn apply_wal(
        &self,
        generation: u64,
        offset: u64,
        data: &[u8],
    ) -> std::result::Result<(), ApplyError> {
        use std::io::Write;
        let mut state = self.inner.lock().expect("複製ロックが壊れています");
        if generation != state.generation {
            return Err(ApplyError::Conflict(format!(
                "世代が違います (slave={}, master={})",
                state.generation, generation
            )));
        }
        if offset != state.wal_len {
            return Err(ApplyError::Conflict(format!(
                "オフセットが違います (slave={}, master={})",
                state.wal_len, offset
            )));
        }
        let wal_path = self.config.ledger_wal_path();
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&wal_path)
            .with_context(|| format!("複製 WAL を開けません: {}", wal_path.display()))?;
        file.write_all(data)
            .context("複製 WAL への追記に失敗しました")?;
        file.sync_all().context("複製 WAL の同期に失敗しました")?;
        state.wal_len += data.len() as u64;
        self.persist(&state)?;
        Ok(())
    }

    /// 鍵束を適用する（CA 証明書は通常権限、CA 鍵は 0600 で置く）。
    pub fn apply_keys(&self, keys: &KeyBundle) -> Result<()> {
        let _guard = self.inner.lock().expect("複製ロックが壊れています");
        ca::write_public(&self.config.ca_cert_path(), &keys.ca_cert_pem)?;
        ca::write_secret(&self.config.ca_key_path(), &keys.ca_key_pem)?;
        Ok(())
    }

    /// ボリューム鍵ストアの鍵束を適用する（マスター鍵＋鍵ストアを 0600 で置く）。
    ///
    /// 昇格したスレーブが既存ボリュームを開けるようにするための複製。
    /// 検証は [`crate::keys::write_keystore_bundle`] 側で行う。
    pub fn apply_keystore(&self, bundle: &KeyStoreBundle) -> Result<()> {
        let _guard = self.inner.lock().expect("複製ロックが壊れています");
        crate::keys::write_keystore_bundle(&self.config, bundle)
    }

    /// 複製台帳の一時コピーを開き、読み取り処理を行う。
    ///
    /// 本体ファイルへ直接接続を開かないための措置（モジュール冒頭の説明参照）。
    /// コピーは処理後に消す。
    pub fn with_read_ledger<T>(&self, f: impl FnOnce(&Ledger) -> Result<T>) -> Result<T> {
        let _guard = self.inner.lock().expect("複製ロックが壊れています");
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_dir: PathBuf =
            self.config
                .state_dir
                .join(format!("replica-read-{}-{}", std::process::id(), stamp));
        std::fs::create_dir_all(&tmp_dir).context("読み取り用コピー先を作れません")?;
        let result = (|| {
            std::fs::copy(self.config.ledger_path(), tmp_dir.join("ledger.db"))
                .context("複製台帳のコピーに失敗しました")?;
            let wal_path = self.config.ledger_wal_path();
            if wal_path.exists() {
                std::fs::copy(&wal_path, tmp_dir.join("ledger.db-wal"))
                    .context("複製 WAL のコピーに失敗しました")?;
            }
            let ledger = Ledger::open(&tmp_dir.join("ledger.db"))?;
            f(&ledger)
        })();
        let _ = std::fs::remove_dir_all(&tmp_dir);
        result
    }

    /// 複製台帳の本体ファイルが既にあるか（初回スナップショット前は false）。
    pub fn has_replica(&self) -> bool {
        self.config.ledger_path().exists()
    }

    /// 現在の複製世代を返す（状態表示用）。
    pub fn generation(&self) -> u64 {
        self.inner
            .lock()
            .expect("複製ロックが壊れています")
            .generation
    }
}

/// 昇格時に設定ファイルを書き換える純粋関数。
///
/// - `mode` を `master` にする（行が無ければ先頭へ足す）。
/// - 旧スレーブ指定（slave_name / slave_ip / slave_port）はコメントアウトして残す
///   （旧マスターが復帰したときに、新スレーブとして再設定するための手がかり）。
pub fn rewrite_config_for_promotion(text: &str) -> String {
    let mut out = String::new();
    let mut mode_written = false;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("slave_name")
            || trimmed.starts_with("slave_ip")
            || trimmed.starts_with("slave_port")
        {
            out.push_str("# 昇格時に外した旧スレーブ指定（復帰時に再設定する）: ");
            out.push_str(line);
            out.push('\n');
        } else if trimmed.starts_with("mode") {
            out.push_str("mode = \"master\"\n");
            mode_written = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !mode_written {
        out = format!("mode = \"master\"\n{}", out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use liru_cluster_common::types::{ContainerInfo, NodeReport};

    /// テスト用の一時ディレクトリ（ca.rs のテストと同じ最小実装）。
    struct TempDir(PathBuf);

    impl TempDir {
        /// 一意な一時ディレクトリを作る。
        fn new() -> Self {
            let mut path = std::env::temp_dir();
            path.push(format!(
                "liru-cluster-repl-test-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            std::fs::create_dir_all(&path).expect("一時ディレクトリを作れません");
            TempDir(path)
        }

        /// 中のパスを返す。
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// テスト用のコントローラ設定を作る。
    fn temp_config(dir: &TempDir) -> ControllerConfig {
        ControllerConfig {
            state_dir: dir.path().to_path_buf(),
            bind_ip: "100.64.0.1".to_string(),
            port: 47620,
            mode: "slave".to_string(),
            self_name: None,
            slave_name: None,
            slave_ip: None,
            slave_port: None,
            replication_interval_secs: 30,
            wal_threshold_bytes: 4 * 1024 * 1024,
            cloudflare: None,
            backup: None,
        }
    }

    /// テスト用のノード報告を組み立てる。
    fn sample_report(name: &str) -> NodeReport {
        NodeReport {
            name: name.to_string(),
            tailscale_ip: "100.64.0.11".to_string(),
            docker_version: Some("26.1.5".to_string()),
            cpu_cores: 4,
            mem_bytes: 4_000_000_000,
            disk_total_bytes: 30_000_000_000,
            disk_free_bytes: 12_000_000_000,
            containers: vec![ContainerInfo {
                docker_id: "abc123".to_string(),
                name: "web".to_string(),
                image: "nginx:1.27".to_string(),
                state: "running".to_string(),
            }],
            agent_port: 47610,
            volumes: vec![],
            shard_volumes: vec![],
            boot_id: String::new(),
        }
    }

    /// 配送判断が、未配送分・再同期条件・しきい値を正しく切り分けることを確かめる。
    #[test]
    fn plan_ship_cases() {
        // 未配送分が無ければ Idle。
        assert_eq!(plan_ship(100, 100, false, 1000), ShipPlan::Idle);
        // 増えていれば ShipWal。
        assert_eq!(
            plan_ship(300, 100, false, 1000),
            ShipPlan::ShipWal {
                offset: 100,
                len: 200
            }
        );
        // 再同期要求があれば Snapshot。
        assert_eq!(plan_ship(300, 100, true, 1000), ShipPlan::Snapshot);
        // WAL が縮んでいたら Snapshot（想定外チェックポイントの検出）。
        assert_eq!(plan_ship(50, 100, false, 1000), ShipPlan::Snapshot);
        // しきい値超えは Snapshot。
        assert_eq!(plan_ship(2000, 100, false, 1000), ShipPlan::Snapshot);
    }

    /// スナップショット適用→WAL 追記→読み戻しが一通りできることを確かめる。
    #[test]
    fn replica_snapshot_and_wal_roundtrip() -> Result<()> {
        // マスター側の台帳を用意し、1 件目の報告を入れてスナップショット化する。
        let master_dir = TempDir::new();
        let master_db = master_dir.path().join("ledger.db");
        let mut master = Ledger::open(&master_db)?;
        master.upsert_node_report(&sample_report("node-a"))?;
        master.checkpoint_truncate()?;
        let snapshot = std::fs::read(&master_db)?;

        // スレーブ側へ適用する。
        let slave_dir = TempDir::new();
        let config = temp_config(&slave_dir);
        let store = ReplicaStore::open(&config)?;
        store.apply_snapshot(1, &snapshot)?;
        let names = store.with_read_ledger(|ledger| {
            Ok(ledger
                .list_nodes()?
                .iter()
                .map(|n| n.name.clone())
                .collect::<Vec<_>>())
        })?;
        assert_eq!(names, vec!["node-a".to_string()]);

        // マスターで 2 件目を書くと WAL にフレームが積まれる。それを送る。
        master.upsert_node_report(&sample_report("node-b"))?;
        let wal_bytes = std::fs::read(master_dir.path().join("ledger.db-wal"))?;
        assert!(!wal_bytes.is_empty());
        store.apply_wal(1, 0, &wal_bytes)?;
        let names = store.with_read_ledger(|ledger| {
            Ok(ledger
                .list_nodes()?
                .iter()
                .map(|n| n.name.clone())
                .collect::<Vec<_>>())
        })?;
        assert_eq!(names, vec!["node-a".to_string(), "node-b".to_string()]);

        // 世代違い・オフセット違いは Conflict になり、複製は壊れない。
        assert!(matches!(
            store.apply_wal(2, 0, b"x"),
            Err(ApplyError::Conflict(_))
        ));
        assert!(matches!(
            store.apply_wal(1, 999, b"x"),
            Err(ApplyError::Conflict(_))
        ));
        let containers = store.with_read_ledger(|ledger| ledger.list_containers())?;
        assert_eq!(containers.len(), 2);
        Ok(())
    }

    /// 昇格時の設定書き換えが、mode と旧スレーブ指定を正しく扱うことを確かめる。
    #[test]
    fn promotion_rewrite() {
        let before = "state_dir = \"/var/lib/liru-cluster-controller\"\nmode = \"slave\"\nslave_ip = \"100.64.0.10\"\nslave_port = 47620\n";
        let after = rewrite_config_for_promotion(before);
        assert!(after.contains("mode = \"master\""));
        assert!(!after.lines().any(|l| l.starts_with("slave_ip")));
        assert!(after.contains("# 昇格時に外した旧スレーブ指定"));
        // mode 行が無い場合は先頭へ足される。
        let after2 = rewrite_config_for_promotion("state_dir = \"/x\"\n");
        assert!(after2.starts_with("mode = \"master\"\n"));
    }
}
