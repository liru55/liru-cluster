//! 設定ファイル（TOML）の読み込み。
//!
//! ノード名・IP・ポート・状態ディレクトリといった固有情報は、
//! すべて設定ファイル側に置き、コードには直書きしない（公開前提の作り方）。

use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// コントローラの設定。
#[derive(Debug, Clone, Deserialize)]
pub struct ControllerConfig {
    /// 台帳 DB・CA・サーバ証明書を置く状態ディレクトリ。
    pub state_dir: PathBuf,
    /// 待ち受ける IP（Tailscale インターフェースの IP を指定する）。
    pub bind_ip: String,
    /// 待ち受けポート。省略時は 47620。
    #[serde(default = "default_controller_port")]
    pub port: u16,
    /// 動作モード（`master` / `slave`）。省略時は `master`。
    ///
    /// スレーブは台帳の複製を持って読み取りだけを担い、
    /// 昇格（promote）でマスターになる（PHASE1.md のマスター／スレーブ案）。
    #[serde(default = "default_mode")]
    pub mode: String,
    /// 自ノードの名前。台帳の role 付け（controller-master 等）に使う。省略可。
    #[serde(default)]
    pub self_name: Option<String>,
    /// レプリケーション先スレーブのノード名（マスター用）。省略可。
    #[serde(default)]
    pub slave_name: Option<String>,
    /// レプリケーション先スレーブの IP（マスター用）。
    /// これが無いマスターはレプリケーションを行わない。
    #[serde(default)]
    pub slave_ip: Option<String>,
    /// レプリケーション先スレーブのポート（マスター用）。省略時はコントローラ既定ポート。
    #[serde(default)]
    pub slave_port: Option<u16>,
    /// レプリケーションの配送間隔（秒）。省略時は 30。
    #[serde(default = "default_replication_interval")]
    pub replication_interval_secs: u64,
    /// WAL がこのバイト数を超えたら、スナップショットで再同期する。省略時は 4MiB。
    #[serde(default = "default_wal_threshold_bytes")]
    pub wal_threshold_bytes: u64,
    /// Cloudflare Tunnel 内部連携の設定（フェーズ3後半、DESIGN.md 第7節）。
    ///
    /// 節自体が無ければ連携は無効で、公開指定のある配置は警告付きで
    /// 通常どおり配置される（トンネル・DNS は触らない）。
    #[serde(default)]
    pub cloudflare: Option<CloudflareConfig>,
    /// バックアップの設定（フェーズ4、DESIGN.md 第6節）。
    ///
    /// 節自体が無ければバックアップ機能は無効で、API は「未設定」を返す。
    #[serde(default)]
    pub backup: Option<BackupConfig>,
}

/// バックアップ（Wasabi への退避）の設定。フェーズ4。
///
/// 認証情報そのものは設定ファイルに書かず、CSV ファイルのパスだけを持つ
/// （レジストリ用スクリプトと同じ CSV 形式：User Name / Access Key /
/// Secret Key。値は台帳にもログにも出さない）。
/// 接続先をベンダー固有にしないため、エンドポイントとリージョンは
/// 設定で差し替えられる形にする（DESIGN.md 第6節の期限の注意）。
#[derive(Debug, Clone, Deserialize)]
pub struct BackupConfig {
    /// S3 エンドポイント（例: `https://s3.eu-central-1.wasabisys.com`）。
    pub endpoint: String,
    /// リージョン（例: `eu-central-1`）。署名に使う。
    pub region: String,
    /// 退避先バケット名。
    pub bucket: String,
    /// バケット内の接頭辞。省略時は `backups`。
    #[serde(default = "default_backup_prefix")]
    pub prefix: String,
    /// 認証情報 CSV のパス（0600 で置く前提）。
    pub credentials_file: PathBuf,
    /// 保持するバックアップ世代数。省略時は 7。
    #[serde(default = "default_backup_keep_runs")]
    pub keep_runs: usize,
    /// 復旧エンベロープ用のパスフレーズファイル（任意、0600）。
    ///
    /// 指定があり、ファイルが存在する場合だけ、各世代に
    /// 「マスター鍵とバックアップ鍵をパスフレーズで暗号化した包み」
    /// （recovery-envelope）を付ける。これがあると、コントローラと
    /// スレーブの両方を失っても、パスフレーズだけで Wasabi から
    /// 立て直せる。パスフレーズそのものは運用者が別途保管する。
    #[serde(default)]
    pub recovery_passphrase_file: Option<PathBuf>,
}

/// バックアップ接頭辞の既定値。
fn default_backup_prefix() -> String {
    "backups".to_string()
}

/// 保持世代数の既定値。
fn default_backup_keep_runs() -> usize {
    7
}

/// Cloudflare API 連携の設定。
///
/// API トークンそのものは設定ファイルに書かず、ファイルパスだけを持ち、
/// 実行時に読む（トークンは 0600 の別ファイルに置く前提。台帳にも書かない）。
#[derive(Debug, Clone, Deserialize)]
pub struct CloudflareConfig {
    /// API トークンを置いたファイルのパス（中身はトークン 1 行）。
    pub api_token_file: PathBuf,
    /// Cloudflare のアカウント ID。
    pub account_id: String,
    /// 管理対象ゾーンの ID。
    pub zone_id: String,
    /// 管理対象ゾーン名（例: `example.com`）。公開ホスト名の検証に使う。
    pub zone_name: String,
}

/// コントローラの既定ポート。
fn default_controller_port() -> u16 {
    47620
}

/// 動作モードの既定値。
fn default_mode() -> String {
    "master".to_string()
}

/// レプリケーション配送間隔の既定値（秒）。
fn default_replication_interval() -> u64 {
    30
}

/// WAL 再同期しきい値の既定値（バイト）。
fn default_wal_threshold_bytes() -> u64 {
    4 * 1024 * 1024
}

/// エージェントの設定。
#[derive(Debug, Clone, Deserialize)]
pub struct AgentConfig {
    /// クラスタ内でのノード名。
    pub name: String,
    /// 鍵・CSR・証明書を置く状態ディレクトリ。
    pub state_dir: PathBuf,
    /// 待ち受ける IP（Tailscale インターフェースの IP を指定する）。
    pub bind_ip: String,
    /// 待ち受けポート。省略時は 47610。
    #[serde(default = "default_agent_port")]
    pub port: u16,
    /// コントローラの IP。
    pub controller_ip: String,
    /// コントローラのポート。省略時は 47620。
    #[serde(default = "default_controller_port")]
    pub controller_port: u16,
    /// 定期報告の間隔（秒）。省略時は 60。
    #[serde(default = "default_report_interval")]
    pub report_interval_secs: u64,
    /// ボリューム実体を置くディレクトリ（フェーズ3）。省略時は
    /// 状態ディレクトリ配下の `volumes`。
    ///
    /// 中身のレイアウトは `<dir>/<名前>` がマウントポイント、
    /// `<dir>/.backing/<名前>.luks` が LUKS の実体ファイル、
    /// `<dir>/.tmp/<名前>` が一時マウント先。
    #[serde(default)]
    pub volumes_dir: Option<PathBuf>,
    /// cloudflared バイナリのパス（フェーズ3後半、トンネル常駐用）。
    /// 省略時は `/usr/local/bin/cloudflared`。
    #[serde(default)]
    pub cloudflared_path: Option<PathBuf>,
}

/// エージェントの既定ポート。
fn default_agent_port() -> u16 {
    47610
}

/// 定期報告間隔の既定値（秒）。
fn default_report_interval() -> u64 {
    60
}

/// TOML ファイルを読み、指定した型へ変換する共通処理。
fn load_toml<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("設定ファイルを読めません: {}", path.display()))?;
    toml::from_str(&text)
        .with_context(|| format!("設定ファイルの形式が不正です: {}", path.display()))
}

impl ControllerConfig {
    /// 指定パスの TOML からコントローラ設定を読む。
    pub fn load(path: &Path) -> Result<Self> {
        load_toml(path)
    }

    /// 台帳 DB のパス。
    pub fn ledger_path(&self) -> PathBuf {
        self.state_dir.join("ledger.db")
    }

    /// 台帳 DB の WAL ファイルのパス（SQLite が `ledger.db` の横に作る）。
    pub fn ledger_wal_path(&self) -> PathBuf {
        self.state_dir.join("ledger.db-wal")
    }

    /// スレーブ側のレプリケーション状態ファイルのパス。
    ///
    /// 複製の世代と、適用済み WAL の長さを記録する（台帳とは別管理）。
    pub fn replication_state_path(&self) -> PathBuf {
        self.state_dir.join("replication-state.json")
    }

    /// スレーブとして動く設定かどうか。
    pub fn is_slave(&self) -> bool {
        self.mode == "slave"
    }

    /// CA 証明書（PEM）のパス。
    pub fn ca_cert_path(&self) -> PathBuf {
        self.state_dir.join("ca.crt")
    }

    /// CA 鍵（PEM）のパス。0600 で置く前提。
    pub fn ca_key_path(&self) -> PathBuf {
        self.state_dir.join("ca.key")
    }

    /// コントローラ自身のサーバ証明書（PEM）のパス。
    pub fn server_cert_path(&self) -> PathBuf {
        self.state_dir.join("server.crt")
    }

    /// コントローラ自身のサーバ鍵（PEM）のパス。
    pub fn server_key_path(&self) -> PathBuf {
        self.state_dir.join("server.key")
    }

    /// コントローラがエージェントへ接続するときに使うクライアント証明書（PEM）のパス。
    ///
    /// サーバ証明書とは用途（EKU）が違うため分けて持つ。
    /// CN は `liru-controller` で、エージェント側はこの名前で接続元を識別する。
    pub fn client_cert_path(&self) -> PathBuf {
        self.state_dir.join("client.crt")
    }

    /// コントローラのクライアント鍵（PEM）のパス。0600 で置く前提。
    pub fn client_key_path(&self) -> PathBuf {
        self.state_dir.join("client.key")
    }
}

impl AgentConfig {
    /// 指定パスの TOML からエージェント設定を読む。
    pub fn load(path: &Path) -> Result<Self> {
        load_toml(path)
    }

    /// ノード鍵（PEM）のパス。0600 で置く前提。
    pub fn key_path(&self) -> PathBuf {
        self.state_dir.join("node.key")
    }

    /// CSR（PEM）のパス。登録（TOFU）時にコントローラへ渡す。
    pub fn csr_path(&self) -> PathBuf {
        self.state_dir.join("node.csr")
    }

    /// 発行されたノード証明書（PEM）のパス。
    pub fn cert_path(&self) -> PathBuf {
        self.state_dir.join("node.crt")
    }

    /// CA 証明書（PEM）のパス。コントローラから受け取って置く。
    pub fn ca_cert_path(&self) -> PathBuf {
        self.state_dir.join("ca.crt")
    }

    /// ボリューム実体を置くディレクトリ（設定が無ければ状態ディレクトリ配下）。
    pub fn volumes_dir(&self) -> PathBuf {
        self.volumes_dir
            .clone()
            .unwrap_or_else(|| self.state_dir.join("volumes"))
    }

    /// ボリュームのマウントポイント（`<volumes_dir>/<名前>`）。
    pub fn volume_mount_path(&self, name: &str) -> PathBuf {
        self.volumes_dir().join(name)
    }

    /// ボリュームの LUKS 実体ファイル（`<volumes_dir>/.backing/<名前>.luks`）。
    pub fn volume_backing_path(&self, name: &str) -> PathBuf {
        self.volumes_dir()
            .join(".backing")
            .join(format!("{}.luks", name))
    }

    /// ボリュームの一時マウント先（`<volumes_dir>/.tmp/<名前>`）。
    pub fn volume_temp_mount_path(&self, name: &str) -> PathBuf {
        self.volumes_dir().join(".tmp").join(name)
    }

    /// シャードボリュームの登録簿ファイル（状態ディレクトリ内）。
    ///
    /// どのシャードボリュームがこのノードにあり、自分が主／複製のどちらで、
    /// 相手ノードが誰かを記録する。データ鍵はここには書かない
    /// （鍵は open のたびにコントローラから受け取る）。
    pub fn shard_registry_path(&self) -> PathBuf {
        self.state_dir.join("shard-volumes.json")
    }

    /// シャード実体の置き場（`<volumes_dir>/.shards/<名前>/`）。
    ///
    /// 中は `<ファイルID>/<番号>.shard` の形で、暗号化済みシャードを置く。
    pub fn shard_store_dir(&self, name: &str) -> PathBuf {
        self.volumes_dir().join(".shards").join(name)
    }

    /// シャード実体 1 個のパス（`<volumes_dir>/.shards/<名前>/<ファイルID>/<番号>.shard`）。
    pub fn shard_chunk_path(&self, name: &str, file_id: u64, index: u64) -> PathBuf {
        self.shard_store_dir(name)
            .join(file_id.to_string())
            .join(format!("{}.shard", index))
    }

    /// cloudflared バイナリのパス（設定が無ければ既定の置き場）。
    pub fn cloudflared_path(&self) -> PathBuf {
        self.cloudflared_path
            .clone()
            .unwrap_or_else(|| PathBuf::from("/usr/local/bin/cloudflared"))
    }

    /// ノードトンネルのトークンファイルのパス（状態ディレクトリ配下、0600）。
    ///
    /// トークンそのものはコントローラから受け取るたびに書き直し、
    /// 台帳にも設定ファイルにも残さない（DESIGN.md 第7節）。
    pub fn tunnel_token_path(&self) -> PathBuf {
        self.state_dir.join("cloudflared").join("token")
    }

    /// チャンク索引 DB の置き場（`<volumes_dir>/.shardindex/<名前>.sqlite3`）。
    ///
    /// そのノードが保持するチャンクの索引（ファイル ID・番号・大きさ・
    /// ハッシュ）を SQLite で持つ。置き場（`.shards/`）の外に置くのは、
    /// バックアップの退避 tar が置き場を対象にするためで、索引は
    /// 再構築可能な派生データとして退避対象にしない
    /// （CHUNK-DB-DESIGN.md 参照）。
    pub fn shard_index_path(&self, name: &str) -> PathBuf {
        self.volumes_dir()
            .join(".shardindex")
            .join(format!("{}.sqlite3", name))
    }

    /// ライトバックジャーナルの置き場（`<volumes_dir>/.shardjournal/<名前>.journal`）。
    ///
    /// 未反映の書き込み（暗号化済みチャンク）を追記するファイル。
    /// 置き場（`.shards/`）の外に置くのは索引 DB と同じ理由で、
    /// バックアップの退避 tar の対象にしない（close 時は必ず空に
    /// なるため、退避・復元にジャーナルは要らない）。
    /// 設計は SHARD-WRITEBACK.md 参照。
    pub fn shard_journal_path(&self, name: &str) -> PathBuf {
        self.volumes_dir()
            .join(".shardjournal")
            .join(format!("{}.journal", name))
    }

    /// 直接書き込み（大きいチャンク）のステージング置き場
    /// （`<volumes_dir>/.shardstaging/<名前>/`）。
    ///
    /// 大きいチャンクの実体は、ジャーナルを経由せずまずここへ
    /// 書かれ、反映時に fsync 済みになってから実体の置き場へ
    /// rename で繰り入れられる（SHARD-DIRECT-WRITE-DESIGN.md）。
    /// 置き場（`.shards/`）の外に置くのはジャーナル・索引 DB と
    /// 同じ理由で、バックアップの退避 tar の対象にしない
    /// （close 時は必ず空になる）。
    pub fn shard_staging_dir(&self, name: &str) -> PathBuf {
        self.volumes_dir().join(".shardstaging").join(name)
    }

    /// ステージング中の実体 1 個のパス
    /// （`<volumes_dir>/.shardstaging/<名前>/<ファイルID>/<番号>.staging`）。
    pub fn shard_staging_path(&self, name: &str, file_id: u64, index: u64) -> PathBuf {
        self.shard_staging_dir(name)
            .join(file_id.to_string())
            .join(format!("{}.staging", index))
    }

    /// 分散ボリュームの配置記録の置き場（状態ディレクトリ配下、
    /// `shard-placement/<名前>.json`）。
    ///
    /// ゲートウェイが保持する「チャンク→保持ノード」の記録で、
    /// マニフェスト保存と同じ同期点で fsync 付きで保存する
    /// （分散配置ステージ2）。実体の置き場（`.shards/`）の外に
    /// 置くのは、配置記録がゲートウェイ固有の情報であり、
    /// バックアップの退避 tar の対象にしないため。
    pub fn shard_placement_path(&self, name: &str) -> PathBuf {
        self.state_dir
            .join("shard-placement")
            .join(format!("{}.json", name))
    }

    /// 暗号化マニフェストの置き場（`<volumes_dir>/.shardmeta/<名前>.enc`）。
    ///
    /// 主ノードが書き、複製ノードは同じ暗号文をそのまま保持する。
    pub fn shard_manifest_path(&self, name: &str) -> PathBuf {
        self.volumes_dir()
            .join(".shardmeta")
            .join(format!("{}.enc", name))
    }

    /// バックアップ書き戻し中の一時ファイル（フェーズ4）。
    ///
    /// LUKS 実体と同じディレクトリに置き、確定時に rename で差し替える
    /// （同じファイルシステム内なので原子的になる）。
    pub fn volume_backup_temp_path(&self, name: &str) -> PathBuf {
        self.volumes_dir()
            .join(".backing")
            .join(format!("{}.luks.rstmp", name))
    }

    /// バックアップ作業用ディレクトリ（フェーズ4、状態ディレクトリ配下）。
    ///
    /// シャード実体の退避用 tar と、書き戻し中の一時 tar を置く。
    pub fn backup_work_dir(&self) -> PathBuf {
        self.state_dir.join("backup-work")
    }

    /// シャード実体の退避用 tar アーカイブ（バックアップ読み出し元）。
    pub fn shard_backup_archive_path(&self, name: &str) -> PathBuf {
        self.backup_work_dir().join(format!("{}.tar", name))
    }

    /// シャード実体の書き戻し中の一時 tar アーカイブ。
    pub fn shard_backup_incoming_path(&self, name: &str) -> PathBuf {
        self.backup_work_dir().join(format!("{}.tar.rstmp", name))
    }
}
