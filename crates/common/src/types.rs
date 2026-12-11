//! コントローラ⇔エージェント間でやり取りするデータ型。
//!
//! ここにある型は JSON でそのまま送受信する。
//! ノード名や IP などの固有情報はコードに持たず、値はすべて設定ファイルと
//! 実測（エージェントの収集結果）から来る。

use serde::{Deserialize, Serialize};

/// エージェントがコントローラへ送るノード報告。
///
/// 起動時の登録と、定期報告の両方で同じ形を使う。
/// `name` はクラスタ内でのノード名（設定ファイルで与える）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NodeReport {
    /// ノード名（例: 設定で与えた論理名）。
    pub name: String,
    /// Tailscale 上の IP アドレス。
    pub tailscale_ip: String,
    /// Docker の版数（`docker version` の Server 版数相当）。取得できない場合は `None`。
    pub docker_version: Option<String>,
    /// CPU コア数。
    pub cpu_cores: u32,
    /// メモリ総量（バイト）。
    pub mem_bytes: u64,
    /// ルートファイルシステムの総容量（バイト）。
    pub disk_total_bytes: u64,
    /// ルートファイルシステムの空き容量（バイト）。
    pub disk_free_bytes: u64,
    /// そのノードで Docker が把握しているコンテナの一覧。
    pub containers: Vec<ContainerInfo>,
    /// エージェントの待ち受けポート。コントローラが操作で接続するときに使う。
    ///
    /// 旧版エージェントの報告には含まれないため、欠けた場合は既定値 47610 とみなす。
    #[serde(default = "default_agent_port")]
    pub agent_port: u16,
}

/// エージェント待ち受けポートの既定値（設定ファイルの既定値と揃える）。
fn default_agent_port() -> u16 {
    47610
}

/// コンテナ 1 件分の情報。Docker Engine API の応答から抜き出した最小集合。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ContainerInfo {
    /// Docker 上のコンテナ ID。
    pub docker_id: String,
    /// コンテナ名（先頭の `/` は取り除いた形）。
    pub name: String,
    /// イメージ名（`name:tag` 形式。台帳側でイメージ表へ分解する）。
    pub image: String,
    /// 状態（`running` / `exited` など、Docker の表記のまま）。
    pub state: String,
}

/// コントローラの台帳に記録されたノード 1 件分。
///
/// `GET /api/nodes` とコントローラ CLI の一覧表示で使う。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NodeRecord {
    /// 台帳上の ID。
    pub id: i64,
    /// ノード名。
    pub name: String,
    /// Tailscale 上の IP アドレス。
    pub tailscale_ip: String,
    /// 役割（`controller-master` / `controller-slave` / `worker`）。
    pub role: String,
    /// 最後に報告された Docker の版数。
    pub docker_version: Option<String>,
    /// CPU コア数。
    pub cpu_cores: Option<u32>,
    /// メモリ総量（バイト）。
    pub mem_bytes: Option<u64>,
    /// ディスク総容量（バイト）。
    pub disk_total_bytes: Option<u64>,
    /// ディスク空き容量（バイト）。
    pub disk_free_bytes: Option<u64>,
    /// 状態（`online` / `offline` / `unknown`）。
    pub status: String,
    /// 発行済み証明書のシリアル番号（鍵そのものは台帳に入れない）。
    pub cert_serial: Option<String>,
    /// 最終報告時刻（RFC 3339、UTC）。
    pub last_seen_at: Option<String>,
    /// エージェントの待ち受けポート（操作系の接続先）。
    pub agent_port: u16,
}

/// コンテナの配置定義（DESIGN.md 第4節）。
///
/// 「どのイメージで、どの設定のコンテナを置くか」を表す。
/// コントローラが台帳に保持し、エージェントが Docker 上へ実体化する。
/// ノードの指定は配置（[`PlacementRecord`]）側が持ち、定義自体はノードに依存しない。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ContainerSpec {
    /// コンテナ名。配置先ノードの中で一意。
    /// Docker の名前規則（英数字で始まり、英数字・`_`・`.`・`-` が続く）に合わせる。
    pub name: String,
    /// イメージ名（`name:tag` 形式）。
    pub image: String,
    /// 起動コマンドの上書き。`None` ならイメージの既定コマンドを使う。
    #[serde(default)]
    pub command: Option<Vec<String>>,
    /// 環境変数（`KEY=VALUE` 形式の文字列一覧）。
    #[serde(default)]
    pub env: Vec<String>,
    /// ポート公開の設定。
    #[serde(default)]
    pub ports: Vec<PortBinding>,
    /// ボリューム／バインドマウントの設定。
    #[serde(default)]
    pub volumes: Vec<VolumeMount>,
    /// 再起動ポリシー（`no` / `always` / `unless-stopped` / `on-failure`）。
    /// `None` なら Docker の既定（再起動しない）。
    #[serde(default)]
    pub restart_policy: Option<String>,
    /// メモリ上限（バイト）。`None` なら制限なし。
    #[serde(default)]
    pub memory_bytes: Option<u64>,
    /// CPU 上限（NanoCpus。1_000_000_000 = 1 CPU）。`None` なら制限なし。
    #[serde(default)]
    pub nano_cpus: Option<u64>,
}

/// ポート公開 1 件分。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PortBinding {
    /// ホスト側で待ち受ける IP。`None` なら全インターフェース。
    #[serde(default)]
    pub host_ip: Option<String>,
    /// ホスト側ポート。`None` なら Docker が自動で割り当てる。
    #[serde(default)]
    pub host_port: Option<u16>,
    /// コンテナ側ポート。
    pub container_port: u16,
    /// プロトコル（`tcp` / `udp`）。省略時は `tcp`。
    #[serde(default = "default_protocol")]
    pub protocol: String,
}

/// ポートのプロトコルの既定値。
fn default_protocol() -> String {
    "tcp".to_string()
}

/// ボリューム／バインドマウント 1 件分。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VolumeMount {
    /// マウント元（Docker ボリューム名、またはホスト側の絶対パス）。
    pub source: String,
    /// コンテナ内のマウント先（絶対パス）。
    pub target: String,
    /// 読み取り専用にするか。
    #[serde(default)]
    pub read_only: bool,
}

/// 台帳に記録された配置 1 件分。
///
/// 「どのノードに、どの定義のコンテナを、どういう状態で置くか」を表す。
/// `GET /api/placements` とコントローラ CLI の一覧表示で使う。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlacementRecord {
    /// 台帳上の ID。
    pub id: i64,
    /// 配置先ノード名。
    pub node_name: String,
    /// 配置定義。
    pub spec: ContainerSpec,
    /// 望ましい状態（`running` / `stopped`）。
    /// 削除は配置そのものを消すため、ここには現れない。
    pub desired_state: String,
    /// 作成時刻（RFC 3339、UTC）。
    pub created_at: String,
    /// 更新時刻（RFC 3339、UTC）。
    pub updated_at: String,
}

/// 台帳に記録されたコンテナ 1 件分（一覧表示用）。
///
/// ノード名とイメージ名を台帳側で結合済みの形。
/// `GET /api/containers` とクラスタビューで使う。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ContainerRecord {
    /// 台帳上の ID。
    pub id: i64,
    /// 配置先ノード名。
    pub node_name: String,
    /// コンテナ名。
    pub name: String,
    /// イメージ名（`name:tag` 形式）。
    pub image: String,
    /// 状態（`running` / `exited` など、Docker の表記のまま）。
    pub state: String,
    /// ノード上のコンテナ ID。記録が無い場合は `None`。
    pub docker_id: Option<String>,
}

/// レプリケーションの WAL 配送 1 件分（マスター→スレーブ）。
///
/// `data_b64` は、マスターの WAL ファイルの `offset` から始まる
/// 未配送フレーム列を Base64 化したもの。スレーブは自分の複製 WAL の
/// 末尾（＝`offset` と一致する位置）へそのまま追加する。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WalChunk {
    /// 複製の世代。スナップショットを取り直すたびに増える。
    pub generation: u64,
    /// マスター WAL 内の開始オフセット（バイト）。
    pub offset: u64,
    /// フレーム列（Base64）。
    pub data_b64: String,
}

/// レプリケーションのスナップショット配送（マスター→スレーブ）。
///
/// `data_b64` は、チェックポイント済み台帳 DB ファイルそのもの。
/// スレーブは複製 DB をこれで置き換え、WAL を空に戻す。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SnapshotData {
    /// 複製の世代。
    pub generation: u64,
    /// 台帳 DB ファイル（Base64）。
    pub data_b64: String,
}

/// 鍵束の複製（マスター→スレーブ）。
///
/// CA 証明書と CA 鍵を、マスター／スレーブ間の mTLS チャネル越しに送る
/// （PHASE1.md「鍵の置き場」：平文の鍵を台帳・ログに出さない）。
/// スレーブは受け取った CA から自前のサーバ／クライアント証明書を発行する。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct KeyBundle {
    /// CA 証明書（PEM）。
    pub ca_cert_pem: String,
    /// CA 鍵（PEM）。スレーブ側では 0600 で保存する。
    pub ca_key_pem: String,
}

/// 配置の作成リクエスト（コントローラ API 用）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CreatePlacementRequest {
    /// 配置先ノード名。
    pub node: String,
    /// 配置定義。
    pub spec: ContainerSpec,
}

/// コンテナ名が Docker の名前規則に合っているか。
///
/// 名前はエージェント側で Docker API のパスに埋めるため、規則外の文字
/// （特に `/`）を弾くことが、そのままパス注入の防止になる。
/// コントローラ（受け付け時）とエージェント（実行時）の両方で確認する。
pub fn valid_container_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}
