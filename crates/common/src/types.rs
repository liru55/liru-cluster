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
    /// そのノードに実体があるボリュームの一覧（フェーズ3）。
    ///
    /// 旧版エージェントの報告には含まれないため、欠けた場合は空とみなす。
    #[serde(default)]
    pub volumes: Vec<VolumeInfo>,
    /// シャードボリュームのシャード状態報告（フェーズ3後半）。
    ///
    /// 主ノードのエージェントだけが、そのボリュームの全シャード分を送る。
    /// 旧版エージェントの報告には含まれないため、欠けた場合は空とみなす。
    #[serde(default)]
    pub shard_volumes: Vec<ShardVolumeReport>,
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
    /// ネットワークモード（`host` 等）。`None` なら Docker の既定（bridge）。
    ///
    /// ホストの Tailscale IP へ直接 bind する設計のサービス（bind 先を
    /// 検査するものを含む）を載せるために使う。`host` の場合、ポート
    /// 公開は Docker 側で無視されるため、待ち受けはアプリ自身の
    /// bind 設定がそのまま効く。
    #[serde(default)]
    pub network_mode: Option<String>,
    /// メモリ上限（バイト）。`None` なら制限なし。
    #[serde(default)]
    pub memory_bytes: Option<u64>,
    /// CPU 上限（NanoCpus。1_000_000_000 = 1 CPU）。`None` なら制限なし。
    #[serde(default)]
    pub nano_cpus: Option<u64>,
    /// 外部公開の指定（フェーズ3後半、DESIGN.md 第7節）。
    ///
    /// `None` なら公開しない。指定がある場合、コントローラが
    /// Cloudflare Tunnel の ingress と DNS を API で管理する。
    #[serde(default)]
    pub publish: Option<PublishSpec>,
}

/// 外部公開の指定（Cloudflare Tunnel 経由）。
///
/// 公開先のサービスは、この配置のポート公開のうち `host_port` を持つ
/// 最初の 1 件とし、cloudflared から `http://127.0.0.1:<host_port>` として
/// 届ける（トンネルはノード側で常駐するため、同一ノード内ループバック）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PublishSpec {
    /// 公開するホスト名（例: `app.example.com`）。
    /// 管理対象ゾーン配下であることをコントローラが検証する。
    pub hostname: String,
}

/// 公開ホスト名として妥当か（DNS 名の形＋ゾーン配下）。
///
/// `zone` は管理対象ゾーン名（例: `example.com`）。ホスト名がゾーン自体
/// （apex）と一致する場合は公開先として扱わない（サブドメインのみ）。
pub fn valid_publish_hostname(hostname: &str, zone: &str) -> bool {
    let host = hostname.to_ascii_lowercase();
    let zone = zone.to_ascii_lowercase();
    let suffix = format!(".{}", zone);
    if !host.ends_with(&suffix) || host.len() <= suffix.len() {
        return false;
    }
    // ラベル規則: 英数字とハイフン、ラベルはハイフンで開始・終了しない。
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

/// ノードトンネルの設定指示（コントローラ→エージェント）。
///
/// トンネルのトークンはコントローラが Cloudflare API から取得し、
/// この形でエージェントへ渡す。エージェントはトークンを 0600 の
/// ファイルへ書いて cloudflared を常駐させる。値は台帳に残らない。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TunnelConfigOp {
    /// cloudflared のトンネルトークン。
    pub token: String,
}

/// ノードトンネルの状態（エージェントが返す）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TunnelStatus {
    /// トークンが配置済みか。
    pub configured: bool,
    /// cloudflared のユニットが active か。
    pub active: bool,
}

/// トンネルの向き先サービスの URL を配置定義から決める。
///
/// ポート公開のうち `host_port` を持つ最初の 1 件を
/// `http://127.0.0.1:<host_port>` とする。無ければ `None`。
pub fn publish_service_url(spec: &ContainerSpec) -> Option<String> {
    spec.ports
        .iter()
        .find_map(|port| port.host_port)
        .map(|host_port| format!("http://127.0.0.1:{}", host_port))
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

/// ボリューム名が規則に合っているか。
///
/// ボリューム名は、ノード上のファイル名・LUKS マッパー名・マウントパスに
/// そのまま使うため、コンテナ名と同じ規則で縛る（パス注入と名前空間の
/// 衝突を防ぐ）。コントローラ（受け付け時）とエージェント（実行時）の
/// 両方で確認する。
pub fn valid_volume_name(name: &str) -> bool {
    valid_container_name(name)
}

/// 配置定義でクラスタボリュームを指すときのマウント元接頭辞。
///
/// `ContainerSpec.volumes[].source` が `cluster:<ボリューム名>` の形なら、
/// コントローラが台帳のボリュームへ解決し、エージェントへ送る前に
/// ノード上の実マウントパスへ書き換える。通常の Docker ボリューム名や
/// ホストパスは、この接頭辞が無いのでそのまま通る。
pub const CLUSTER_VOLUME_PREFIX: &str = "cluster:";

/// マウント元がクラスタボリューム参照なら、そのボリューム名を返す。
pub fn cluster_volume_name(source: &str) -> Option<&str> {
    source.strip_prefix(CLUSTER_VOLUME_PREFIX)
}

/// エージェントが報告する、ノード上のボリューム実体 1 件分（フェーズ3）。
///
/// 実体は LUKS（ファイルバック）＋ ext4 で、開いている間だけ
/// `path` にマウントされて見える。閉じている間の `usage_bytes` は
/// 分からないため `None`。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VolumeInfo {
    /// ボリューム名。
    pub name: String,
    /// 容量（バイト）。実体のファイルサイズから取る。
    pub size_bytes: u64,
    /// 使用量（バイト）。マウント中のみ分かる。閉じている間は `None`。
    pub usage_bytes: Option<u64>,
    /// 実体の状態（`open` = LUKS が開いてマウント中 / `closed` = 閉じている）。
    pub entity_state: String,
    /// ノード上のマウントパス（開いているときの見え方。パス自体は常に同じ）。
    pub path: String,
    /// 一時マウントが有効な場合、その情報。
    pub temp_mount: Option<TempMountInfo>,
}

/// 一時マウント 1 件分（運用者の作業用。DESIGN.md 第5.2節の要件）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TempMountInfo {
    /// ノード上の一時マウントパス。
    pub path: String,
    /// 読み取り専用かどうか。
    pub read_only: bool,
}

/// ボリュームの実体の方式：ノード内 LUKS（単純配置）。
pub const VOLUME_KIND_LOCAL: &str = "local";
/// ボリュームの実体の方式：シャード層（512KiB シャード＋ミラー＋FUSE 提示）。
pub const VOLUME_KIND_SHARD: &str = "shard";

/// ボリューム方式の既定値（旧データ互換用）。
fn default_volume_kind() -> String {
    VOLUME_KIND_LOCAL.to_string()
}

/// シャードボリュームの同期状態の集計（台帳の shards 表から導出）。
///
/// チャンク単位の `replica_state`（`synced` / `pending` / `none`）を
/// ボリューム単位に数えたもの。クラスタビューで「どの程度同期できているか」を
/// 一覧で見せるために使う（ビュー改善、2026-12-11）。
/// 状態の正はあくまで shards 表であり、これはその読み取り専用の集計。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ShardSyncSummary {
    /// 所在が記録されているチャンクの総数。0 は「まだ報告が無い」。
    pub total: u64,
    /// 複製まで完了しているチャンク数。
    pub synced: u64,
    /// 複製待ち（縮退中・修復中）のチャンク数。
    pub pending: u64,
    /// 複製を持たないチャンク数（ミラーなしボリューム）。
    pub none: u64,
    /// 全体の状態：`synced` / `pending` / `none` / `unknown`（未報告）。
    /// 導出規則は [`ShardSyncSummary::from_counts`] を参照。
    pub overall: String,
}

impl ShardSyncSummary {
    /// 状態別の件数から集計を作る。
    ///
    /// 全体状態の導出規則：
    /// - 総数が 0（主ノードからまだ報告が届いていない）→ `unknown`。
    ///   分からないものを同期済みとは言わない（正直な表示のため）。
    /// - 全部が `none` → `none`（ミラーなし。複製そのものが無い）。
    /// - 全部が `synced` → `synced`。
    /// - それ以外（pending を含む、または synced と none の混在）→ `pending`。
    ///   一部でも未完了なら「同期できていない」側に倒す。内訳は件数で併記する。
    pub fn from_counts(synced: u64, pending: u64, none: u64) -> Self {
        let total = synced + pending + none;
        let overall = if total == 0 {
            "unknown"
        } else if none == total {
            "none"
        } else if synced == total {
            "synced"
        } else {
            "pending"
        };
        ShardSyncSummary {
            total,
            synced,
            pending,
            none,
            overall: overall.to_string(),
        }
    }
}

/// 台帳に記録されたボリューム 1 件分。
///
/// `GET /api/volumes` とコントローラ CLI、クラスタビューで使う。
/// 鍵そのものは含めない（持つのは識別子 `encryption_key_id` だけ）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VolumeRecord {
    /// 台帳上の ID。
    pub id: i64,
    /// ボリューム名。
    pub name: String,
    /// 実体の方式（`local` = LUKS 単純配置 / `shard` = シャード層）。
    /// 旧版の応答には含まれないため、欠けた場合は `local` とみなす。
    #[serde(default = "default_volume_kind")]
    pub kind: String,
    /// 容量（バイト）。
    pub size_bytes: Option<u64>,
    /// 実体のあるノード名。未配置なら `None`。
    pub node_name: Option<String>,
    /// 複製先ノード名（シャード方式でミラーありの場合に付く）。
    pub replica_node_name: Option<String>,
    /// 暗号化キーの識別子。鍵そのものは台帳に入れない。
    pub encryption_key_id: Option<String>,
    /// 台帳上の状態（`active` / `creating` 等）。
    pub state: String,
    /// 実体の状態（エージェント報告の写し：`open` / `closed` / `unknown`）。
    pub entity_state: String,
    /// 使用量（バイト）。報告で分かった分だけ。
    pub usage_bytes: Option<u64>,
    /// ノード上のマウントパス。
    pub path: Option<String>,
    /// このボリュームを使っている配置（`<ノード名>/<コンテナ名>` の形）。
    /// 配置定義（placements）から導出する。
    pub used_by: Vec<String>,
    /// 作成時刻（RFC 3339、UTC）。
    pub created_at: String,
    /// 更新時刻（RFC 3339、UTC）。
    pub updated_at: String,
    /// シャード方式の同期状態の集計（台帳が一覧取得時に shards 表から付ける）。
    /// `local` 方式では付かない（`None`）。旧版の応答には含まれないため、
    /// 欠けた場合は `None` とみなす。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shard_sync: Option<ShardSyncSummary>,
}

/// ボリューム作成リクエスト（コントローラ API 用）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CreateVolumeRequest {
    /// ボリューム名。
    pub name: String,
    /// 容量（バイト）。
    /// `local` では実体の大きさ、`shard` では論理容量の上限（クォータ）。
    pub size_bytes: u64,
    /// 配置先ノード名。`None` ならコントローラが配置を決める
    /// （空き容量と既存ボリュームの予約量から、単純に一番余裕のあるノード）。
    #[serde(default)]
    pub node: Option<String>,
    /// 実体の方式（`local` / `shard`）。省略時は `local`。
    #[serde(default = "default_volume_kind")]
    pub kind: String,
    /// ミラー（正本2つ）を持つか（`shard` のみ。DESIGN.md 第5.2節、
    /// 2026-12-11 12:02 の決定でボリュームごとに選べる）。
    /// 既定は `true`（ミラーあり）。`false` は正本1つで、容量を稼ぐ代わりに
    /// 修復対象を持たない（台帳のシャード状態は `none` になる）。
    #[serde(default = "default_mirror")]
    pub mirror: bool,
    /// 複製先ノード名（`shard` かつミラーありのみ）。`None` なら
    /// コントローラが決める（主ノード以外で一番余裕のあるノード）。
    #[serde(default)]
    pub replica_node: Option<String>,
}

/// ミラーの既定値（あり）。
fn default_mirror() -> bool {
    true
}

/// コントローラ→エージェントのボリューム作成指示。
///
/// `key_b64` はボリュームのデータ鍵（Base64）。mTLS 越しにだけ渡し、
/// エージェントはディスクへ保存しない（LUKS の初期化と open に使うだけ）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VolumeCreateOp {
    /// ボリューム名。
    pub name: String,
    /// 容量（バイト）。
    pub size_bytes: u64,
    /// データ鍵（Base64）。暗号化しないボリュームは将来用に `None` を許すが、
    /// 現行の作成経路では常に渡す。
    pub key_b64: Option<String>,
}

/// コントローラ→エージェントのボリューム open 指示（鍵の再配送）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VolumeOpenOp {
    /// データ鍵（Base64）。
    pub key_b64: String,
}

/// 一時マウントの指示（コントローラ API／エージェント共通）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VolumeMountRequest {
    /// 読み取り専用でマウントするか。
    /// 書き込みマウントは、使用中（稼働中コンテナが掴んでいる）場合は拒否される。
    pub read_only: bool,
}

/// シャードの大きさ（バイト）。DESIGN.md 第5.2節（2026-12-11、リルの判断）。
///
/// ボリュームの実体はこの単位で切り、配置・複製・修復・暗号化の単位を揃える。
pub const SHARD_SIZE_BYTES: u64 = 512 * 1024;

/// シャード層で相手ノードを指す情報（エージェント同士の接続先）。
///
/// 主ノードと複製ノードは、お互いのこの情報を持って直接やり取りする
/// （データ経路にコントローラを挟まない。認証はノード証明書の CN 突合）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardPeer {
    /// ノード名（証明書 CN と突き合わせる）。
    pub name: String,
    /// Tailscale 上の IP アドレス。
    pub tailscale_ip: String,
    /// エージェントの待ち受けポート。
    pub agent_port: u16,
}

/// コントローラ→主ノードエージェントのシャードボリューム作成指示。
///
/// `key_b64` はボリュームのデータ鍵（Base64）。mTLS 越しにだけ渡し、
/// エージェントはディスクへ保存しない（LUKS と同じ約束）。
/// `replica` があれば、そのノードへシャードを複製する。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardCreateOp {
    /// ボリューム名。
    pub name: String,
    /// 論理容量の上限（バイト）。
    pub size_bytes: u64,
    /// データ鍵（Base64）。
    pub key_b64: Option<String>,
    /// 複製先ノード。`None` なら複製なし（縮退した作りにはしない想定だが、
    /// 型としては許す）。
    #[serde(default)]
    pub replica: Option<ShardPeer>,
}

/// コントローラ→複製ノードエージェントのシャードボリューム受け入れ指示。
///
/// 複製ノードは暗号化済みシャードをそのまま保持するだけで、データ鍵は
/// 受け取らない（復号できるのは主ノードと、昇格後のコントローラだけ）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardReplicaCreateOp {
    /// ボリューム名。
    pub name: String,
    /// 論理容量の上限（バイト）。置き場の目安として持つ。
    pub size_bytes: u64,
    /// 主ノード（シャードの送り元。受け入れ側の認証に使う）。
    pub primary: ShardPeer,
}

/// シャード 1 個の配送（主ノード→複製ノード）。
///
/// `data_b64` は暗号化済みシャード実体（ノンス＋暗号文）そのもの。
/// 複製ノードは中身を読めないまま保存する。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardChunkPut {
    /// ファイル識別子（マニフェスト内の連番）。
    pub file_id: u64,
    /// ファイル内シャード番号（0 始まり）。
    pub index: u64,
    /// 暗号化済みシャード実体（Base64）。
    pub data_b64: String,
}

/// シャード削除の指示（主ノード→複製ノード）。
///
/// `index` が `None` なら、そのファイルの全シャードを消す。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShardChunkDelete {
    /// ファイル識別子。
    pub file_id: u64,
    /// ファイル内シャード番号。`None` はファイル全体。
    #[serde(default)]
    pub index: Option<u64>,
}

/// 複製ノードが保持しているシャード 1 個分（一覧応答用）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardHeldChunk {
    /// ファイル識別子。
    pub file_id: u64,
    /// ファイル内シャード番号。
    pub index: u64,
    /// 実体の SHA-256（16 進）。主ノードのマニフェストと突き合わせて
    /// 同期済みかどうかを判定する。
    pub hash: String,
}

/// 複製ノードのシャード保持一覧（修復計画の材料）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardListResponse {
    /// 保持しているシャードの一覧。
    pub chunks: Vec<ShardHeldChunk>,
    /// 保持している暗号化マニフェストの SHA-256（16 進）。無ければ `None`。
    pub manifest_hash: Option<String>,
}

/// エージェントが報告するシャード 1 個分の状態。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardReportEntry {
    /// ファイルのパス（ボリューム内の絶対パス表記）。
    pub file_path: String,
    /// ファイル識別子。
    pub file_id: u64,
    /// ファイル内シャード番号。
    pub index: u64,
    /// シャードの版（書き込むたびに増える）。
    pub version: u64,
    /// 複製の状態（`synced` = 複製と一致 / `pending` = 未配送・不一致 /
    /// `none` = 複製先が無い）。
    pub replica_state: String,
}

/// エージェントが報告する、シャードボリューム 1 件分のシャード状態。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardVolumeReport {
    /// ボリューム名。
    pub volume: String,
    /// このノードの役割（`primary` / `replica`）。
    pub role: String,
    /// シャード状態の一覧。主ノードだけが全件を送る。
    pub entries: Vec<ShardReportEntry>,
}

/// 台帳に記録されたシャード 1 個分（一覧表示用）。
///
/// `GET /api/volumes/{id}/shards` とコントローラ CLI で使う。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardRecord {
    /// ボリュームの台帳 ID。
    pub volume_id: i64,
    /// ボリューム名。
    pub volume_name: String,
    /// ファイルのパス。
    pub file_path: String,
    /// ファイル識別子。
    pub file_id: i64,
    /// ファイル内シャード番号。
    pub index: i64,
    /// シャードの版。
    pub version: i64,
    /// 主ノード名。
    pub primary_node_name: Option<String>,
    /// 複製ノード名。
    pub replica_node_name: Option<String>,
    /// 複製の状態（`synced` / `pending` / `none`）。
    pub replica_state: String,
    /// 更新時刻（RFC 3339、UTC）。
    pub updated_at: String,
}

/// 鍵ストアの複製（マスター→スレーブ）。
///
/// ボリューム鍵の保管庫（マスター鍵＋ラップ済み鍵ストア）を、台帳複製と
/// 同じ mTLS チャネルでスレーブへ届ける（PHASE1.md「鍵の置き場」）。
/// これが無いと、昇格したスレーブは既存ボリュームの鍵を開けない。
/// 中身はファイルの保存形式のまま送る（マスター鍵ファイルは Base64 文字列、
/// 鍵ストアは JSON 文字列）。平文のデータ鍵はどちらにも含まれない
/// （鍵ストアの中身はラップ済みだけ）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct KeyStoreBundle {
    /// マスター鍵ファイルの中身（Base64 文字列、そのまま）。
    pub master_key_b64: String,
    /// 鍵ストアファイルの中身（JSON 文字列）。ファイルがまだ無い場合は `None`。
    #[serde(default)]
    pub key_store_text: Option<String>,
    /// バックアップ鍵ファイルの中身（マスター鍵でラップ済みの Base64 文字列。
    /// フェーズ4）。旧版の鍵束には含まれないため、欠けた場合は `None`。
    #[serde(default)]
    pub backup_key_wrapped_b64: Option<String>,
}

/// バックアップ対象の実体情報（エージェント→コントローラ、フェーズ4）。
///
/// バックアップ読み出しの材料になる、実体の大きさだけを返す。
/// 実体が開いているボリュームは整合性のため対象にできず、
/// エージェント側がエラーにする（コントローラが閉じてから再試行する）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BackupEntityInfo {
    /// 実体の大きさ（バイト）。local は LUKS 実体ファイル、
    /// shard は退避用 tar アーカイブの大きさ。
    pub size_bytes: u64,
}

/// バックアップ書き戻しの確定指示（コントローラ→エージェント、フェーズ4）。
///
/// 退避先へ全チャンクを書き終えたあとに送る。エージェントは一時ファイルの
/// 大きさと SHA-256 を照合し、一致した場合だけ実体へ差し替える。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BackupCommitRequest {
    /// 期待する実体の大きさ（バイト）。
    pub size_bytes: u64,
    /// 期待する実体全体の SHA-256（16 進文字列）。
    pub sha256_hex: String,
}

/// シャードボリュームのバックアップ用登録（コントローラ→エージェント、フェーズ4）。
///
/// リストア時に、実体の書き戻し先として登録簿エントリだけを先に用意する。
/// データ鍵は含まない（open のときに改めてコントローラから渡る）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardBackupRegisterRequest {
    /// `primary` / `replica`。
    pub role: String,
    /// 論理容量の上限（バイト）。
    pub size_bytes: u64,
    /// 相手ノード（主なら複製先、複製なら主）。ミラーなしなら `None`。
    #[serde(default)]
    pub peer: Option<ShardPeer>,
}

/// ボリュームのデータ鍵から LUKS のパスフレーズ表現を作る。
///
/// データ鍵はコントローラが生成する乱数バイト列で、そのままでは
/// cryptsetup の標準入力へ渡しにくい（バイナリ・改行の扱いが曖昧）ため、
/// 16 進文字列をパスフレーズとして使う取り決めにする。
/// コントローラ（鍵の生成側）とエージェント（LUKS を開く側）で同じ
/// 変換を使う必要があるため、共通側に置く。
pub fn volume_key_passphrase(data_key: &[u8]) -> String {
    let mut out = String::with_capacity(data_key.len() * 2);
    for byte in data_key {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

#[cfg(test)]
mod publish_tests {
    use super::*;

    /// 公開ホスト名の検証：ゾーン配下のサブドメインだけを通す。
    #[test]
    fn publish_hostname_validation() {
        assert!(valid_publish_hostname("app.example.com", "example.com"));
        assert!(valid_publish_hostname("deep.sub.example.com", "example.com"));
        // apex 自体は対象外。
        assert!(!valid_publish_hostname("example.com", "example.com"));
        // ゾーン外は不可。
        assert!(!valid_publish_hostname("app.example.com", "example.org"));
        assert!(!valid_publish_hostname("appexample.com", "example.com"));
        // ラベル規則違反は不可。
        assert!(!valid_publish_hostname("-bad.example.com", "example.com"));
        assert!(!valid_publish_hostname("bad-.example.com", "example.com"));
        assert!(!valid_publish_hostname("bad_name.example.com", "example.com"));
        assert!(!valid_publish_hostname("a..example.com", "example.com"));
    }

    /// 向き先サービスは host_port を持つ最初のポート公開から決まる。
    #[test]
    fn publish_service_url_picks_first_host_port() {
        let mut spec = ContainerSpec {
            name: "x".to_string(),
            image: "img:1".to_string(),
            command: None,
            env: vec![],
            ports: vec![
                PortBinding {
                    host_ip: None,
                    host_port: None,
                    container_port: 80,
                    protocol: "tcp".to_string(),
                },
                PortBinding {
                    host_ip: Some("127.0.0.1".to_string()),
                    host_port: Some(48080),
                    container_port: 8080,
                    protocol: "tcp".to_string(),
                },
            ],
            volumes: vec![],
            restart_policy: None,
            memory_bytes: None,
            nano_cpus: None,
            network_mode: None,
            publish: None,
        };
        assert_eq!(
            publish_service_url(&spec).as_deref(),
            Some("http://127.0.0.1:48080")
        );
        spec.ports.clear();
        assert_eq!(publish_service_url(&spec), None);
    }

    /// 同期集計の全体状態の導出規則を確かめる。
    #[test]
    fn shard_sync_overall_derivation() {
        // 未報告（総数 0）は unknown。同期済みとは言わない。
        let summary = ShardSyncSummary::from_counts(0, 0, 0);
        assert_eq!(summary.total, 0);
        assert_eq!(summary.overall, "unknown");
        // 全部 synced。
        let summary = ShardSyncSummary::from_counts(3, 0, 0);
        assert_eq!(summary.overall, "synced");
        // 全部 none（ミラーなし）。
        let summary = ShardSyncSummary::from_counts(0, 0, 2);
        assert_eq!(summary.overall, "none");
        // pending を含む混在は pending 側へ倒す。
        let summary = ShardSyncSummary::from_counts(2, 1, 0);
        assert_eq!(summary.total, 3);
        assert_eq!(summary.overall, "pending");
        // synced と none の混在も「全部同期済み」ではないので pending。
        let summary = ShardSyncSummary::from_counts(1, 0, 1);
        assert_eq!(summary.overall, "pending");
    }

    /// `shard_sync` を含まない旧版 JSON を読んでも `None` になることと、
    /// 集計を含む場合は往復で保持されることを確かめる（後方互換）。
    #[test]
    fn volume_record_shard_sync_serde() {
        let legacy = r#"{
            "id": 1, "name": "vol-a", "kind": "shard", "size_bytes": 1024,
            "node_name": "node-a", "replica_node_name": "node-b",
            "encryption_key_id": null, "state": "active",
            "entity_state": "open", "usage_bytes": null, "path": null,
            "used_by": [], "created_at": "2026-12-11T00:00:00Z",
            "updated_at": "2026-12-11T00:00:00Z"
        }"#;
        let record: VolumeRecord = serde_json::from_str(legacy).unwrap();
        assert_eq!(record.shard_sync, None);

        let mut record = record;
        record.shard_sync = Some(ShardSyncSummary::from_counts(2, 1, 0));
        let encoded = serde_json::to_string(&record).unwrap();
        let decoded: VolumeRecord = serde_json::from_str(&encoded).unwrap();
        let summary = decoded.shard_sync.unwrap();
        assert_eq!(summary.total, 3);
        assert_eq!(summary.synced, 2);
        assert_eq!(summary.pending, 1);
        assert_eq!(summary.overall, "pending");
    }
}
