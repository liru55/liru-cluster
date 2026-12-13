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
    /// エージェントの起動識別子（プロセス起動ごとに変わる）。
    ///
    /// シャード報告の差分チェーン（[`ShardVolumeReport::report_seq`]）が
    /// どの起動に属するかを見分けるために使う。エージェントが再起動すると
    /// 差分の基準は作り直されるため、台帳側は起動が変わったらチェーンを
    /// 切れたものとして扱う。旧版エージェントの報告には含まれないため、
    /// 欠けた場合は空文字とみなす。
    #[serde(default)]
    pub boot_id: String,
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
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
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
/// ステージ0以降は、コピーごとの行と目標コピー数（`copy_count`）から
/// チャンク単位に導出したもの：チャンクごとに「`synced` な行を持つ
/// 相異なるノード数」を数え、目標以上なら `synced`、未満なら
/// `pending` とする。目標が 1 の場合は冗長なしの従来表示を維持する
/// ため、`synced` なコピーが1つでもあるチャンクを `none` として
/// 数える。クラスタビューで「どの程度同期できているか」を
/// 一覧で見せるために使う（ビュー改善、2026-12-11）。
/// 状態の正はあくまで shards 表であり、これはその読み取り専用の集計。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ShardSyncSummary {
    /// 相異なるチャンク（ファイル ID・番号）の総数。0 は「まだ報告が無い」。
    pub total: u64,
    /// 目標コピー数以上の `synced` なコピーを持つチャンク数（目標 1 では常に 0）。
    pub synced: u64,
    /// 目標コピー数に届いていないチャンク数（縮退中・修復中）。
    pub pending: u64,
    /// 目標 1 で `synced` なコピーを少なくとも1つ持つチャンク数（冗長なし）。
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

/// シャードボリュームのチャンクが、どのノードにどれだけ置かれているか
/// （ノードごとの内訳。台帳の shards 表から導出）。
///
/// クラスタビューで「shard がどこにどう分散しているか」を見せるために使う
/// （分布表示、2026-12-11。ステージ0でコピーごとの集計へ変更）。
/// 状態の正はあくまで shards 表であり、これはその読み取り専用の集計。
///
/// 数え方の規則（ステージ0以降）：
/// - shards 表はコピー＝1行であり、行を保持ノードごとにまとめる。
///   各行は保持ノード本人の報告に基づくため、チャンク数も容量も
///   そのノードが実際に保持しているコピーの分だけを数える
///   （状態が `synced` か `pending` かは問わない。同期状態は
///   `ShardSyncSummary` 側で見る）。
/// - `role` は、正本ノード（ボリュームの `primary_node_id`）の行が
///   `primary`、それ以外の保持ノードの行が `replica`。
/// - 並びは正本ノードの行を先頭にし、残りは容量の降順とする。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardNodeDistribution {
    /// チャンクが置かれているノード名。
    pub node_name: String,
    /// そのノードの役割（`primary` / `replica`）。
    pub role: String,
    /// そのノードに置かれているチャンク数（数え方は型の説明を参照）。
    pub chunks: u64,
    /// そのノードに置かれている実体の合計（バイト、暗号化済みの大きさ）。
    /// 主ノードが旧版エージェントの間はサイズ未報告で 0 になりうる。
    pub bytes: u64,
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
    /// 目標コピー数（分散配置、設計 §13.1 決定3・8）。
    ///
    /// `shard` 方式では 1 か 2。`local` 方式では意味を持たず `None`。
    /// 旧版の応答には含まれないため、欠けた場合は `None` とみなす。
    #[serde(default)]
    pub copy_count: Option<u32>,
    /// 対象ノード群の指定（分散配置、設計 §13.1 決定1・8）。
    ///
    /// `None` は「オンラインで shard 保持を受け付ける全ノード」が
    /// 対象であることを表す。指定時の書式は対象ノードの並びであり、
    /// 解釈は配置計算（ステージ2以降）が担う。旧版の応答には
    /// 含まれないため、欠けた場合は `None` とみなす。
    #[serde(default)]
    pub node_group: Option<String>,
    /// 分散形のボリュームかどうか（分散配置、設計 §9）。
    ///
    /// ステージ0ではまだ全ボリュームが現行形のため既定は `false` で、
    /// 移行（ステージ3）でボリュームごとに立てる。旧版の応答には
    /// 含まれないため、欠けた場合は `false` とみなす。
    #[serde(default)]
    pub distributed: bool,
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
    /// シャード方式のノード別分布（台帳が一覧取得時に shards 表から付ける）。
    /// `local` 方式では付かない（`None`）。旧版の応答には含まれないため、
    /// 欠けた場合は `None` とみなす。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shard_distribution: Option<Vec<ShardNodeDistribution>>,
    /// シャード方式の dirty 状態（台帳が報告の写しとして一覧取得時に付ける）。
    /// `local` 方式や、主ノードの報告がまだ無い場合は付かない（`None`）。
    /// 旧版の応答には含まれないため、欠けた場合は `None` とみなす。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shard_dirty: Option<ShardDirtyState>,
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
    /// 目標コピー数（分散配置、設計 §13.1 決定3・8）。
    ///
    /// 指定時は 1 か 2 のみ許可する。未指定なら `shard` はミラーの
    /// 有無から（あり=2、なし=1）決め、`local` は `None` のままにする。
    /// 旧版の要求には含まれないため、欠けた場合は `None` とみなす。
    #[serde(default)]
    pub copy_count: Option<u32>,
    /// 対象ノード群の指定（分散配置、設計 §13.1 決定1・8）。
    ///
    /// `None` は全ノードが対象。旧版の要求には含まれないため、
    /// 欠けた場合は `None` とみなす。
    #[serde(default)]
    pub node_group: Option<String>,
    /// 分散形で作成するか（分散配置ステージ2）。
    ///
    /// `true` の場合、`kind` は `shard` でなければならない。
    /// チャンク実体は対象ノード群へ重み付きで分散配置され、
    /// ボリューム容量の上限は対象群の実効空き合計になる。
    /// ゲートウェイは `node`（無ければ実効空き最大のノード）が
    /// 担い、台帳は `distributed = 1` で保存される。
    /// 旧版の要求には含まれないため、欠けた場合は `false` とみなす。
    #[serde(default)]
    pub distributed: bool,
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

/// シャードの大きさの上限（バイト）。
///
/// 第4弾（SHARD-OPTIMIZATION-4.md）でファイルごとの可変チャンクを
/// 入れた際の安全弁。1 シャードの平文はこれを超えない（書き込み
/// 経路が作る大きさは最大でも 2MiB で、上限は将来の拡張分を含む）。
pub const SHARD_MAX_BYTES: u64 = 4 * 1024 * 1024;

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

/// 配置表の 1 チャンク分（分散配置ステージ1）。
///
/// そのチャンクの実体を持つ保持ノードの候補を、読む優先順に並べたもの。
/// 台帳の shards 表（コピー＝1行）からコントローラが組み立てる。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardChunkHolder {
    /// ファイル識別子（マニフェスト内の連番）。
    pub file_id: u64,
    /// ファイル内シャード番号（0 始まり）。
    pub index: u64,
    /// 保持ノードの候補（先頭から順に試す）。
    pub nodes: Vec<ShardPeer>,
}

/// コントローラ→ゲートウェイのエージェントのシャードボリューム
/// 読み取り専用 open 指示（分散配置ステージ1、
/// DISTRIBUTED-SHARD-DESIGN.md §5.1〜5.2）。
///
/// ゲートウェイは実体を持たず、正本からマニフェストを取得し、
/// チャンクは配置表（`holders`）の保持ノードから読み、配置表に
/// 無いチャンクは正本（`primary`）へ取りに行く。平文化以降は
/// データ鍵は要らないため、open 時に渡るのは配置表だけ。
///
/// 注意：配置表はリクエストに丸ごと載るため、チャンク数の多い
/// ボリュームではボディが大きくなる。ステージ1の対象は小さい
/// ボリューム（shard-test 級）に限る。大きいボリュームへの適用
/// （配置表の差分配送など）はステージ3で扱う。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardGatewayOpenOp {
    /// ボリューム名。
    pub name: String,
    /// 論理容量の上限（バイト）。表示・目安用。
    pub size_bytes: u64,
    /// 正本ノード（マニフェストの取得元であり、配置表に無い
    /// チャンクの最終フォールバック）。
    pub primary: ShardPeer,
    /// 配置表（チャンクごとの保持ノード候補）。
    #[serde(default)]
    pub holders: Vec<ShardChunkHolder>,
}

/// 配置計算の材料になるノード状態 1 件分（分散配置ステージ2）。
///
/// コントローラが作成指示と報告応答でゲートウェイへ渡し、
/// ゲートウェイはこれを手元で更新しながらチャンク配置を決める
/// （設計 §5.3：書き込みごとのコントローラ承認は取らない）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardNodeState {
    /// ノード名。
    pub name: String,
    /// ディスク総容量（バイト）。
    pub disk_total_bytes: u64,
    /// ディスク空き（バイト、報告時点の生の値）。
    pub disk_free_bytes: u64,
    /// 実効空き（バイト）：空きから、そのノードのボリューム予約
    /// 合計を引いたもの。コントローラが計算して埋める。
    /// 旧版の相手には含まれないため、欠けた場合は
    /// `disk_free_bytes` と同じとみなす。
    #[serde(default)]
    pub effective_free_bytes: Option<u64>,
    /// そのノードが保持する shard 実体の合計（バイト、全
    /// ボリューム分）。コントローラが台帳の所在表（コピー＝1行）
    /// から集計して埋める。リバランス（設計 §6.3）の物差し
    /// 「プール使用率」の分子であり、旧版の相手には含まれない
    /// ため、欠けた場合は使用率を判定できないものとして扱う。
    #[serde(default)]
    pub shard_held_bytes: Option<u64>,
}

impl ShardNodeState {
    /// 実効空き（予約を差し引いた、配置に使える空き）。
    pub fn effective_free(&self) -> u64 {
        self.effective_free_bytes
            .unwrap_or(self.disk_free_bytes)
    }

    /// 使用率（0.0〜1.0）。総容量が 0 の場合は 1.0（候補にしない側）。
    pub fn usage_ratio(&self) -> f64 {
        if self.disk_total_bytes == 0 {
            return 1.0;
        }
        let used = self
            .disk_total_bytes
            .saturating_sub(self.disk_free_bytes);
        used as f64 / self.disk_total_bytes as f64
    }

    /// プール使用率（0.0〜1.0）：そのノードの shard 保持バイト
    /// 合計 ÷ ディスク総容量（設計 §8 の「クラスタの実体として
    /// どれだけ shard が食っているか」）。保持バイトが届いて
    /// いない、または総容量が 0 の場合は `None`（判定できない）。
    pub fn pool_usage_ratio(&self) -> Option<f64> {
        let held = self.shard_held_bytes?;
        if self.disk_total_bytes == 0 {
            return None;
        }
        Some(held as f64 / self.disk_total_bytes as f64)
    }
}

/// コントローラ→保持ノードのエージェントの、分散ボリュームの
/// 保持側作成指示（分散配置ステージ2）。
///
/// 保持ノードはチャンク実体（平文）とマニフェストの写しを置く
/// だけであり、データ鍵は受け取らない（平文化以降は鍵自体が
/// 無い）。登録簿では `role = "holder"`、相手（peer）は
/// ゲートウェイになる。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardHolderCreateOp {
    /// ボリューム名。
    pub name: String,
    /// 論理容量の上限（バイト）。置き場の目安として持つ。
    pub size_bytes: u64,
    /// ゲートウェイ（チャンクの送り元。受け入れ側の認証に使う）。
    pub gateway: ShardPeer,
}

/// コントローラ→ゲートウェイのエージェントの、分散ボリューム
/// 作成指示（分散配置ステージ2）。
///
/// ゲートウェイは登録簿に `role = "distributed"` で登録され、
/// open で ShardRuntime を分散モードで立てる。配置計算の初期
/// 材料として、対象ノード群の状態（`node_states`）が渡る。
/// 以後の更新は報告応答（[`ShardVolumeNodeStates`]）で届く。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardDistributedCreateOp {
    /// ボリューム名。
    pub name: String,
    /// 論理容量の上限（バイト）。
    pub size_bytes: u64,
    /// 目標コピー数（1 か 2）。
    pub copy_count: u32,
    /// 保持ノード候補（対象ノード群の全ノード。ゲートウェイ
    /// 自身を含みうる）。
    pub holders: Vec<ShardPeer>,
    /// 配置計算の初期材料（対象ノード群のノード状態）。
    #[serde(default)]
    pub node_states: Vec<ShardNodeState>,
}

/// 報告応答でコントローラ→ゲートウェイへ返す、分散ボリューム
/// 1 件分の最新ノード状態（分散配置ステージ2）。
///
/// ゲートウェイはこれで配置計算の材料（対象群の空き・使用率）を
/// 更新する。対象は、そのノードがゲートウェイを務める分散
/// ボリュームだけ。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardVolumeNodeStates {
    /// ボリューム名。
    pub volume: String,
    /// 対象ノード群の最新状態。
    pub nodes: Vec<ShardNodeState>,
}

/// コントローラ→保持ノードのエージェントの読み手認可指示
/// （分散配置ステージ1）。
///
/// 対象ボリュームの登録簿エントリの `readers` へ `reader` を加え、
/// そのノードからのピア GET（list／chunks／manifest）を許可する。
/// 書き込み系（POST）は従来どおり相手ノード（peer）だけに限る。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardAuthorizeReaderOp {
    /// ボリューム名。
    pub name: String,
    /// 読み手として認可するノード（ゲートウェイ）。
    pub reader: ShardPeer,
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

/// 一括転送の対象キー（ファイル ID と番号の組）。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct ShardChunkKey {
    /// ファイル識別子。
    pub file_id: u64,
    /// ファイル内シャード番号（0 始まり）。
    pub index: u64,
}

/// シャードの一括保存（小さいチャンクのまとめ転送、
/// DISTRIBUTED-SHARD-ROLLOUT.md 第13節の前提3）。
///
/// 1 件ずつの配送では、31万件規模のボリュームで往復の
/// 固定費が支配的になるため、複数チャンクを 1 リクエストに
/// まとめる。受け側は保存できた分だけを
/// [`ShardChunkBatchPutResult`] で返す（途中失敗でも、保存
/// できた分は数える）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardChunkBatchPut {
    /// 保存するシャード群。
    pub chunks: Vec<ShardChunkPut>,
}

/// 一括保存の結果（保存できたキー）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ShardChunkBatchPutResult {
    /// 保存できたキー。
    pub stored: Vec<ShardChunkKey>,
}

/// シャードの一括取得の要求（まとめ転送）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardChunksFetch {
    /// 取得するキー群。
    pub keys: Vec<ShardChunkKey>,
}

/// 一括取得の結果。取れた分だけが入る（無いキーは入らない。
/// 呼び出し側は「入っていない＝取れなかった」として扱う）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ShardChunksFetchResult {
    /// 取得できたシャード群。
    pub chunks: Vec<ShardChunkPut>,
}

/// シャードの一括削除（まとめ転送）。削除は冪等なため、
/// 結果は成功可否だけを返す。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardChunkBatchDelete {
    /// 削除するシャード群。
    pub deletes: Vec<ShardChunkDelete>,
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
    /// このコピーの状態（マニフェスト記載の版・ハッシュと一致すれば
    /// `synced`、そうでなければ `pending`）。
    ///
    /// ステージ0以降は「報告ノード自身が保持するコピー」の状態を表す。
    /// 正本ノード自身のコピーはマニフェストそのものなので常に
    /// `synced` になる。`none` はステージ0以前の報告との互換のために
    /// 残る値で、新しい報告では使わない。
    pub replica_state: String,
    /// このコピーの実体の SHA-256（16 進）。マニフェスト記載の
    /// ハッシュとの突き合わせに使う。
    ///
    /// 旧版エージェントの報告には含まれないため、欠けた場合は
    /// 空文字とみなす。
    #[serde(default)]
    pub hash: String,
    /// 正本ノードに置かれている実体の大きさ（バイト、ノンス＋暗号文）。
    /// マニフェストのファイルサイズと番号から導出する（分布表示用）。
    /// 旧版エージェントの報告では欠けるため、その場合は 0 とみなす。
    #[serde(default)]
    pub size_bytes: u64,
}

/// 差分報告で「消えた」シャード 1 件分の指定。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShardReportDelete {
    /// ファイル識別子。
    pub file_id: u64,
    /// ファイル内シャード番号。
    pub index: u64,
}

/// シャードボリューム報告の集計（明細と別に毎回付ける）。
///
/// 台帳側が、差分を取り込んだ結果と突き合わせて静かな食い違いを
/// 検出するための材料。明細そのものの正は主ノードのマニフェストで、
/// これはその要約にすぎない。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ShardReportSummary {
    /// チャンクの総数。
    pub total: u64,
    /// 複製まで完了しているチャンク数。
    pub synced: u64,
    /// 複製待ちのチャンク数。
    pub pending: u64,
    /// 複製を持たないチャンク数。
    pub none: u64,
    /// 実体の合計（バイト、ノンス＋暗号文）。
    pub size_bytes: u64,
}

/// エージェントが報告する、シャードボリューム 1 件分のシャード状態。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShardVolumeReport {
    /// ボリューム名。
    pub volume: String,
    /// このノードの役割（`primary` / `replica`）。
    pub role: String,
    /// シャード状態の一覧。主ノードだけが送る。
    ///
    /// 全件報告（`delta = false`）ではその時点の全件、差分報告
    /// （`delta = true`）では前回報告からの追加・変更分だけが入る。
    pub entries: Vec<ShardReportEntry>,
    /// このボリュームの報告の通し番号（エージェント側で報告のたびに増やす）。
    ///
    /// open し直すと 1 から数え直す。台帳側は差分の適用可否を
    /// （boot_id, base_seq）の一致で判定する。旧版エージェントの
    /// 報告では欠けて 0 になる（その場合は全件報告として扱う）。
    #[serde(default)]
    pub report_seq: u64,
    /// 差分報告の場合に、その差分が積み上がっている基準の `report_seq`。
    /// 全件報告では 0。
    #[serde(default)]
    pub base_seq: u64,
    /// 差分報告かどうか。`false`（既定・旧版）は `entries` が全件。
    #[serde(default)]
    pub delta: bool,
    /// 差分報告で消えたシャードの一覧。全件報告では空。
    #[serde(default)]
    pub deletes: Vec<ShardReportDelete>,
    /// 集計（差分・全件のどちらでも付ける）。旧版では欠けて `None`。
    #[serde(default)]
    pub summary: Option<ShardReportSummary>,
    /// マニフェストに未保存の変更（書き戻し分）があるか。
    ///
    /// マニフェストは書き戻し方式（200ms 間引き＋同期点で即時保存）
    /// のため、「未保存がある」こと自体は異常ではない。台帳・表示で
    /// dirty を追うための欄（旧版エージェントの報告では欠けるため、
    /// その場合は「未保存なし」とみなす）。
    #[serde(default)]
    pub manifest_dirty: bool,
    /// 最後にマニフェストを保存した時刻（UNIX 秒）。
    ///
    /// 旧版エージェントの報告や、まだ一度も保存していない場合は欠ける。
    #[serde(default)]
    pub last_persist_unix: Option<i64>,
    /// ライトバックジャーナルに未反映のチャンク件数
    /// （相異なる (ファイル ID, 番号) の数。SHARD-WRITEBACK.md）。
    ///
    /// 未反映分は実体にもマニフェストにも入っていないため、
    /// 「保存済み」には数えられない。削除ゲートの判定材料。
    /// 旧版エージェントの報告では欠けて 0 になる。
    #[serde(default)]
    pub dirty_chunks: u64,
    /// 未反映の Put の実体バイト合計。
    #[serde(default)]
    pub dirty_bytes: u64,
    /// 最古の未反映が滞留している秒数。未反映が無ければ欠ける。
    #[serde(default)]
    pub oldest_dirty_age_secs: Option<u64>,
    /// 最後にジャーナルをフラッシュ（反映）した時刻（UNIX 秒）。
    ///
    /// まだ一度もフラッシュしていない場合は欠ける。
    #[serde(default)]
    pub last_flush_unix: Option<i64>,
}

/// シャードボリュームの dirty 状態（台帳が報告から保存した最新値）。
///
/// ライトバックジャーナルの未反映分と、マニフェストの未保存分を
/// 台帳・表示で追うための写し。`VolumeRecord::shard_dirty` として
/// 一覧取得時に付けられる。報告がまだ無いボリュームには付かない。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ShardDirtyState {
    /// マニフェストに未保存の変更があるか。
    pub manifest_dirty: bool,
    /// 最後にマニフェストを保存した時刻（UNIX 秒）。
    #[serde(default)]
    pub last_persist_unix: Option<i64>,
    /// 未反映のチャンク件数。
    pub dirty_chunks: u64,
    /// 未反映の Put の実体バイト合計。
    pub dirty_bytes: u64,
    /// 最古の未反映の滞留秒数。未反映が無ければ欠ける。
    #[serde(default)]
    pub oldest_dirty_age_secs: Option<u64>,
    /// 最後にフラッシュした時刻（UNIX 秒）。
    #[serde(default)]
    pub last_flush_unix: Option<i64>,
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
    /// このコピーを保持するノード名（ステージ0以降）。
    ///
    /// shards 表はコピー＝1行になったため、行ごとに保持ノードが付く。
    /// 旧版の応答には含まれないため、欠けた場合は `None` とみなす。
    #[serde(default)]
    pub node_name: Option<String>,
    /// このコピーの状態（`synced` / `pending` / `none`）。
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
        assert!(valid_publish_hostname(
            "deep.sub.example.com",
            "example.com"
        ));
        // apex 自体は対象外。
        assert!(!valid_publish_hostname("example.com", "example.com"));
        // ゾーン外は不可。
        assert!(!valid_publish_hostname("app.example.com", "example.org"));
        assert!(!valid_publish_hostname("appexample.com", "example.com"));
        // ラベル規則違反は不可。
        assert!(!valid_publish_hostname("-bad.example.com", "example.com"));
        assert!(!valid_publish_hostname("bad-.example.com", "example.com"));
        assert!(!valid_publish_hostname(
            "bad_name.example.com",
            "example.com"
        ));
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
        assert_eq!(record.shard_distribution, None);

        let mut record = record;
        record.shard_sync = Some(ShardSyncSummary::from_counts(2, 1, 0));
        record.shard_distribution = Some(vec![
            ShardNodeDistribution {
                node_name: "node-a".to_string(),
                role: "primary".to_string(),
                chunks: 3,
                bytes: 1572936,
            },
            ShardNodeDistribution {
                node_name: "node-b".to_string(),
                role: "replica".to_string(),
                chunks: 2,
                bytes: 1048616,
            },
        ]);
        let encoded = serde_json::to_string(&record).unwrap();
        let decoded: VolumeRecord = serde_json::from_str(&encoded).unwrap();
        let summary = decoded.shard_sync.unwrap();
        assert_eq!(summary.total, 3);
        assert_eq!(summary.synced, 2);
        assert_eq!(summary.pending, 1);
        assert_eq!(summary.overall, "pending");
        let distribution = decoded.shard_distribution.unwrap();
        assert_eq!(distribution.len(), 2);
        assert_eq!(distribution[0].role, "primary");
        assert_eq!(distribution[1].chunks, 2);
        assert_eq!(distribution[1].bytes, 1048616);
    }

    /// `size_bytes` を含まない旧版エージェント報告のエントリを
    /// 読んでも 0 になること（後方互換）を確かめる。
    #[test]
    fn shard_report_entry_size_bytes_default() {
        let legacy = r#"{
            "file_path": "/a.bin", "file_id": 1, "index": 0, "version": 1,
            "replica_state": "synced"
        }"#;
        let entry: ShardReportEntry = serde_json::from_str(legacy).unwrap();
        assert_eq!(entry.size_bytes, 0);
        let entry = ShardReportEntry {
            size_bytes: 524328,
            ..entry
        };
        let encoded = serde_json::to_string(&entry).unwrap();
        let decoded: ShardReportEntry = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.size_bytes, 524328);
    }
}
