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
}
