//! 台帳（SQLite）の実装。
//!
//! コントローラが持つクラスタ全体の台帳。
//! スキーマは PHASE1.md の案を正とし、版数管理は `PRAGMA user_version` で行う。
//!
//! 秘密情報の扱い：
//! - 鍵そのものは台帳に入れない。持つのは証明書シリアルと、ボリューム鍵の識別子
//!   （`volumes.encryption_key_id`）だけ。
//! - ボリューム鍵の実体はコントローラの鍵ファイル側で管理する（暗号化節は PHASE1.md）。

use anyhow::{Context, Result};
use liru_cluster_common::timeutil::now_rfc3339;
use liru_cluster_common::types::{NodeRecord, NodeReport};
use rusqlite::{params, Connection};

/// 台帳スキーマの現行版数。
const SCHEMA_VERSION: i64 = 1;

/// 台帳への接続を表す型。操作はすべてこの型のメソッド経由で行う。
pub struct Ledger {
    /// SQLite 接続。
    conn: Connection,
}

impl Ledger {
    /// 台帳ファイルを開き、必要ならスキーマを作成・更新する。
    pub fn open(path: &std::path::Path) -> Result<Self> {
        let conn = Connection::open(path)
            .with_context(|| format!("台帳を開けません: {}", path.display()))?;
        let mut ledger = Ledger { conn };
        ledger.migrate()?;
        Ok(ledger)
    }

    /// メモリ上の台帳を開く（単体テスト用）。
    #[cfg(test)]
    fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().context("メモリ台帳を開けません")?;
        let mut ledger = Ledger { conn };
        ledger.migrate()?;
        Ok(ledger)
    }

    /// スキーマの版数を見て、未適用のマイグレーションを順に適用する。
    fn migrate(&mut self) -> Result<()> {
        let version: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .context("スキーマ版数の取得に失敗しました")?;
        if version < 1 {
            self.conn
                .execute_batch(SCHEMA_V1)
                .context("スキーマ v1 の作成に失敗しました")?;
            self.conn
                .pragma_update(None, "user_version", SCHEMA_VERSION)
                .context("スキーマ版数の更新に失敗しました")?;
        }
        Ok(())
    }

    /// 証明書の発行を台帳へ記録する。
    ///
    /// ノード行が無ければ最小限の情報で作り、あればシリアルと IP を更新する。
    /// 既に報告で埋まっている実測値（CPU 等）は壊さない。
    pub fn record_cert(&mut self, name: &str, tailscale_ip: &str, cert_serial: &str) -> Result<()> {
        let now = now_rfc3339();
        self.conn.execute(
            "INSERT INTO nodes (name, tailscale_ip, cert_serial, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?4)
             ON CONFLICT(name) DO UPDATE SET
               tailscale_ip = excluded.tailscale_ip,
               cert_serial = excluded.cert_serial,
               cert_revoked = 0,
               updated_at = excluded.updated_at",
            params![name, tailscale_ip, cert_serial, now],
        )?;
        Ok(())
    }

    /// エージェントからのノード報告を台帳へ反映する。
    ///
    /// ノード行を upsert し、そのノードのコンテナ一覧を丸ごと入れ替える。
    /// イメージは `images` 表へ（名前とタグに分解して）登録しておく。
    pub fn upsert_node_report(&mut self, report: &NodeReport) -> Result<()> {
        let now = now_rfc3339();
        let tx = self.conn.transaction()?;

        tx.execute(
            "INSERT INTO nodes
               (name, tailscale_ip, docker_version, cpu_cores, mem_bytes,
                disk_total_bytes, disk_free_bytes, status, last_seen_at,
                created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'online', ?8, ?8, ?8)
             ON CONFLICT(name) DO UPDATE SET
               tailscale_ip = excluded.tailscale_ip,
               docker_version = excluded.docker_version,
               cpu_cores = excluded.cpu_cores,
               mem_bytes = excluded.mem_bytes,
               disk_total_bytes = excluded.disk_total_bytes,
               disk_free_bytes = excluded.disk_free_bytes,
               status = 'online',
               last_seen_at = excluded.last_seen_at,
               updated_at = excluded.updated_at",
            params![
                report.name,
                report.tailscale_ip,
                report.docker_version,
                report.cpu_cores,
                report.mem_bytes as i64,
                report.disk_total_bytes as i64,
                report.disk_free_bytes as i64,
                now,
            ],
        )?;

        let node_id: i64 = tx.query_row(
            "SELECT id FROM nodes WHERE name = ?1",
            params![report.name],
            |row| row.get(0),
        )?;

        // コンテナ一覧は報告のたびに入れ替える（消えたコンテナを残さない）。
        tx.execute(
            "DELETE FROM containers WHERE node_id = ?1",
            params![node_id],
        )?;
        for container in &report.containers {
            let image_id = upsert_image(&tx, &container.image)?;
            tx.execute(
                "INSERT INTO containers
                   (node_id, name, image_id, docker_id, state, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                params![
                    node_id,
                    container.name,
                    image_id,
                    container.docker_id,
                    container.state,
                    now,
                ],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    /// 台帳のノード一覧を返す。
    pub fn list_nodes(&self) -> Result<Vec<NodeRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, tailscale_ip, role, docker_version, cpu_cores,
                    mem_bytes, disk_total_bytes, disk_free_bytes, status,
                    cert_serial, last_seen_at
             FROM nodes ORDER BY name",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(NodeRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                tailscale_ip: row.get(2)?,
                role: row.get(3)?,
                docker_version: row.get(4)?,
                cpu_cores: row.get::<_, Option<i64>>(5)?.map(|v| v as u32),
                mem_bytes: row.get::<_, Option<i64>>(6)?.map(|v| v as u64),
                disk_total_bytes: row.get::<_, Option<i64>>(7)?.map(|v| v as u64),
                disk_free_bytes: row.get::<_, Option<i64>>(8)?.map(|v| v as u64),
                status: row.get(9)?,
                cert_serial: row.get(10)?,
                last_seen_at: row.get(11)?,
            })
        })?;
        let mut nodes = Vec::new();
        for row in rows {
            nodes.push(row?);
        }
        Ok(nodes)
    }

    /// ボリュームを作成する（フェーズ 3 の受け皿。鍵は識別子のみを持つ）。
    pub fn create_volume(&mut self, name: &str, encryption_key_id: Option<&str>) -> Result<i64> {
        let now = now_rfc3339();
        self.conn.execute(
            "INSERT INTO volumes (name, encryption_key_id, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?3)",
            params![name, encryption_key_id, now],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// ボリュームの鍵識別子を返す（単体テストと将来の鍵参照用）。
    pub fn volume_encryption_key_id(&self, volume_id: i64) -> Result<Option<String>> {
        let value = self.conn.query_row(
            "SELECT encryption_key_id FROM volumes WHERE id = ?1",
            params![volume_id],
            |row| row.get::<_, Option<String>>(0),
        )?;
        Ok(value)
    }
}

/// イメージ文字列（`name:tag`）を分解し、`images` 表へ登録して ID を返す。
///
/// タグが無い場合は `latest` とみなす。ダイジェスト形式（`name@sha256:...`）は
/// そのまま名前として扱い、タグは空にしない（分解は最小限に留める）。
fn upsert_image(tx: &rusqlite::Transaction, image: &str) -> Result<i64> {
    let (name, tag) = match image.rsplit_once(':') {
        // `:` の後ろに `/` がある場合はポート付きレジストリ名なのでタグとはみなさない。
        Some((name, tag)) if !tag.contains('/') => (name.to_string(), tag.to_string()),
        _ => (image.to_string(), "latest".to_string()),
    };
    tx.execute(
        "INSERT INTO images (name, tag, created_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(name, tag) DO NOTHING",
        params![name, tag, now_rfc3339()],
    )?;
    let id: i64 = tx.query_row(
        "SELECT id FROM images WHERE name = ?1 AND tag = ?2",
        params![name, tag],
        |row| row.get(0),
    )?;
    Ok(id)
}

/// スキーマ v1 の DDL。PHASE1.md のスキーマ案をそのまま写したもの。
const SCHEMA_V1: &str = "
CREATE TABLE nodes (
  id            INTEGER PRIMARY KEY,
  name          TEXT NOT NULL UNIQUE,
  tailscale_ip  TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'worker',
  docker_version TEXT,
  cpu_cores     INTEGER,
  mem_bytes     INTEGER,
  disk_total_bytes INTEGER,
  disk_free_bytes  INTEGER,
  status        TEXT NOT NULL DEFAULT 'unknown',
  cert_serial   TEXT,
  cert_revoked  INTEGER NOT NULL DEFAULT 0,
  last_seen_at  TEXT,
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);

CREATE TABLE images (
  id            INTEGER PRIMARY KEY,
  name          TEXT NOT NULL,
  tag           TEXT NOT NULL,
  digest        TEXT,
  size_bytes    INTEGER,
  storage       TEXT NOT NULL DEFAULT 'local',
  created_at    TEXT NOT NULL,
  UNIQUE (name, tag)
);

CREATE TABLE containers (
  id            INTEGER PRIMARY KEY,
  node_id       INTEGER NOT NULL REFERENCES nodes(id),
  name          TEXT NOT NULL,
  image_id      INTEGER REFERENCES images(id),
  docker_id     TEXT,
  state         TEXT NOT NULL DEFAULT 'unknown',
  ports_json    TEXT,
  mounts_json   TEXT,
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL,
  UNIQUE (node_id, name)
);

CREATE TABLE volumes (
  id            INTEGER PRIMARY KEY,
  name          TEXT NOT NULL UNIQUE,
  size_bytes    INTEGER,
  primary_node_id  INTEGER REFERENCES nodes(id),
  replica_node_id  INTEGER REFERENCES nodes(id),
  encryption_key_id TEXT,
  state         TEXT NOT NULL DEFAULT 'active',
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);
";

#[cfg(test)]
mod tests {
    use super::*;
    use liru_cluster_common::types::ContainerInfo;

    /// テスト用のノード報告を組み立てる。
    fn sample_report() -> NodeReport {
        NodeReport {
            name: "node-a".to_string(),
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
        }
    }

    /// 台帳の作成→ノード報告の記録→読み戻しが一通りできることを確かめる。
    #[test]
    fn node_report_roundtrip() -> Result<()> {
        let mut ledger = Ledger::open_in_memory()?;
        ledger.upsert_node_report(&sample_report())?;
        let nodes = ledger.list_nodes()?;
        assert_eq!(nodes.len(), 1);
        let node = &nodes[0];
        assert_eq!(node.name, "node-a");
        assert_eq!(node.docker_version.as_deref(), Some("26.1.5"));
        assert_eq!(node.cpu_cores, Some(4));
        assert_eq!(node.status, "online");
        assert!(node.last_seen_at.is_some());
        Ok(())
    }

    /// 証明書の記録が、報告で埋まった実測値を壊さないことを確かめる。
    #[test]
    fn record_cert_preserves_report_fields() -> Result<()> {
        let mut ledger = Ledger::open_in_memory()?;
        ledger.upsert_node_report(&sample_report())?;
        ledger.record_cert("node-a", "100.64.0.11", "12345")?;
        let nodes = ledger.list_nodes()?;
        assert_eq!(nodes[0].cert_serial.as_deref(), Some("12345"));
        assert_eq!(nodes[0].cpu_cores, Some(4));
        Ok(())
    }

    /// ボリュームの鍵識別子が往復すること（鍵そのものは持たない設計の確認）。
    #[test]
    fn volume_encryption_key_id_roundtrip() -> Result<()> {
        let mut ledger = Ledger::open_in_memory()?;
        let id = ledger.create_volume("vol-a", Some("key-2026-001"))?;
        assert_eq!(
            ledger.volume_encryption_key_id(id)?.as_deref(),
            Some("key-2026-001")
        );
        let id2 = ledger.create_volume("vol-b", None)?;
        assert_eq!(ledger.volume_encryption_key_id(id2)?, None);
        Ok(())
    }
}
