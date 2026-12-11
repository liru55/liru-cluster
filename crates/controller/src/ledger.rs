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
use liru_cluster_common::types::{
    cluster_volume_name, ContainerRecord, ContainerSpec, NodeRecord, NodeReport, PlacementRecord,
    ShardRecord, ShardSyncSummary, VolumeRecord, VOLUME_KIND_SHARD,
};
use rusqlite::{params, Connection};

/// 台帳スキーマの現行版数。
const SCHEMA_VERSION: i64 = 4;

/// 台帳への接続を表す型。操作はすべてこの型のメソッド経由で行う。
pub struct Ledger {
    /// SQLite 接続。
    conn: Connection,
}

impl Ledger {
    /// 台帳ファイルを開き、必要ならスキーマを作成・更新する。
    ///
    /// ジャーナルは WAL モードにし、自動チェックポイントは切る。
    /// チェックポイントの実行はレプリケーション側が握る
    /// （未配送の WAL フレームが先に畳まれて消えるのを防ぐため。
    /// [`crate::replication`] 参照）。メモリ上の台帳では WAL 指定は無視される。
    pub fn open(path: &std::path::Path) -> Result<Self> {
        let conn = Connection::open(path)
            .with_context(|| format!("台帳を開けません: {}", path.display()))?;
        // journal_mode は行を返す PRAGMA なので query_row で受ける（値は使わない）。
        let _: String = conn
            .query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
            .context("WAL モードへの切替に失敗しました")?;
        conn.pragma_update(None, "wal_autocheckpoint", 0)
            .context("自動チェックポイントの無効化に失敗しました")?;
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
                .pragma_update(None, "user_version", 1)
                .context("スキーマ版数の更新に失敗しました")?;
        }
        if version < 2 {
            // v2: ノードへエージェントの待ち受けポートを持たせ、配置（placements）表を追加。
            self.conn
                .execute_batch(SCHEMA_V2)
                .context("スキーマ v2 の適用に失敗しました")?;
            self.conn
                .pragma_update(None, "user_version", 2)
                .context("スキーマ版数の更新に失敗しました")?;
        }
        if version < 3 {
            // v3: ボリュームへ実体の状態・使用量・マウントパスを持たせる（フェーズ3）。
            self.conn
                .execute_batch(SCHEMA_V3)
                .context("スキーマ v3 の適用に失敗しました")?;
            self.conn
                .pragma_update(None, "user_version", 3)
                .context("スキーマ版数の更新に失敗しました")?;
        }
        if version < 4 {
            // v4: ボリュームの方式（kind）と、シャードの所在表（フェーズ3後半）。
            self.conn
                .execute_batch(SCHEMA_V4)
                .context("スキーマ v4 の適用に失敗しました")?;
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
                agent_port, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'online', ?8, ?9, ?8, ?8)
             ON CONFLICT(name) DO UPDATE SET
               tailscale_ip = excluded.tailscale_ip,
               docker_version = excluded.docker_version,
               cpu_cores = excluded.cpu_cores,
               mem_bytes = excluded.mem_bytes,
               disk_total_bytes = excluded.disk_total_bytes,
               disk_free_bytes = excluded.disk_free_bytes,
               status = 'online',
               last_seen_at = excluded.last_seen_at,
               agent_port = excluded.agent_port,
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
                report.agent_port as i64,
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

        // ボリューム実体の状態・使用量は、台帳の定義へ報告の写しとして反映する
        // （定義そのものはコントローラが正。報告に無いボリューム行は作らない）。
        for volume in &report.volumes {
            tx.execute(
                "UPDATE volumes SET entity_state = ?1, usage_bytes = ?2, path = ?3,
                        updated_at = ?4
                 WHERE primary_node_id = ?5 AND name = ?6",
                params![
                    volume.entity_state,
                    volume.usage_bytes.map(|v| v as i64),
                    volume.path,
                    now,
                    node_id,
                    volume.name,
                ],
            )?;
        }

        // シャードの所在は、主ノードの報告を正として丸ごと入れ替える
        // （コンテナ一覧と同じ扱い。消えたシャードを残さない）。
        // 複製ノードからの報告（role = replica）は所在を持たないため無視する。
        for shard_volume in &report.shard_volumes {
            if shard_volume.role != "primary" {
                continue;
            }
            let volume_id: Option<i64> = tx
                .query_row(
                    "SELECT id FROM volumes WHERE name = ?1 AND primary_node_id = ?2",
                    params![shard_volume.volume, node_id],
                    |row| row.get(0),
                )
                .ok();
            let Some(volume_id) = volume_id else {
                continue;
            };
            tx.execute(
                "DELETE FROM shards WHERE volume_id = ?1",
                params![volume_id],
            )?;
            for entry in &shard_volume.entries {
                tx.execute(
                    "INSERT INTO shards
                       (volume_id, file_id, path, idx, version, replica_state, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        volume_id,
                        entry.file_id as i64,
                        entry.file_path,
                        entry.index as i64,
                        entry.version as i64,
                        entry.replica_state,
                        now,
                    ],
                )?;
            }
        }

        tx.commit()?;
        Ok(())
    }

    /// 台帳のノード一覧を返す。
    pub fn list_nodes(&self) -> Result<Vec<NodeRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, tailscale_ip, role, docker_version, cpu_cores,
                    mem_bytes, disk_total_bytes, disk_free_bytes, status,
                    cert_serial, last_seen_at, agent_port
             FROM nodes ORDER BY name",
        )?;
        let rows = stmt.query_map([], |row| node_record_from_row(row))?;
        let mut nodes = Vec::new();
        for row in rows {
            nodes.push(row?);
        }
        Ok(nodes)
    }

    /// 名前でノードを 1 件引く（操作の接続先解決用）。無ければ `None`。
    pub fn get_node(&self, name: &str) -> Result<Option<NodeRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, tailscale_ip, role, docker_version, cpu_cores,
                    mem_bytes, disk_total_bytes, disk_free_bytes, status,
                    cert_serial, last_seen_at, agent_port
             FROM nodes WHERE name = ?1",
        )?;
        let mut rows = stmt.query_map(params![name], |row| node_record_from_row(row))?;
        match rows.next() {
            Some(row) => Ok(Some(row?)),
            None => Ok(None),
        }
    }

    /// 配置を作成する（同じノード・同じ名前があれば定義を差し替える）。
    ///
    /// 望ましい状態は `running` で作る。実体化は呼び出し側（コントローラの
    /// 操作ハンドラ）がエージェントへ指示して行う。
    pub fn create_placement(
        &mut self,
        node_name: &str,
        spec: &ContainerSpec,
    ) -> Result<PlacementRecord> {
        let node_id: i64 = self
            .conn
            .query_row(
                "SELECT id FROM nodes WHERE name = ?1",
                params![node_name],
                |row| row.get(0),
            )
            .with_context(|| format!("ノードが台帳にありません: {}", node_name))?;
        let now = now_rfc3339();
        let spec_json = serde_json::to_string(spec).context("配置定義の JSON 化に失敗しました")?;
        self.conn.execute(
            "INSERT INTO placements (node_id, name, spec_json, desired_state, created_at, updated_at)
             VALUES (?1, ?2, ?3, 'running', ?4, ?4)
             ON CONFLICT(node_id, name) DO UPDATE SET
               spec_json = excluded.spec_json,
               desired_state = 'running',
               updated_at = excluded.updated_at",
            params![node_id, spec.name, spec_json, now],
        )?;
        let id: i64 = self.conn.query_row(
            "SELECT id FROM placements WHERE node_id = ?1 AND name = ?2",
            params![node_id, spec.name],
            |row| row.get(0),
        )?;
        match self.get_placement(id)? {
            Some(record) => Ok(record),
            None => Err(anyhow::anyhow!("作成した配置が読み戻せません: id={}", id)),
        }
    }

    /// 配置を 1 件引く。無ければ `None`。
    pub fn get_placement(&self, id: i64) -> Result<Option<PlacementRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT p.id, n.name, p.spec_json, p.desired_state, p.created_at, p.updated_at
             FROM placements p JOIN nodes n ON n.id = p.node_id
             WHERE p.id = ?1",
        )?;
        let mut rows = stmt.query_map(params![id], |row| placement_from_row(row))?;
        match rows.next() {
            Some(row) => Ok(Some(row?)),
            None => Ok(None),
        }
    }

    /// 配置の一覧を返す。
    pub fn list_placements(&self) -> Result<Vec<PlacementRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT p.id, n.name, p.spec_json, p.desired_state, p.created_at, p.updated_at
             FROM placements p JOIN nodes n ON n.id = p.node_id
             ORDER BY n.name, p.name",
        )?;
        let rows = stmt.query_map([], |row| placement_from_row(row))?;
        let mut placements = Vec::new();
        for row in rows {
            placements.push(row?);
        }
        Ok(placements)
    }

    /// 配置の望ましい状態を更新する。
    pub fn set_placement_desired_state(&mut self, id: i64, state: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE placements SET desired_state = ?1, updated_at = ?2 WHERE id = ?3",
            params![state, now_rfc3339(), id],
        )?;
        Ok(())
    }

    /// 配置を削除する（コンテナ実体の削除が済んだあとに呼ぶ）。
    pub fn delete_placement(&mut self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM placements WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// 台帳の全コンテナを、ノード名・イメージ名つきで返す（一覧表示用）。
    pub fn list_containers(&self) -> Result<Vec<ContainerRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT c.id, n.name, c.name,
                    COALESCE(i.name || ':' || i.tag, ''),
                    c.state, c.docker_id
             FROM containers c
             JOIN nodes n ON n.id = c.node_id
             LEFT JOIN images i ON i.id = c.image_id
             ORDER BY n.name, c.name",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ContainerRecord {
                id: row.get(0)?,
                node_name: row.get(1)?,
                name: row.get(2)?,
                image: row.get(3)?,
                state: row.get(4)?,
                docker_id: row.get(5)?,
            })
        })?;
        let mut containers = Vec::new();
        for row in rows {
            containers.push(row?);
        }
        Ok(containers)
    }

    /// ノードの役割を設定する（マスター／スレーブの role 付け用）。
    ///
    /// ノード行が無い場合は何もしない（報告が来た時点で既定の worker になる。
    /// role の付け直しは serve 起動時に行う）。
    pub fn set_node_role(&mut self, name: &str, role: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE nodes SET role = ?1, updated_at = ?2 WHERE name = ?3",
            params![role, now_rfc3339(), name],
        )?;
        Ok(())
    }

    /// WAL をすべて台帳本体へ畳み、WAL ファイルを空にする。
    ///
    /// レプリケーションのスナップショット取得の前提として使う
    /// （チェックポイント済みの DB ファイルが、その時点の全データになる）。
    /// 他の接続が書き込み中で畳めない場合はエラーにする。
    pub fn checkpoint_truncate(&mut self) -> Result<()> {
        let busy: i64 = self.conn.query_row(
            "PRAGMA wal_checkpoint(TRUNCATE)",
            [],
            |row| row.get(0),
        )?;
        if busy != 0 {
            return Err(anyhow::anyhow!(
                "WAL チェックポイントが他接続に阻まれました (busy={})",
                busy
            ));
        }
        Ok(())
    }

    /// ボリュームの定義を台帳へ作る（フェーズ3）。
    ///
    /// 状態は `creating` で作り、エージェントでの実体化が済んだら
    /// [`Ledger::set_volume_state`] で `active` へ進める。
    /// 鍵は識別子のみを持ち、実体はコントローラの鍵ストア側にある。
    #[allow(clippy::too_many_arguments)]
    pub fn create_volume_record(
        &mut self,
        name: &str,
        size_bytes: u64,
        node_name: &str,
        encryption_key_id: Option<&str>,
        path: Option<&str>,
        kind: &str,
        replica_node_name: Option<&str>,
    ) -> Result<VolumeRecord> {
        let node_id: i64 = self
            .conn
            .query_row(
                "SELECT id FROM nodes WHERE name = ?1",
                params![node_name],
                |row| row.get(0),
            )
            .with_context(|| format!("ノードが台帳にありません: {}", node_name))?;
        let replica_node_id: Option<i64> = match replica_node_name {
            Some(replica_name) => Some(
                self.conn
                    .query_row(
                        "SELECT id FROM nodes WHERE name = ?1",
                        params![replica_name],
                        |row| row.get(0),
                    )
                    .with_context(|| {
                        format!("複製先ノードが台帳にありません: {}", replica_name)
                    })?,
            ),
            None => None,
        };
        let now = now_rfc3339();
        self.conn.execute(
            "INSERT INTO volumes
               (name, size_bytes, primary_node_id, replica_node_id, encryption_key_id,
                state, path, kind, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'creating', ?6, ?7, ?8, ?8)",
            params![
                name,
                size_bytes as i64,
                node_id,
                replica_node_id,
                encryption_key_id,
                path,
                kind,
                now
            ],
        )?;
        let id = self.conn.last_insert_rowid();
        match self.get_volume(id)? {
            Some(record) => Ok(record),
            None => Err(anyhow::anyhow!("作成したボリュームが読み戻せません: id={}", id)),
        }
    }

    /// ボリュームを 1 件引く。無ければ `None`。
    pub fn get_volume(&self, id: i64) -> Result<Option<VolumeRecord>> {
        let mut volumes = self.query_volumes(Some(id))?;
        Ok(volumes.pop())
    }

    /// ボリュームを名前で 1 件引く。無ければ `None`。
    pub fn get_volume_by_name(&self, name: &str) -> Result<Option<VolumeRecord>> {
        let record = {
            let mut stmt = self.conn.prepare(
                "SELECT v.id, v.name, v.size_bytes, pn.name, rn.name,
                        v.encryption_key_id, v.state, v.entity_state, v.usage_bytes,
                        v.path, v.created_at, v.updated_at, v.kind
                 FROM volumes v
                 LEFT JOIN nodes pn ON pn.id = v.primary_node_id
                 LEFT JOIN nodes rn ON rn.id = v.replica_node_id
                 WHERE v.name = ?1",
            )?;
            let mut rows = stmt.query_map(params![name], |row| volume_from_row(row))?;
            match rows.next() {
                Some(row) => Some(row?),
                None => None,
            }
        };
        match record {
            Some(mut record) => {
                record.used_by = self.volume_used_by(&record.name)?;
                Ok(Some(record))
            }
            None => Ok(None),
        }
    }

    /// ボリュームの一覧を返す（使用者つき）。
    pub fn list_volumes(&self) -> Result<Vec<VolumeRecord>> {
        self.query_volumes(None)
    }

    /// ボリューム一覧の共通クエリ。`only_id` があればその 1 件だけ。
    fn query_volumes(&self, only_id: Option<i64>) -> Result<Vec<VolumeRecord>> {
        let sql = "SELECT v.id, v.name, v.size_bytes, pn.name, rn.name,
                    v.encryption_key_id, v.state, v.entity_state, v.usage_bytes,
                    v.path, v.created_at, v.updated_at, v.kind
             FROM volumes v
             LEFT JOIN nodes pn ON pn.id = v.primary_node_id
             LEFT JOIN nodes rn ON rn.id = v.replica_node_id";
        let mut stmt = match only_id {
            Some(_) => self.conn.prepare(&format!("{} WHERE v.id = ?1 ORDER BY v.name", sql))?,
            None => self.conn.prepare(&format!("{} ORDER BY v.name", sql))?,
        };
        let mut volumes = Vec::new();
        match only_id {
            Some(id) => {
                let rows = stmt.query_map(params![id], |row| volume_from_row(row))?;
                for row in rows {
                    volumes.push(row?);
                }
            }
            None => {
                let rows = stmt.query_map([], |row| volume_from_row(row))?;
                for row in rows {
                    volumes.push(row?);
                }
            }
        }
        drop(stmt);
        for volume in &mut volumes {
            volume.used_by = self.volume_used_by(&volume.name)?;
            // シャード方式のボリュームには、所在表（shards）から導出した
            // 同期状態の集計を付ける（ビュー改善、2026-12-11）。
            // local 方式には付けない（複製の概念が無いため）。
            if volume.kind == VOLUME_KIND_SHARD {
                volume.shard_sync = Some(self.shard_sync_summary(volume.id)?);
            }
        }
        Ok(volumes)
    }

    /// ボリュームのシャード同期状態を、所在表の状態別件数で集計する。
    ///
    /// 所在行がまだ無い（主ノードの報告が未着）場合は総数 0 になり、
    /// 全体状態は `unknown` になる（分からないものを同期済みにしない）。
    /// 想定外の状態文字列は総数にだけ数え、全体状態は「未完了」側
    /// （`pending`）へ倒れるよう、既知3状態の合計との差で補正する。
    fn shard_sync_summary(&self, volume_id: i64) -> Result<ShardSyncSummary> {
        let mut stmt = self.conn.prepare(
            "SELECT replica_state, COUNT(*) FROM shards
             WHERE volume_id = ?1 GROUP BY replica_state",
        )?;
        let rows = stmt.query_map(params![volume_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        let (mut synced, mut pending, mut none) = (0u64, 0u64, 0u64);
        let mut total: u64 = 0;
        for row in rows {
            let (state, count) = row?;
            let count = count as u64;
            total += count;
            match state.as_str() {
                "synced" => synced = count,
                "pending" => pending = count,
                "none" => none = count,
                _ => {}
            }
        }
        drop(stmt);
        let mut summary = ShardSyncSummary::from_counts(synced, pending, none);
        if summary.total != total {
            // 想定外の状態文字列があった分は、未完了として扱う
            // （行があるのに unknown や synced とは言わない）。
            summary.pending += total - summary.total;
            summary.total = total;
            summary.overall = "pending".to_string();
        }
        Ok(summary)
    }

    /// そのボリュームを使っている配置を `<ノード名>/<コンテナ名>` で返す。
    ///
    /// 配置定義（placements の spec_json）の中で `cluster:<名前>` を
    /// マウント元にしているものを拾う。定義が正なので、報告ではなく
    /// 台帳の配置から導出する。
    fn volume_used_by(&self, volume_name: &str) -> Result<Vec<String>> {
        let placements = self.list_placements()?;
        let mut used_by = Vec::new();
        for placement in placements {
            let uses = placement.spec.volumes.iter().any(|mount| {
                cluster_volume_name(&mount.source) == Some(volume_name)
            });
            if uses {
                used_by.push(format!("{}/{}", placement.node_name, placement.spec.name));
            }
        }
        Ok(used_by)
    }

    /// ボリュームのマウントパスを記録する（エージェントの応答で分かった分）。
    ///
    /// 報告でも同じ値が写るが、配置のマウント解決では即時性が要るため、
    /// 操作の応答を受けたらその場で記録する経路も用意する。
    pub fn set_volume_path(&mut self, id: i64, path: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE volumes SET path = ?1, updated_at = ?2 WHERE id = ?3",
            params![path, now_rfc3339(), id],
        )?;
        Ok(())
    }

    /// ボリュームの台帳上の状態を更新する。
    pub fn set_volume_state(&mut self, id: i64, state: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE volumes SET state = ?1, updated_at = ?2 WHERE id = ?3",
            params![state, now_rfc3339(), id],
        )?;
        Ok(())
    }

    /// ボリュームの定義を消す（実体の削除が済んだあとに呼ぶ）。
    ///
    /// シャードの所在行も一緒に消す（外部キー制約に頼らず明示的に消す）。
    pub fn delete_volume(&mut self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM shards WHERE volume_id = ?1", params![id])?;
        self.conn
            .execute("DELETE FROM volumes WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// ボリュームのシャード所在一覧を返す（一覧表示用）。
    pub fn list_shards(&self, volume_id: i64) -> Result<Vec<ShardRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT s.volume_id, v.name, s.path, s.file_id, s.idx, s.version,
                    pn.name, rn.name, s.replica_state, s.updated_at
             FROM shards s
             JOIN volumes v ON v.id = s.volume_id
             LEFT JOIN nodes pn ON pn.id = v.primary_node_id
             LEFT JOIN nodes rn ON rn.id = v.replica_node_id
             WHERE s.volume_id = ?1
             ORDER BY s.path, s.idx",
        )?;
        let rows = stmt.query_map(params![volume_id], |row| {
            Ok(ShardRecord {
                volume_id: row.get(0)?,
                volume_name: row.get(1)?,
                file_path: row.get(2)?,
                file_id: row.get(3)?,
                index: row.get(4)?,
                version: row.get(5)?,
                primary_node_name: row.get(6)?,
                replica_node_name: row.get(7)?,
                replica_state: row.get(8)?,
                updated_at: row.get(9)?,
            })
        })?;
        let mut shards = Vec::new();
        for row in rows {
            shards.push(row?);
        }
        Ok(shards)
    }

    /// そのノードに既に割り当てられたボリューム容量の合計（バイト）。
    ///
    /// 配置決定の材料にする（ノードの空き容量から、この予約分を引いて考える）。
    /// シャードボリュームの複製も実体を置くため、複製先としての予約も数える。
    pub fn reserved_bytes_on_node(&self, node_name: &str) -> Result<u64> {
        let total: Option<i64> = self.conn.query_row(
            "SELECT COALESCE(SUM(v.size_bytes), 0) FROM volumes v
             JOIN nodes n ON n.id = v.primary_node_id OR n.id = v.replica_node_id
             WHERE n.name = ?1",
            params![node_name],
            |row| row.get(0),
        )?;
        Ok(total.unwrap_or(0) as u64)
    }

    /// ボリュームの鍵識別子を返す（鍵参照用。鍵そのものは台帳に無い）。
    pub fn volume_encryption_key_id(&self, volume_id: i64) -> Result<Option<String>> {
        let value = self.conn.query_row(
            "SELECT encryption_key_id FROM volumes WHERE id = ?1",
            params![volume_id],
            |row| row.get::<_, Option<String>>(0),
        )?;
        Ok(value)
    }
}

/// nodes 行（list_nodes / get_node の SELECT 順）を `NodeRecord` へ変換する。
fn node_record_from_row(row: &rusqlite::Row) -> rusqlite::Result<NodeRecord> {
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
        agent_port: row.get::<_, i64>(12)? as u16,
    })
}

/// placements 行（nodes と JOIN した SELECT 順）を `PlacementRecord` へ変換する。
///
/// spec_json の解析に失敗した場合は、変換エラーとして呼び出し側へ返す
/// （台帳の破損を黙って通さないため）。
fn placement_from_row(row: &rusqlite::Row) -> rusqlite::Result<PlacementRecord> {
    let spec_json: String = row.get(2)?;
    let spec: ContainerSpec = serde_json::from_str(&spec_json).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(err))
    })?;
    Ok(PlacementRecord {
        id: row.get(0)?,
        node_name: row.get(1)?,
        spec,
        desired_state: row.get(3)?,
        created_at: row.get(4)?,
        updated_at: row.get(5)?,
    })
}

/// volumes 行（nodes と JOIN した SELECT 順）を `VolumeRecord` へ変換する。
///
/// `used_by` は配置から別途導出するため、ここでは空で作る。
fn volume_from_row(row: &rusqlite::Row) -> rusqlite::Result<VolumeRecord> {
    Ok(VolumeRecord {
        id: row.get(0)?,
        name: row.get(1)?,
        size_bytes: row.get::<_, Option<i64>>(2)?.map(|v| v as u64),
        node_name: row.get(3)?,
        replica_node_name: row.get(4)?,
        encryption_key_id: row.get(5)?,
        state: row.get(6)?,
        entity_state: row.get(7)?,
        usage_bytes: row.get::<_, Option<i64>>(8)?.map(|v| v as u64),
        path: row.get(9)?,
        used_by: Vec::new(),
        created_at: row.get(10)?,
        updated_at: row.get(11)?,
        kind: row.get(12)?,
        // 同期集計は一覧クエリ側で shards 表から付ける（行マッピングでは付けない）。
        shard_sync: None,
    })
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

/// スキーマ v2 の差分（フェーズ2：操作系の前提）。
///
/// - nodes.agent_port：コントローラが操作でエージェントへ接続するときのポート。
/// - placements：配置定義の台帳。定義の実体は spec_json に JSON で持つ
///   （項目が増えるフェーズ2の間は、列を増やすより JSON で育てるほうが素直なため）。
const SCHEMA_V2: &str = "
ALTER TABLE nodes ADD COLUMN agent_port INTEGER NOT NULL DEFAULT 47610;

CREATE TABLE placements (
  id            INTEGER PRIMARY KEY,
  node_id       INTEGER NOT NULL REFERENCES nodes(id),
  name          TEXT NOT NULL,
  spec_json     TEXT NOT NULL,
  desired_state TEXT NOT NULL DEFAULT 'running',
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL,
  UNIQUE (node_id, name)
);
";

/// スキーマ v3 の差分（フェーズ3：ストレージプールの土台）。
///
/// - volumes.path：ノード上のマウントパス（エージェントが決め、報告で写す）。
/// - volumes.usage_bytes：実体の使用量（報告の写し。閉じている間は古い値か NULL）。
/// - volumes.entity_state：実体の状態（open / closed / unknown。報告の写し）。
const SCHEMA_V3: &str = "
ALTER TABLE volumes ADD COLUMN path TEXT;
ALTER TABLE volumes ADD COLUMN usage_bytes INTEGER;
ALTER TABLE volumes ADD COLUMN entity_state TEXT NOT NULL DEFAULT 'unknown';
";

/// スキーマ v4 の差分（フェーズ3後半：シャード層）。
///
/// - volumes.kind：実体の方式（`local` = LUKS 単純配置 / `shard` = シャード層）。
///   既存行は `local` になる。
/// - shards：シャードの所在表。主ノードの報告の写しであり、定義の正は
///   主ノード側のマニフェストにある。台帳は（ボリューム、ファイル、番号）で
///   一意に持ち、状態（synced / pending / none）で縮退と修復の進み具合を見る。
const SCHEMA_V4: &str = "
ALTER TABLE volumes ADD COLUMN kind TEXT NOT NULL DEFAULT 'local';

CREATE TABLE shards (
  id            INTEGER PRIMARY KEY,
  volume_id     INTEGER NOT NULL REFERENCES volumes(id),
  file_id       INTEGER NOT NULL,
  path          TEXT NOT NULL,
  idx           INTEGER NOT NULL,
  version       INTEGER NOT NULL,
  replica_state TEXT NOT NULL DEFAULT 'pending',
  updated_at    TEXT NOT NULL,
  UNIQUE (volume_id, file_id, idx)
);

CREATE INDEX idx_shards_volume ON shards (volume_id);
";

#[cfg(test)]
mod tests {
    use super::*;
    use liru_cluster_common::types::{ContainerInfo, VolumeInfo};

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
            agent_port: 47610,
            volumes: vec![],
            shard_volumes: vec![],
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

    /// エージェントの待ち受けポートが報告→台帳→読み戻しで往復することを確かめる。
    #[test]
    fn agent_port_roundtrip() -> Result<()> {
        let mut ledger = Ledger::open_in_memory()?;
        let mut report = sample_report();
        report.agent_port = 47611;
        ledger.upsert_node_report(&report)?;
        let node = ledger.get_node("node-a")?.expect("ノードがあるはずです");
        assert_eq!(node.agent_port, 47611);
        Ok(())
    }

    /// 配置の作成→読み戻し→状態更新→削除が一通りできることを確かめる。
    #[test]
    fn placement_roundtrip() -> Result<()> {
        let mut ledger = Ledger::open_in_memory()?;
        ledger.upsert_node_report(&sample_report())?;
        let spec = ContainerSpec {
            name: "web".to_string(),
            image: "nginx:1.27".to_string(),
            command: None,
            env: vec!["MODE=test".to_string()],
            ports: vec![],
            volumes: vec![],
            restart_policy: Some("unless-stopped".to_string()),
            memory_bytes: Some(64 * 1024 * 1024),
            nano_cpus: None,
            network_mode: None,
            publish: None,
        };
        let created = ledger.create_placement("node-a", &spec)?;
        assert_eq!(created.node_name, "node-a");
        assert_eq!(created.spec.image, "nginx:1.27");
        assert_eq!(created.spec.env, vec!["MODE=test".to_string()]);
        assert_eq!(created.desired_state, "running");

        // 同じノード・同じ名前で作り直すと、定義が差し替わって 1 件のままになる。
        let mut spec2 = spec.clone();
        spec2.image = "nginx:1.28".to_string();
        let replaced = ledger.create_placement("node-a", &spec2)?;
        assert_eq!(replaced.id, created.id);
        assert_eq!(ledger.list_placements()?.len(), 1);

        ledger.set_placement_desired_state(created.id, "stopped")?;
        assert_eq!(
            ledger.get_placement(created.id)?.unwrap().desired_state,
            "stopped"
        );

        ledger.delete_placement(created.id)?;
        assert!(ledger.get_placement(created.id)?.is_none());
        assert!(ledger.list_placements()?.is_empty());
        Ok(())
    }

    /// 台帳に無いノードへの配置はエラーになることを確かめる。
    #[test]
    fn placement_requires_known_node() -> Result<()> {
        let mut ledger = Ledger::open_in_memory()?;
        let spec = ContainerSpec {
            name: "web".to_string(),
            image: "nginx:1.27".to_string(),
            command: None,
            env: vec![],
            ports: vec![],
            volumes: vec![],
            restart_policy: None,
            network_mode: None,
            memory_bytes: None,
            nano_cpus: None,
            publish: None,
        };
        assert!(ledger.create_placement("no-such-node", &spec).is_err());
        Ok(())
    }

    /// コンテナ一覧が、ノード名とイメージ名つきで読み戻せることを確かめる。
    #[test]
    fn container_list_roundtrip() -> Result<()> {
        let mut ledger = Ledger::open_in_memory()?;
        ledger.upsert_node_report(&sample_report())?;
        let containers = ledger.list_containers()?;
        assert_eq!(containers.len(), 1);
        let container = &containers[0];
        assert_eq!(container.node_name, "node-a");
        assert_eq!(container.name, "web");
        assert_eq!(container.image, "nginx:1.27");
        assert_eq!(container.state, "running");
        assert_eq!(container.docker_id.as_deref(), Some("abc123"));
        Ok(())
    }

    /// ノードの役割が設定できること（無いノードは無視されること）を確かめる。
    #[test]
    fn set_node_role_roundtrip() -> Result<()> {
        let mut ledger = Ledger::open_in_memory()?;
        ledger.upsert_node_report(&sample_report())?;
        ledger.set_node_role("node-a", "controller-slave")?;
        let node = ledger.get_node("node-a")?.expect("ノードがあるはずです");
        assert_eq!(node.role, "controller-slave");
        // 無いノードへの設定はエラーにせず、何も起きない。
        ledger.set_node_role("no-such-node", "controller-master")?;
        assert_eq!(ledger.list_nodes()?.len(), 1);
        Ok(())
    }

    /// ボリュームの作成→読み戻し→状態更新→削除と、鍵識別子の往復を確かめる。
    #[test]
    fn volume_record_roundtrip() -> Result<()> {
        let mut ledger = Ledger::open_in_memory()?;
        ledger.upsert_node_report(&sample_report())?;
        let created = ledger.create_volume_record(
            "vol-a",
            64 * 1024 * 1024,
            "node-a",
            Some("volkey-001"),
            Some("/var/lib/volumes/vol-a"),
            "local",
            None,
        )?;
        assert_eq!(created.name, "vol-a");
        assert_eq!(created.size_bytes, Some(64 * 1024 * 1024));
        assert_eq!(created.node_name.as_deref(), Some("node-a"));
        assert_eq!(created.state, "creating");
        assert_eq!(
            ledger.volume_encryption_key_id(created.id)?.as_deref(),
            Some("volkey-001")
        );
        assert_eq!(
            ledger.get_volume_by_name("vol-a")?.map(|v| v.id),
            Some(created.id)
        );
        assert_eq!(ledger.reserved_bytes_on_node("node-a")?, 64 * 1024 * 1024);
        assert_eq!(ledger.reserved_bytes_on_node("node-b")?, 0);

        ledger.set_volume_state(created.id, "active")?;
        assert_eq!(ledger.get_volume(created.id)?.unwrap().state, "active");

        ledger.delete_volume(created.id)?;
        assert!(ledger.get_volume(created.id)?.is_none());
        assert!(ledger.list_volumes()?.is_empty());
        Ok(())
    }

    /// 台帳に無いノードへのボリューム作成はエラーになることを確かめる。
    #[test]
    fn volume_requires_known_node() -> Result<()> {
        let mut ledger = Ledger::open_in_memory()?;
        assert!(ledger
            .create_volume_record("vol-a", 1024, "no-such-node", None, None, "local", None)
            .is_err());
        Ok(())
    }

    /// ノード報告のボリューム実体情報が、台帳の定義へ写ることを確かめる。
    #[test]
    fn volume_report_updates_entity() -> Result<()> {
        let mut ledger = Ledger::open_in_memory()?;
        ledger.upsert_node_report(&sample_report())?;
        let created = ledger.create_volume_record(
            "vol-a",
            64 * 1024 * 1024,
            "node-a",
            None,
            None,
            "local",
            None,
        )?;
        let mut report = sample_report();
        report.volumes = vec![VolumeInfo {
            name: "vol-a".to_string(),
            size_bytes: 64 * 1024 * 1024,
            usage_bytes: Some(1024),
            entity_state: "open".to_string(),
            path: "/var/lib/volumes/vol-a".to_string(),
            temp_mount: None,
        }];
        ledger.upsert_node_report(&report)?;
        let volume = ledger.get_volume(created.id)?.unwrap();
        assert_eq!(volume.entity_state, "open");
        assert_eq!(volume.usage_bytes, Some(1024));
        assert_eq!(volume.path.as_deref(), Some("/var/lib/volumes/vol-a"));
        Ok(())
    }

    /// 配置定義の `cluster:` 参照から、ボリュームの使用者が導出されることを確かめる。
    #[test]
    fn volume_used_by_from_placements() -> Result<()> {
        let mut ledger = Ledger::open_in_memory()?;
        ledger.upsert_node_report(&sample_report())?;
        ledger.create_volume_record("vol-a", 1024, "node-a", None, None, "local", None)?;
        let spec = ContainerSpec {
            name: "app".to_string(),
            image: "busybox:latest".to_string(),
            command: None,
            env: vec![],
            ports: vec![],
            volumes: vec![liru_cluster_common::types::VolumeMount {
                source: "cluster:vol-a".to_string(),
                target: "/data".to_string(),
                read_only: false,
            }],
            restart_policy: None,
            network_mode: None,
            memory_bytes: None,
            nano_cpus: None,
            publish: None,
        };
        ledger.create_placement("node-a", &spec)?;
        let volume = ledger.get_volume_by_name("vol-a")?.unwrap();
        assert_eq!(volume.used_by, vec!["node-a/app".to_string()]);
        Ok(())
    }

    /// シャードボリュームの作成（方式と複製先）と、主ノード報告による
    /// シャード所在の反映・入れ替え・削除を確かめる。
    #[test]
    fn shard_volume_and_shard_reports() -> Result<()> {
        use liru_cluster_common::types::{ShardReportEntry, ShardVolumeReport};
        let mut ledger = Ledger::open_in_memory()?;
        ledger.upsert_node_report(&sample_report())?;
        let mut report_b = sample_report();
        report_b.name = "node-b".to_string();
        ledger.upsert_node_report(&report_b)?;

        let created = ledger.create_volume_record(
            "shard-a",
            256 * 1024 * 1024,
            "node-a",
            Some("volkey-002"),
            None,
            "shard",
            Some("node-b"),
        )?;
        assert_eq!(created.kind, "shard");
        assert_eq!(created.replica_node_name.as_deref(), Some("node-b"));
        // 複製先にも同じ容量が予約として数えられる。
        assert_eq!(ledger.reserved_bytes_on_node("node-b")?, 256 * 1024 * 1024);

        // 主ノードからのシャード報告が所在表へ写る。
        let mut report = sample_report();
        report.shard_volumes = vec![ShardVolumeReport {
            volume: "shard-a".to_string(),
            role: "primary".to_string(),
            entries: vec![
                ShardReportEntry {
                    file_path: "/data.bin".to_string(),
                    file_id: 1,
                    index: 0,
                    version: 1,
                    replica_state: "synced".to_string(),
                },
                ShardReportEntry {
                    file_path: "/data.bin".to_string(),
                    file_id: 1,
                    index: 1,
                    version: 1,
                    replica_state: "pending".to_string(),
                },
            ],
        }];
        ledger.upsert_node_report(&report)?;
        let shards = ledger.list_shards(created.id)?;
        assert_eq!(shards.len(), 2);
        assert_eq!(shards[0].primary_node_name.as_deref(), Some("node-a"));
        assert_eq!(shards[0].replica_node_name.as_deref(), Some("node-b"));
        assert_eq!(shards[1].replica_state, "pending");

        // 次の報告で消えたシャードは残らない（丸ごと入れ替え）。
        report.shard_volumes[0].entries.truncate(1);
        ledger.upsert_node_report(&report)?;
        assert_eq!(ledger.list_shards(created.id)?.len(), 1);

        // ボリュームを消すと所在行も消える。
        ledger.delete_volume(created.id)?;
        assert!(ledger.list_shards(created.id)?.is_empty());
        Ok(())
    }

    /// ミラーなしシャードボリュームでは、複製状態が `none` で記録され、
    /// 修復対象が無いことが台帳から分かることを確かめる。
    #[test]
    fn shard_volume_without_mirror() -> Result<()> {
        use liru_cluster_common::types::{ShardReportEntry, ShardVolumeReport};
        let mut ledger = Ledger::open_in_memory()?;
        ledger.upsert_node_report(&sample_report())?;
        let created = ledger.create_volume_record(
            "scratch",
            128 * 1024 * 1024,
            "node-a",
            Some("volkey-003"),
            None,
            "shard",
            None,
        )?;
        assert_eq!(created.replica_node_name, None);
        let mut report = sample_report();
        report.shard_volumes = vec![ShardVolumeReport {
            volume: "scratch".to_string(),
            role: "primary".to_string(),
            entries: vec![ShardReportEntry {
                file_path: "/tmp.bin".to_string(),
                file_id: 1,
                index: 0,
                version: 3,
                replica_state: "none".to_string(),
            }],
        }];
        ledger.upsert_node_report(&report)?;
        let shards = ledger.list_shards(created.id)?;
        assert_eq!(shards.len(), 1);
        assert_eq!(shards[0].replica_state, "none");
        assert_eq!(shards[0].replica_node_name, None);
        Ok(())
    }

    /// 一覧取得で、シャードボリュームに同期状態の集計が付き、
    /// local ボリュームには付かないことを確かめる（ビュー改善、2026-12-11）。
    #[test]
    fn list_volumes_includes_shard_sync_summary() -> Result<()> {
        use liru_cluster_common::types::{ShardReportEntry, ShardVolumeReport};
        let mut ledger = Ledger::open_in_memory()?;
        ledger.upsert_node_report(&sample_report())?;
        let mut report_b = sample_report();
        report_b.name = "node-b".to_string();
        ledger.upsert_node_report(&report_b)?;

        let shard = ledger.create_volume_record(
            "shard-a",
            256 * 1024 * 1024,
            "node-a",
            Some("volkey-002"),
            None,
            "shard",
            Some("node-b"),
        )?;
        ledger.create_volume_record("vol-a", 1024, "node-a", None, None, "local", None)?;

        // 報告がまだ無いシャードボリュームは、総数 0 で unknown。
        let volumes = ledger.list_volumes()?;
        let summary = volumes
            .iter()
            .find(|v| v.id == shard.id)
            .and_then(|v| v.shard_sync.clone())
            .expect("シャードボリュームには集計が付く");
        assert_eq!(summary.total, 0);
        assert_eq!(summary.overall, "unknown");
        // local ボリュームには集計が付かない。
        let local = volumes.iter().find(|v| v.name == "vol-a").unwrap();
        assert_eq!(local.shard_sync, None);

        // synced 1 + pending 1 の報告 → 全体は pending。
        let mut report = sample_report();
        report.shard_volumes = vec![ShardVolumeReport {
            volume: "shard-a".to_string(),
            role: "primary".to_string(),
            entries: vec![
                ShardReportEntry {
                    file_path: "/data.bin".to_string(),
                    file_id: 1,
                    index: 0,
                    version: 1,
                    replica_state: "synced".to_string(),
                },
                ShardReportEntry {
                    file_path: "/data.bin".to_string(),
                    file_id: 1,
                    index: 1,
                    version: 1,
                    replica_state: "pending".to_string(),
                },
            ],
        }];
        ledger.upsert_node_report(&report)?;
        let volumes = ledger.list_volumes()?;
        let summary = volumes
            .iter()
            .find(|v| v.id == shard.id)
            .and_then(|v| v.shard_sync.clone())
            .unwrap();
        assert_eq!(summary.total, 2);
        assert_eq!(summary.synced, 1);
        assert_eq!(summary.pending, 1);
        assert_eq!(summary.overall, "pending");

        // 全部 synced になった報告 → 全体は synced。
        report.shard_volumes[0].entries[1].replica_state = "synced".to_string();
        ledger.upsert_node_report(&report)?;
        let volume = ledger.get_volume(shard.id)?.unwrap();
        let summary = volume.shard_sync.unwrap();
        assert_eq!(summary.synced, 2);
        assert_eq!(summary.overall, "synced");
        Ok(())
    }
}
