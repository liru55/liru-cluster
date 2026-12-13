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
    ShardChunkHolder, ShardDirtyState, ShardNodeDistribution, ShardPeer, ShardRecord,
    ShardSyncSummary, VolumeRecord, VOLUME_KIND_SHARD,
};
use rusqlite::{params, Connection, OptionalExtension};

/// 台帳スキーマの現行版数。
const SCHEMA_VERSION: i64 = 8;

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
                .pragma_update(None, "user_version", 4)
                .context("スキーマ版数の更新に失敗しました")?;
        }
        if version < 5 {
            // v5: 所在表へシャード実体の大きさを持たせる（分布表示）。
            // 追加列のみで、既存行は 0（未報告）になる。所在表は主ノードの
            // 報告で丸ごと入れ替わるため、次回報告で自然に埋まる。
            self.conn
                .execute_batch(SCHEMA_V5)
                .context("スキーマ v5 の適用に失敗しました")?;
            self.conn
                .pragma_update(None, "user_version", 5)
                .context("スキーマ版数の更新に失敗しました")?;
        }
        if version < 6 {
            // v6: シャード報告の差分チェーン状態（CHUNK-DB-DESIGN.md §2）。
            self.conn
                .execute_batch(SCHEMA_V6)
                .context("スキーマ v6 の適用に失敗しました")?;
            self.conn
                .pragma_update(None, "user_version", 6)
                .context("スキーマ版数の更新に失敗しました")?;
        }
        if version < 7 {
            // v7: シャードボリュームの dirty 状態（ライトバックジャーナル、
            // SHARD-WRITEBACK.md §5）。報告の写しをボリュームごとに
            // 最新値で持つ。
            self.conn
                .execute_batch(SCHEMA_V7)
                .context("スキーマ v7 の適用に失敗しました")?;
            self.conn
                .pragma_update(None, "user_version", 7)
                .context("スキーマ版数の更新に失敗しました")?;
        }
        if version < 8 {
            // v8: shard 分散配置ステージ0（DISTRIBUTED-SHARD-DESIGN.md
            // §7.1、§10 ステージ0、§13.1 決定8・9）。
            // shards をコピー＝1行へ作り替え、volumes へ冗長度と
            // 対象ノード群の列を足す。
            self.conn
                .execute_batch(SCHEMA_V8)
                .context("スキーマ v8 の適用に失敗しました")?;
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
    /// ノード報告を取り込む。戻り値は、シャード所在の全件再送を
    /// 要求するボリューム名の一覧（差分チェーンの不一致・集計の
    /// 食い違いがあった分）。呼び出し側は応答でエージェントへ返す。
    pub fn upsert_node_report(&mut self, report: &NodeReport) -> Result<Vec<String>> {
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

        // シャードの所在は、保持ノード本人の報告を正として台帳へ
        // 写す（分散配置ステージ0、設計 §7.1）。
        //
        // 報告ノード自身のコピーだけを、そのノードの行
        // （node_id = 報告ノード）として取り込む。ボリュームの
        // 解決は報告の role で行う：`primary` なら
        // primary_node_id = 報告ノード、`replica` なら
        // replica_node_id = 報告ノードのボリューム。
        //
        // - primary：従来の差分チェーン（shard_report_state、
        //   volume_id 単位。チェーンは主ノードだけが使う）で
        //   取り込む。全件はそのノードの行だけ入れ替え、差分は
        //   そのノードの行だけ upsert／削除する。集計突合も
        //   報告ノードの行だけで行う。
        // - replica：差分（delta = true）は取り込まず再送要求に
        //   回す。全件（delta = false）は報告ノードの行を丸ごと
        //   入れ替える。集計があれば報告ノードの行と突合する。
        // - shard_volume_state（dirty）の更新は primary の報告の
        //   ときだけ（従来どおり）。
        let mut resync: Vec<String> = Vec::new();
        for shard_volume in &report.shard_volumes {
            if shard_volume.role != "primary" && shard_volume.role != "replica" {
                continue;
            }
            let is_primary = shard_volume.role == "primary";
            let volume_id: Option<i64> = if is_primary {
                tx.query_row(
                    "SELECT id FROM volumes WHERE name = ?1 AND primary_node_id = ?2",
                    params![shard_volume.volume, node_id],
                    |row| row.get(0),
                )
                .ok()
            } else {
                // replica 報告の解決：通常は replica_node_id = 報告
                // ノードで引く。分散形ボリューム（ステージ2）では
                // replica_node_id は NULL で、保持ノードは対象群の
                // どれでもありうるため、名前＋ distributed = 1 でも
                // 引けるよう解決を広げる（保持ノード本人の報告を
                // そのノードの行として取り込む点は従来どおり）。
                tx.query_row(
                    "SELECT id FROM volumes WHERE name = ?1 AND replica_node_id = ?2",
                    params![shard_volume.volume, node_id],
                    |row| row.get(0),
                )
                .ok()
                .or_else(|| {
                    tx.query_row(
                        "SELECT id FROM volumes WHERE name = ?1 AND distributed = 1",
                        params![shard_volume.volume],
                        |row| row.get(0),
                    )
                    .ok()
                })
            };
            let Some(volume_id) = volume_id else {
                continue;
            };
            let mut applied = true;
            if is_primary && shard_volume.delta {
                // 差分：チェーンが一致する場合だけ取り込む。
                let stored: Option<(String, i64)> = tx
                    .query_row(
                        "SELECT boot_id, seq FROM shard_report_state WHERE volume_id = ?1",
                        params![volume_id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .ok();
                let chain_ok = stored
                    .map(|(boot, seq)| {
                        boot == report.boot_id && seq == shard_volume.base_seq as i64
                    })
                    .unwrap_or(false);
                if chain_ok {
                    for entry in &shard_volume.entries {
                        tx.execute(
                            "INSERT INTO shards
                               (volume_id, file_id, path, idx, version, replica_state,
                                updated_at, size_bytes, node_id)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                             ON CONFLICT(volume_id, file_id, idx, node_id) DO UPDATE SET
                               path = excluded.path,
                               version = excluded.version,
                               replica_state = excluded.replica_state,
                               updated_at = excluded.updated_at,
                               size_bytes = excluded.size_bytes",
                            params![
                                volume_id,
                                entry.file_id as i64,
                                entry.file_path,
                                entry.index as i64,
                                entry.version as i64,
                                entry.replica_state,
                                now,
                                entry.size_bytes as i64,
                                node_id,
                            ],
                        )?;
                    }
                    for deleted in &shard_volume.deletes {
                        tx.execute(
                            "DELETE FROM shards
                             WHERE volume_id = ?1 AND file_id = ?2 AND idx = ?3
                               AND node_id = ?4",
                            params![
                                volume_id,
                                deleted.file_id as i64,
                                deleted.index as i64,
                                node_id
                            ],
                        )?;
                    }
                    tx.execute(
                        "INSERT INTO shard_report_state (volume_id, boot_id, seq)
                         VALUES (?1, ?2, ?3)
                         ON CONFLICT(volume_id) DO UPDATE SET
                           boot_id = excluded.boot_id, seq = excluded.seq",
                        params![volume_id, report.boot_id, shard_volume.report_seq as i64],
                    )?;
                } else {
                    // チェーンが切れている差分は取り込まない（古い所在を
                    // 残し、全件の再送を要求して正に戻す）。
                    applied = false;
                    resync.push(shard_volume.volume.clone());
                }
            } else if !is_primary && shard_volume.delta {
                // 複製の差分報告は取り込まない（複製は常に全件で
                // 報告する前提のため、差分が来たら全件の再送を要求する）。
                applied = false;
                resync.push(shard_volume.volume.clone());
            } else {
                // 全件：報告ノードの行だけを丸ごと入れ替える
                // （他の保持ノードの行は残す）。
                tx.execute(
                    "DELETE FROM shards WHERE volume_id = ?1 AND node_id = ?2",
                    params![volume_id, node_id],
                )?;
                for entry in &shard_volume.entries {
                    tx.execute(
                        "INSERT INTO shards
                           (volume_id, file_id, path, idx, version, replica_state, updated_at,
                            size_bytes, node_id)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                        params![
                            volume_id,
                            entry.file_id as i64,
                            entry.file_path,
                            entry.index as i64,
                            entry.version as i64,
                            entry.replica_state,
                            now,
                            entry.size_bytes as i64,
                            node_id,
                        ],
                    )?;
                }
                if is_primary {
                    tx.execute(
                        "INSERT INTO shard_report_state (volume_id, boot_id, seq)
                         VALUES (?1, ?2, ?3)
                         ON CONFLICT(volume_id) DO UPDATE SET
                           boot_id = excluded.boot_id, seq = excluded.seq",
                        params![volume_id, report.boot_id, shard_volume.report_seq as i64],
                    )?;
                }
            }
            // 集計との突合：報告ノードの行だけを取り込んだ結果が
            // エージェントの集計（自ノード分）と食い違う場合は、
            // 静かにずれたままにせず全件の再送を要求する。
            if applied {
                if let Some(summary) = &shard_volume.summary {
                    let (count, size_sum): (i64, i64) = tx.query_row(
                        "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM shards
                         WHERE volume_id = ?1 AND node_id = ?2",
                        params![volume_id, node_id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )?;
                    let mut synced: i64 = 0;
                    let mut none_count: i64 = 0;
                    {
                        let mut stmt = tx.prepare(
                            "SELECT replica_state, COUNT(*) FROM shards
                             WHERE volume_id = ?1 AND node_id = ?2
                             GROUP BY replica_state",
                        )?;
                        let rows = stmt.query_map(params![volume_id, node_id], |row| {
                            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                        })?;
                        for row in rows {
                            let (state, n) = row?;
                            match state.as_str() {
                                "synced" => synced = n,
                                "none" => none_count = n,
                                _ => {}
                            }
                        }
                    }
                    let pending = count - synced - none_count;
                    if count != summary.total as i64
                        || size_sum != summary.size_bytes as i64
                        || synced != summary.synced as i64
                        || none_count != summary.none as i64
                        || pending != summary.pending as i64
                    {
                        resync.push(shard_volume.volume.clone());
                    }
                }
            }
            // dirty 状態の写し（v7）。primary の報告のときだけ更新する。
            // 所在の取り込み可否とは独立に、報告が届いた時点の
            // 最新値で差し替える（未反映分の追跡は報告そのものが
            // 根拠で、差分チェーンとは無関係）。
            if is_primary {
                tx.execute(
                    "INSERT INTO shard_volume_state
                       (volume_id, manifest_dirty, last_persist_unix, dirty_chunks,
                        dirty_bytes, oldest_dirty_age_secs, last_flush_unix, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(volume_id) DO UPDATE SET
                       manifest_dirty = excluded.manifest_dirty,
                       last_persist_unix = excluded.last_persist_unix,
                       dirty_chunks = excluded.dirty_chunks,
                       dirty_bytes = excluded.dirty_bytes,
                       oldest_dirty_age_secs = excluded.oldest_dirty_age_secs,
                       last_flush_unix = excluded.last_flush_unix,
                       updated_at = excluded.updated_at",
                    params![
                        volume_id,
                        shard_volume.manifest_dirty as i64,
                        shard_volume.last_persist_unix,
                        shard_volume.dirty_chunks as i64,
                        shard_volume.dirty_bytes as i64,
                        shard_volume.oldest_dirty_age_secs.map(|v| v as i64),
                        shard_volume.last_flush_unix,
                        now,
                    ],
                )?;
            }
        }

        tx.commit()?;
        Ok(resync)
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
        let busy: i64 = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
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
                    .with_context(|| format!("複製先ノードが台帳にありません: {}", replica_name))?,
            ),
            None => None,
        };
        let now = now_rfc3339();
        // 目標コピー数の初期値（分散配置ステージ0、§13.1 決定8）：
        // shard は複製先があれば 2、無ければ 1。local は NULL。
        // 作成リクエストで明示された場合は、呼び出し側が
        // [`Ledger::set_volume_copy_settings`] で上書きする。
        let derived_copy_count: Option<i64> = if kind == VOLUME_KIND_SHARD {
            Some(if replica_node_id.is_some() { 2 } else { 1 })
        } else {
            None
        };
        self.conn.execute(
            "INSERT INTO volumes
               (name, size_bytes, primary_node_id, replica_node_id, encryption_key_id,
                state, path, kind, copy_count, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'creating', ?6, ?7, ?8, ?9, ?9)",
            params![
                name,
                size_bytes as i64,
                node_id,
                replica_node_id,
                encryption_key_id,
                path,
                kind,
                derived_copy_count,
                now
            ],
        )?;
        let id = self.conn.last_insert_rowid();
        match self.get_volume(id)? {
            Some(record) => Ok(record),
            None => Err(anyhow::anyhow!(
                "作成したボリュームが読み戻せません: id={}",
                id
            )),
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
                        v.path, v.created_at, v.updated_at, v.kind,
                        v.copy_count, v.node_group, v.distributed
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
                    v.path, v.created_at, v.updated_at, v.kind,
                    v.copy_count, v.node_group, v.distributed
             FROM volumes v
             LEFT JOIN nodes pn ON pn.id = v.primary_node_id
             LEFT JOIN nodes rn ON rn.id = v.replica_node_id";
        let mut stmt = match only_id {
            Some(_) => self
                .conn
                .prepare(&format!("{} WHERE v.id = ?1 ORDER BY v.name", sql))?,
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
                volume.shard_distribution = Some(self.shard_distribution(volume)?);
                volume.shard_dirty = self.shard_dirty_state(volume.id)?;
            }
        }
        Ok(volumes)
    }

    /// ボリュームのシャード同期状態を、コピーごとの行と目標
    /// コピー数から導出する（分散配置ステージ0、設計 §7.1・§8）。
    ///
    /// 導出の規則：
    /// - 目標は `volumes.copy_count`。NULL なら複製先の有無で
    ///   2／1 に倒す（移行前の行と、台帳へ直接作った行への保険）。
    /// - `total` は相異なる (file_id, idx) の数。
    /// - `replica_state = 'manifest'` の行はコピーとして数えない
    ///   （ステージ2：分散ボリュームのゲートウェイが「自ノードは
    ///   保持していない」ことを表すために出す行であり、保持の
    ///   実体ではない）。チャンク自体の総数には含める（コピー 0 件
    ///   のチャンクとして `pending` 側に倒れる）。
    /// - チャンクごとに「`synced` な行を持つ相異なるノード数」を
    ///   数える。目標が2以上なら、その数が目標以上で `synced`、
    ///   未満は `pending`、`none` は 0。目標が1なら、`synced` な
    ///   コピーが1つでもあれば `none`（冗長なしとして従来表示を
    ///   維持）、無ければ `pending`、`synced` は 0。
    /// - 全体状態は [`ShardSyncSummary::from_counts`] の規則を
    ///   そのまま使う（total = 0 は `unknown` 等）。ここで
    ///   `from_counts` へ渡す件数は、行数ではなく上記の規則で
    ///   分類したチャンク数である。
    /// 所在行がまだ無い場合は総数 0 になり、全体状態は
    /// `unknown` になる（分からないものを同期済みにしない）。
    fn shard_sync_summary(&self, volume_id: i64) -> Result<ShardSyncSummary> {
        let (copy_count, replica_node_id): (Option<i64>, Option<i64>) = self
            .conn
            .query_row(
                "SELECT copy_count, replica_node_id FROM volumes WHERE id = ?1",
                params![volume_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .unwrap_or((None, None));
        let target: u64 = match copy_count {
            Some(v) if v >= 1 => v as u64,
            _ => {
                if replica_node_id.is_some() {
                    2
                } else {
                    1
                }
            }
        };
        // チャンクごとに、synced なコピーを持つノードの集合を集める。
        let mut synced_nodes: std::collections::HashMap<
            (i64, i64),
            std::collections::HashSet<i64>,
        > = std::collections::HashMap::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT file_id, idx, node_id, replica_state FROM shards
                 WHERE volume_id = ?1",
            )?;
            let rows = stmt.query_map(params![volume_id], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?;
            for row in rows {
                let (file_id, idx, node_id, state) = row?;
                let nodes = synced_nodes.entry((file_id, idx)).or_default();
                if state == "synced" {
                    nodes.insert(node_id);
                }
            }
        }
        let total = synced_nodes.len() as u64;
        let (mut synced, mut pending, mut none) = (0u64, 0u64, 0u64);
        for nodes in synced_nodes.values() {
            let count = nodes.len() as u64;
            if target >= 2 {
                if count >= target {
                    synced += 1;
                } else {
                    pending += 1;
                }
            } else if count >= 1 {
                none += 1;
            } else {
                pending += 1;
            }
        }
        let mut summary = ShardSyncSummary::from_counts(synced, pending, none);
        // from_counts の total は3分類の合計であり、定義上 total と
        // 一致する。念のため相異なるチャンク数で揃える。
        summary.total = total;
        Ok(summary)
    }

    /// ボリュームのシャードがどのノードにどれだけ置かれているかを、
    /// 所在表を保持ノードごとに集計する（分布表示、2026-12-11。
    /// ステージ0でコピーごとの集計へ変更、設計 §8・§13.1 決定9）。
    ///
    /// 数え方は [`ShardNodeDistribution`] の説明のとおり：行を
    /// 保持ノードごとにまとめ、チャンク数＝行数、容量＝
    /// `size_bytes` の合計とする（保持ノード本人の報告に基づく
    /// ため、実体と一致する）。`role` は正本ノードなら `primary`、
    /// それ以外は `replica`。並びは正本ノードの行を先頭にし、
    /// 残りは容量の降順とする。
    fn shard_distribution(&self, volume: &VolumeRecord) -> Result<Vec<ShardNodeDistribution>> {
        let primary_node_id: Option<i64> = self
            .conn
            .query_row(
                "SELECT primary_node_id FROM volumes WHERE id = ?1",
                params![volume.id],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        let mut distribution: Vec<(bool, ShardNodeDistribution)> = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT s.node_id, n.name, COUNT(*),
                        COALESCE(SUM(s.size_bytes), 0)
                 FROM shards s
                 LEFT JOIN nodes n ON n.id = s.node_id
                 WHERE s.volume_id = ?1 AND s.replica_state != 'manifest'
                 GROUP BY s.node_id, n.name",
            )?;
            let rows = stmt.query_map(params![volume.id], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })?;
            for row in rows {
                let (node_id, node_name, chunks, bytes) = row?;
                let is_primary = primary_node_id == Some(node_id);
                distribution.push((
                    is_primary,
                    ShardNodeDistribution {
                        node_name: node_name.unwrap_or_default(),
                        role: if is_primary {
                            "primary".to_string()
                        } else {
                            "replica".to_string()
                        },
                        chunks: chunks as u64,
                        bytes: bytes as u64,
                    },
                ));
            }
        }
        // 正本を先頭に、残りは容量の降順。
        distribution.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.bytes.cmp(&a.1.bytes))
                .then_with(|| a.1.node_name.cmp(&b.1.node_name))
        });
        Ok(distribution.into_iter().map(|(_, entry)| entry).collect())
    }

    /// ボリュームの dirty 状態（報告の写し）を返す。
    ///
    /// 主ノードの報告がまだ無ければ `None`（分からないものを
    /// 「未反映なし」とは言わないため、0 の状態とは区別する）。
    fn shard_dirty_state(&self, volume_id: i64) -> Result<Option<ShardDirtyState>> {
        let state = self
            .conn
            .query_row(
                "SELECT manifest_dirty, last_persist_unix, dirty_chunks,
                        dirty_bytes, oldest_dirty_age_secs, last_flush_unix
                 FROM shard_volume_state WHERE volume_id = ?1",
                params![volume_id],
                |row| {
                    Ok(ShardDirtyState {
                        manifest_dirty: row.get::<_, i64>(0)? != 0,
                        last_persist_unix: row.get(1)?,
                        dirty_chunks: row.get::<_, i64>(2)? as u64,
                        dirty_bytes: row.get::<_, i64>(3)? as u64,
                        oldest_dirty_age_secs: row.get::<_, Option<i64>>(4)?.map(|v| v as u64),
                        last_flush_unix: row.get(5)?,
                    })
                },
            )
            .optional()?;
        Ok(state)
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
            let uses = placement
                .spec
                .volumes
                .iter()
                .any(|mount| cluster_volume_name(&mount.source) == Some(volume_name));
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

    /// ボリュームの目標コピー数と対象ノード群を記録する
    /// （分散配置ステージ0、§13.1 決定1・3・8）。
    ///
    /// 作成ハンドラが、リクエストで明示された `copy_count`／
    /// `node_group`（未指定時の導出値を含む）を保存するために使う。
    pub fn set_volume_copy_settings(
        &mut self,
        id: i64,
        copy_count: Option<u32>,
        node_group: Option<&str>,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE volumes SET copy_count = ?1, node_group = ?2, updated_at = ?3
             WHERE id = ?4",
            params![copy_count.map(|v| v as i64), node_group, now_rfc3339(), id],
        )?;
        Ok(())
    }

    /// ボリュームの分散形フラグを記録する（分散配置ステージ2）。
    ///
    /// 作成ハンドラが、分散作成のときに台帳行へ `distributed = 1`
    /// を保存するために使う。`primary_node_id` はゲートウェイ、
    /// `replica_node_id` は NULL のまま（作成時にそう作る）。
    pub fn set_volume_distributed(&mut self, id: i64, distributed: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE volumes SET distributed = ?1, updated_at = ?2 WHERE id = ?3",
            params![distributed as i64, now_rfc3339(), id],
        )?;
        Ok(())
    }

    /// ボリュームの定義を消す（実体の削除が済んだあとに呼ぶ）。
    ///
    /// シャードの所在行も一緒に消す（外部キー制約に頼らず明示的に消す）。
    pub fn delete_volume(&mut self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM shards WHERE volume_id = ?1", params![id])?;
        self.conn.execute(
            "DELETE FROM shard_report_state WHERE volume_id = ?1",
            params![id],
        )?;
        self.conn.execute(
            "DELETE FROM shard_volume_state WHERE volume_id = ?1",
            params![id],
        )?;
        self.conn
            .execute("DELETE FROM volumes WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// ボリュームのシャード所在一覧を返す（一覧表示用）。
    pub fn list_shards(&self, volume_id: i64) -> Result<Vec<ShardRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT s.volume_id, v.name, s.path, s.file_id, s.idx, s.version,
                    pn.name, rn.name, s.replica_state, s.updated_at, holder.name
             FROM shards s
             JOIN volumes v ON v.id = s.volume_id
             LEFT JOIN nodes pn ON pn.id = v.primary_node_id
             LEFT JOIN nodes rn ON rn.id = v.replica_node_id
             LEFT JOIN nodes holder ON holder.id = s.node_id
             WHERE s.volume_id = ?1
             ORDER BY s.path, s.idx, s.node_id",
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
                node_name: row.get(10)?,
            })
        })?;
        let mut shards = Vec::new();
        for row in rows {
            shards.push(row?);
        }
        Ok(shards)
    }

    /// 配置表を組む（分散配置ステージ1）。
    ///
    /// shards 表のコピー行（チャンク→保持ノード）を、ゲートウェイ
    /// open 用の [`ShardChunkHolder`] の並びへ変換する。保持ノードの
    /// 候補順は、正本を先頭にし、残りはコピー行の並び順とする。
    /// コピー行が無いチャンクは配置表に含めない（ゲートウェイ側は
    /// 正本フォールバックで読む）。
    pub fn shard_placement(&self, volume_id: i64) -> Result<Vec<ShardChunkHolder>> {
        let shards = self.list_shards(volume_id)?;
        let nodes = self.list_nodes()?;
        Ok(build_shard_placement(&shards, &nodes))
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

    /// ノードごとの shard 保持バイト合計（全ボリューム分）。
    ///
    /// 所在表（shards、コピー＝1行）の `size_bytes` を保持ノード
    /// ごとに集計する。リバランス（設計 §6.3）の物差しである
    /// プール使用率の分子として、ゲートウェイへ渡すノード状態に
    /// 埋める。保持が無いノードは結果に含まれない（呼び出し側で
    /// 0 として扱う）。
    pub fn shard_held_bytes_by_node(&self) -> Result<std::collections::HashMap<String, u64>> {
        // `replica_state = 'manifest'` の行はコピーとして数えない
        // （台帳の既存の導出と同じ約束。`shard_sync_summary` の説明
        // を参照）。数えると、ゲートウェイが保持していないチャンク
        // までゲートウェイの保持量に積まれ、移動エンジンの
        // フィードバックが壊れる（2026-12-13 の nt-archives 分散で
        // 実際に踏んだ）。
        let mut stmt = self.conn.prepare(
            "SELECT n.name, COALESCE(SUM(s.size_bytes), 0) FROM shards s
             JOIN nodes n ON n.id = s.node_id
             WHERE s.replica_state != 'manifest'
             GROUP BY n.name",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        let mut out = std::collections::HashMap::new();
        for row in rows {
            let (name, bytes) = row?;
            out.insert(name, bytes.max(0) as u64);
        }
        Ok(out)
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

/// コピー行とノード一覧から配置表を組む（[`Ledger::shard_placement`] の実体）。
///
/// `(file_id, index)` ごとに保持ノードを集め、候補順は正本
/// （`primary_node_name`）を先頭に、残りは行の出現順とする。
/// 保持ノード名が引けない行（`node_name` が無い、またはノードが
/// 台帳に無い）は飛ばす。結果は `(file_id, index)` の昇順。
fn build_shard_placement(shards: &[ShardRecord], nodes: &[NodeRecord]) -> Vec<ShardChunkHolder> {
    use std::collections::BTreeMap;
    let peer_of = |name: &str| -> Option<ShardPeer> {
        nodes.iter().find(|n| n.name == name).map(|n| ShardPeer {
            name: n.name.clone(),
            tailscale_ip: n.tailscale_ip.clone(),
            agent_port: n.agent_port,
        })
    };
    let mut grouped: BTreeMap<(u64, u64), Vec<ShardPeer>> = BTreeMap::new();
    // 正本を先頭へ寄せるため、まず正本の行から集める。
    for pass in 0..2 {
        for shard in shards {
            let Some(node_name) = &shard.node_name else {
                continue;
            };
            let is_primary = shard.primary_node_name.as_deref() == Some(node_name.as_str());
            if (pass == 0) != is_primary {
                continue;
            }
            let Some(peer) = peer_of(node_name) else {
                continue;
            };
            let holders = grouped
                .entry((shard.file_id as u64, shard.index as u64))
                .or_default();
            if !holders.iter().any(|p| p.name == peer.name) {
                holders.push(peer);
            }
        }
    }
    grouped
        .into_iter()
        .map(|((file_id, index), nodes)| ShardChunkHolder {
            file_id,
            index,
            nodes,
        })
        .collect()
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
        copy_count: row.get::<_, Option<i64>>(13)?.map(|v| v as u32),
        node_group: row.get(14)?,
        distributed: row.get::<_, i64>(15)? != 0,
        // 同期集計は一覧クエリ側で shards 表から付ける（行マッピングでは付けない）。
        shard_sync: None,
        // 分布集計も同様に一覧クエリ側で付ける。
        shard_distribution: None,
        // dirty 状態も同様に一覧クエリ側で shard_volume_state から付ける。
        shard_dirty: None,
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

/// スキーマ v5 の差分（分布表示）。
///
/// - shards.size_bytes：シャード実体（ノンス＋暗号文）の大きさ。
///   ノードごとの分布集計に使う。既存行は移行不要で 0（未報告）になり、
///   次回の主ノード報告で入れ替わる。
const SCHEMA_V5: &str = "
ALTER TABLE shards ADD COLUMN size_bytes INTEGER NOT NULL DEFAULT 0;
";

/// スキーマ v6 の差分（チャンク索引の DB 化、CHUNK-DB-DESIGN.md §2）。
///
/// - shard_report_state：ボリュームごとの報告チェーン状態。
///   差分報告の適用可否を（boot_id, seq）の一致で判定するために持つ。
///   所在表そのものは従来どおり報告の写しで、この表は「どの報告まで
///   取り込んだか」の物差しにすぎない。
const SCHEMA_V6: &str = "
CREATE TABLE shard_report_state (
  volume_id INTEGER PRIMARY KEY REFERENCES volumes(id),
  boot_id   TEXT NOT NULL DEFAULT '',
  seq       INTEGER NOT NULL DEFAULT 0
);
";

/// スキーマ v7 の差分（ライトバックジャーナル、SHARD-WRITEBACK.md §5）。
///
/// - shard_volume_state：ボリュームごとの dirty 状態の最新値。
///   主ノード報告（manifest_dirty／last_persist_unix／dirty_chunks／
///   dirty_bytes／oldest_dirty_age_secs／last_flush_unix）の写しで、
///   台帳・表示で未反映分を追うための表。報告が来るたびに丸ごと
///   差し替える（履歴は持たない）。
const SCHEMA_V7: &str = "
CREATE TABLE shard_volume_state (
  volume_id             INTEGER PRIMARY KEY REFERENCES volumes(id),
  manifest_dirty        INTEGER NOT NULL DEFAULT 0,
  last_persist_unix     INTEGER,
  dirty_chunks          INTEGER NOT NULL DEFAULT 0,
  dirty_bytes           INTEGER NOT NULL DEFAULT 0,
  oldest_dirty_age_secs INTEGER,
  last_flush_unix       INTEGER,
  updated_at            TEXT NOT NULL DEFAULT ''
);
";

/// スキーマ v8 の差分（shard 分散配置ステージ0、
/// DISTRIBUTED-SHARD-DESIGN.md §7.1・§13.1 決定8）。
///
/// - shards：保持ノードの概念を持たせるため表を作り替える
///   （SQLite は UNIQUE 制約を変更できないため、新表へ移して差し替える）。
///   新表は `node_id` を持ち、一意制約は
///   `(volume_id, file_id, idx, node_id)`（コピー＝1行）。
///   既存行は、そのボリュームの正本ノード（`primary_node_id`）の
///   コピーとして移す。移行時点の行は正本のマニフェスト由来であり、
///   正本自身のコピーはマニフェストと一致しているため、
///   `replica_state` は 'synced' に寄せる（従来の `pending`／`none`
///   は「正本から見た複製の状態」であって、正本自身のコピーの
///   状態ではないため、そのまま引き継がない）。
///   `primary_node_id` が NULL の行はあり得ない想定だが、あれば
///   `node_id = 0`（どのノードでもない番兵）で移す。
/// - volumes.copy_count：目標コピー数（§13.1 決定8）。
///   初期値は `kind = 'shard'` の行だけ、複製先があれば 2、
///   無ければ 1 で埋める（`local` は NULL のまま）。
/// - volumes.node_group：対象ノード群の指定（NULL＝全ノード）。
/// - volumes.distributed：分散形ボリュームかどうか（移行はステージ3）。
const SCHEMA_V8: &str = "
ALTER TABLE volumes ADD COLUMN copy_count INTEGER;
ALTER TABLE volumes ADD COLUMN node_group TEXT;
ALTER TABLE volumes ADD COLUMN distributed INTEGER NOT NULL DEFAULT 0;

UPDATE volumes
   SET copy_count = CASE WHEN replica_node_id IS NOT NULL THEN 2 ELSE 1 END
 WHERE kind = 'shard';

CREATE TABLE shards_new (
  id            INTEGER PRIMARY KEY,
  volume_id     INTEGER NOT NULL REFERENCES volumes(id),
  file_id       INTEGER NOT NULL,
  path          TEXT NOT NULL,
  idx           INTEGER NOT NULL,
  version       INTEGER NOT NULL,
  replica_state TEXT NOT NULL DEFAULT 'pending',
  updated_at    TEXT NOT NULL,
  size_bytes    INTEGER NOT NULL DEFAULT 0,
  node_id       INTEGER NOT NULL,
  UNIQUE (volume_id, file_id, idx, node_id)
);

INSERT INTO shards_new
  (id, volume_id, file_id, path, idx, version, replica_state,
   updated_at, size_bytes, node_id)
SELECT s.id, s.volume_id, s.file_id, s.path, s.idx, s.version,
       'synced', s.updated_at, s.size_bytes,
       COALESCE(v.primary_node_id, 0)
  FROM shards s
  LEFT JOIN volumes v ON v.id = s.volume_id;

DROP TABLE shards;
ALTER TABLE shards_new RENAME TO shards;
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
            boot_id: String::new(),
        }
    }

    /// 配置表の構築（分散配置ステージ1）：コピー行をチャンクごとに
    /// 集め、正本を候補の先頭にし、重複と引けないノードを除く。
    #[test]
    fn build_shard_placement_groups_copies_primary_first() {
        let node = |id: i64, name: &str, ip: &str| NodeRecord {
            id,
            name: name.to_string(),
            tailscale_ip: ip.to_string(),
            role: "worker".to_string(),
            docker_version: None,
            cpu_cores: None,
            mem_bytes: None,
            disk_total_bytes: None,
            disk_free_bytes: None,
            status: "online".to_string(),
            cert_serial: None,
            last_seen_at: None,
            agent_port: 47610,
        };
        let nodes = vec![
            node(1, "node-a", "100.64.0.1"),
            node(2, "node-b", "100.64.0.2"),
        ];
        let shard = |file_id: i64, index: i64, holder: Option<&str>| ShardRecord {
            volume_id: 1,
            volume_name: "vol".to_string(),
            file_path: "/f".to_string(),
            file_id,
            index,
            version: 1,
            primary_node_name: Some("node-a".to_string()),
            replica_node_name: Some("node-b".to_string()),
            replica_state: "synced".to_string(),
            updated_at: String::new(),
            node_name: holder.map(|s| s.to_string()),
        };
        // 複製の行が先に来ても、正本が候補の先頭になる。
        let shards = vec![
            shard(7, 0, Some("node-b")),
            shard(7, 0, Some("node-a")),
            shard(7, 0, Some("node-a")),
            shard(7, 1, Some("node-b")),
            shard(8, 0, None),
            shard(9, 0, Some("node-ghost")),
        ];
        let placement = build_shard_placement(&shards, &nodes);
        assert_eq!(placement.len(), 2);
        assert_eq!(placement[0].file_id, 7);
        assert_eq!(placement[0].index, 0);
        assert_eq!(
            placement[0]
                .nodes
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            vec!["node-a", "node-b"]
        );
        assert_eq!(placement[0].nodes[0].tailscale_ip, "100.64.0.1");
        assert_eq!(placement[0].nodes[0].agent_port, 47610);
        assert_eq!(placement[1].index, 1);
        assert_eq!(placement[1].nodes.len(), 1);
        assert_eq!(placement[1].nodes[0].name, "node-b");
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

    /// dirty 状態（ライトバックの未反映分）が報告から台帳へ保存され、
    /// ボリューム一覧に付いて返ることを確かめる（v7）。
    #[test]
    fn shard_dirty_state_roundtrip() -> Result<()> {
        use liru_cluster_common::types::ShardVolumeReport;
        let mut ledger = Ledger::open_in_memory()?;
        ledger.upsert_node_report(&sample_report())?;
        ledger.create_volume_record(
            "shard-dirty",
            256 * 1024 * 1024,
            "node-a",
            Some("volkey-dirty"),
            None,
            "shard",
            None,
        )?;
        // 報告が無いうちは dirty 状態は付かない（不明と未反映なしは別）。
        let volumes = ledger.list_volumes()?;
        let volume = volumes.iter().find(|v| v.name == "shard-dirty").unwrap();
        assert!(volume.shard_dirty.is_none());

        let mut report = sample_report();
        report.shard_volumes = vec![ShardVolumeReport {
            volume: "shard-dirty".to_string(),
            role: "primary".to_string(),
            report_seq: 0,
            base_seq: 0,
            delta: false,
            deletes: vec![],
            summary: None,
            entries: vec![],
            manifest_dirty: true,
            last_persist_unix: Some(1_700_000_000),
            dirty_chunks: 3,
            dirty_bytes: 1_572_864,
            oldest_dirty_age_secs: Some(2),
            last_flush_unix: Some(1_700_000_100),
        }];
        ledger.upsert_node_report(&report)?;
        let volumes = ledger.list_volumes()?;
        let volume = volumes.iter().find(|v| v.name == "shard-dirty").unwrap();
        let dirty = volume.shard_dirty.clone().expect("dirty 状態が付くはず");
        assert!(dirty.manifest_dirty);
        assert_eq!(dirty.dirty_chunks, 3);
        assert_eq!(dirty.dirty_bytes, 1_572_864);
        assert_eq!(dirty.oldest_dirty_age_secs, Some(2));
        assert_eq!(dirty.last_flush_unix, Some(1_700_000_100));
        assert_eq!(dirty.last_persist_unix, Some(1_700_000_000));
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
            report_seq: 0,
            base_seq: 0,
            delta: false,
            deletes: vec![],
            summary: None,
            manifest_dirty: false,
            last_persist_unix: None,
            dirty_chunks: 0,
            dirty_bytes: 0,
            oldest_dirty_age_secs: None,
            last_flush_unix: None,
            entries: vec![
                ShardReportEntry {
                    file_path: "/data.bin".to_string(),
                    file_id: 1,
                    index: 0,
                    version: 1,
                    replica_state: "synced".to_string(),
                    size_bytes: 524328,
                    hash: String::new(),
                },
                ShardReportEntry {
                    file_path: "/data.bin".to_string(),
                    file_id: 1,
                    index: 1,
                    version: 1,
                    replica_state: "pending".to_string(),
                    size_bytes: 1048616,
                    hash: String::new(),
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

    /// ノード別保持量（移動エンジンの物差し）は、`manifest` 状態の
    /// 行をコピーとして数えないことを確かめる。数えると、分散
    /// ボリュームでゲートウェイが保持していないチャンクまで
    /// ゲートウェイの保持量に積まれ、移動のフィードバックが
    /// 壊れる（2026-12-13 の nt-archives 分散で実際に踏んだ）。
    #[test]
    fn shard_held_bytes_excludes_manifest_rows() -> Result<()> {
        use liru_cluster_common::types::{ShardReportEntry, ShardVolumeReport};
        let mut ledger = Ledger::open_in_memory()?;
        ledger.upsert_node_report(&sample_report())?;
        ledger.create_volume_record(
            "shard-held",
            256 * 1024 * 1024,
            "node-a",
            Some("volkey-held"),
            None,
            "shard",
            None,
        )?;
        let entry = |index: u64, state: &str, size: u64| ShardReportEntry {
            file_path: "/data.bin".to_string(),
            file_id: 1,
            index,
            version: 1,
            replica_state: state.to_string(),
            size_bytes: size,
            hash: String::new(),
        };
        let mut report = sample_report();
        report.shard_volumes = vec![ShardVolumeReport {
            volume: "shard-held".to_string(),
            role: "primary".to_string(),
            report_seq: 0,
            base_seq: 0,
            delta: false,
            deletes: vec![],
            summary: None,
            manifest_dirty: false,
            last_persist_unix: None,
            dirty_chunks: 0,
            dirty_bytes: 0,
            oldest_dirty_age_secs: None,
            last_flush_unix: None,
            entries: vec![
                entry(0, "synced", 1_000_000),
                entry(1, "manifest", 2_000_000),
                entry(2, "pending", 4_000_000),
            ],
        }];
        ledger.upsert_node_report(&report)?;
        let held = ledger.shard_held_bytes_by_node()?;
        // manifest の 2,000,000 は数えない。synced と pending は
        // 実コピーの行として数える。
        assert_eq!(held.get("node-a"), Some(&5_000_000));
        Ok(())
    }

    /// 差分報告の取り込み：チェーンが一致すれば upsert＋削除が効き、
    /// 一致しなければ取り込まず再送要求が返り、集計が食い違えば
    /// 再送要求が返ることを確かめる（CHUNK-DB-DESIGN.md §2）。
    #[test]
    fn shard_delta_reports() -> Result<()> {
        use liru_cluster_common::types::{
            ShardReportDelete, ShardReportEntry, ShardReportSummary, ShardVolumeReport,
        };
        let mut ledger = Ledger::open_in_memory()?;
        ledger.upsert_node_report(&sample_report())?;
        let mut report_b = sample_report();
        report_b.name = "node-b".to_string();
        ledger.upsert_node_report(&report_b)?;
        let created = ledger.create_volume_record(
            "shard-d",
            256 * 1024 * 1024,
            "node-a",
            Some("volkey-004"),
            None,
            "shard",
            Some("node-b"),
        )?;
        let entry = |index: u64, version: u64, state: &str, size: u64| ShardReportEntry {
            file_path: "/data.bin".to_string(),
            file_id: 1,
            index,
            version,
            replica_state: state.to_string(),
            size_bytes: size,
            hash: String::new(),
        };
        let summary = |total: u64, synced: u64, pending: u64, size: u64| {
            Some(ShardReportSummary {
                total,
                synced,
                pending,
                none: 0,
                size_bytes: size,
            })
        };
        // 全件（seq 1）：2件。
        let mut report = sample_report();
        report.boot_id = "boot-1".to_string();
        report.shard_volumes = vec![ShardVolumeReport {
            volume: "shard-d".to_string(),
            role: "primary".to_string(),
            report_seq: 1,
            base_seq: 0,
            delta: false,
            deletes: vec![],
            summary: summary(2, 1, 1, 300),
            manifest_dirty: false,
            last_persist_unix: None,
            dirty_chunks: 0,
            dirty_bytes: 0,
            oldest_dirty_age_secs: None,
            last_flush_unix: None,
            entries: vec![entry(0, 1, "synced", 100), entry(1, 1, "pending", 200)],
        }];
        let resync = ledger.upsert_node_report(&report)?;
        assert!(resync.is_empty());
        assert_eq!(ledger.list_shards(created.id)?.len(), 2);

        // 差分（base 1 → seq 2）：index 1 を変更、index 2 を追加、index 0 を削除。
        report.shard_volumes = vec![ShardVolumeReport {
            volume: "shard-d".to_string(),
            role: "primary".to_string(),
            report_seq: 2,
            base_seq: 1,
            delta: true,
            deletes: vec![ShardReportDelete {
                file_id: 1,
                index: 0,
            }],
            summary: summary(2, 1, 1, 700),
            manifest_dirty: false,
            last_persist_unix: None,
            dirty_chunks: 0,
            dirty_bytes: 0,
            oldest_dirty_age_secs: None,
            last_flush_unix: None,
            entries: vec![entry(1, 2, "synced", 300), entry(2, 1, "pending", 400)],
        }];
        let resync = ledger.upsert_node_report(&report)?;
        assert!(resync.is_empty());
        let shards = ledger.list_shards(created.id)?;
        assert_eq!(shards.len(), 2);
        assert_eq!(shards[0].index, 1);
        assert_eq!(shards[0].version, 2);
        assert_eq!(shards[0].replica_state, "synced");
        assert_eq!(shards[1].index, 2);

        // チェーン不一致の差分（base が古い）は取り込まれず、再送要求が返る。
        report.shard_volumes[0].base_seq = 1;
        report.shard_volumes[0].report_seq = 3;
        report.shard_volumes[0].entries = vec![entry(9, 1, "synced", 50)];
        report.shard_volumes[0].deletes = vec![];
        report.shard_volumes[0].summary = summary(3, 2, 1, 750);
        let resync = ledger.upsert_node_report(&report)?;
        assert_eq!(resync, vec!["shard-d".to_string()]);
        assert_eq!(ledger.list_shards(created.id)?.len(), 2);

        // チェーンは合っているが集計が食い違う場合も、再送要求が返る。
        report.shard_volumes[0].base_seq = 2;
        report.shard_volumes[0].report_seq = 3;
        report.shard_volumes[0].entries = vec![];
        report.shard_volumes[0].summary = summary(99, 0, 0, 1);
        let resync = ledger.upsert_node_report(&report)?;
        assert_eq!(resync, vec!["shard-d".to_string()]);

        // 起動が変わった差分は、base が合っていても取り込まれない。
        report.boot_id = "boot-2".to_string();
        report.shard_volumes[0].base_seq = 3;
        report.shard_volumes[0].report_seq = 4;
        report.shard_volumes[0].summary = summary(2, 1, 1, 700);
        let resync = ledger.upsert_node_report(&report)?;
        assert_eq!(resync, vec!["shard-d".to_string()]);
        assert_eq!(ledger.list_shards(created.id)?.len(), 2);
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
            report_seq: 0,
            base_seq: 0,
            delta: false,
            deletes: vec![],
            summary: None,
            manifest_dirty: false,
            last_persist_unix: None,
            dirty_chunks: 0,
            dirty_bytes: 0,
            oldest_dirty_age_secs: None,
            last_flush_unix: None,
            entries: vec![ShardReportEntry {
                file_path: "/tmp.bin".to_string(),
                file_id: 1,
                index: 0,
                version: 3,
                replica_state: "none".to_string(),
                size_bytes: 262184,
                hash: String::new(),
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
            report_seq: 0,
            base_seq: 0,
            delta: false,
            deletes: vec![],
            summary: None,
            manifest_dirty: false,
            last_persist_unix: None,
            dirty_chunks: 0,
            dirty_bytes: 0,
            oldest_dirty_age_secs: None,
            last_flush_unix: None,
            entries: vec![
                ShardReportEntry {
                    file_path: "/data.bin".to_string(),
                    file_id: 1,
                    index: 0,
                    version: 1,
                    replica_state: "synced".to_string(),
                    size_bytes: 524328,
                    hash: String::new(),
                },
                ShardReportEntry {
                    file_path: "/data.bin".to_string(),
                    file_id: 1,
                    index: 1,
                    version: 1,
                    replica_state: "pending".to_string(),
                    size_bytes: 1048616,
                    hash: String::new(),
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
        // ステージ0の数え方では、目標2に対して synced なコピーは
        // 正本の1ノード分しかないため、どちらのチャンクも目標未満で
        // pending になる（旧数え方の synced 1 + pending 1 ではない）。
        assert_eq!(summary.total, 2);
        assert_eq!(summary.synced, 0);
        assert_eq!(summary.pending, 2);
        assert_eq!(summary.overall, "pending");

        // 正本・複製の両方から全件 synced の報告が届くと synced。
        report.shard_volumes[0].entries[1].replica_state = "synced".to_string();
        ledger.upsert_node_report(&report)?;
        let mut replica_report = sample_report();
        replica_report.name = "node-b".to_string();
        replica_report.shard_volumes = vec![ShardVolumeReport {
            volume: "shard-a".to_string(),
            role: "replica".to_string(),
            report_seq: 0,
            base_seq: 0,
            delta: false,
            deletes: vec![],
            summary: None,
            manifest_dirty: false,
            last_persist_unix: None,
            dirty_chunks: 0,
            dirty_bytes: 0,
            oldest_dirty_age_secs: None,
            last_flush_unix: None,
            entries: vec![
                ShardReportEntry {
                    file_path: "/data.bin".to_string(),
                    file_id: 1,
                    index: 0,
                    version: 1,
                    replica_state: "synced".to_string(),
                    size_bytes: 524328,
                    hash: String::new(),
                },
                ShardReportEntry {
                    file_path: "/data.bin".to_string(),
                    file_id: 1,
                    index: 1,
                    version: 1,
                    replica_state: "synced".to_string(),
                    size_bytes: 1048616,
                    hash: String::new(),
                },
            ],
        }];
        ledger.upsert_node_report(&replica_report)?;
        let volume = ledger.get_volume(shard.id)?.unwrap();
        let summary = volume.shard_sync.unwrap();
        assert_eq!(summary.synced, 2);
        assert_eq!(summary.overall, "synced");
        Ok(())
    }

    /// 一覧取得で、シャードボリュームにノード別分布が付き、保持
    /// ノードごとの行（本人の報告分）になること、ミラーなしでは
    /// 正本だけになること、local には付かないことを確かめる
    /// （分布表示、2026-12-11。ステージ0でコピーごとの集計へ変更）。
    #[test]
    fn list_volumes_includes_shard_distribution() -> Result<()> {
        use liru_cluster_common::types::{ShardReportEntry, ShardVolumeReport};
        let mut ledger = Ledger::open_in_memory()?;
        ledger.upsert_node_report(&sample_report())?;
        let mut report_b = sample_report();
        report_b.name = "node-b".to_string();
        ledger.upsert_node_report(&report_b)?;

        let mirrored = ledger.create_volume_record(
            "shard-a",
            256 * 1024 * 1024,
            "node-a",
            Some("volkey-002"),
            None,
            "shard",
            Some("node-b"),
        )?;
        let plain = ledger.create_volume_record(
            "scratch",
            64 * 1024 * 1024,
            "node-a",
            Some("volkey-003"),
            None,
            "shard",
            None,
        )?;
        ledger.create_volume_record("vol-a", 1024, "node-a", None, None, "local", None)?;

        // 報告前は分布は空（保持ノード本人の報告が無い分を
        // 水増ししない。ステージ0でコピーごとの集計へ変わった）。
        let volumes = ledger.list_volumes()?;
        let distribution = volumes
            .iter()
            .find(|v| v.id == mirrored.id)
            .and_then(|v| v.shard_distribution.clone())
            .expect("シャードボリュームには分布が付く");
        assert_eq!(distribution.len(), 0);
        // local ボリュームには分布が付かない。
        let local = volumes.iter().find(|v| v.name == "vol-a").unwrap();
        assert_eq!(local.shard_distribution, None);

        // synced 1（524328）+ pending 1（1048616）の報告。
        let mut report = sample_report();
        report.shard_volumes = vec![
            ShardVolumeReport {
                volume: "shard-a".to_string(),
                role: "primary".to_string(),
                report_seq: 0,
                base_seq: 0,
                delta: false,
                deletes: vec![],
                summary: None,
                manifest_dirty: false,
                last_persist_unix: None,
                dirty_chunks: 0,
                dirty_bytes: 0,
                oldest_dirty_age_secs: None,
                last_flush_unix: None,
                entries: vec![
                    ShardReportEntry {
                        file_path: "/data.bin".to_string(),
                        file_id: 1,
                        index: 0,
                        version: 1,
                        replica_state: "synced".to_string(),
                        size_bytes: 524328,
                        hash: String::new(),
                    },
                    ShardReportEntry {
                        file_path: "/data.bin".to_string(),
                        file_id: 1,
                        index: 1,
                        version: 1,
                        replica_state: "pending".to_string(),
                        size_bytes: 1048616,
                        hash: String::new(),
                    },
                ],
            },
            ShardVolumeReport {
                volume: "scratch".to_string(),
                role: "primary".to_string(),
                report_seq: 0,
                base_seq: 0,
                delta: false,
                deletes: vec![],
                summary: None,
                manifest_dirty: false,
                last_persist_unix: None,
                dirty_chunks: 0,
                dirty_bytes: 0,
                oldest_dirty_age_secs: None,
                last_flush_unix: None,
                entries: vec![ShardReportEntry {
                    file_path: "/tmp.bin".to_string(),
                    file_id: 1,
                    index: 0,
                    version: 3,
                    replica_state: "none".to_string(),
                    size_bytes: 262184,
                    hash: String::new(),
                }],
            },
        ];
        ledger.upsert_node_report(&report)?;

        let volumes = ledger.list_volumes()?;
        let distribution = volumes
            .iter()
            .find(|v| v.id == mirrored.id)
            .and_then(|v| v.shard_distribution.clone())
            .unwrap();
        // 正本本人の報告分だけが1行になる（全件とその合計）。
        assert_eq!(distribution.len(), 1);
        assert_eq!(distribution[0].role, "primary");
        assert_eq!(distribution[0].chunks, 2);
        assert_eq!(distribution[0].bytes, 524328 + 1048616);

        // 複製本人から報告が届くと、そのノードの行が増える。
        // 状態は問わず行数を数えるため、pending のコピーも含む。
        let mut replica_report = sample_report();
        replica_report.name = "node-b".to_string();
        replica_report.shard_volumes = vec![ShardVolumeReport {
            volume: "shard-a".to_string(),
            role: "replica".to_string(),
            report_seq: 0,
            base_seq: 0,
            delta: false,
            deletes: vec![],
            summary: None,
            manifest_dirty: false,
            last_persist_unix: None,
            dirty_chunks: 0,
            dirty_bytes: 0,
            oldest_dirty_age_secs: None,
            last_flush_unix: None,
            entries: vec![
                ShardReportEntry {
                    file_path: "/data.bin".to_string(),
                    file_id: 1,
                    index: 0,
                    version: 1,
                    replica_state: "synced".to_string(),
                    size_bytes: 524328,
                    hash: String::new(),
                },
                ShardReportEntry {
                    file_path: "/data.bin".to_string(),
                    file_id: 1,
                    index: 1,
                    version: 1,
                    replica_state: "pending".to_string(),
                    size_bytes: 1048616,
                    hash: String::new(),
                },
            ],
        }];
        ledger.upsert_node_report(&replica_report)?;
        let volumes = ledger.list_volumes()?;
        let distribution = volumes
            .iter()
            .find(|v| v.id == mirrored.id)
            .and_then(|v| v.shard_distribution.clone())
            .unwrap();
        assert_eq!(distribution.len(), 2);
        assert_eq!(distribution[0].role, "primary");
        assert_eq!(distribution[1].role, "replica");
        assert_eq!(distribution[1].node_name, "node-b");
        assert_eq!(distribution[1].chunks, 2);
        assert_eq!(distribution[1].bytes, 524328 + 1048616);

        // ミラーなしボリュームの分布は正本だけ。
        let distribution = volumes
            .iter()
            .find(|v| v.id == plain.id)
            .and_then(|v| v.shard_distribution.clone())
            .unwrap();
        assert_eq!(distribution.len(), 1);
        assert_eq!(distribution[0].chunks, 1);
        assert_eq!(distribution[0].bytes, 262184);
        Ok(())
    }

    /// v7→v8 マイグレーションで、既存 shards 行が正本ノードの
    /// コピーとして移り、`replica_state` が 'synced' に寄ることと、
    /// volumes.copy_count の初期値が埋まることを確かめる
    /// （ステージ0、テスト (a)）。
    #[test]
    fn schema_v8_migration_moves_shards_to_primary() -> Result<()> {
        // v7 までのスキーマを手で組み立てた台帳を用意する。
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA_V1)?;
        conn.execute_batch(SCHEMA_V2)?;
        conn.execute_batch(SCHEMA_V3)?;
        conn.execute_batch(SCHEMA_V4)?;
        conn.execute_batch(SCHEMA_V5)?;
        conn.execute_batch(SCHEMA_V6)?;
        conn.execute_batch(SCHEMA_V7)?;
        conn.pragma_update(None, "user_version", 7)?;
        conn.execute(
            "INSERT INTO nodes (name, tailscale_ip, created_at, updated_at)
             VALUES ('node-a', '100.64.0.11', '2026-12-11T00:00:00Z', '2026-12-11T00:00:00Z'),
                    ('node-b', '100.64.0.12', '2026-12-11T00:00:00Z', '2026-12-11T00:00:00Z')",
            [],
        )?;
        // node-a の ID を引いてボリュームと所在を作る。
        let node_a: i64 =
            conn.query_row("SELECT id FROM nodes WHERE name = 'node-a'", [], |row| {
                row.get(0)
            })?;
        let node_b: i64 =
            conn.query_row("SELECT id FROM nodes WHERE name = 'node-b'", [], |row| {
                row.get(0)
            })?;
        conn.execute(
            "INSERT INTO volumes
               (name, size_bytes, primary_node_id, replica_node_id,
                encryption_key_id, state, path, kind, created_at, updated_at)
             VALUES ('shard-mig', 1024, ?1, ?2, NULL, 'active', NULL, 'shard',
                     '2026-12-11T00:00:00Z', '2026-12-11T00:00:00Z'),
                    ('shard-mig-single', 1024, ?1, NULL, NULL, 'active', NULL,
                     'shard', '2026-12-11T00:00:00Z', '2026-12-11T00:00:00Z'),
                    ('local-mig', 1024, ?1, NULL, NULL, 'active', NULL,
                     'local', '2026-12-11T00:00:00Z', '2026-12-11T00:00:00Z')",
            params![node_a, node_b],
        )?;
        let volume_id: i64 = conn.query_row(
            "SELECT id FROM volumes WHERE name = 'shard-mig'",
            [],
            |row| row.get(0),
        )?;
        // 旧形式の所在行（replica_state は正本から見た複製の状態）。
        conn.execute(
            "INSERT INTO shards
               (volume_id, file_id, path, idx, version, replica_state,
                updated_at, size_bytes)
             VALUES (?1, 1, '/data.bin', 0, 3, 'pending',
                     '2026-12-11T00:00:00Z', 100),
                    (?1, 1, '/data.bin', 1, 3, 'none',
                     '2026-12-11T00:00:00Z', 200)",
            params![volume_id],
        )?;
        let mut ledger = Ledger { conn };
        ledger.migrate()?;
        let version: i64 = ledger
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))?;
        assert_eq!(version, 8);
        // 既存行は正本ノードのコピーとして移り、状態は synced に寄る。
        let shards = ledger.list_shards(volume_id)?;
        assert_eq!(shards.len(), 2);
        for shard in &shards {
            assert_eq!(shard.node_name.as_deref(), Some("node-a"));
            assert_eq!(shard.replica_state, "synced");
        }
        // copy_count の初期値：ミラーあり shard は 2、なしは 1、
        // local は NULL のまま。
        let mirrored = ledger.get_volume_by_name("shard-mig")?.unwrap();
        assert_eq!(mirrored.copy_count, Some(2));
        assert_eq!(mirrored.distributed, false);
        let single = ledger.get_volume_by_name("shard-mig-single")?.unwrap();
        assert_eq!(single.copy_count, Some(1));
        let local = ledger.get_volume_by_name("local-mig")?.unwrap();
        assert_eq!(local.copy_count, None);
        Ok(())
    }

    /// primary 報告と replica 報告を取り込むと分布が2ノード分に
    /// なり、同期集計が目標2で synced になることを確かめる
    /// （ステージ0、テスト (b)）。
    #[test]
    fn primary_and_replica_reports_make_two_node_distribution() -> Result<()> {
        use liru_cluster_common::types::{ShardReportEntry, ShardReportSummary, ShardVolumeReport};
        let mut ledger = Ledger::open_in_memory()?;
        ledger.upsert_node_report(&sample_report())?;
        let mut report_b = sample_report();
        report_b.name = "node-b".to_string();
        ledger.upsert_node_report(&report_b)?;
        let created = ledger.create_volume_record(
            "shard-two",
            256 * 1024 * 1024,
            "node-a",
            Some("volkey-two"),
            None,
            "shard",
            Some("node-b"),
        )?;
        assert_eq!(created.copy_count, Some(2));
        let entry = |index: u64| ShardReportEntry {
            file_path: "/data.bin".to_string(),
            file_id: 1,
            index,
            version: 1,
            replica_state: "synced".to_string(),
            size_bytes: 100,
            hash: "abc".to_string(),
        };
        let summary = Some(ShardReportSummary {
            total: 2,
            synced: 2,
            pending: 0,
            none: 0,
            size_bytes: 200,
        });
        let make_report = |role: &str| ShardVolumeReport {
            volume: "shard-two".to_string(),
            role: role.to_string(),
            report_seq: 1,
            base_seq: 0,
            delta: false,
            deletes: vec![],
            summary: summary.clone(),
            manifest_dirty: false,
            last_persist_unix: None,
            dirty_chunks: 0,
            dirty_bytes: 0,
            oldest_dirty_age_secs: None,
            last_flush_unix: None,
            entries: vec![entry(0), entry(1)],
        };
        let mut report = sample_report();
        report.shard_volumes = vec![make_report("primary")];
        let resync = ledger.upsert_node_report(&report)?;
        assert!(resync.is_empty(), "resync: {resync:?}");
        let mut replica_report = sample_report();
        replica_report.name = "node-b".to_string();
        replica_report.shard_volumes = vec![make_report("replica")];
        let resync = ledger.upsert_node_report(&replica_report)?;
        assert!(resync.is_empty(), "resync: {resync:?}");

        // 所在はコピーごとに2ノード分（計4行）になる。
        let shards = ledger.list_shards(created.id)?;
        assert_eq!(shards.len(), 4);
        assert_eq!(
            shards
                .iter()
                .filter(|s| s.node_name.as_deref() == Some("node-a"))
                .count(),
            2
        );
        assert_eq!(
            shards
                .iter()
                .filter(|s| s.node_name.as_deref() == Some("node-b"))
                .count(),
            2
        );
        let volume = ledger.get_volume(created.id)?.unwrap();
        let distribution = volume.shard_distribution.clone().unwrap();
        assert_eq!(distribution.len(), 2);
        assert_eq!(distribution[0].node_name, "node-a");
        assert_eq!(distribution[0].role, "primary");
        assert_eq!(distribution[1].node_name, "node-b");
        assert_eq!(distribution[1].role, "replica");
        let summary = volume.shard_sync.unwrap();
        assert_eq!(summary.total, 2);
        assert_eq!(summary.synced, 2);
        assert_eq!(summary.pending, 0);
        assert_eq!(summary.none, 0);
        assert_eq!(summary.overall, "synced");
        Ok(())
    }

    /// ミラーOFF（目標1）では、synced なコピーがあっても同期集計が
    /// none 表示になることを確かめる（ステージ0、テスト (c)）。
    #[test]
    fn mirrorless_volume_sync_summary_is_none() -> Result<()> {
        use liru_cluster_common::types::{ShardReportEntry, ShardVolumeReport};
        let mut ledger = Ledger::open_in_memory()?;
        ledger.upsert_node_report(&sample_report())?;
        let created = ledger.create_volume_record(
            "shard-single",
            128 * 1024 * 1024,
            "node-a",
            Some("volkey-single"),
            None,
            "shard",
            None,
        )?;
        assert_eq!(created.copy_count, Some(1));
        let mut report = sample_report();
        report.shard_volumes = vec![ShardVolumeReport {
            volume: "shard-single".to_string(),
            role: "primary".to_string(),
            report_seq: 1,
            base_seq: 0,
            delta: false,
            deletes: vec![],
            summary: None,
            manifest_dirty: false,
            last_persist_unix: None,
            dirty_chunks: 0,
            dirty_bytes: 0,
            oldest_dirty_age_secs: None,
            last_flush_unix: None,
            entries: vec![ShardReportEntry {
                file_path: "/tmp.bin".to_string(),
                file_id: 1,
                index: 0,
                version: 1,
                replica_state: "synced".to_string(),
                size_bytes: 100,
                hash: "abc".to_string(),
            }],
        }];
        ledger.upsert_node_report(&report)?;
        let volume = ledger.get_volume(created.id)?.unwrap();
        let summary = volume.shard_sync.unwrap();
        assert_eq!(summary.total, 1);
        assert_eq!(summary.synced, 0);
        assert_eq!(summary.pending, 0);
        assert_eq!(summary.none, 1);
        assert_eq!(summary.overall, "none");
        Ok(())
    }

    /// replica の delta 報告は取り込まれず、再送要求になることを
    /// 確かめる（ステージ0、テスト (d)）。
    #[test]
    fn replica_delta_report_requests_resync() -> Result<()> {
        use liru_cluster_common::types::{ShardReportEntry, ShardVolumeReport};
        let mut ledger = Ledger::open_in_memory()?;
        ledger.upsert_node_report(&sample_report())?;
        let mut report_b = sample_report();
        report_b.name = "node-b".to_string();
        ledger.upsert_node_report(&report_b)?;
        let created = ledger.create_volume_record(
            "shard-delta-replica",
            256 * 1024 * 1024,
            "node-a",
            Some("volkey-dr"),
            None,
            "shard",
            Some("node-b"),
        )?;
        let mut replica_report = sample_report();
        replica_report.name = "node-b".to_string();
        replica_report.shard_volumes = vec![ShardVolumeReport {
            volume: "shard-delta-replica".to_string(),
            role: "replica".to_string(),
            report_seq: 1,
            base_seq: 0,
            delta: true,
            deletes: vec![],
            summary: None,
            manifest_dirty: false,
            last_persist_unix: None,
            dirty_chunks: 0,
            dirty_bytes: 0,
            oldest_dirty_age_secs: None,
            last_flush_unix: None,
            entries: vec![ShardReportEntry {
                file_path: "/data.bin".to_string(),
                file_id: 1,
                index: 0,
                version: 1,
                replica_state: "synced".to_string(),
                size_bytes: 100,
                hash: "abc".to_string(),
            }],
        }];
        let resync = ledger.upsert_node_report(&replica_report)?;
        assert_eq!(resync, vec!["shard-delta-replica".to_string()]);
        // 取り込まれていないため、所在行は増えていない。
        assert!(ledger.list_shards(created.id)?.is_empty());
        Ok(())
    }

    /// 分散形ボリュームでは、保持ノード（replica_node_id ではない
    /// ノード）からの replica 報告も取り込まれ、`manifest` 行は
    /// コピー数にも分布集計にも数えられないことを確かめる
    /// （ステージ2、台帳 §8・§9）。
    #[test]
    fn distributed_holder_reports_and_manifest_rows() -> Result<()> {
        use liru_cluster_common::types::{ShardReportEntry, ShardReportSummary, ShardVolumeReport};
        let mut ledger = Ledger::open_in_memory()?;
        ledger.upsert_node_report(&sample_report())?;
        let mut report_b = sample_report();
        report_b.name = "node-b".to_string();
        ledger.upsert_node_report(&report_b)?;
        let mut report_c = sample_report();
        report_c.name = "node-c".to_string();
        ledger.upsert_node_report(&report_c)?;
        // ゲートウェイ = node-a、replica_node_id は NULL。
        let created = ledger.create_volume_record(
            "shard-dist",
            256 * 1024 * 1024,
            "node-a",
            None,
            None,
            "shard",
            None,
        )?;
        ledger.set_volume_copy_settings(created.id, Some(2), None)?;
        ledger.set_volume_distributed(created.id, true)?;
        let volume = ledger.get_volume(created.id)?.unwrap();
        assert!(volume.distributed);
        assert_eq!(volume.replica_node_name, None);

        let entry = |index: u64, state: &str| ShardReportEntry {
            file_path: "/data.bin".to_string(),
            file_id: 1,
            index,
            version: 1,
            replica_state: state.to_string(),
            size_bytes: 100,
            hash: "abc".to_string(),
        };
        let report_for = |name: &str, role: &str, entries: Vec<ShardReportEntry>, summary: Option<ShardReportSummary>| {
            let mut report = sample_report();
            report.name = name.to_string();
            report.shard_volumes = vec![ShardVolumeReport {
                volume: "shard-dist".to_string(),
                role: role.to_string(),
                report_seq: 1,
                base_seq: 0,
                delta: false,
                deletes: vec![],
                summary,
                manifest_dirty: false,
                last_persist_unix: None,
                dirty_chunks: 0,
                dirty_bytes: 0,
                oldest_dirty_age_secs: None,
                last_flush_unix: None,
                entries,
            }];
            report
        };
        // ゲートウェイ（node-a）の主報告：チャンク0は自ノード保持
        // （synced）、チャンク1は保持していない（manifest）。
        let gateway_summary = ShardReportSummary {
            total: 2,
            synced: 1,
            pending: 1,
            none: 0,
            size_bytes: 200,
        };
        let resync = ledger.upsert_node_report(&report_for(
            "node-a",
            "primary",
            vec![entry(0, "synced"), entry(1, "manifest")],
            Some(gateway_summary),
        ))?;
        assert!(resync.is_empty(), "resync: {resync:?}");
        // 保持ノード node-b（replica_node_id ではない）からの
        // replica 報告：チャンク1を保持している。
        let holder_summary = ShardReportSummary {
            total: 1,
            synced: 1,
            pending: 0,
            none: 0,
            size_bytes: 100,
        };
        let resync = ledger.upsert_node_report(&report_for(
            "node-b",
            "replica",
            vec![entry(1, "synced")],
            Some(holder_summary),
        ))?;
        assert!(resync.is_empty(), "resync: {resync:?}");
        // 対象外のノード node-c からの報告は、分散形でも
        // replica_node_id 解決にはならないが、名前＋distributed の
        // 解決で取り込まれてしまう点に注意：現行の解決拡張は
        // 「対象群のどれでも」を台帳だけでは区別できないため、
        // 認可はエージェント側の登録簿と証明書 CN が担う。
        // ここでは node-c の報告は送らない。

        let shards = ledger.list_shards(created.id)?;
        // node-a の2行（synced＋manifest）と node-b の1行。
        assert_eq!(shards.len(), 3);
        let volume = ledger.get_volume(created.id)?.unwrap();
        // 同期集計：チャンク0は synced コピー1つ（目標2未満→pending
        // 扱いではなく、コピー数導出では pending）、チャンク1は
        // node-b の synced 1つ。manifest 行はコピーに数えないため、
        // どちらのチャンクも目標2には届かず pending。
        let summary = volume.shard_sync.clone().unwrap();
        assert_eq!(summary.total, 2);
        assert_eq!(summary.synced, 0);
        assert_eq!(summary.pending, 2);
        // 分布集計：manifest 行は数えないため、node-a は1チャンク、
        // node-b は1チャンク。
        let distribution = volume.shard_distribution.clone().unwrap();
        assert_eq!(distribution.len(), 2);
        let a = distribution
            .iter()
            .find(|d| d.node_name == "node-a")
            .unwrap();
        assert_eq!(a.chunks, 1);
        assert_eq!(a.bytes, 100);
        let b = distribution
            .iter()
            .find(|d| d.node_name == "node-b")
            .unwrap();
        assert_eq!(b.chunks, 1);
        Ok(())
    }
}
