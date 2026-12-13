//! チャンク索引 DB（ノード側 SQLite、CHUNK-DB-DESIGN.md）。
//!
//! そのノードが物理的に保持しているチャンクの索引（ファイル ID・番号・
//! 大きさ・SHA-256）を、ボリュームごとの SQLite ファイルに永続化し、
//! 正本とする。以前はメモリ上だけに持ち、プロセス起動後の初回参照時に
//! 置き場の全チャンクを読み切ってハッシュを計算し直していたため、
//! 約31万件規模では復元に数十分かかった。DB 化により、再起動後の
//! 復元は「DB を開く＋軽い整合確認」だけになる。
//!
//! 実体ファイルとの原子性は、順序の固定で担保する（設計書 §1）：
//! - put は「実体を書く→DB を upsert」。途中落ちでは DB が古い側に
//!   倒れ、修復計画の不一致として自己回復する。
//! - delete は「DB の行を消す→実体を消す」。途中落ちでは実体だけが
//!   孤児として残り、索引からは見えない（無害側）。
//! - 食い違いは、プロセス中に1回だけ行う軽い整合確認（実体の中身を
//!   読まないメタデータ突合）で検出する。差分が全体の 1% 以下なら
//!   その分だけ読み直して直し、超えたら `needs_repair` にして止め、
//!   完全走査は明示的な修復操作でのみ行う。

use anyhow::{Context, Result};
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

use liru_cluster_common::config::AgentConfig;
use liru_cluster_common::types::ShardHeldChunk;

/// 索引 DB のスキーマ版数（meta テーブルに持つ）。
const INDEX_SCHEMA_VERSION: &str = "1";

/// 整合確認で、その場の修復（差分だけの読み直し）を許す上限（全体比）。
/// これを超える食い違いは、DB 全体が信用できない兆候として
/// `needs_repair` に倒し、完全走査は修復操作に委ねる。
const DRIFT_REPAIR_LIMIT_PERCENT: u64 = 1;

/// バイト列の SHA-256 を 16 進文字列で返す（shardstore と同じ定義）。
fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

/// チャンク索引 DB（1 ボリューム分）。
pub struct ChunkDb {
    /// SQLite 接続（rusqlite は同期 API のため Mutex 越しに触る）。
    conn: Mutex<Connection>,
    /// ボリューム名（ログ用）。
    volume: String,
}

impl ChunkDb {
    /// 接続を開き、スキーマとプラグマを用意する。
    fn open_connection(path: &PathBuf) -> Result<Connection> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).context("索引 DB の置き場を作れません")?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("索引 DB を開けません: {}", path.display()))?;
        // WAL＋NORMAL は、チャンク実体側の耐久性境界（fsync なし、
        // プロセス異常終了では壊れない）に揃えた設定。
        let _: String = conn
            .query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
            .context("索引 DB の WAL 化に失敗しました")?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .context("索引 DB の同期モード設定に失敗しました")?;
        conn.pragma_update(None, "busy_timeout", 5000)
            .context("索引 DB の busy_timeout 設定に失敗しました")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS chunks (
               file_id    INTEGER NOT NULL,
               idx        INTEGER NOT NULL,
               size_bytes INTEGER NOT NULL,
               hash       TEXT    NOT NULL,
               PRIMARY KEY (file_id, idx)
             );
             CREATE TABLE IF NOT EXISTS meta (
               key   TEXT PRIMARY KEY,
               value TEXT NOT NULL
             );",
        )
        .context("索引 DB のスキーマ作成に失敗しました")?;
        Ok(conn)
    }

    /// meta の値を読む。
    fn meta_get(&self, key: &str) -> Option<String> {
        let conn = self.conn.lock().unwrap();
        Self::meta_get_conn(&conn, key)
    }

    /// meta の値を読む（接続を既に持っている呼び出し側用。
    /// `meta_get` は接続ロックを取り直すため、ロック保持中に
    /// 呼ぶと自己デッドロックになる。保持中は必ずこちらを使う）。
    fn meta_get_conn(conn: &Connection, key: &str) -> Option<String> {
        conn.query_row(
            "SELECT value FROM meta WHERE key = ?1",
            params![key],
            |row| row.get(0),
        )
        .ok()
    }

    /// meta の値を書く（トランザクションは呼び出し側が持つ場合があるため、
    /// ここでは単独文として実行する）。
    fn meta_set(conn: &Connection, key: &str, value: &str) -> Result<()> {
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )
        .context("索引 DB の meta 更新に失敗しました")?;
        Ok(())
    }

    /// 索引の状態（`ready` / `needs_repair`）。未設定なら `ready`。
    pub fn state(&self) -> String {
        self.meta_get("state")
            .unwrap_or_else(|| "ready".to_string())
    }

    /// 状態を記録する。
    fn set_state(&self, state: &str) {
        let conn = self.conn.lock().unwrap();
        let _ = Self::meta_set(&conn, "state", state);
    }

    /// 実体の合計バイト数（meta の追跡値）。
    pub fn total_bytes(&self) -> u64 {
        self.meta_get("total_bytes")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    }

    /// チャンク件数（meta の追跡値）。
    pub fn chunk_count(&self) -> u64 {
        self.meta_get("chunk_count")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    }

    /// 保持チャンクの一覧（修復計画の材料）。
    pub fn list(&self) -> Vec<ShardHeldChunk> {
        let conn = self.conn.lock().unwrap();
        let Ok(mut stmt) =
            conn.prepare("SELECT file_id, idx, hash FROM chunks ORDER BY file_id, idx")
        else {
            return Vec::new();
        };
        let rows = stmt.query_map([], |row| {
            Ok(ShardHeldChunk {
                file_id: row.get::<_, i64>(0)? as u64,
                index: row.get::<_, i64>(1)? as u64,
                hash: row.get(2)?,
            })
        });
        match rows {
            Ok(rows) => rows.filter_map(|row| row.ok()).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// 書き込みを索引へ記録する（実体を書いた後に呼ぶ）。
    ///
    /// 大きさとハッシュは書き込み側が実物から計算した値をそのまま使う
    /// （ここで読み直しはしない）。
    pub fn note_put(&self, file_id: u64, index: u64, size: u64, hash: &str) {
        let mut conn = self.conn.lock().unwrap();
        let Ok(tx) = conn.transaction() else {
            eprintln!(
                "チャンク索引 DB（{}）の記録に失敗しました: トランザクションを開始できません",
                self.volume
            );
            return;
        };
        // 追跡値の差分用に、旧行の有無と大きさを先に取る。
        let old_size: Option<i64> = tx
            .query_row(
                "SELECT size_bytes FROM chunks WHERE file_id = ?1 AND idx = ?2",
                params![file_id as i64, index as i64],
                |row| row.get(0),
            )
            .ok();
        if tx
            .execute(
                "INSERT INTO chunks (file_id, idx, size_bytes, hash) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(file_id, idx) DO UPDATE SET size_bytes = excluded.size_bytes,
                                                        hash = excluded.hash",
                params![file_id as i64, index as i64, size as i64, hash],
            )
            .is_err()
        {
            // トランザクションは drop で巻き戻る（DB は古い側に倒れる。
            // 実体との食い違いは次回の整合確認で直る）。
            eprintln!("チャンク索引 DB（{}）への記録に失敗しました", self.volume);
            return;
        }
        // 追跡値（件数・合計）を同じトランザクションで維持する。
        let total = self.total_bytes_tx(&tx);
        let count = self.chunk_count_tx(&tx);
        let new_total = total
            .saturating_sub(old_size.unwrap_or(0).max(0) as u64)
            .saturating_add(size);
        let new_count = if old_size.is_some() {
            count
        } else {
            count.saturating_add(1)
        };
        let _ = Self::meta_set(&tx, "total_bytes", &new_total.to_string());
        let _ = Self::meta_set(&tx, "chunk_count", &new_count.to_string());
        let _ = tx.commit();
    }

    /// 削除を索引へ反映する（実体を消す前に呼ぶ）。
    ///
    /// `index` が `None` なら、そのファイルの全チャンク分を消す。
    /// 戻り値は、索引から消えた実体の合計バイト数（使用量の差分用ではなく
    /// ログ・検証用）。
    pub fn note_delete(&self, file_id: u64, index: Option<u64>) -> u64 {
        let mut conn = self.conn.lock().unwrap();
        let Ok(tx) = conn.transaction() else {
            return 0;
        };
        let removed: i64 = match index {
            Some(index) => tx
                .query_row(
                    "SELECT COALESCE(SUM(size_bytes), 0) FROM chunks WHERE file_id = ?1 AND idx = ?2",
                    params![file_id as i64, index as i64],
                    |row| row.get(0),
                )
                .unwrap_or(0),
            None => tx
                .query_row(
                    "SELECT COALESCE(SUM(size_bytes), 0) FROM chunks WHERE file_id = ?1",
                    params![file_id as i64],
                    |row| row.get(0),
                )
                .unwrap_or(0),
        };
        let deleted_rows = match index {
            Some(index) => tx.execute(
                "DELETE FROM chunks WHERE file_id = ?1 AND idx = ?2",
                params![file_id as i64, index as i64],
            ),
            None => tx.execute(
                "DELETE FROM chunks WHERE file_id = ?1",
                params![file_id as i64],
            ),
        }
        .unwrap_or(0) as i64;
        if deleted_rows > 0 || removed > 0 {
            let total = self.total_bytes_tx(&tx);
            let count = self.chunk_count_tx(&tx);
            let _ = Self::meta_set(
                &tx,
                "total_bytes",
                &total.saturating_sub(removed.max(0) as u64).to_string(),
            );
            let _ = Self::meta_set(
                &tx,
                "chunk_count",
                &count.saturating_sub(deleted_rows.max(0) as u64).to_string(),
            );
        }
        let _ = tx.commit();
        removed.max(0) as u64
    }

    /// トランザクション内での合計バイト数（meta から読む）。
    fn total_bytes_tx(&self, tx: &rusqlite::Transaction) -> u64 {
        tx.query_row(
            "SELECT value FROM meta WHERE key = 'total_bytes'",
            [],
            |row| row.get::<_, String>(0),
        )
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
    }

    /// トランザクション内での件数（meta から読む）。
    fn chunk_count_tx(&self, tx: &rusqlite::Transaction) -> u64 {
        tx.query_row(
            "SELECT value FROM meta WHERE key = 'chunk_count'",
            [],
            |row| row.get::<_, String>(0),
        )
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
    }

    /// 集計を chunks 表から取り直して meta へ書き戻す（構築・修復・
    /// 整合確認の後に使う）。
    fn refresh_totals(&self) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().context("索引 DB の集計に失敗しました")?;
        let (count, total): (i64, i64) = tx
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM chunks",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .context("索引 DB の集計に失敗しました")?;
        Self::meta_set(&tx, "total_bytes", &total.to_string())?;
        Self::meta_set(&tx, "chunk_count", &count.to_string())?;
        tx.commit().context("索引 DB の集計保存に失敗しました")?;
        Ok(())
    }

    /// 全走査で索引を作り直す（初回構築と修復操作の共通処理）。
    ///
    /// 置き場の全チャンクを読み、ハッシュを計算して、既存の中身と
    /// 丸ごと入れ替える。件数が多い場合は時間がかかる（だからこそ
    /// 通常経路では呼ばない）。
    pub fn rebuild_from_store(&self, config: &AgentConfig) -> Result<(u64, u64)> {
        let started = Instant::now();
        let scanned = scan_store_contents(config, &self.volume);
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .context("索引 DB の再構築に失敗しました")?;
        tx.execute("DELETE FROM chunks", [])
            .context("索引 DB の再構築に失敗しました")?;
        let mut total: u64 = 0;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO chunks (file_id, idx, size_bytes, hash) VALUES (?1, ?2, ?3, ?4)",
                )
                .context("索引 DB の再構築に失敗しました")?;
            for ((file_id, index), (size, hash)) in &scanned {
                stmt.execute(params![*file_id as i64, *index as i64, *size as i64, hash])
                    .context("索引 DB の再構築に失敗しました")?;
                total += size;
            }
        }
        let count = scanned.len() as u64;
        Self::meta_set(&tx, "total_bytes", &total.to_string())?;
        Self::meta_set(&tx, "chunk_count", &count.to_string())?;
        Self::meta_set(&tx, "state", "ready")?;
        Self::meta_set(&tx, "schema_version", INDEX_SCHEMA_VERSION)?;
        tx.commit().context("索引 DB の再構築保存に失敗しました")?;
        eprintln!(
            "チャンク索引 DB（{}）を全走査で構築しました: {} 件・{} バイト（{:.1} 秒）",
            self.volume,
            count,
            total,
            started.elapsed().as_secs_f64()
        );
        Ok((count, total))
    }

    /// 簡易確認（開く経路用）。実体には一切触らず、DB 内部
    /// だけで健全性を見る：SQLite の quick_check と、meta の
    /// 追跡値（件数・合計）と実行数の突き合わせ（ずれは実数に
    /// 合わせて直す）。
    ///
    /// 索引と実体の乖離（範囲外で実体が消えた等）はここでは
    /// 直さない。正しさは読み取り・修復の側で担保する：実体を
    /// 使う段では必ずマニフェストのハッシュと照合し、索引に
    /// あって実体が無いチャンクは「持っていない」として
    /// 送り直しの対象になる（DISTRIBUTED-SHARD-ROLLOUT.md
    /// 第13節の前提2。実体の全走査は初回構築と明示的な修復
    /// 操作だけに残す）。
    ///
    /// 戻り値：DB が使える状態なら `true`。
    pub fn quick_check(&self) -> bool {
        let started = Instant::now();
        {
            let conn = self.conn.lock().unwrap();
            let integrity: String = conn
                .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
                .unwrap_or_else(|_| "error".to_string());
            if integrity != "ok" {
                eprintln!(
                    "チャンク索引 DB（{}）の簡易確認: SQLite の整合確認が異常です（{}）",
                    self.volume, integrity
                );
                return false;
            }
            let (count, total): (i64, i64) = match conn.query_row(
                "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM chunks",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ) {
                Ok(pair) => pair,
                Err(err) => {
                    eprintln!(
                        "チャンク索引 DB（{}）の簡易確認: 集計に失敗しました: {err}",
                        self.volume
                    );
                    return false;
                }
            };
            // 接続ロック保持中なので、ロックを取り直す
            // meta_get は使わず、接続渡しの版で読む。
            let meta_count = Self::meta_get_conn(&conn, "chunk_count")
                .and_then(|v| v.parse::<i64>().ok());
            let meta_total = Self::meta_get_conn(&conn, "total_bytes")
                .and_then(|v| v.parse::<i64>().ok());
            if meta_count == Some(count) && meta_total == Some(total) {
                eprintln!(
                    "チャンク索引 DB（{}）の簡易確認: 正常（{} 件、{:.2} 秒）",
                    self.volume,
                    count,
                    started.elapsed().as_secs_f64()
                );
                return true;
            }
            eprintln!(
                "チャンク索引 DB（{}）の簡易確認: 追跡値が実数とずれています（件数 {:?}→{}、合計 {:?}→{}）。実数に合わせて直します",
                self.volume, meta_count, count, meta_total, total
            );
        }
        // 追跡値を実数へ合わせ直す（refresh_totals は接続を
        // 取り直すため、ロックを外してから呼ぶ）。
        match self.refresh_totals() {
            Ok(()) => true,
            Err(err) => {
                eprintln!(
                    "チャンク索引 DB（{}）の簡易確認: 追跡値の修正に失敗しました: {err:#}",
                    self.volume
                );
                false
            }
        }
    }

    /// 軽い整合確認（実体メタデータとの突き合わせ）。
    ///
    /// 置き場のメタデータ（名前と大きさ）と DB を突き合わせる。
    /// 件数が多いボリューム（emdash-host-archive の31万件）では
    /// 置き場の走査そのものが数十分かかるため、開く経路からは
    /// 呼ばない（第13節の前提2）。実体との突き合わせが必要な
    /// 場合は、明示的な修復操作（完全走査の作り直し）を使う。
    /// 結果はログへ出し、戻り値は（整合が取れているか,
    /// 差分の件数）。
    pub fn light_check(&self, config: &AgentConfig) -> (bool, u64) {
        let started = Instant::now();
        let disk = scan_store_metadata(config, &self.volume);
        let db_rows: BTreeMap<(u64, u64), u64> = {
            let conn = self.conn.lock().unwrap();
            let mut map = BTreeMap::new();
            if let Ok(mut stmt) = conn.prepare("SELECT file_id, idx, size_bytes FROM chunks") {
                if let Ok(rows) = stmt.query_map([], |row| {
                    Ok((
                        row.get::<_, i64>(0)? as u64,
                        row.get::<_, i64>(1)? as u64,
                        row.get::<_, i64>(2)? as u64,
                    ))
                }) {
                    for row in rows.flatten() {
                        map.insert((row.0, row.1), row.2);
                    }
                }
            }
            map
        };
        if disk == db_rows {
            eprintln!(
                "チャンク索引 DB（{}）の整合確認: 一致（{} 件、{:.1} 秒）",
                self.volume,
                db_rows.len(),
                started.elapsed().as_secs_f64()
            );
            return (true, 0);
        }
        // 差分の内訳を出す。
        let mut only_disk: Vec<(u64, u64)> = Vec::new();
        let mut only_db: Vec<(u64, u64)> = Vec::new();
        let mut size_diff: Vec<(u64, u64)> = Vec::new();
        for (key, size) in &disk {
            match db_rows.get(key) {
                None => only_disk.push(*key),
                Some(db_size) if db_size != size => size_diff.push(*key),
                _ => {}
            }
        }
        for key in db_rows.keys() {
            if !disk.contains_key(key) {
                only_db.push(*key);
            }
        }
        let drift = (only_disk.len() + only_db.len() + size_diff.len()) as u64;
        let total = disk.len().max(db_rows.len()) as u64;
        eprintln!(
            "チャンク索引 DB（{}）の整合確認: 差分 {} 件（実体のみ {}・索引のみ {}・大きさ違い {}、全体 {} 件）",
            self.volume,
            drift,
            only_disk.len(),
            only_db.len(),
            size_diff.len(),
            total
        );
        if total == 0 || drift * 100 > total * DRIFT_REPAIR_LIMIT_PERCENT {
            // 食い違いが大きい場合は、その場では直さず要修復にする。
            // 完全走査は明示的な修復操作でのみ行う（設計書 §1）。
            self.set_state("needs_repair");
            eprintln!(
                "チャンク索引 DB（{}）を要修復にしました（差分が {}% を超えています）。修復操作で再構築してください",
                self.volume, DRIFT_REPAIR_LIMIT_PERCENT
            );
            return (false, drift);
        }
        // 差分が小さい場合は、その分だけ実体を読んで直す。
        let mut conn = self.conn.lock().unwrap();
        let Ok(tx) = conn.transaction() else {
            return (false, drift);
        };
        for (file_id, index) in only_disk.iter().chain(size_diff.iter()) {
            let path = config.shard_chunk_path(&self.volume, *file_id, *index);
            match std::fs::read(&path) {
                Ok(data) => {
                    let _ = tx.execute(
                        "INSERT INTO chunks (file_id, idx, size_bytes, hash) VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT(file_id, idx) DO UPDATE SET size_bytes = excluded.size_bytes,
                                                                hash = excluded.hash",
                        params![
                            *file_id as i64,
                            *index as i64,
                            data.len() as i64,
                            sha256_hex(&data)
                        ],
                    );
                }
                Err(_) => {
                    let _ = tx.execute(
                        "DELETE FROM chunks WHERE file_id = ?1 AND idx = ?2",
                        params![*file_id as i64, *index as i64],
                    );
                }
            }
        }
        for (file_id, index) in &only_db {
            let _ = tx.execute(
                "DELETE FROM chunks WHERE file_id = ?1 AND idx = ?2",
                params![*file_id as i64, *index as i64],
            );
        }
        let _ = tx.commit();
        drop(conn);
        let _ = self.refresh_totals();
        eprintln!(
            "チャンク索引 DB（{}）の整合確認: 差分 {} 件を実態に合わせて直しました（{:.1} 秒）",
            self.volume,
            drift,
            started.elapsed().as_secs_f64()
        );
        (true, drift)
    }
}

/// 置き場をメタデータだけ走査し、（ファイル ID, 番号）→大きさ の集合を作る。
///
/// 実体の中身は読まない。`.shard` 以外（一時ファイル等）は数えない。
fn scan_store_metadata(config: &AgentConfig, volume: &str) -> BTreeMap<(u64, u64), u64> {
    let store_dir = config.shard_store_dir(volume);
    let mut map = BTreeMap::new();
    let Ok(file_dirs) = std::fs::read_dir(&store_dir) else {
        return map;
    };
    for file_dir in file_dirs.flatten() {
        let Ok(file_id) = file_dir.file_name().to_string_lossy().parse::<u64>() else {
            continue;
        };
        let Ok(entries) = std::fs::read_dir(file_dir.path()) else {
            continue;
        };
        for entry in entries.flatten() {
            let file_name = entry.file_name().to_string_lossy().into_owned();
            let Some(index_text) = file_name.strip_suffix(".shard") else {
                continue;
            };
            let Ok(index) = index_text.parse::<u64>() else {
                continue;
            };
            if let Ok(meta) = entry.metadata() {
                map.insert((file_id, index), meta.len());
            }
        }
    }
    map
}

/// 置き場を全走査し、（ファイル ID, 番号）→（大きさ, ハッシュ）を作る。
///
/// 実体を全部読むため、件数が多いと時間がかかる。初回構築と
/// 修復操作でだけ使う。
fn scan_store_contents(config: &AgentConfig, volume: &str) -> BTreeMap<(u64, u64), (u64, String)> {
    let store_dir = config.shard_store_dir(volume);
    let mut map = BTreeMap::new();
    let Ok(file_dirs) = std::fs::read_dir(&store_dir) else {
        return map;
    };
    for file_dir in file_dirs.flatten() {
        let Ok(file_id) = file_dir.file_name().to_string_lossy().parse::<u64>() else {
            continue;
        };
        let Ok(entries) = std::fs::read_dir(file_dir.path()) else {
            continue;
        };
        for entry in entries.flatten() {
            let file_name = entry.file_name().to_string_lossy().into_owned();
            let Some(index_text) = file_name.strip_suffix(".shard") else {
                continue;
            };
            let Ok(index) = index_text.parse::<u64>() else {
                continue;
            };
            if let Ok(data) = std::fs::read(entry.path()) {
                let size = data.len() as u64;
                map.insert((file_id, index), (size, sha256_hex(&data)));
            }
        }
    }
    map
}

/// 索引スロットの状態。
enum SlotState {
    /// まだ開いていない。
    Empty,
    /// 構築・確認の途中（他の呼び出しは待つ）。
    Opening,
    /// 使用可能。
    Ready(Arc<ChunkDb>),
    /// 開けなかった（このプロセスでは再試行しない）。
    Failed,
}

/// ボリュームごとの索引スロット。
struct IndexSlot {
    /// 状態。
    state: Mutex<SlotState>,
    /// 状態変化の通知。
    changed: Condvar,
}

/// プロセス全体の索引登録簿。（volumes_dir, ボリューム名）→スロット。
///
/// キーに置き場のパスを含めるのは、テストが一時ディレクトリごとに
/// 別の実体を持つため（本番ではプロセスに設定は1つだけなので同義）。
static INDEX_SLOTS: Mutex<Option<std::collections::HashMap<String, Arc<IndexSlot>>>> =
    Mutex::new(None);

/// ボリュームの索引スロットを得る（無ければ作る）。
fn index_slot(config: &AgentConfig, volume: &str) -> Arc<IndexSlot> {
    let key = format!("{}\u{0}{}", config.volumes_dir().display(), volume);
    let mut registry = INDEX_SLOTS.lock().unwrap();
    let map = registry.get_or_insert_with(std::collections::HashMap::new);
    map.entry(key)
        .or_insert_with(|| {
            Arc::new(IndexSlot {
                state: Mutex::new(SlotState::Empty),
                changed: Condvar::new(),
            })
        })
        .clone()
}

/// ボリュームの索引 DB を得る（必要なら開く／構築する）。
///
/// プロセス中に1回だけ、開く処理（既存 DB の読み込み＋ DB
/// 内部だけの簡易確認、または初回構築の全走査）を行う。他の
/// 呼び出しが開く処理の最中に来た場合は、終わるまで待つ。
/// 開けなかった場合は `None` を返し、呼び出し側は索引なしの
/// 経路（使用量の stat 合計・空の一覧）へ倒す。
pub fn index_for(config: &AgentConfig, volume: &str) -> Option<Arc<ChunkDb>> {
    let slot = index_slot(config, volume);
    {
        let mut state = slot.state.lock().unwrap();
        loop {
            match &*state {
                SlotState::Ready(db) => return Some(db.clone()),
                SlotState::Failed => return None,
                SlotState::Empty => {
                    *state = SlotState::Opening;
                    break;
                }
                SlotState::Opening => {
                    state = slot.changed.wait(state).unwrap();
                }
            }
        }
    }
    // 開く処理はロックの外で行う（時間がかかるため）。
    let opened = open_or_build(config, volume);
    let mut state = slot.state.lock().unwrap();
    match opened {
        Some(db) => {
            *state = SlotState::Ready(db.clone());
            slot.changed.notify_all();
            Some(db)
        }
        None => {
            *state = SlotState::Failed;
            slot.changed.notify_all();
            None
        }
    }
}

/// 索引 DB を開く（無ければ初回構築する）。
fn open_or_build(config: &AgentConfig, volume: &str) -> Option<Arc<ChunkDb>> {
    let path = config.shard_index_path(volume);
    let existed = path.exists();
    let conn = match ChunkDb::open_connection(&path) {
        Ok(conn) => conn,
        Err(err) => {
            eprintln!("チャンク索引 DB（{volume}）を開けません: {err:#}");
            if existed {
                // 壊れた DB は退避してから作り直す（証拠を残す）。
                let broken = path.with_extension(format!(
                    "broken-{}",
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0)
                ));
                let _ = std::fs::rename(&path, &broken);
                eprintln!(
                    "壊れたチャンク索引 DB（{volume}）を {} へ退避しました",
                    broken.display()
                );
                match ChunkDb::open_connection(&path) {
                    Ok(conn) => conn,
                    Err(err) => {
                        eprintln!("チャンク索引 DB（{volume}）の再作成にも失敗しました: {err:#}");
                        return None;
                    }
                }
            } else {
                return None;
            }
        }
    };
    let db = Arc::new(ChunkDb {
        conn: Mutex::new(conn),
        volume: volume.to_string(),
    });
    // 既存 DB があっても、中身が空（作った直後に落ちた等）なら構築する。
    let has_rows = db.chunk_count() > 0 || {
        let conn = db.conn.lock().unwrap();
        conn.query_row("SELECT COUNT(*) FROM chunks", [], |row| {
            row.get::<_, i64>(0)
        })
        .map(|n| n > 0)
        .unwrap_or(false)
    };
    if !existed || !has_rows {
        // 初回構築（移行を含む）：全走査で作る。
        if let Err(err) = db.rebuild_from_store(config) {
            eprintln!("チャンク索引 DB（{volume}）の初回構築に失敗しました: {err:#}");
            return None;
        }
    } else {
        // 既存の索引は、実体を走査せずにそのまま使う（前提2）。
        // 開く経路の確認は DB 内部だけの簡易確認に限る。実体
        // との乖離は、読み取り・修復が実物のハッシュ照合で
        // 担保する（quick_check の説明を参照）。
        if !db.quick_check() {
            db.set_state("needs_repair");
            eprintln!(
                "チャンク索引 DB（{volume}）を要修復にしました（簡易確認が異常です）。修復操作で再構築してください"
            );
        }
    }
    Some(db)
}

/// 索引を捨てる（置き場ごとの削除・リストア確定のときに呼ぶ）。
///
/// 登録簿から外し、DB ファイル一式を消す。次回の参照で実態から
/// 作り直される。
pub fn forget(config: &AgentConfig, volume: &str) {
    let slot = index_slot(config, volume);
    {
        let mut state = slot.state.lock().unwrap();
        *state = SlotState::Empty;
        slot.changed.notify_all();
    }
    let path = config.shard_index_path(volume);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("sqlite3-wal"));
    let _ = std::fs::remove_file(path.with_extension("sqlite3-shm"));
}

/// 明示的な修復操作：完全走査で索引 DB を作り直す。
///
/// 整合確認で `needs_repair` になった場合の回復経路。呼ばれた場合だけ
/// 全走査する（通常経路からは呼ばない）。
pub fn repair(config: &AgentConfig, volume: &str) -> Result<(u64, u64)> {
    let db = index_for(config, volume)
        .ok_or_else(|| anyhow::anyhow!("チャンク索引 DB を開けませんでした"))?;
    db.rebuild_from_store(config)
}

/// 索引の状態を返す（修復操作の応答用）。開いていなければ開く。
pub fn index_state(config: &AgentConfig, volume: &str) -> Option<(String, u64, u64)> {
    let db = index_for(config, volume)?;
    Some((db.state(), db.chunk_count(), db.total_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use liru_cluster_common::config::AgentConfig;

    /// テスト用のエージェント設定を作る。
    fn temp_config() -> (PathBuf, AgentConfig) {
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "liru-cluster-chunkdb-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("一時ディレクトリを作れません");
        let config = AgentConfig {
            name: "node-test".to_string(),
            state_dir: dir.clone(),
            bind_ip: "100.64.0.1".to_string(),
            port: 47610,
            controller_ip: "100.64.0.2".to_string(),
            controller_port: 47620,
            report_interval_secs: 60,
            volumes_dir: None,
            cloudflared_path: None,
        };
        (dir, config)
    }

    /// チャンク実体を直接置く（shardstore を通さない旧来の置き方を模す）。
    fn place_chunk(config: &AgentConfig, volume: &str, file_id: u64, index: u64, data: &[u8]) {
        let path = config.shard_chunk_path(volume, file_id, index);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, data).unwrap();
    }

    /// 初回構築で既存チャンクが取り込まれ、記録・削除が追跡値と
    /// 一覧の両方へ反映されることを確かめる。
    #[test]
    fn build_then_track() -> Result<()> {
        let (dir, config) = temp_config();
        let vol = "vol-db-a";
        place_chunk(&config, vol, 1, 0, b"aaaa");
        place_chunk(&config, vol, 1, 1, b"bb");
        let db = index_for(&config, vol).expect("索引が開けるはずです");
        assert_eq!(db.chunk_count(), 2);
        assert_eq!(db.total_bytes(), 6);
        let list = db.list();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].hash, sha256_hex(b"aaaa"));
        // 記録（upsert：新規と上書き）。
        db.note_put(2, 0, 3, &sha256_hex(b"ccc"));
        db.note_put(1, 0, 5, &sha256_hex(b"aaaaa"));
        assert_eq!(db.chunk_count(), 3);
        assert_eq!(db.total_bytes(), 5 + 2 + 3);
        // 削除（1件とファイル単位）。
        assert_eq!(db.note_delete(1, Some(1)), 2);
        assert_eq!(db.chunk_count(), 2);
        assert_eq!(db.total_bytes(), 5 + 3);
        assert_eq!(db.note_delete(1, None), 5);
        assert_eq!(db.chunk_count(), 1);
        assert_eq!(db.total_bytes(), 3);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// 軽い整合確認が、put の途中落ち（実体だけ新しい）と
    /// delete の途中落ち（実体だけ残る）を差分として直すことを確かめる。
    #[test]
    fn light_check_repairs_small_drift() -> Result<()> {
        let (dir, config) = temp_config();
        let vol = "vol-db-b";
        // 1,000件置いて索引を作る（差分3件は 0.3% で、上限の 1% 以内）。
        for i in 0..1000u64 {
            place_chunk(&config, vol, 1, i, format!("chunk-{i}").as_bytes());
        }
        let db = index_for(&config, vol).expect("索引が開けるはずです");
        assert_eq!(db.chunk_count(), 1000);
        // 実体側だけを変える（DB は古いまま）：1件追加・1件削除・1件上書き。
        place_chunk(&config, vol, 1, 1000, b"extra");
        std::fs::remove_file(config.shard_chunk_path(vol, 1, 0))?;
        place_chunk(&config, vol, 1, 1, b"rewritten-longer");
        let (ok, drift) = db.light_check(&config);
        assert!(ok);
        assert_eq!(drift, 3);
        // 直った後の一覧が実態と合うこと。
        let list = db.list();
        assert_eq!(list.len(), 1000);
        let by_index: std::collections::HashMap<u64, &ShardHeldChunk> =
            list.iter().map(|c| (c.index, c)).collect();
        assert!(!by_index.contains_key(&0));
        assert_eq!(by_index[&1].hash, sha256_hex(b"rewritten-longer"));
        assert_eq!(by_index[&1000].hash, sha256_hex(b"extra"));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// 差分が上限を超えたら、その場で直さず要修復になることを確かめる。
    #[test]
    fn light_check_marks_needs_repair_on_large_drift() -> Result<()> {
        let (dir, config) = temp_config();
        let vol = "vol-db-c";
        for i in 0..10u64 {
            place_chunk(&config, vol, 1, i, b"0123456789");
        }
        let db = index_for(&config, vol).expect("索引が開けるはずです");
        // 実体を半分消す（50% の差分）。
        for i in 0..5u64 {
            std::fs::remove_file(config.shard_chunk_path(vol, 1, i))?;
        }
        let (ok, drift) = db.light_check(&config);
        assert!(!ok);
        assert_eq!(drift, 5);
        assert_eq!(db.state(), "needs_repair");
        // 修復操作（完全走査）で戻ること。
        let (count, total) = db.rebuild_from_store(&config)?;
        assert_eq!(count, 5);
        assert_eq!(total, 50);
        assert_eq!(db.state(), "ready");
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// 索引スロットを「未開」に戻す（テスト用：プロセス再起動
    /// ＝索引の開き直しを模す。DB ファイルには触らない）。
    fn reset_slot(config: &AgentConfig, volume: &str) {
        let slot = index_slot(config, volume);
        let mut state = slot.state.lock().unwrap();
        *state = SlotState::Empty;
        slot.changed.notify_all();
    }

    /// 開き直しでは実体を走査しないこと（前提2、
    /// DISTRIBUTED-SHARD-ROLLOUT.md 第13節）：索引 DB が
    /// 既にある場合は、実体側の変化（範囲外での削除）を
    /// その場で直したりせず、DB の中身をそのまま返す。
    /// 旧来の light_check を開く経路で呼ぶと、消えた実体の
    /// 行が一覧から落ちて、このテストは失敗する。
    #[test]
    fn reopen_uses_index_without_scanning_store() -> Result<()> {
        let (dir, config) = temp_config();
        let vol = "vol-db-e";
        for i in 0..10u64 {
            place_chunk(&config, vol, 1, i, b"0123456789");
        }
        let db = index_for(&config, vol).expect("索引が開けるはずです");
        assert_eq!(db.chunk_count(), 10);
        drop(db);
        // 範囲外で実体を 1 件消し、索引を開き直す。
        std::fs::remove_file(config.shard_chunk_path(vol, 1, 0))?;
        reset_slot(&config, vol);
        let db = index_for(&config, vol).expect("索引が開けるはずです");
        // 走査していれば行が落ちるはずが、DB の一覧は不変。
        assert_eq!(db.chunk_count(), 10);
        assert_eq!(db.list().len(), 10);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// 簡易確認が、meta の追跡値（件数・合計）のずれを DB の
    /// 実数に合わせて直すこと（実体には触らない）。
    #[test]
    fn quick_check_reconciles_meta_totals() -> Result<()> {
        let (dir, config) = temp_config();
        let vol = "vol-db-f";
        place_chunk(&config, vol, 1, 0, b"aaaa");
        place_chunk(&config, vol, 1, 1, b"bb");
        let db = index_for(&config, vol).expect("索引が開けるはずです");
        // meta の追跡値だけを壊す。
        {
            let conn = db.conn.lock().unwrap();
            ChunkDb::meta_set(&conn, "total_bytes", "999")?;
            ChunkDb::meta_set(&conn, "chunk_count", "42")?;
        }
        assert!(db.quick_check());
        assert_eq!(db.chunk_count(), 2);
        assert_eq!(db.total_bytes(), 6);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// 索引を捨てると、DB ファイルごと消えて、次回は実態から
    /// 作り直されることを確かめる。
    #[test]
    fn forget_drops_db() -> Result<()> {
        let (dir, config) = temp_config();
        let vol = "vol-db-d";
        place_chunk(&config, vol, 3, 0, b"data");
        let db = index_for(&config, vol).expect("索引が開けるはずです");
        assert_eq!(db.chunk_count(), 1);
        drop(db);
        forget(&config, vol);
        assert!(!config.shard_index_path(vol).exists());
        // 実体を差し替えてから開き直すと、新しい実態で作り直される。
        place_chunk(&config, vol, 4, 0, b"restored!");
        let db = index_for(&config, vol).expect("索引が開けるはずです");
        let list = db.list();
        assert_eq!(list.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
