//! ライトバックジャーナル（SHARD-WRITEBACK.md）。
//!
//! 主ノードの書き込みを、実体ファイルへの保存より先にこのファイルへ
//! 追記して完了を返すための仕組み。実体とマニフェストへの反映は
//! 後からまとめて行う（二相化）。ここが持つのは「ジャーナルファイルの
//! 形式と追記・再生」と「未反映分の実行時表（dirty 表）」だけで、
//! 反映そのもの（置き場とマニフェストの更新）は `shard` 側が担う。
//!
//! 耐久性の担い分け:
//! - プロセスの異常終了に対しては、追記済みの記録はすべて生き残る
//!   （ファイルへ write 済みなら、プロセスが死んでも OS が保持する）。
//! - 電源断に対しては、グループコミット（[`Journal::commit`]、
//!   50ms または 4MiB ごと）までが保証範囲。それより後の追記は
//!   失われうるため、再生はタグ不一致・途切れを「そこまでが有効」
//!   として切り捨てる。
//!
//! dirty の正本はこのファイル（耐久側）とメモリ上の表（実行時側）。
//! チャンク索引 DB は物理的に保持する実体の索引であり、意味の層が
//! 違うため正本にはしない（設計書 §1 の判断）。

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

/// ジャーナルファイル先頭のマジック（形式の識別子）。
const MAGIC: &[u8; 8] = b"LIRUWB01";
/// ヘッダーの長さ（マジック 8 ＋ 世代 8）。
const HEADER_LEN: usize = 16;
/// フレーム末尾のタグの長さ（SHA-256 の先頭 8 バイト）。
const TAG_LEN: usize = 8;
/// 記録種別：チャンクの書き込み。
const KIND_PUT: u8 = 1;
/// 記録種別：チャンクの取り消し（ゼロ畳み・切り詰めの範囲外し）。
const KIND_REMOVE: u8 = 2;
/// 記録種別：ファイルの全チャンク破棄（削除・置き換え）。
const KIND_FILE_DROP: u8 = 3;
/// 記録種別：直接書き込み（大きいチャンク。実体はジャーナルに
/// 載せず、ステージング置き場にある。SHARD-DIRECT-WRITE-DESIGN.md）。
const KIND_DIRECT_PUT: u8 = 4;

/// グループコミットの時間間隔。これより長く未 fsync を溜めない。
pub const COMMIT_INTERVAL: Duration = Duration::from_millis(50);
/// グループコミットの量の閾値（未 fsync のフレーム合計）。
pub const COMMIT_BYTES: u64 = 4 * 1024 * 1024;
/// フラッシュ（反映）の時間条件：最古の未反映がこれを超えたら反映する。
pub const FLUSH_AGE: Duration = Duration::from_secs(5);
/// フラッシュの量条件（未反映の実体バイト合計）。
pub const FLUSH_BYTES: u64 = 32 * 1024 * 1024;
/// フラッシュの量条件（未反映の相異なるチャンク数）。
pub const FLUSH_CHUNKS: u64 = 64;
/// 明示フラッシュ要求の猶予。これだけ待ってから反映を始める
/// （連続する要求を1回の反映にまとめるため）。
pub const FLUSH_REQUEST_GRACE: Duration = Duration::from_millis(25);

/// ジャーナル記録 1 件。
#[derive(Debug, Clone, PartialEq)]
pub enum JournalRecord {
    /// チャンクの書き込み。`blob` はチャンク実体と同一の
    /// 「ノンス＋暗号文」で、反映は複製（再暗号化なし）で済む。
    /// `hash` は `blob` の SHA-256（16 進文字列）。
    /// バイト列は `Arc` で共有する（pending の複製や読み取り側の
    /// 受け渡しで 512KiB の複製が積み重ならないように）。
    Put {
        /// ファイル ID。
        file_id: u64,
        /// チャンク番号。
        index: u64,
        /// 反映後にマニフェストへ入る版。
        version: u64,
        /// 実体の SHA-256。
        hash: String,
        /// 実体バイト列。
        blob: Arc<Vec<u8>>,
    },
    /// 直接書き込みの記録（大きいチャンク用）。
    ///
    /// 実体はジャーナルには載せず、ステージング置き場に書いて
    /// ある。反映は「ステージングの照合→fsync→実体の置き場へ
    /// rename→マニフェスト前進」で行い、コミット済みの記録
    /// までしか対象にしない（順序の門。
    /// SHARD-DIRECT-WRITE-DESIGN.md §2）。
    DirectPut {
        /// ファイル ID。
        file_id: u64,
        /// チャンク番号。
        index: u64,
        /// 反映後にマニフェストへ入る版。
        version: u64,
        /// 実体の SHA-256。
        hash: String,
        /// 実体の大きさ（dirty 集計用）。
        size: u64,
    },
    /// チャンクの取り消し（実体を持たない形への畳み込み）。
    Remove {
        /// ファイル ID。
        file_id: u64,
        /// チャンク番号。
        index: u64,
    },
    /// ファイルの全チャンクの破棄。
    FileDrop {
        /// ファイル ID。
        file_id: u64,
    },
}

impl JournalRecord {
    /// 記録が属するファイル ID。
    pub fn file_id(&self) -> u64 {
        match self {
            JournalRecord::Put { file_id, .. }
            | JournalRecord::DirectPut { file_id, .. }
            | JournalRecord::Remove { file_id, .. }
            | JournalRecord::FileDrop { file_id } => *file_id,
        }
    }

    /// チャンク単位のキー（FileDrop はファイル全体なので `None` 側）。
    fn chunk_key(&self) -> Option<(u64, u64)> {
        match self {
            JournalRecord::Put { file_id, index, .. }
            | JournalRecord::DirectPut { file_id, index, .. }
            | JournalRecord::Remove { file_id, index } => Some((*file_id, *index)),
            JournalRecord::FileDrop { .. } => None,
        }
    }
}

/// 読み取り経路が見る「そのチャンクの最新状態」。
#[derive(Debug, Clone, PartialEq)]
pub enum LatestChunk {
    /// 未反映の書き込みがある。その内容が最新。
    Put {
        /// 版。
        version: u64,
        /// 実体の SHA-256。
        hash: String,
        /// 実体バイト列。
        blob: Arc<Vec<u8>>,
    },
    /// 未反映の直接書き込みがある。内容はステージング置き場
    /// （反映済みなら実体の置き場）にあるため、版とハッシュ
    /// だけを返す（読み取り側は所在を順に探す）。
    Direct {
        /// 版。
        version: u64,
        /// 実体の SHA-256。
        hash: String,
    },
    /// 未反映の取り消し／破棄がある。記録なし（全ゼロ）として読む。
    Removed,
}

/// 未反映分の集計（報告用）。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct DirtyStats {
    /// 未反映の相異なるチャンク数。
    pub chunks: u64,
    /// 未反映 Put の実体バイト合計（最新分だけ）。
    pub bytes: u64,
    /// 最古の未反映の滞留秒数。未反映が無ければ `None`。
    pub oldest_age_secs: Option<u64>,
    /// 最後にフラッシュした時刻（UNIX 秒）。無ければ `None`。
    pub last_flush_unix: Option<i64>,
}

/// pending の 1 件（通し番号と追記時刻つき）。
#[derive(Debug, Clone)]
pub struct PendingEntry {
    /// ジャーナル内の通し番号。
    pub seq: u64,
    /// 追記時刻（滞留時間の計測用）。
    pub at: Instant,
    /// 記録本体。
    pub record: JournalRecord,
}

/// ジャーナルの内部状態（ロックの内側）。
struct Inner {
    /// 追記用ハンドル。
    file: Option<File>,
    /// ジャーナルファイルのパス。
    path: PathBuf,
    /// 世代（ファイルを作り直すたびに増える）。
    epoch: u64,
    /// 次に割り当てる通し番号。
    next_seq: u64,
    /// 未反映の記録（通し番号の昇順）。反映済みの接頭辞も、圧縮までは残る。
    pending: Vec<PendingEntry>,
    /// 反映済みの件数（`pending` の先頭からの数）。
    reflected: usize,
    /// チャンクキー → `pending` 内の最新記録の位置。
    by_key: HashMap<(u64, u64), usize>,
    /// ファイル ID → そのファイルの最新の FileDrop の通し番号。
    drop_seq: HashMap<u64, u64>,
    /// 未 fsync のフレーム合計バイト数。
    uncommitted_bytes: u64,
    /// 最後に fsync した通し番号。
    committed_seq: u64,
    /// 最後に fsync した時刻。
    last_commit: Instant,
    /// 最後にフラッシュ（反映）した時刻（UNIX 秒）。
    last_flush_unix: Option<i64>,
    /// 明示的なフラッシュ要求が最初に立った時刻。
    ///
    /// 要求は即時ではなく短い猶予（[`FLUSH_REQUEST_GRACE`]）を置いて
    /// から発動させる（close が連続する小ファイルの流れで、反映の
    /// fsync が次のファイルの fsync と競合し続けるのを防ぐため。
    /// 猶予の間も、時間・量の条件が先に来ればそちらで発動する）。
    flush_requested_at: Option<Instant>,
    /// 閉鎖されたか（ジャーナルスレッドの終了判定）。
    closed: bool,
}

/// ライトバックジャーナル（ボリュームごと）。
///
/// 書き込み側（FUSE の書き込み経路）は [`Journal::append`] だけを
/// 呼び、読み取り側は [`Journal::latest_chunk`] で最新状態を引く。
/// コミットとフラッシュの発動判定はジャーナルスレッド
/// （`shard` 側）が [`Journal::commit_due`]／[`Journal::flush_due`] で行う。
pub struct Journal {
    /// 内部状態。
    inner: Mutex<Inner>,
    /// 起床通知（追記・要求・閉鎖で鳴らす）。
    cv: Condvar,
}

impl Journal {
    /// 既存のジャーナルファイルを再生する（読み取り専用）。
    ///
    /// 戻り値は（世代, 記録列, 途中で切れていたか）。ファイルが
    /// 無ければ世代 0・記録なし。タグ不一致や途切れは「そこまでが
    /// 有効」として扱い、`truncated` で知らせる（電源断で fsync 前の
    /// 追記が失われる境界。設計書 §7）。
    pub fn replay(path: &Path) -> Result<(u64, Vec<JournalRecord>, bool)> {
        let mut raw = Vec::new();
        match File::open(path) {
            Ok(mut file) => {
                file.read_to_end(&mut raw)
                    .with_context(|| format!("ジャーナルを読めません: {}", path.display()))?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok((0, Vec::new(), false));
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("ジャーナルを開けません: {}", path.display()));
            }
        }
        if raw.len() < HEADER_LEN || &raw[..8] != MAGIC {
            // ヘッダーすら無い／壊れている場合は記録なしとして扱う
            // （作り直しの途中落ちなど。本文は存在しない前提）。
            return Ok((0, Vec::new(), !raw.is_empty()));
        }
        let epoch = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        let mut records = Vec::new();
        let mut pos = HEADER_LEN;
        let mut truncated = false;
        while pos < raw.len() {
            match decode_frame(&raw[pos..]) {
                Some((record, len)) => {
                    records.push(record);
                    pos += len;
                }
                None => {
                    truncated = true;
                    break;
                }
            }
        }
        Ok((epoch, records, truncated))
    }

    /// 新しいジャーナルファイルを作り（既存は原子的交換で置き換え）、
    /// 追記可能な状態で開く。
    pub fn create(path: &Path, epoch: u64) -> Result<Arc<Journal>> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).context("ジャーナルの置き場を作れません")?;
        }
        write_header_atomic(path, epoch)?;
        let file = open_append(path)?;
        Ok(Arc::new(Journal {
            inner: Mutex::new(Inner {
                file: Some(file),
                path: path.to_path_buf(),
                epoch,
                next_seq: 1,
                pending: Vec::new(),
                reflected: 0,
                by_key: HashMap::new(),
                drop_seq: HashMap::new(),
                uncommitted_bytes: 0,
                committed_seq: 0,
                last_commit: Instant::now(),
                last_flush_unix: None,
                flush_requested_at: None,
                closed: false,
            }),
            cv: Condvar::new(),
        }))
    }

    /// 再生した記録を取り込む（open 時の復旧用）。
    ///
    /// 記録は新しいジャーナルファイルへ改めて追記し直してから
    /// コミットする。これにより、取り込み直後に落ちても記録は
    /// 新ファイル側に残る。順序は再生順（＝元の追記順）のまま。
    pub fn adopt(&self, records: Vec<JournalRecord>) -> Result<()> {
        for record in records {
            self.append(record)?;
        }
        self.commit()
    }

    /// 記録を 1 件追記する。割り当てた通し番号を返す。
    ///
    /// ファイルへの write までで、fsync はしない（グループコミットが
    /// 担う）。プロセスの異常終了では追記済み分は失われない。
    pub fn append(&self, record: JournalRecord) -> Result<u64> {
        let mut inner = self.inner.lock().unwrap();
        let seq = inner.next_seq;
        let frame = encode_frame(seq, &record);
        let file = inner
            .file
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("ジャーナルが閉じています"))?;
        file.write_all(&frame)
            .context("ジャーナルへ追記できません")?;
        inner.uncommitted_bytes += frame.len() as u64;
        inner.next_seq += 1;
        let pos = inner.pending.len();
        if let Some(key) = record.chunk_key() {
            inner.by_key.insert(key, pos);
        }
        if let JournalRecord::FileDrop { file_id } = record {
            inner.drop_seq.insert(file_id, seq);
        }
        inner.pending.push(PendingEntry {
            seq,
            at: Instant::now(),
            record,
        });
        drop(inner);
        self.cv.notify_all();
        Ok(seq)
    }

    /// ジャーナルファイルを fsync し、未コミット分を確定させる。
    ///
    /// fsync の間はロックを離す（ハンドルの複製で同期する）。
    /// ロックを持ったまま同期すると、その間の追記が全て止まり、
    /// 書き込みの流れが fsync の往復で律速される（実測で確認）。
    /// 同期中に増えた未コミット分は、差し引いて残す（保守側の
    /// 数え方：同期できた分だけを確定として扱う）。
    pub fn commit(&self) -> Result<()> {
        let (file, bytes, seq, epoch) = {
            let inner = self.inner.lock().unwrap();
            if inner.uncommitted_bytes == 0 {
                return Ok(());
            }
            let file = inner
                .file
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("ジャーナルが閉じています"))?;
            (
                file.try_clone()
                    .context("ジャーナルのハンドルを複製できません")?,
                inner.uncommitted_bytes,
                inner.next_seq - 1,
                inner.epoch,
            )
        };
        file.sync_data().context("ジャーナルを fsync できません")?;
        let mut inner = self.inner.lock().unwrap();
        // 世代が変わっていたら（同期中に反映が完了してジャーナル
        // ファイルが作り直されていたら）、帳簿は作り直し側で
        // 初期化済みなので触らない。作り直しは「未反映が無い」
        // 状態でだけ起きるため、ここで同期した旧ファイル側の
        // 記録は反映済みであり、確定の意味は保たれる。世代を
        // 見ずに差し引くと、新しい世代で追記された分の
        // 未コミット量まで食ってしまい、グループコミットの
        // 発動が遅れる（第4弾でスレッドを分けた際に顕在化する
        // ため、世代で守る）。
        if inner.epoch == epoch {
            inner.uncommitted_bytes = inner.uncommitted_bytes.saturating_sub(bytes);
            inner.committed_seq = inner.committed_seq.max(seq);
            inner.last_commit = Instant::now();
        }
        drop(inner);
        self.cv.notify_all();
        Ok(())
    }

    /// 未 fsync の追記が残っているか（コミットスレッドの終了判定用）。
    pub fn has_uncommitted(&self) -> bool {
        self.inner.lock().unwrap().uncommitted_bytes > 0
    }

    /// そのチャンクの最新の未反映状態を返す。未反映が無ければ `None`
    /// （呼び出し側はマニフェスト側の記録で読む）。
    ///
    /// 反映済みの記録も圧縮までは表に残るため、ここで返す内容は
    /// 「反映済みなら実体と同じもの」であり、読み取りに使ってよい
    /// （設計書 §2：読みは dirty 優先）。
    pub fn latest_chunk(&self, file_id: u64, index: u64) -> Option<LatestChunk> {
        let inner = self.inner.lock().unwrap();
        let drop = inner.drop_seq.get(&file_id).copied();
        let latest = inner
            .by_key
            .get(&(file_id, index))
            .map(|pos| &inner.pending[*pos]);
        if let Some(drop_seq) = drop {
            if latest.map(|e| e.seq < drop_seq).unwrap_or(true) {
                return Some(LatestChunk::Removed);
            }
        }
        match latest.map(|e| &e.record) {
            Some(JournalRecord::Put {
                version,
                hash,
                blob,
                ..
            }) => Some(LatestChunk::Put {
                version: *version,
                hash: hash.clone(),
                blob: blob.clone(),
            }),
            Some(JournalRecord::DirectPut { version, hash, .. }) => Some(LatestChunk::Direct {
                version: *version,
                hash: hash.clone(),
            }),
            Some(JournalRecord::Remove { .. }) => Some(LatestChunk::Removed),
            _ => None,
        }
    }

    /// そのチャンクの最新の未反映 Put の版管理情報（書き込みの
    /// 版引き継ぎ用）。Put でなければ `None`。
    pub fn latest_meta(&self, file_id: u64, index: u64) -> Option<(u64, String)> {
        match self.latest_chunk(file_id, index) {
            Some(LatestChunk::Put { version, hash, .. }) => Some((version, hash)),
            Some(LatestChunk::Direct { version, hash }) => Some((version, hash)),
            _ => None,
        }
    }

    /// グループコミットで fsync 済みの通し番号（現在の世代内）。
    ///
    /// 直接書き込みの反映は、この番号までの記録だけを対象に
    /// する（順序の門。SHARD-DIRECT-WRITE-DESIGN.md §2）。
    pub fn committed_seq(&self) -> u64 {
        self.inner.lock().unwrap().committed_seq
    }

    /// 未反映の直接書き込みが残っているか（fsync ハンドラが
    /// 「反映まで完了させる」手順へ切り替える判定に使う）。
    pub fn has_unreflected_direct(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.pending[inner.reflected..]
            .iter()
            .any(|entry| matches!(entry.record, JournalRecord::DirectPut { .. }))
    }

    /// 未反映分の集計（報告用）。
    pub fn stats(&self) -> DirtyStats {
        let inner = self.inner.lock().unwrap();
        let mut chunks = 0u64;
        let mut bytes = 0u64;
        for (pos, entry) in inner
            .by_key
            .values()
            .map(|pos| (*pos, &inner.pending[*pos]))
        {
            if pos < inner.reflected {
                continue;
            }
            chunks += 1;
            match &entry.record {
                JournalRecord::Put { blob, .. } => bytes += blob.len() as u64,
                JournalRecord::DirectPut { size, .. } => bytes += size,
                _ => {}
            }
        }
        // FileDrop で破棄予定のファイル分も数えたままにする
        // （反映が終わるまでは「保存済みではない」側に倒すため）。
        let oldest_age_secs = inner
            .pending
            .get(inner.reflected)
            .map(|e| e.at.elapsed().as_secs());
        DirtyStats {
            chunks,
            bytes,
            oldest_age_secs,
            last_flush_unix: inner.last_flush_unix,
        }
    }

    /// コミットが必要か（グループコミットの発動判定）。
    pub fn commit_due(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.uncommitted_bytes > 0
            && (inner.flush_requested_at.is_some()
                || inner.closed
                || inner.uncommitted_bytes >= COMMIT_BYTES
                || inner.last_commit.elapsed() >= COMMIT_INTERVAL)
    }

    /// フラッシュ（反映）が必要か（発動条件の判定）。
    pub fn flush_due(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        if inner.reflected >= inner.pending.len() {
            return false;
        }
        if inner.closed {
            return true;
        }
        if let Some(requested_at) = inner.flush_requested_at {
            if requested_at.elapsed() >= FLUSH_REQUEST_GRACE {
                return true;
            }
        }
        let stats = self.stats_locked(&inner);
        stats.bytes >= FLUSH_BYTES
            || stats.chunks >= FLUSH_CHUNKS
            || inner
                .pending
                .get(inner.reflected)
                .map(|e| e.at.elapsed() >= FLUSH_AGE)
                .unwrap_or(false)
    }

    /// 集計の内部版（ロック保持中に使う）。
    fn stats_locked(&self, inner: &Inner) -> DirtyStats {
        let mut chunks = 0u64;
        let mut bytes = 0u64;
        for (pos, entry) in inner
            .by_key
            .values()
            .map(|pos| (*pos, &inner.pending[*pos]))
        {
            if pos < inner.reflected {
                continue;
            }
            chunks += 1;
            match &entry.record {
                JournalRecord::Put { blob, .. } => bytes += blob.len() as u64,
                JournalRecord::DirectPut { size, .. } => bytes += size,
                _ => {}
            }
        }
        DirtyStats {
            chunks,
            bytes,
            oldest_age_secs: inner
                .pending
                .get(inner.reflected)
                .map(|e| e.at.elapsed().as_secs()),
            last_flush_unix: inner.last_flush_unix,
        }
    }

    /// 反映対象の未反映分を、通し番号の昇順で取り出す（複製）。
    pub fn pending_batch(&self) -> Vec<PendingEntry> {
        let inner = self.inner.lock().unwrap();
        inner.pending[inner.reflected..].to_vec()
    }

    /// その記録が、より新しい記録に上書きされていて反映不要か。
    ///
    /// 同じチャンクへの新しい記録がある場合と、対象ファイルの
    /// FileDrop が後にある場合に、古い記録の反映は飛ばせる
    /// （最終状態は新しい記録の反映で決まるため）。
    pub fn is_superseded(&self, entry: &PendingEntry) -> bool {
        let inner = self.inner.lock().unwrap();
        if let Some(key) = entry.record.chunk_key() {
            if let Some(pos) = inner.by_key.get(&key) {
                if inner.pending[*pos].seq != entry.seq {
                    return true;
                }
            }
            if let Some(drop_seq) = inner.drop_seq.get(&entry.record.file_id()) {
                if *drop_seq > entry.seq {
                    return true;
                }
            }
        }
        if let JournalRecord::FileDrop { file_id } = entry.record {
            if let Some(drop_seq) = inner.drop_seq.get(&file_id) {
                if *drop_seq != entry.seq {
                    return true;
                }
            }
        }
        false
    }

    /// そのチャンクの最新の未反映記録が、別の DirectPut かどうか。
    ///
    /// 直接書き込みのステージングは（ファイル ID・番号）ごとに
    /// 1 つしかなく、中身は最新の DirectPut のものになる。その
    /// DirectPut がまだ未反映の間は、古い DirectPut の後始末で
    /// ステージングを消してはいけない（消すと最新の記録が照合
    /// できず、反映が永久に止まる。2026-12-12 の MariaDB 受け
    /// 入れ試験で実際に発生）。
    pub fn latest_pending_is_other_direct_put(&self, entry: &PendingEntry) -> bool {
        let inner = self.inner.lock().unwrap();
        let Some(key) = entry.record.chunk_key() else {
            return false;
        };
        let Some(pos) = inner.by_key.get(&key) else {
            return false;
        };
        let latest = &inner.pending[*pos];
        latest.seq != entry.seq && matches!(latest.record, JournalRecord::DirectPut { .. })
    }

    /// `upto_seq` までの反映完了を記録する。
    ///
    /// 未反映が無くなればジャーナルファイルを作り直す（世代＋1）。
    /// 反映の途中で新しい追記が来ていた場合は、反映済みの接頭辞
    /// だけを落として索引を引き直す。
    pub fn mark_reflected(&self, upto_seq: u64) -> Result<()> {
        let mut inner = self.inner.lock().unwrap();
        while inner.reflected < inner.pending.len()
            && inner.pending[inner.reflected].seq <= upto_seq
        {
            inner.reflected += 1;
        }
        if inner.reflected == 0 {
            return Ok(());
        }
        // 反映が1回終われば、それ以前の要求は満たされたものとして
        // 要求時刻を消す（次の要求は新しい猶予から数え直す）。
        inner.flush_requested_at = None;
        if inner.reflected == inner.pending.len() {
            // 全部反映済み：表を空にし、ファイルを作り直す。
            // 作り直しの間もロックは離さない（離すと、その間に来た
            // 追記が「ハンドルなし」で失敗したり、旧ファイルへ
            // 書いた記録が交換で失われたりする）。ヘッダー書きは
            // 小さいため、追記が待つ時間は短い。
            // 先に新ファイルを用意してから表を差し替える（用意に
            // 失敗したら何も変わらない。旧ハンドルは差し替えまで
            // 有効で、ロック保持中のため追記は割り込まない）。
            let epoch = inner.epoch + 1;
            let path = inner.path.clone();
            write_header_atomic(&path, epoch)?;
            let file = open_append(&path)?;
            inner.pending.clear();
            inner.by_key.clear();
            inner.drop_seq.clear();
            inner.reflected = 0;
            inner.flush_requested_at = None;
            inner.epoch = epoch;
            inner.next_seq = 1;
            inner.committed_seq = 0;
            inner.uncommitted_bytes = 0;
            inner.last_commit = Instant::now();
            inner.file = Some(file);
        } else {
            // 反映済みの接頭辞を落とし、位置を引き直す。
            let drained = inner.reflected;
            inner.pending.drain(..drained);
            inner.reflected = 0;
            inner.by_key = inner
                .by_key
                .iter()
                .filter(|(_, pos)| **pos >= drained)
                .map(|(key, pos)| (*key, pos - drained))
                .collect();
            inner.drop_seq.retain(|_, seq| *seq > upto_seq);
        }
        drop(inner);
        self.cv.notify_all();
        Ok(())
    }

    /// フラッシュ完了の時刻を残す（報告用）。
    pub fn note_flush(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.last_flush_unix = Some(now_unix_secs());
    }

    /// 明示的なフラッシュを要求する（ファイル close から）。
    /// 最初の要求の時刻だけを残し、猶予（[`FLUSH_REQUEST_GRACE`]）の
    /// 間に来た要求は同じ1回の反映にまとめる。
    pub fn request_flush(&self) {
        let mut inner = self.inner.lock().unwrap();
        if inner.flush_requested_at.is_none() {
            inner.flush_requested_at = Some(Instant::now());
        }
        drop(inner);
        self.cv.notify_all();
    }

    /// 未反映が無く、未コミットも無い状態になるまで待つ。
    ///
    /// ジャーナルスレッドが処理を進める前提。`timeout` を超えたら
    /// エラー（反映が詰まっている印）にする。
    pub fn wait_empty(&self, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        let mut inner = self.inner.lock().unwrap();
        loop {
            let empty = inner.reflected >= inner.pending.len();
            if empty && inner.uncommitted_bytes == 0 {
                return Ok(());
            }
            let remain = deadline.saturating_duration_since(Instant::now());
            if remain.is_zero() {
                anyhow::bail!("ジャーナルのフラッシュが時間内に終わりませんでした");
            }
            let (guard, _) = self
                .cv
                .wait_timeout(inner, remain.min(Duration::from_millis(200)))
                .unwrap();
            inner = guard;
        }
    }

    /// 通知が来るか `timeout` まで待つ（ジャーナルスレッドの見回り用）。
    pub fn wait_event(&self, timeout: Duration) {
        let inner = self.inner.lock().unwrap();
        let _ = self.cv.wait_timeout(inner, timeout).unwrap();
    }

    /// 閉鎖する（ジャーナルスレッドの終了合図）。
    pub fn close(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.closed = true;
        drop(inner);
        self.cv.notify_all();
    }

    /// 閉鎖済みか。
    pub fn is_closed(&self) -> bool {
        self.inner.lock().unwrap().closed
    }

    /// 未反映が残っているか。
    pub fn has_pending(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.reflected < inner.pending.len()
    }

    /// そのファイルの未反映の記録が残っているか。
    ///
    /// ファイルのシャード大きさの決定（shardfs の書き込み経路）で
    /// 使う。未反映分がある間は番号の意味を変えられないため、
    /// 大きさを決め直してよいのは「未反映が 1 件も無い」ときだけ。
    /// 判定は未反映の範囲だけを走査する（反映済みの接頭辞は
    /// 圧縮で落ちるため、走査量はフラッシュ閾値の範囲に収まる）。
    pub fn has_pending_for(&self, file_id: u64) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.pending[inner.reflected..]
            .iter()
            .any(|entry| entry.record.file_id() == file_id)
    }
}

/// 現在時刻（UNIX 秒）。
fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// ジャーナルファイルを追記用に開く。
fn open_append(path: &Path) -> Result<File> {
    std::fs::OpenOptions::new()
        .append(true)
        .open(path)
        .with_context(|| format!("ジャーナルを開けません: {}", path.display()))
}

/// ヘッダーだけのファイルを原子的に置く（tmp → fsync → rename →
/// 親ディレクトリ fsync）。作り直しの途中落ちでも、旧ファイルか
/// 新ファイルのどちらか一方が完全な形で残る。
fn write_header_atomic(path: &Path, epoch: u64) -> Result<()> {
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&epoch.to_le_bytes());
    let tmp = path.with_extension("journal.tmp");
    {
        let mut file = File::create(&tmp).context("ジャーナルの一時ファイルを作れません")?;
        file.write_all(&header)
            .context("ジャーナルのヘッダーを書けません")?;
        file.sync_all()
            .context("ジャーナルのヘッダーを fsync できません")?;
    }
    std::fs::rename(&tmp, path).context("ジャーナルを置き換えられません")?;
    if let Some(parent) = path.parent() {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// フレームを符号化する。
///
/// 形式（すべてリトルエンディアン）: 全長 u32（この欄と末尾タグを
/// 含む）／種別 u8／通し番号 u64／ファイル ID u64／チャンク番号 u64
/// （FileDrop では 0）／版 u64（Put のみ意味がある）／実体長 u32／
/// 実体（Put のみ）／タグ 8 バイト（先行バイト列の SHA-256 先頭）。
fn encode_frame(seq: u64, record: &JournalRecord) -> Vec<u8> {
    // DirectPut の「実体」欄は、実体バイト列ではなく
    // 大きさ（u64）＋ハッシュの16進文字列を載せる
    // （SHARD-DIRECT-WRITE-DESIGN.md §3）。
    let direct_payload;
    let (kind, file_id, index, version, blob): (u8, u64, u64, u64, &[u8]) = match record {
        JournalRecord::Put {
            file_id,
            index,
            version,
            blob,
            ..
        } => (KIND_PUT, *file_id, *index, *version, blob.as_slice()),
        JournalRecord::DirectPut {
            file_id,
            index,
            version,
            hash,
            size,
        } => {
            let mut payload = Vec::with_capacity(8 + hash.len());
            payload.extend_from_slice(&size.to_le_bytes());
            payload.extend_from_slice(hash.as_bytes());
            direct_payload = payload;
            (
                KIND_DIRECT_PUT,
                *file_id,
                *index,
                *version,
                direct_payload.as_slice(),
            )
        }
        JournalRecord::Remove { file_id, index } => (KIND_REMOVE, *file_id, *index, 0, &[]),
        JournalRecord::FileDrop { file_id } => (KIND_FILE_DROP, *file_id, 0, 0, &[]),
    };
    let total = 4 + 1 + 8 + 8 + 8 + 8 + 4 + blob.len() + TAG_LEN;
    let mut frame = Vec::with_capacity(total);
    frame.extend_from_slice(&(total as u32).to_le_bytes());
    frame.push(kind);
    frame.extend_from_slice(&seq.to_le_bytes());
    frame.extend_from_slice(&file_id.to_le_bytes());
    frame.extend_from_slice(&index.to_le_bytes());
    frame.extend_from_slice(&version.to_le_bytes());
    frame.extend_from_slice(&(blob.len() as u32).to_le_bytes());
    frame.extend_from_slice(blob);
    let tag = Sha256::digest(&frame);
    frame.extend_from_slice(&tag[..TAG_LEN]);
    frame
}

/// フレームを 1 件復号する。形式が壊れている・途中で切れている
/// 場合は `None`（再生側は「そこまでが有効」として止める）。
/// 戻り値は（記録, フレーム長）。
fn decode_frame(buf: &[u8]) -> Option<(JournalRecord, usize)> {
    if buf.len() < 4 {
        return None;
    }
    let total = u32::from_le_bytes(buf[..4].try_into().ok()?) as usize;
    if total < 4 + 1 + 8 + 8 + 8 + 8 + 4 + TAG_LEN || buf.len() < total {
        return None;
    }
    let frame = &buf[..total];
    let (body, tag) = frame.split_at(total - TAG_LEN);
    let digest = Sha256::digest(body);
    if digest[..TAG_LEN] != *tag {
        return None;
    }
    let kind = body[4];
    let seq = u64::from_le_bytes(body[5..13].try_into().ok()?);
    let _ = seq; // 通し番号は再生順で表すため、値自体は使わない。
    let file_id = u64::from_le_bytes(body[13..21].try_into().ok()?);
    let index = u64::from_le_bytes(body[21..29].try_into().ok()?);
    let version = u64::from_le_bytes(body[29..37].try_into().ok()?);
    let blob_len = u32::from_le_bytes(body[37..41].try_into().ok()?) as usize;
    if body.len() != 41 + blob_len {
        return None;
    }
    let blob = &body[41..];
    let record = match kind {
        KIND_PUT => JournalRecord::Put {
            file_id,
            index,
            version,
            hash: crate::shardstore::sha256_hex(blob),
            blob: Arc::new(blob.to_vec()),
        },
        KIND_DIRECT_PUT => {
            // 実体欄は「大きさ（u64）＋ハッシュの16進文字列」。
            if blob.len() < 8 {
                return None;
            }
            let size = u64::from_le_bytes(blob[..8].try_into().ok()?);
            let hash = String::from_utf8(blob[8..].to_vec()).ok()?;
            JournalRecord::DirectPut {
                file_id,
                index,
                version,
                hash,
                size,
            }
        }
        KIND_REMOVE => JournalRecord::Remove { file_id, index },
        KIND_FILE_DROP => JournalRecord::FileDrop { file_id },
        _ => return None,
    };
    Some((record, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// テスト用の一時ディレクトリとジャーナルパス。
    fn temp_journal() -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "liru-cluster-journal-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.journal");
        (dir, path)
    }

    /// 追記→再生で記録が順序どおり戻ること。
    #[test]
    fn append_and_replay_roundtrip() -> Result<()> {
        let (dir, path) = temp_journal();
        let journal = Journal::create(&path, 1)?;
        journal.append(JournalRecord::Put {
            file_id: 7,
            index: 3,
            version: 2,
            hash: crate::shardstore::sha256_hex(b"blob-bytes"),
            blob: Arc::new(b"blob-bytes".to_vec()),
        })?;
        journal.append(JournalRecord::Remove {
            file_id: 7,
            index: 1,
        })?;
        journal.append(JournalRecord::FileDrop { file_id: 9 })?;
        journal.commit()?;
        let (epoch, records, truncated) = Journal::replay(&path)?;
        assert_eq!(epoch, 1);
        assert!(!truncated);
        assert_eq!(records.len(), 3);
        match &records[0] {
            JournalRecord::Put {
                file_id,
                index,
                version,
                blob,
                ..
            } => {
                assert_eq!((*file_id, *index, *version), (7, 3, 2));
                assert_eq!(blob.as_slice(), b"blob-bytes");
            }
            other => panic!("先頭は Put のはず: {other:?}"),
        }
        assert!(matches!(records[1], JournalRecord::Remove { .. }));
        assert!(matches!(records[2], JournalRecord::FileDrop { .. }));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// 途中で切れたフレームは、そこまでが有効として切り捨てられること。
    #[test]
    fn replay_stops_at_torn_tail() -> Result<()> {
        let (dir, path) = temp_journal();
        let journal = Journal::create(&path, 1)?;
        journal.append(JournalRecord::Remove {
            file_id: 1,
            index: 0,
        })?;
        journal.commit()?;
        drop(journal);
        // 末尾に中途半端なバイト列を足す（電源断での途中落ちを模す）。
        let mut file = std::fs::OpenOptions::new().append(true).open(&path)?;
        file.write_all(&[0xAA, 0x10, 0x00])?;
        drop(file);
        let (_, records, truncated) = Journal::replay(&path)?;
        assert!(truncated);
        assert_eq!(records.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// dirty の見え方：最新の Put が優先され、FileDrop で消えること。
    #[test]
    fn latest_chunk_reflects_newest_record() -> Result<()> {
        let (dir, path) = temp_journal();
        let journal = Journal::create(&path, 1)?;
        let blob = b"v1".to_vec();
        journal.append(JournalRecord::Put {
            file_id: 5,
            index: 0,
            version: 1,
            hash: crate::shardstore::sha256_hex(&blob),
            blob: Arc::new(blob),
        })?;
        match journal.latest_chunk(5, 0) {
            Some(LatestChunk::Put { version, .. }) => assert_eq!(version, 1),
            other => panic!("Put が見えるはず: {other:?}"),
        }
        journal.append(JournalRecord::Remove {
            file_id: 5,
            index: 0,
        })?;
        assert_eq!(journal.latest_chunk(5, 0), Some(LatestChunk::Removed));
        // FileDrop はファイルの全チャンクを消す。
        let blob2 = b"v2".to_vec();
        journal.append(JournalRecord::Put {
            file_id: 6,
            index: 2,
            version: 1,
            hash: crate::shardstore::sha256_hex(&blob2),
            blob: Arc::new(blob2),
        })?;
        journal.append(JournalRecord::FileDrop { file_id: 6 })?;
        assert_eq!(journal.latest_chunk(6, 2), Some(LatestChunk::Removed));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// DirectPut の往復：追記→再生で記録が戻り、最新状態は
    /// Direct として見え、dirty 集計に大きさが数えられること。
    #[test]
    fn direct_put_roundtrip() -> Result<()> {
        let (dir, path) = temp_journal();
        let journal = Journal::create(&path, 1)?;
        let blob = vec![7u8; 1024 * 1024];
        let hash = crate::shardstore::sha256_hex(&blob);
        journal.append(JournalRecord::DirectPut {
            file_id: 3,
            index: 1,
            version: 4,
            hash: hash.clone(),
            size: blob.len() as u64,
        })?;
        journal.commit()?;
        // 最新状態と版引き継ぎ。
        assert_eq!(
            journal.latest_chunk(3, 1),
            Some(LatestChunk::Direct {
                version: 4,
                hash: hash.clone()
            })
        );
        assert_eq!(journal.latest_meta(3, 1), Some((4, hash.clone())));
        // dirty 集計（件数と大きさ）と、未反映 DirectPut の検出。
        let stats = journal.stats();
        assert_eq!(stats.chunks, 1);
        assert_eq!(stats.bytes, blob.len() as u64);
        assert!(journal.has_unreflected_direct());
        assert_eq!(journal.committed_seq(), 1);
        // 再生でも同じ記録が戻ること。
        let (epoch, records, truncated) = Journal::replay(&path)?;
        assert_eq!(epoch, 1);
        assert!(!truncated);
        assert_eq!(
            records,
            vec![JournalRecord::DirectPut {
                file_id: 3,
                index: 1,
                version: 4,
                hash,
                size: blob.len() as u64,
            }]
        );
        // 反映済みにすると未反映 DirectPut は無くなる。
        journal.mark_reflected(1)?;
        assert!(!journal.has_unreflected_direct());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// 全件反映でジャーナルが作り直され、表が空になること。
    #[test]
    fn mark_reflected_resets_when_empty() -> Result<()> {
        let (dir, path) = temp_journal();
        let journal = Journal::create(&path, 1)?;
        let seq = journal.append(JournalRecord::Remove {
            file_id: 1,
            index: 0,
        })?;
        assert!(journal.has_pending());
        journal.mark_reflected(seq)?;
        assert!(!journal.has_pending());
        let stats = journal.stats();
        assert_eq!(stats.chunks, 0);
        // 作り直し後のファイルはヘッダーだけ（再生しても記録なし）。
        let (epoch, records, truncated) = Journal::replay(&path)?;
        assert_eq!(epoch, 2);
        assert!(records.is_empty());
        assert!(!truncated);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
