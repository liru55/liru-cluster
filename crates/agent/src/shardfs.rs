//! シャードボリュームの FUSE ファイルシステム（DESIGN.md 第5.2節）。
//!
//! マニフェスト（メモリ上のコピー）を唯一の名前空間とし、ファイルの中身は
//! 512KiB シャード単位で [`crate::shardstore`] に読み書きする。
//!
//! 前提は控えめに置く（DESIGN.md どおり）:
//! - 書き手は 1 ボリューム 1 つ。同時書き込みやロック依存は対象外。
//!   そのため全操作をマニフェストのロックで直列化する単純な実装にする。
//! - 速さは求めない。読み書きは都度シャードを丸ごと復号／暗号化する。
//! - 権限は固定（ファイル 0644／ディレクトリ 0755、所有者は root）。
//!   マウント自体は `SessionACL::All` で開き、コンテナ側の uid を問わない。

use std::ffi::OsStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fuser::{
    Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo,
    OpenFlags, RenameFlags, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty,
    ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request, TimeOrNow, WriteFlags,
};

use liru_cluster_common::types::SHARD_SIZE_BYTES;

use crate::shard::ShardRuntime;
use crate::shardstore::{self, EntryKind, Manifest, ManifestEntry};

/// 属性キャッシュの TTL（キャッシュしない＝常に最新を見る）。
const TTL_ZERO: Duration = Duration::ZERO;

/// Linux の `O_TRUNC`（fuser の `OpenFlags` は生の i32 を包むだけのため）。
const O_TRUNC: i32 = 0o1000;

/// シャードボリュームを提示するファイルシステム。
pub struct ShardFs {
    /// 実行時状態（鍵・マニフェスト・複製状態）。
    pub runtime: Arc<ShardRuntime>,
}

/// ファイル ID → inode 番号（ルート ID 0 → inode 1）。
fn ino_of(id: u64) -> INodeNo {
    INodeNo(id + 1)
}

/// inode 番号 → ファイル ID。
fn id_of(ino: INodeNo) -> u64 {
    ino.0 - 1
}

/// 現在時刻（UNIX 秒）。
fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// マニフェストエントリから FUSE 属性を組む。
fn attr_of(entry: &ManifestEntry) -> FileAttr {
    let is_dir = entry.kind == EntryKind::Dir;
    let time = UNIX_EPOCH + Duration::from_secs(entry.mtime.max(0) as u64);
    FileAttr {
        ino: ino_of(entry.id),
        size: entry.size,
        blocks: entry.size.div_ceil(512),
        atime: time,
        mtime: time,
        ctime: time,
        crtime: time,
        kind: if is_dir {
            FileType::Directory
        } else {
            FileType::RegularFile
        },
        perm: if is_dir { 0o755 } else { 0o644 },
        nlink: if is_dir { 2 } else { 1 },
        uid: 0,
        gid: 0,
        rdev: 0,
        blksize: 512,
        flags: 0,
    }
}

/// シャード 1 個分の論理内容（512KiB、ゼロ埋め）を返す。
///
/// 記録が無いシャードは全ゼロ。実体が欠け・破損していたら `EIO`
/// （修復同期が複製から埋め戻すまでは読み出せない）。
fn read_chunk_logical(
    runtime: &ShardRuntime,
    entry: &ManifestEntry,
    index: u64,
) -> Result<Vec<u8>, Errno> {
    let mut out = vec![0u8; SHARD_SIZE_BYTES as usize];
    let Some(meta) = entry.chunks.get(&index) else {
        return Ok(out);
    };
    match shardstore::get_chunk(
        &runtime.config,
        &runtime.name,
        &runtime.key,
        entry.id,
        index,
        meta,
    ) {
        Ok(Some(plaintext)) => {
            out[..plaintext.len()].copy_from_slice(&plaintext);
            Ok(out)
        }
        _ => Err(Errno::EIO),
    }
}

/// シャード 1 個分の論理内容を保存する（マニフェスト側も更新する）。
///
/// 全ゼロのシャードは実体を持たない形に畳む（疎なファイルの節約）。
/// `logical` は保存すべき論理バイト列（末尾シャードではファイル末尾まで）。
fn store_chunk(
    runtime: &ShardRuntime,
    manifest: &mut Manifest,
    file_id: u64,
    index: u64,
    logical: &[u8],
) -> Result<(), Errno> {
    if logical.iter().all(|b| *b == 0) {
        let had = manifest
            .entries
            .get_mut(&file_id)
            .map(|entry| entry.chunks.remove(&index).is_some())
            .unwrap_or(false);
        if had {
            let _ = shardstore::delete_chunk_raw(
                &runtime.config,
                &runtime.name,
                &liru_cluster_common::types::ShardChunkDelete {
                    file_id,
                    index: Some(index),
                },
            );
        }
        runtime
            .replica_states
            .lock()
            .unwrap()
            .remove(&(file_id, index));
        return Ok(());
    }
    let previous = manifest
        .entries
        .get(&file_id)
        .and_then(|entry| entry.chunks.get(&index).cloned());
    let meta = shardstore::put_chunk(
        &runtime.config,
        &runtime.name,
        &runtime.key,
        file_id,
        index,
        logical,
        previous.as_ref(),
    )
    .map_err(|_| Errno::EIO)?;
    if let Some(entry) = manifest.entries.get_mut(&file_id) {
        entry.chunks.insert(index, meta);
    }
    runtime.mark_pending(file_id, index);
    Ok(())
}

/// ファイルの全シャード実体を消す（削除・置き換え用）。
fn delete_entry_chunks(runtime: &ShardRuntime, entry: &ManifestEntry) {
    for index in entry.chunks.keys() {
        let _ = shardstore::delete_chunk_raw(
            &runtime.config,
            &runtime.name,
            &liru_cluster_common::types::ShardChunkDelete {
                file_id: entry.id,
                index: Some(*index),
            },
        );
        runtime
            .replica_states
            .lock()
            .unwrap()
            .remove(&(entry.id, *index));
    }
}

impl ShardFs {
    /// マニフェストを保存する（共通の後始末）。
    fn persist(&self, manifest: &mut Manifest) -> Result<(), Errno> {
        self.runtime
            .persist_manifest(manifest)
            .map_err(|_| Errno::EIO)
    }

    /// ファイルを `new_size` に切り詰め／拡張する（setattr と open の O_TRUNC 用）。
    ///
    /// `manifest` のロックを保持した状態で呼ぶこと。
    fn truncate(
        &self,
        manifest: &mut Manifest,
        file_id: u64,
        new_size: u64,
    ) -> Result<(), Errno> {
        let Some(old_size) = manifest.entries.get(&file_id).map(|e| e.size) else {
            return Err(Errno::ENOENT);
        };
        if new_size < old_size {
            // 末尾シャードの境界処理（残す部分だけ読み直して保存し直す）。
            if new_size % SHARD_SIZE_BYTES != 0 {
                let boundary = new_size / SHARD_SIZE_BYTES;
                let snapshot = manifest.entries.get(&file_id).cloned();
                if let Some(entry) = snapshot {
                    if entry.chunks.contains_key(&boundary) {
                        let logical = read_chunk_logical(&self.runtime, &entry, boundary)?;
                        let keep = (new_size % SHARD_SIZE_BYTES) as usize;
                        store_chunk(
                            &self.runtime,
                            manifest,
                            file_id,
                            boundary,
                            &logical[..keep],
                        )?;
                    }
                }
            }
            // 範囲外シャードの記録と実体を落とす。
            let dropped: Vec<u64> = manifest
                .entries
                .get(&file_id)
                .map(|entry| {
                    entry
                        .chunks
                        .keys()
                        .copied()
                        .filter(|index| {
                            index * SHARD_SIZE_BYTES >= new_size
                                && !(new_size % SHARD_SIZE_BYTES != 0
                                    && *index == new_size / SHARD_SIZE_BYTES)
                        })
                        .collect()
                })
                .unwrap_or_default();
            for index in dropped {
                if let Some(entry) = manifest.entries.get_mut(&file_id) {
                    entry.chunks.remove(&index);
                }
                let _ = shardstore::delete_chunk_raw(
                    &self.runtime.config,
                    &self.runtime.name,
                    &liru_cluster_common::types::ShardChunkDelete {
                        file_id,
                        index: Some(index),
                    },
                );
                self.runtime
                    .replica_states
                    .lock()
                    .unwrap()
                    .remove(&(file_id, index));
            }
        }
        if let Some(entry) = manifest.entries.get_mut(&file_id) {
            entry.size = new_size;
            entry.mtime = now_secs();
        }
        Ok(())
    }
}

impl Filesystem for ShardFs {
    /// 名前引き。
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::ENOENT);
            return;
        };
        let manifest = self.runtime.manifest.lock().unwrap();
        match manifest.child(id_of(parent), name) {
            Some(entry) => reply.entry(&TTL_ZERO, &attr_of(entry), Generation(0)),
            None => reply.error(Errno::ENOENT),
        }
    }

    /// 属性取得。
    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        let manifest = self.runtime.manifest.lock().unwrap();
        match manifest.entries.get(&id_of(ino)) {
            Some(entry) => reply.attr(&TTL_ZERO, &attr_of(entry)),
            None => reply.error(Errno::ENOENT),
        }
    }

    /// 属性設定（サイズ変更＝切り詰め／拡張と、更新時刻だけ扱う）。
    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        _mode: Option<u32>,
        _uid: Option<u32>,
        _gid: Option<u32>,
        size: Option<u64>,
        _atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<FileHandle>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<fuser::BsdFileFlags>,
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        let id = id_of(ino);
        let mut manifest = self.runtime.manifest.lock().unwrap();
        if !manifest.entries.contains_key(&id) {
            reply.error(Errno::ENOENT);
            return;
        }
        if let Some(new_size) = size {
            if manifest.entries.get(&id).map(|e| e.kind) == Some(EntryKind::Dir) {
                reply.error(Errno::EISDIR);
                return;
            }
            if let Err(e) = self.truncate(&mut manifest, id, new_size) {
                reply.error(e);
                return;
            }
        }
        if let Some(mtime) = mtime {
            let secs = match mtime {
                TimeOrNow::SpecificTime(t) => t
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0),
                TimeOrNow::Now => now_secs(),
            };
            if let Some(entry) = manifest.entries.get_mut(&id) {
                entry.mtime = secs;
            }
        }
        if let Err(e) = self.persist(&mut manifest) {
            reply.error(e);
            return;
        }
        let attr = attr_of(manifest.entries.get(&id).unwrap());
        reply.attr(&TTL_ZERO, &attr);
    }

    /// ファイルを開く（direct_io で素通しする。O_TRUNC はここで処理する）。
    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        let id = id_of(ino);
        let mut manifest = self.runtime.manifest.lock().unwrap();
        match manifest.entries.get(&id).map(|e| e.kind) {
            None => reply.error(Errno::ENOENT),
            Some(EntryKind::Dir) => reply.error(Errno::EISDIR),
            Some(EntryKind::File) => {
                if flags.0 & O_TRUNC != 0 {
                    let writable = matches!(
                        flags.acc_mode(),
                        fuser::OpenAccMode::O_WRONLY | fuser::OpenAccMode::O_RDWR
                    );
                    if writable {
                        if let Err(e) = self.truncate(&mut manifest, id, 0) {
                            reply.error(e);
                            return;
                        }
                        if let Err(e) = self.persist(&mut manifest) {
                            reply.error(e);
                            return;
                        }
                    }
                }
                reply.opened(FileHandle(ino.0), FopenFlags::FOPEN_DIRECT_IO);
            }
        }
    }

    /// 読み取り。シャードを丸ごと復号して切り出す。
    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: ReplyData,
    ) {
        let id = id_of(ino);
        let manifest = self.runtime.manifest.lock().unwrap();
        let Some(entry) = manifest.entries.get(&id) else {
            reply.error(Errno::ENOENT);
            return;
        };
        if entry.kind == EntryKind::Dir {
            reply.error(Errno::EISDIR);
            return;
        }
        if offset >= entry.size {
            reply.data(&[]);
            return;
        }
        let end = (offset + size as u64).min(entry.size);
        let mut out = Vec::with_capacity((end - offset) as usize);
        let first = offset / SHARD_SIZE_BYTES;
        let last = (end - 1) / SHARD_SIZE_BYTES;
        for index in first..=last {
            let logical = match read_chunk_logical(&self.runtime, entry, index) {
                Ok(v) => v,
                Err(e) => {
                    reply.error(e);
                    return;
                }
            };
            let chunk_start = index * SHARD_SIZE_BYTES;
            let from = (offset.max(chunk_start) - chunk_start) as usize;
            let to = (end.min(chunk_start + SHARD_SIZE_BYTES) - chunk_start) as usize;
            out.extend_from_slice(&logical[from..to]);
        }
        reply.data(&out);
    }

    /// 書き込み。触るシャードだけ読み戻して部分更新する（read-modify-write）。
    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: ReplyWrite,
    ) {
        let id = id_of(ino);
        if data.is_empty() {
            reply.written(0);
            return;
        }
        let mut manifest = self.runtime.manifest.lock().unwrap();
        let Some(old_size) = manifest
            .entries
            .get(&id)
            .filter(|e| e.kind == EntryKind::File)
            .map(|e| e.size)
        else {
            reply.error(Errno::ENOENT);
            return;
        };
        let end = offset + data.len() as u64;
        // クォータ: 伸びる分だけ総量に効く。
        let new_total = manifest.total_file_bytes() - old_size + old_size.max(end);
        if new_total > self.runtime.quota_bytes {
            reply.error(Errno::ENOSPC);
            return;
        }
        let first = offset / SHARD_SIZE_BYTES;
        let last = (end - 1) / SHARD_SIZE_BYTES;
        for index in first..=last {
            let snapshot = manifest.entries.get(&id).cloned();
            let Some(entry) = snapshot else {
                reply.error(Errno::ENOENT);
                return;
            };
            let mut logical = match read_chunk_logical(&self.runtime, &entry, index) {
                Ok(v) => v,
                Err(e) => {
                    reply.error(e);
                    return;
                }
            };
            let chunk_start = index * SHARD_SIZE_BYTES;
            let from = (offset.max(chunk_start) - chunk_start) as usize;
            let to = (end.min(chunk_start + SHARD_SIZE_BYTES) - chunk_start) as usize;
            logical[from..to]
                .copy_from_slice(&data[(chunk_start + from as u64 - offset) as usize
                    ..(chunk_start + to as u64 - offset) as usize]);
            let logical_len =
                (old_size.max(end).min(chunk_start + SHARD_SIZE_BYTES) - chunk_start) as usize;
            if let Err(e) = store_chunk(
                &self.runtime,
                &mut manifest,
                id,
                index,
                &logical[..logical_len],
            ) {
                reply.error(e);
                return;
            }
        }
        if let Some(entry) = manifest.entries.get_mut(&id) {
            entry.size = entry.size.max(end);
            entry.mtime = now_secs();
        }
        if let Err(e) = self.persist(&mut manifest) {
            reply.error(e);
            return;
        }
        reply.written(data.len() as u32);
    }

    /// ファイル作成。
    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        _flags: i32,
        _kill_suid_gid: bool,
        _owner: fuser::Owner,
        reply: ReplyCreate,
    ) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        let parent_id = id_of(parent);
        let mut manifest = self.runtime.manifest.lock().unwrap();
        match manifest.entries.get(&parent_id).map(|e| e.kind) {
            None => {
                reply.error(Errno::ENOENT);
                return;
            }
            Some(EntryKind::File) => {
                reply.error(Errno::ENOTDIR);
                return;
            }
            Some(EntryKind::Dir) => {}
        }
        // 既存ファイルの create は、そのまま開いた形で返す（cp 等の素直な動作）。
        if let Some(existing) = manifest.child(parent_id, name) {
            if existing.kind == EntryKind::File {
                let attr = attr_of(existing);
                let fh = FileHandle(ino_of(existing.id).0);
                reply.created(&TTL_ZERO, &attr, Generation(0), fh, FopenFlags::FOPEN_DIRECT_IO);
                return;
            }
            reply.error(Errno::EISDIR);
            return;
        }
        let id = manifest.next_file_id;
        manifest.next_file_id += 1;
        let entry = ManifestEntry {
            id,
            parent: parent_id,
            name: name.to_string(),
            kind: EntryKind::File,
            size: 0,
            mtime: now_secs(),
            chunks: Default::default(),
        };
        manifest.entries.insert(id, entry);
        if let Err(e) = self.persist(&mut manifest) {
            reply.error(e);
            return;
        }
        let attr = attr_of(manifest.entries.get(&id).unwrap());
        reply.created(
            &TTL_ZERO,
            &attr,
            Generation(0),
            FileHandle(ino_of(id).0),
            FopenFlags::FOPEN_DIRECT_IO,
        );
    }

    /// ディレクトリ作成。
    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        _owner: fuser::Owner,
        reply: ReplyEntry,
    ) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        let parent_id = id_of(parent);
        let mut manifest = self.runtime.manifest.lock().unwrap();
        match manifest.entries.get(&parent_id).map(|e| e.kind) {
            None => {
                reply.error(Errno::ENOENT);
                return;
            }
            Some(EntryKind::File) => {
                reply.error(Errno::ENOTDIR);
                return;
            }
            Some(EntryKind::Dir) => {}
        }
        if manifest.child(parent_id, name).is_some() {
            reply.error(Errno::EEXIST);
            return;
        }
        let id = manifest.next_file_id;
        manifest.next_file_id += 1;
        manifest.entries.insert(
            id,
            ManifestEntry {
                id,
                parent: parent_id,
                name: name.to_string(),
                kind: EntryKind::Dir,
                size: 0,
                mtime: now_secs(),
                chunks: Default::default(),
            },
        );
        if let Err(e) = self.persist(&mut manifest) {
            reply.error(e);
            return;
        }
        let attr = attr_of(manifest.entries.get(&id).unwrap());
        reply.entry(&TTL_ZERO, &attr, Generation(0));
    }

    /// ファイル削除（シャード実体も消す）。
    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::ENOENT);
            return;
        };
        let mut manifest = self.runtime.manifest.lock().unwrap();
        let Some(target) = manifest.child(id_of(parent), name).cloned() else {
            reply.error(Errno::ENOENT);
            return;
        };
        if target.kind == EntryKind::Dir {
            reply.error(Errno::EISDIR);
            return;
        }
        delete_entry_chunks(&self.runtime, &target);
        manifest.entries.remove(&target.id);
        match self.persist(&mut manifest) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    /// ディレクトリ削除（空のときだけ）。
    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::ENOENT);
            return;
        };
        let mut manifest = self.runtime.manifest.lock().unwrap();
        let Some(target) = manifest.child(id_of(parent), name).cloned() else {
            reply.error(Errno::ENOENT);
            return;
        };
        if target.kind != EntryKind::Dir {
            reply.error(Errno::ENOTDIR);
            return;
        }
        let has_children = manifest
            .entries
            .values()
            .any(|e| e.parent == target.id && e.id != target.id);
        if has_children {
            reply.error(Errno::ENOTEMPTY);
            return;
        }
        manifest.entries.remove(&target.id);
        match self.persist(&mut manifest) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    /// 名前変更／移動。対象がファイルなら置き換える（POSIX の素直な意味）。
    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: RenameFlags,
        _owner: Option<fuser::Owner>,
        reply: ReplyEmpty,
    ) {
        if !flags.is_empty() {
            reply.error(Errno::EINVAL);
            return;
        }
        let (Some(name), Some(newname)) = (name.to_str(), newname.to_str()) else {
            reply.error(Errno::EINVAL);
            return;
        };
        let parent_id = id_of(parent);
        let newparent_id = id_of(newparent);
        let mut manifest = self.runtime.manifest.lock().unwrap();
        let Some(src) = manifest.child(parent_id, name).cloned() else {
            reply.error(Errno::ENOENT);
            return;
        };
        match manifest.entries.get(&newparent_id).map(|e| e.kind) {
            None => {
                reply.error(Errno::ENOENT);
                return;
            }
            Some(EntryKind::File) => {
                reply.error(Errno::ENOTDIR);
                return;
            }
            Some(EntryKind::Dir) => {}
        }
        // 自分の配下への移動は不可。
        if src.kind == EntryKind::Dir {
            let mut cursor = newparent_id;
            loop {
                if cursor == src.id {
                    reply.error(Errno::EINVAL);
                    return;
                }
                match manifest.entries.get(&cursor) {
                    Some(e) if e.id != e.parent => cursor = e.parent,
                    _ => break,
                }
            }
        }
        if let Some(target) = manifest.child(newparent_id, newname).cloned() {
            if target.id == src.id {
                reply.ok();
                return;
            }
            match (src.kind, target.kind) {
                (EntryKind::File, EntryKind::File) => {
                    delete_entry_chunks(&self.runtime, &target);
                    manifest.entries.remove(&target.id);
                }
                (EntryKind::Dir, EntryKind::Dir) => {
                    let has_children = manifest
                        .entries
                        .values()
                        .any(|e| e.parent == target.id && e.id != target.id);
                    if has_children {
                        reply.error(Errno::ENOTEMPTY);
                        return;
                    }
                    manifest.entries.remove(&target.id);
                }
                (EntryKind::File, EntryKind::Dir) => {
                    reply.error(Errno::EISDIR);
                    return;
                }
                (EntryKind::Dir, EntryKind::File) => {
                    reply.error(Errno::ENOTDIR);
                    return;
                }
            }
        }
        if let Some(entry) = manifest.entries.get_mut(&src.id) {
            entry.parent = newparent_id;
            entry.name = newname.to_string();
            entry.mtime = now_secs();
        }
        match self.persist(&mut manifest) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    /// ディレクトリ読み取り。
    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let id = id_of(ino);
        let manifest = self.runtime.manifest.lock().unwrap();
        let Some(entry) = manifest.entries.get(&id) else {
            reply.error(Errno::ENOENT);
            return;
        };
        if entry.kind != EntryKind::Dir {
            reply.error(Errno::ENOTDIR);
            return;
        }
        let mut listing: Vec<(u64, String, FileType)> = vec![
            (id, ".".to_string(), FileType::Directory),
            (entry.parent, "..".to_string(), FileType::Directory),
        ];
        let mut children: Vec<&ManifestEntry> = manifest
            .entries
            .values()
            .filter(|e| e.parent == id && e.id != id)
            .collect();
        children.sort_by_key(|e| e.id);
        for child in children {
            listing.push((
                child.id,
                child.name.clone(),
                match child.kind {
                    EntryKind::File => FileType::RegularFile,
                    EntryKind::Dir => FileType::Directory,
                },
            ));
        }
        for (i, (child_id, name, kind)) in listing.iter().enumerate().skip(offset as usize) {
            if reply.add(ino_of(*child_id), (i + 1) as u64, *kind, name) {
                break;
            }
        }
        reply.ok();
    }

    /// 権限チェックはマウント側の ACL に任せる。
    fn access(&self, _req: &Request, _ino: INodeNo, _mask: fuser::AccessFlags, reply: ReplyEmpty) {
        reply.ok();
    }

    /// フラッシュ（書き込みは都度保存済みなので何もしない）。
    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _lock_owner: fuser::LockOwner,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    /// 同期（同上）。
    fn fsync(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    /// 空き容量の報告（クォータ基準）。
    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        let manifest = self.runtime.manifest.lock().unwrap();
        let used = manifest.total_file_bytes();
        let total_blocks = self.runtime.quota_bytes / 512;
        let used_blocks = used.div_ceil(512);
        reply.statfs(
            total_blocks,
            total_blocks.saturating_sub(used_blocks),
            total_blocks.saturating_sub(used_blocks),
            manifest.entries.len() as u64,
            1_000_000,
            512,
            255,
            512,
        );
    }
}
