//! シャードボリュームの FUSE ファイルシステム（DESIGN.md 第5.2節）。
//!
//! マニフェスト（メモリ上のコピー）を唯一の名前空間とし、ファイルの中身は
//! 512KiB シャード単位で [`crate::shardstore`] に読み書きする。
//!
//! 前提は控えめに置く（DESIGN.md どおり）:
//! - 書き手は 1 ボリューム 1 つ。同時書き込みやロック依存は対象外。
//!   そのため全操作をマニフェストのロックで直列化する単純な実装にする。
//! - 速さは求めない。読み書きは都度シャードを丸ごと復号／暗号化する。
//! - 権限と所有者はエントリごとに保持して提示する
//!   （SHARD-PERMISSIONS.md。旧マニフェスト由来はファイル 0644／
//!   ディレクトリ 0755・所有者 root の既定）。アクセス可否の強制は
//!   行わない: マウント自体は `SessionACL::All` で開き、`access` は
//!   従来どおり常に可を返す。提示値を使う検査（PostgreSQL の
//!   データディレクトリ検査など）は保持値で通るようになる。

use std::ffi::OsStr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fuser::{
    Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo, OpenFlags,
    RenameFlags, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry,
    ReplyOpen, ReplyStatfs, ReplyWrite, Request, TimeOrNow, WriteFlags,
};

use liru_cluster_common::types::SHARD_SIZE_BYTES;

use crate::shard::ShardRuntime;
use crate::shardjournal::{JournalRecord, LatestChunk};
use crate::shardstore::{self, ChunkMeta, EntryKind, Manifest, ManifestEntry};

/// 属性・名前引きのキャッシュ TTL（カーネル側メタデータキャッシュ）。
///
/// 書き手はこのマウント 1 つだけという前提（`ShardFs` の説明参照）
/// なので、短い TTL でカーネルに属性と名前引きをキャッシュさせ、
/// ツリー走査の往復を減らす。自分自身の変更は FUSE の応答で
/// その都度返るため、この TTL で古い情報が見えるのは「他の経路で
/// 実体だけが差し替わった」場合に限られ、修復同期の対象範囲。
const TTL_ZERO: Duration = Duration::from_secs(1);

/// リンク先の最大長（バイト）。PATH_MAX に揃える。
const MAX_LINK_TARGET_BYTES: usize = 4096;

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
        kind: match entry.kind {
            EntryKind::Dir => FileType::Directory,
            EntryKind::File => FileType::RegularFile,
            EntryKind::Symlink => FileType::Symlink,
        },
        // パーミッションと所有者はエントリの保持値を提示する
        // （SHARD-PERMISSIONS.md）。保持値が無い旧マニフェスト由来の
        // エントリは、種別ごとの従来の既定（ディレクトリ 0755／
        // ファイル 0644／リンク 0777、所有者は root）に倒れる
        // （`ManifestEntry::perm_mode`）。
        perm: entry.perm_mode() as u16,
        nlink: if is_dir { 2 } else { 1 },
        uid: entry.uid,
        gid: entry.gid,
        rdev: 0,
        blksize: 512,
        flags: 0,
    }
}

/// シャード 1 個分の論理長（ファイル末尾で切り取った長さ）。
///
/// `chunk_bytes` はそのファイルのシャード大きさ
/// （[`ManifestEntry::chunk_size`]。ファイルごとに違うため、
/// 呼び出し側がエントリから取って渡す）。
fn chunk_logical_len(file_size: u64, index: u64, chunk_bytes: u64) -> usize {
    let start = index * chunk_bytes;
    if file_size <= start {
        0
    } else {
        (file_size - start).min(chunk_bytes) as usize
    }
}

/// シャード 1 個分の論理内容を返す（長さは論理長ちょうど）。
///
/// 記録が無いシャードは全ゼロ。実体が欠け・破損していたら `EIO`
/// （修復同期が複製から埋め戻すまでは読み出せない）。
///
/// 以前は常に 512KiB のゼロ埋めバッファを作って切り出していたため、
/// 1KiB のファイルでも読み書きのたびに 512KiB の確保＋ゼロ埋めが
/// 走っていた（第2弾プロファイルで特定）。論理長ちょうどにし、
/// 呼び出し側はエントリ全体の複製ではなく記録（`ChunkMeta`）だけを
/// 渡す形にして、確保と複製の両方を削る。
fn read_chunk_logical(
    runtime: &ShardRuntime,
    file_id: u64,
    file_size: u64,
    chunk_bytes: u64,
    index: u64,
    meta: Option<&ChunkMeta>,
) -> Result<Vec<u8>, Errno> {
    let len = chunk_logical_len(file_size, index, chunk_bytes);
    let mut out = vec![0u8; len];
    if len == 0 {
        return Ok(out);
    }
    // ライトバックジャーナル優先（SHARD-WRITEBACK.md §2）：
    // 未反映の書き込みがあれば、それが最新の内容。マニフェストの
    // 記録は反映が済むまで古い版のままなので、先にジャーナルを見る。
    match runtime.journal.latest_chunk(file_id, index) {
        Some(LatestChunk::Removed) => {
            // 未反映の取り消し／破棄がある。記録なし（全ゼロ）。
            return Ok(out);
        }
        Some(LatestChunk::Put {
            version,
            hash,
            blob,
        }) => {
            let effective = ChunkMeta { version, hash };
            if let Some(cached) =
                runtime
                    .chunk_cache
                    .lock()
                    .unwrap()
                    .get(file_id, index, &effective.hash)
            {
                let n = cached.len().min(len);
                out[..n].copy_from_slice(&cached[..n]);
                return Ok(out);
            }
            let plaintext = shardstore::decode_chunk_blob(
                runtime.legacy_key.as_deref(),
                &runtime.name,
                file_id,
                index,
                &blob,
                &effective,
                len as u64,
            )
            .map_err(|_| Errno::EIO)?;
            let n = plaintext.len().min(len);
            out[..n].copy_from_slice(&plaintext[..n]);
            runtime.chunk_cache.lock().unwrap().put(
                file_id,
                index,
                effective.hash.clone(),
                plaintext,
            );
            return Ok(out);
        }
        Some(LatestChunk::Direct { version, hash }) => {
            // 直接書き込みの未反映分。内容はステージング（反映で
            // 繰り入れ済みなら置き場の実体）にある
            // （SHARD-DIRECT-WRITE-DESIGN.md §7）。
            let effective = ChunkMeta { version, hash };
            if let Some(cached) =
                runtime
                    .chunk_cache
                    .lock()
                    .unwrap()
                    .get(file_id, index, &effective.hash)
            {
                let n = cached.len().min(len);
                out[..n].copy_from_slice(&cached[..n]);
                return Ok(out);
            }
            let plaintext =
                match shardstore::get_staged_raw(&runtime.config, &runtime.name, file_id, index) {
                    Ok(Some(blob)) => shardstore::decode_chunk_blob(
                        runtime.legacy_key.as_deref(),
                        &runtime.name,
                        file_id,
                        index,
                        &blob,
                        &effective,
                        len as u64,
                    )
                    .map_err(|_| Errno::EIO)?,
                    Ok(None) => {
                        // 繰り入れ済み（ジャーナル側の記録だけが圧縮前で
                        // 残っている）。置き場の実体をフレームの記録で読む。
                        match shardstore::get_chunk(
                            &runtime.config,
                            &runtime.name,
                            file_id,
                            index,
                            &effective,
                            len as u64,
                            runtime.legacy_key.as_deref(),
                        ) {
                            Ok(Some(plaintext)) => plaintext,
                            _ => return Err(Errno::EIO),
                        }
                    }
                    Err(_) => return Err(Errno::EIO),
                };
            let n = plaintext.len().min(len);
            out[..n].copy_from_slice(&plaintext[..n]);
            runtime.chunk_cache.lock().unwrap().put(
                file_id,
                index,
                effective.hash.clone(),
                plaintext,
            );
            return Ok(out);
        }
        None => {}
    }
    let Some(meta) = meta else {
        return Ok(out);
    };
    // ノード側チャンクキャッシュ: ハッシュが一致すれば、ディスク
    // 読み＋ハッシュ照合＋復号を省ける。
    if let Some(cached) = runtime
        .chunk_cache
        .lock()
        .unwrap()
        .get(file_id, index, &meta.hash)
    {
        let n = cached.len().min(len);
        out[..n].copy_from_slice(&cached[..n]);
        return Ok(out);
    }
    match shardstore::get_chunk(
        &runtime.config,
        &runtime.name,
        file_id,
        index,
        meta,
        len as u64,
        runtime.legacy_key.as_deref(),
    ) {
        Ok(Some(plaintext)) => {
            let n = plaintext.len().min(len);
            out[..n].copy_from_slice(&plaintext[..n]);
            runtime
                .chunk_cache
                .lock()
                .unwrap()
                .put(file_id, index, meta.hash.clone(), plaintext);
            Ok(out)
        }
        _ => {
            // リモート取得フック（ゲートウェイ用、分散配置ステージ1）。
            // 自ノードに実体が無い場合だけ、保持ノード／正本から
            // 取ってくる。取れた実体はハッシュ照合つきで平文へ
            // 変換し、チャンクキャッシュへ入れる（置き場へは
            // 書かない：ゲートウェイは実体を持たない）。正本
            // ランタイムではフックが無いため、この分岐には入らず
            // 従来どおり `EIO` になる。
            if let Some(fetch) = &runtime.remote_fetch {
                if let Some(raw) = fetch(file_id, index) {
                    if let Ok(plaintext) = shardstore::decode_chunk_blob(
                        runtime.legacy_key.as_deref(),
                        &runtime.name,
                        file_id,
                        index,
                        &raw,
                        meta,
                        len as u64,
                    ) {
                        let n = plaintext.len().min(len);
                        out[..n].copy_from_slice(&plaintext[..n]);
                        runtime.chunk_cache.lock().unwrap().put(
                            file_id,
                            index,
                            meta.hash.clone(),
                            plaintext,
                        );
                        return Ok(out);
                    }
                }
            }
            Err(Errno::EIO)
        }
    }
}

/// シャード保存の準備結果。準備段（[`prepare_store`]）は副作用がなく、
/// ハッシュ計算だけを行うため、複数シャード分を並行に回せる。
/// ジャーナルへの追記は [`journal_store`] が直列に行い、実体と
/// マニフェストへの反映はジャーナルスレッドが後から行う
/// （ライトバック、SHARD-WRITEBACK.md）。
enum PreparedStore {
    /// 全ゼロのシャード（実体を持たない形に畳む）。
    Zero,
    /// 平文の実体とその記録。
    Stored { blob: Vec<u8>, meta: ChunkMeta },
}

/// シャード 1 個分の保存を準備する（副作用なし）。
///
/// 全ゼロのシャードは実体を持たない形に畳む（疎なファイルの節約）。
/// `logical` は保存すべき論理バイト列（末尾シャードではファイル末尾まで）。
fn prepare_store(logical: &[u8], previous: Option<&ChunkMeta>) -> Result<PreparedStore, Errno> {
    if logical.iter().all(|b| *b == 0) {
        return Ok(PreparedStore::Zero);
    }
    let (blob, meta) = shardstore::prepare_chunk(logical, previous).map_err(|_| Errno::EIO)?;
    Ok(PreparedStore::Stored { blob, meta })
}

/// 版引き継ぎの基準になる「現在の最新記録」を返す。
///
/// 未反映の Put がジャーナルにあればそれが最新で、無ければ
/// マニフェストの記録が最新。版はこの基準から +1 する
/// （単調性を保つため。書き込みはマニフェストのロックで
/// 直列化されている）。
fn effective_previous(
    runtime: &ShardRuntime,
    manifest: &Manifest,
    file_id: u64,
    index: u64,
) -> Option<ChunkMeta> {
    if let Some((version, hash)) = runtime.journal.latest_meta(file_id, index) {
        return Some(ChunkMeta { version, hash });
    }
    manifest
        .entries
        .get(&file_id)
        .and_then(|entry| entry.chunks.get(&index).cloned())
}

/// 直接書き込みの対象になるチャンク区分の下限。
///
/// ファイルのチャンク大きさがこれ以上（1MiB／2MiB 区分）なら、
/// 実体はジャーナルに載せずステージング経由で直接置き場へ
/// 繰り入れる経路に乗せる。512KiB 区分は従来のジャーナル経路
/// のまま（根拠は SHARD-DIRECT-WRITE-DESIGN.md §1）。
const DIRECT_MIN_CHUNK_BYTES: u64 = 1024 * 1024;

/// 準備済みのシャード保存を記録する（ライトバック／直接書き込み）。
///
/// ジャーナル経路では実体をジャーナルへ追記し、直接経路
/// （`direct`）では実体をステージングへ書いて DirectPut の
/// 記録だけを追記する。どちらの経路でも、実体の確定と
/// マニフェストのチャンク情報の前進はジャーナルスレッドの
/// 反映が担う（二相化、SHARD-WRITEBACK.md §2、
/// SHARD-DIRECT-WRITE-DESIGN.md §2）。
/// 書いた平文はそのままキャッシュへ入れる（次の読み取りで
/// 実体の取得を省く）。
fn journal_store(
    runtime: &ShardRuntime,
    file_id: u64,
    index: u64,
    prepared: PreparedStore,
    logical: &[u8],
    direct: bool,
) -> Result<(), Errno> {
    match prepared {
        PreparedStore::Zero => {
            runtime
                .journal
                .append(JournalRecord::Remove { file_id, index })
                .map_err(|_| Errno::EIO)?;
            runtime.chunk_cache.lock().unwrap().remove(file_id, index);
            Ok(())
        }
        PreparedStore::Stored { blob, meta } => {
            if direct {
                // 順序は「ステージング→フレーム」。フレームの
                // 追記に失敗したら、ステージングは孤児として
                // 残るだけで実害がない（open 時に回収される）。
                // 逆順だと、実体の無いフレームが残り、反映で
                // 不整合として表面化する側に倒れるため採らない。
                shardstore::stage_chunk(&runtime.config, &runtime.name, file_id, index, &blob)
                    .map_err(|_| Errno::EIO)?;
                runtime
                    .journal
                    .append(JournalRecord::DirectPut {
                        file_id,
                        index,
                        version: meta.version,
                        hash: meta.hash.clone(),
                        size: blob.len() as u64,
                    })
                    .map_err(|_| Errno::EIO)?;
            } else {
                runtime
                    .journal
                    .append(JournalRecord::Put {
                        file_id,
                        index,
                        version: meta.version,
                        hash: meta.hash.clone(),
                        blob: std::sync::Arc::new(blob),
                    })
                    .map_err(|_| Errno::EIO)?;
            }
            runtime.chunk_cache.lock().unwrap().put(
                file_id,
                index,
                meta.hash.clone(),
                logical.to_vec(),
            );
            Ok(())
        }
    }
}

/// シャード 1 個分の論理内容を保存する（ジャーナル経由／直接経路）。
fn store_chunk(
    runtime: &ShardRuntime,
    manifest: &mut Manifest,
    file_id: u64,
    index: u64,
    logical: &[u8],
) -> Result<(), Errno> {
    let previous = effective_previous(runtime, manifest, file_id, index);
    let prepared = prepare_store(logical, previous.as_ref())?;
    let direct = manifest
        .entries
        .get(&file_id)
        .map(|entry| entry.chunk_size() >= DIRECT_MIN_CHUNK_BYTES)
        .unwrap_or(false);
    journal_store(runtime, file_id, index, prepared, logical, direct)
}

/// シャード大きさの拡大を決める、最初の書き込みの最小量。
///
/// 空ファイルへの最初の書き込みがこれ以上なら、そのファイルは
/// 大きいファイル向けの区分（1MiB／2MiB）で切る。それ未満の
/// 書き込みで始まるファイルは従来の 512KiB のまま（小さい
/// ファイルで読み戻し単位だけが大きくなる事態を避ける）。
const LARGE_CHUNK_MIN_WRITE: u64 = 1024 * 1024;

/// 空ファイルへの最初の書き込みの大きさから、シャード大きさの
/// 区分を決める。決めない（従来の 512KiB のまま）場合は `None`。
///
/// 区分は「最初の書き込みが 1 件のシャードに収まる」形にする。
/// 書き込み要求より小さい区分だと、逐次書き込みのたびに末尾
/// シャードが育ち直して（読み戻し＋書き直し）二重に流れるため。
/// 上限を 2MiB に留めるのは、部分上書きの読み戻し単位と
/// ジャーナル 1 フレームの大きさをこの範囲に抑えるため
/// （プロファイルと根拠は SHARD-OPTIMIZATION-4.md）。
fn large_chunk_tier(first_write_len: u64) -> Option<u64> {
    if first_write_len >= 2 * 1024 * 1024 {
        Some(2 * 1024 * 1024)
    } else if first_write_len >= LARGE_CHUNK_MIN_WRITE {
        Some(1024 * 1024)
    } else {
        None
    }
}

/// 先読みする後続シャードのバイト幅。
///
/// 第3弾では「後続 8 シャード」と数えていたが、シャード大きさが
/// ファイルごとに変わる第4弾では、バイト幅で数える（従来の
/// 8×512KiB＝4MiB を保つ。大きさで割った件数が先読みの対象数）。
const PREFETCH_AHEAD_BYTES: u64 = 4 * 1024 * 1024;

/// 後続シャードの先読みを背景スレッドで走らせる（第3弾）。
///
/// カーネルの先読み幅（1MiB）では、逐次読みでもデーモン側に届く
/// 要求は最大で 2 シャード分しか先行しない。コールドな読み取りの
/// 残りの待ち（ディスク読み＋復号）を隠すため、実体取得が発生した
/// 読み取りを起点に、同じファイルの後続シャードを先に復号して
/// チャンクキャッシュへ入れておく。先読みの失敗は読み取り本体に
/// 影響させない（本体が改めて取得し、そこで初めてエラーを返す）。
/// 対象は記録のあるシャードだけ（記録が無いシャードはゼロで、
/// 取得そのものが不要）。
fn spawn_prefetch(
    runtime: &std::sync::Arc<ShardRuntime>,
    file_id: u64,
    file_size: u64,
    chunk_bytes: u64,
    ahead: Vec<(u64, ChunkMeta)>,
) {
    if runtime.is_closing() || ahead.is_empty() {
        return;
    }
    let targets: Vec<(u64, ChunkMeta)> = {
        let mut inflight = runtime.prefetch_inflight.lock().unwrap();
        ahead
            .into_iter()
            .filter(|(index, meta)| {
                let cached = runtime
                    .chunk_cache
                    .lock()
                    .unwrap()
                    .contains(file_id, *index, &meta.hash);
                !cached && inflight.insert((file_id, *index))
            })
            .collect()
    };
    if targets.is_empty() {
        return;
    }
    let runtime = runtime.clone();
    std::thread::spawn(move || {
        for (index, meta) in &targets {
            let _ = read_chunk_logical(
                &runtime,
                file_id,
                file_size,
                chunk_bytes,
                *index,
                Some(meta),
            );
            runtime
                .prefetch_inflight
                .lock()
                .unwrap()
                .remove(&(file_id, *index));
        }
    });
}

/// ファイルの全シャード実体を消す（削除・置き換え用）。
///
/// 実体の削除そのものはジャーナルの FileDrop 記録として追記し、
/// 反映時に行う（未反映の書き込みが残っていても、FileDrop が
/// 後勝ちで全体を消すため、順序の意味は保たれる）。
/// 複製状態の掃除も反映側が担う。
fn delete_entry_chunks(runtime: &ShardRuntime, entry: &ManifestEntry) {
    let _ = runtime
        .journal
        .append(JournalRecord::FileDrop { file_id: entry.id });
    for index in entry.chunks.keys() {
        runtime.chunk_cache.lock().unwrap().remove(entry.id, *index);
    }
}

impl ShardFs {
    /// マニフェストを保存する（共通の後始末）。
    fn persist(&self, manifest: &mut Manifest) -> Result<(), Errno> {
        self.runtime
            .persist_manifest(manifest)
            .map_err(|_| Errno::EIO)
    }

    /// ボリュームを閉じている最中は変更系の操作を受け付けない。
    ///
    /// close は「アンマウント→最終保存→保存スレッド合流」の順で
    /// 進む（`ShardManager::close`）。アンマウント完了までは要求が
    /// 届きうるため、閉鎖中の変更をここで弾き、最終保存の後に
    /// 変更が紛れ込む窓を塞ぐ（第1弾で観測された「開閉と書き込みが
    /// 重なったときの消失」への対策）。
    fn ensure_open(&self) -> Result<(), Errno> {
        if self.runtime.is_closing() || self.runtime.is_maintenance() {
            Err(Errno::EROFS)
        } else {
            Ok(())
        }
    }

    /// 変更系の操作の入口確認。閉鎖中・保守中に加え、読み取り専用
    /// ランタイム（ゲートウェイ）でも弾く。読み取り系の操作は
    /// [`ShardFs::ensure_open`] だけを通す（読み取り専用でも読める
    /// ようにするため、read_only はこちらでのみ見る）。
    fn ensure_writable(&self) -> Result<(), Errno> {
        if self.runtime.read_only {
            return Err(Errno::EROFS);
        }
        self.ensure_open()
    }

    /// シンボリックリンクを 1 件作って保存し、作ったエントリを返す。
    ///
    /// リンク先はマニフェスト内エントリに保持する。相対・絶対は
    /// そのまま保持し、解決は読み手（カーネル）側に任せる。
    /// `manifest` のロックを保持した状態で呼ぶこと。
    fn create_symlink(
        &self,
        manifest: &mut Manifest,
        parent_id: u64,
        name: &str,
        target: &str,
        uid: u32,
        gid: u32,
    ) -> Result<ManifestEntry, Errno> {
        match manifest.entries.get(&parent_id).map(|e| e.kind) {
            None => return Err(Errno::ENOENT),
            Some(EntryKind::Dir) => {}
            Some(_) => return Err(Errno::ENOTDIR),
        }
        if manifest.child(parent_id, name).is_some() {
            return Err(Errno::EEXIST);
        }
        if target.len() > MAX_LINK_TARGET_BYTES {
            return Err(Errno::ENAMETOOLONG);
        }
        let id = manifest.next_file_id;
        manifest.next_file_id += 1;
        let entry = ManifestEntry {
            id,
            parent: parent_id,
            name: name.to_string(),
            kind: EntryKind::Symlink,
            size: target.len() as u64,
            mtime: now_secs(),
            chunks: Default::default(),
            link_target: Some(target.to_string()),
            chunk_bytes: 0,
            // リンクの所有者は作成者。モードは保持しない
            // （提示は種別既定の 0777 に倒れる）。
            uid,
            gid,
            mode: None,
        };
        manifest.index_insert(&entry);
        manifest.entries.insert(id, entry.clone());
        self.persist(manifest)?;
        Ok(entry)
    }

    /// リンク先を取り出す（readlink 用）。
    fn readlink_target(manifest: &Manifest, id: u64) -> Result<String, Errno> {
        match manifest.entries.get(&id) {
            None => Err(Errno::ENOENT),
            Some(entry) if entry.kind == EntryKind::Symlink => {
                entry.link_target.clone().ok_or(Errno::EIO)
            }
            Some(_) => Err(Errno::EINVAL),
        }
    }

    /// ファイルを `new_size` に切り詰め／拡張する（setattr と open の O_TRUNC 用）。
    ///
    /// `manifest` のロックを保持した状態で呼ぶこと。
    fn truncate(&self, manifest: &mut Manifest, file_id: u64, new_size: u64) -> Result<(), Errno> {
        let Some((old_size, chunk_bytes)) = manifest
            .entries
            .get(&file_id)
            .map(|e| (e.size, e.chunk_size()))
        else {
            return Err(Errno::ENOENT);
        };
        if new_size < old_size {
            // 末尾シャードの境界処理（残す部分だけ読み直して保存し直す）。
            if new_size % chunk_bytes != 0 {
                let boundary = new_size / chunk_bytes;
                let meta = manifest
                    .entries
                    .get(&file_id)
                    .and_then(|entry| entry.chunks.get(&boundary).cloned());
                if let Some(meta) = meta {
                    let logical = read_chunk_logical(
                        &self.runtime,
                        file_id,
                        old_size,
                        chunk_bytes,
                        boundary,
                        Some(&meta),
                    )?;
                    let keep = (new_size % chunk_bytes) as usize;
                    store_chunk(&self.runtime, manifest, file_id, boundary, &logical[..keep])?;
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
                            index * chunk_bytes >= new_size
                                && !(new_size % chunk_bytes != 0
                                    && *index == new_size / chunk_bytes)
                        })
                        .collect()
                })
                .unwrap_or_default();
            for index in dropped {
                if let Some(entry) = manifest.entries.get_mut(&file_id) {
                    entry.chunks.remove(&index);
                }
                // 実体の削除はジャーナル経由（反映時に行う）。
                // マニフェストの記録はここで先に落とす（大きさの
                // 変更と対の名前空間側の操作のため）。
                let _ = self
                    .runtime
                    .journal
                    .append(JournalRecord::Remove { file_id, index });
                self.runtime
                    .chunk_cache
                    .lock()
                    .unwrap()
                    .remove(file_id, index);
            }
        }
        if let Some(entry) = manifest.entries.get_mut(&file_id) {
            entry.size = new_size;
            entry.mtime = now_secs();
        }
        manifest.adjust_total_bytes(old_size, new_size);
        Ok(())
    }
}

impl Filesystem for ShardFs {
    /// 初期化。カーネル側のページキャッシュ（読み取り）は
    /// open/create の KEEP_CACHE で使う。ライトバックは有効化しない
    /// （下記の init 本体の注記参照）。
    ///
    /// 耐久性の意味: `write` はジャーナルへの追記で完了を返し、
    /// 実体とマニフェストのチャンク情報への反映は後から行う
    /// （ライトバック、SHARD-WRITEBACK.md）。マニフェストの
    /// 名前空間側は従来どおり書き戻し（200ms）のまま。カーネルが
    /// 握る dirty は「まだ `write` が呼ばれていない分」だけで、
    /// ボリューム close の前段のアンマウントで全て書き戻される
    /// （close の順序は `ShardManager::close` で固定）。
    /// カーネルがライトバック非対応なら交渉は失敗するが、その場合は
    /// 従来動作（キャッシュなし）に落ちるだけなので結果は無視する。
    fn init(&mut self, _req: &Request, config: &mut fuser::KernelConfig) -> std::io::Result<()> {
        // ライトバックキャッシュの交渉は止めている（2026-12-11 の
        // 実機 A/B で、大きいファイルの書き込みが約 300MB/s →
        // 約 85MB/s に落ちる退行が確認されたため。切り分けの結果は
        // SHARD-OPTIMIZATION-2.md の追記参照）。open/create の
        // KEEP_CACHE（読み取り側のページキャッシュ保持）は残す。
        //
        // 1 要求あたりの最大書き込みは 4MiB まで広げる（第3弾）。
        // 既定のままでは要求が 1MiB（2 シャード）単位で届き、要求ごとの
        // 往復と直列の反映段が大きい書き込みの天井になっていた。
        // 広げると 1 要求が最大 8 シャードにまたがり、準備段の並行が
        // 効く幅も広がる。カーネル側の上限（max_max_pages）で
        // 実際はさらに clamp される。失敗しても既定動作に落ちるだけ
        // なので結果は無視する。
        let _ = config.set_max_write(4 * 1024 * 1024);
        // 先読みも 1MiB まで広げる（第3弾）。既定では読み取り要求が
        // 128KiB 単位で届き、シャード（512KiB）の取得が要求ごとに
        // 直列化されていた。広げると 1 要求が複数シャードにまたがり、
        // 読み取り側の並行取得が効く。カーネルが提示した上限を超える
        // 場合は失敗して既定に落ちるだけなので結果は無視する。
        let _ = config.set_max_readahead(1024 * 1024);
        Ok(())
    }

    /// 名前引き。
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::ENOENT);
            return;
        };
        let mut manifest = self.runtime.manifest.lock().unwrap();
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

    /// 属性設定（サイズ変更＝切り詰め／拡張、更新時刻、モード変更、
    /// 所有者変更を扱う）。
    ///
    /// モードと所有者はエントリの保持値へ記録し、末尾の `persist`
    /// でサイズ・更新時刻と同じ永続化経路（マニフェスト書き戻し＋
    /// fsync／close での即時保存）に乗せる
    /// （SHARD-PERMISSIONS.md）。
    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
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
        if let Err(e) = self.ensure_writable() {
            reply.error(e);
            return;
        }
        let id = id_of(ino);
        let mut manifest = self.runtime.manifest.lock().unwrap();
        if !manifest.entries.contains_key(&id) {
            reply.error(Errno::ENOENT);
            return;
        }
        // モード変更（chmod）。保持はパーミッションビットの範囲に限る。
        if let Some(new_mode) = mode {
            if let Some(entry) = manifest.entries.get_mut(&id) {
                entry.mode = Some(new_mode & 0o7777);
            }
        }
        // 所有者変更（chown）。リンク自身の所有者もここで変わる
        // （setattr は inode 指定のため、lchown の意味になる）。
        if uid.is_some() || gid.is_some() {
            if let Some(entry) = manifest.entries.get_mut(&id) {
                if let Some(new_uid) = uid {
                    entry.uid = new_uid;
                }
                if let Some(new_gid) = gid {
                    entry.gid = new_gid;
                }
            }
        }
        if let Some(new_size) = size {
            if manifest.entries.get(&id).map(|e| e.kind) == Some(EntryKind::Dir) {
                reply.error(Errno::EISDIR);
                return;
            }
            if manifest.entries.get(&id).map(|e| e.kind) == Some(EntryKind::Symlink) {
                // リンクの大きさはリンク先の長さそのもので、切り詰めは意味を持たない。
                reply.error(Errno::EINVAL);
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

    /// ファイルを開く（カーネルのページキャッシュに委ねる。O_TRUNC はここで処理する）。
    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        if let Err(e) = self.ensure_open() {
            reply.error(e);
            return;
        }
        // 読み取り専用ランタイムでは、読み取り open だけを通す
        // （マウント自体も読み取り専用だが、意味をここでも担保する）。
        if self.runtime.read_only
            && !matches!(flags.acc_mode(), fuser::OpenAccMode::O_RDONLY)
        {
            reply.error(Errno::EROFS);
            return;
        }
        let id = id_of(ino);
        let mut manifest = self.runtime.manifest.lock().unwrap();
        match manifest.entries.get(&id).map(|e| e.kind) {
            None => reply.error(Errno::ENOENT),
            Some(EntryKind::Dir) => reply.error(Errno::EISDIR),
            // リンク自体を開く（O_NOFOLLOW）場合は ELOOP が正しい意味になる。
            // 通常の open ではカーネルがリンクを解決するため、ここには来ない。
            Some(EntryKind::Symlink) => reply.error(Errno::ELOOP),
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
                reply.opened(FileHandle(ino.0), FopenFlags::FOPEN_KEEP_CACHE);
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
        // 1 回の試行：マニフェストから記録の複製だけを取り（ロックは
        // ここで離す）、実体の取得はロックの外で行う。従来は取得の間も
        // ロックを保持していたため、コールドな読み取りの待ち時間が
        // そのまま他の全操作の待ちになっていた（第3弾プロファイル）。
        // 取得は複数シャードにまたがる場合は並行に行う。
        let attempt = |runtime: &std::sync::Arc<ShardRuntime>| -> Result<Vec<u8>, Errno> {
            let (file_size, chunk_bytes, metas, ahead) = {
                let manifest = runtime.manifest.lock().unwrap();
                let Some(entry) = manifest.entries.get(&id) else {
                    return Err(Errno::ENOENT);
                };
                if entry.kind == EntryKind::Dir {
                    return Err(Errno::EISDIR);
                }
                if entry.kind == EntryKind::Symlink {
                    // リンクの中身は readlink で読むもの。通常はカーネルが
                    // 解決してここには来ないが、直接呼ばれた場合は弾く。
                    return Err(Errno::EINVAL);
                }
                if offset >= entry.size {
                    return Ok(Vec::new());
                }
                let chunk_bytes = entry.chunk_size();
                let end = (offset + size as u64).min(entry.size);
                let first = offset / chunk_bytes;
                let last = (end - 1) / chunk_bytes;
                let metas: Vec<(u64, Option<ChunkMeta>)> = (first..=last)
                    .map(|index| (index, entry.chunks.get(&index).cloned()))
                    .collect();
                // 先読み用に、読み範囲の後ろの記録も一緒に取る。
                // 件数は先読みのバイト幅（従来の 8×512KiB＝4MiB）を
                // 保つよう、シャード大きさで割って決める。
                let ahead_count = (PREFETCH_AHEAD_BYTES / chunk_bytes).max(1);
                let ahead: Vec<(u64, ChunkMeta)> = ((last + 1)..=(last + ahead_count))
                    .filter_map(|index| entry.chunks.get(&index).map(|meta| (index, meta.clone())))
                    .collect();
                (entry.size, chunk_bytes, metas, ahead)
            };
            let end = (offset + size as u64).min(file_size);
            let prefetch_fired = std::sync::atomic::AtomicBool::new(false);
            // 全部のシャードがキャッシュに載っている読み取りでは、
            // スレッドを起こす費用の方が復号を並べる得より大きくなる
            // （実機でキャッシュ命中読みが 2.7GB/s → 1.4GB/s に落ちた）。
            // 実体取得が要るシャードが 1 つでもある場合だけ並行取得に
            // 切り替える。
            let needs_disk = metas.iter().any(|(index, meta)| {
                meta.as_ref().is_some_and(|meta| {
                    !runtime
                        .chunk_cache
                        .lock()
                        .unwrap()
                        .contains(id, *index, &meta.hash)
                })
            });
            let fetch = |item: &(u64, Option<ChunkMeta>)| -> Result<Vec<u8>, Errno> {
                // 実体取得（キャッシュ未命中）が起きたら、この読み取りで
                // 一度だけ後続の先読みを起こす。
                let was_miss = item.1.as_ref().is_some_and(|meta| {
                    !runtime
                        .chunk_cache
                        .lock()
                        .unwrap()
                        .contains(id, item.0, &meta.hash)
                });
                let result = read_chunk_logical(
                    runtime,
                    id,
                    file_size,
                    chunk_bytes,
                    item.0,
                    item.1.as_ref(),
                );
                if was_miss
                    && result.is_ok()
                    && !prefetch_fired.swap(true, std::sync::atomic::Ordering::Relaxed)
                {
                    spawn_prefetch(runtime, id, file_size, chunk_bytes, ahead.clone());
                }
                result
            };
            let logicals: Vec<Vec<u8>> = if metas.len() >= 2 && needs_disk {
                let scoped = std::thread::scope(|scope| {
                    let handles: Vec<_> = metas
                        .iter()
                        .map(|item| scope.spawn(|| fetch(item)))
                        .collect();
                    let mut out = Vec::with_capacity(handles.len());
                    for handle in handles {
                        match handle.join() {
                            Ok(Ok(v)) => out.push(v),
                            Ok(Err(e)) => return Err(e),
                            Err(_) => return Err(Errno::EIO),
                        }
                    }
                    Ok(out)
                });
                scoped?
            } else {
                metas.iter().map(fetch).collect::<Result<_, _>>()?
            };
            let mut out = Vec::with_capacity((end - offset) as usize);
            for ((index, _), logical) in metas.iter().zip(logicals.iter()) {
                let chunk_start = index * chunk_bytes;
                let from = (offset.max(chunk_start) - chunk_start) as usize;
                let to = (end.min(chunk_start + chunk_bytes) - chunk_start) as usize;
                out.extend_from_slice(&logical[from..to]);
            }
            Ok(out)
        };
        match attempt(&self.runtime) {
            Ok(out) => reply.data(&out),
            Err(e) => {
                // 記録の複製を取った後に並行する書き込みが実体を差し替え
                // ると、ハッシュ照合で EIO になりうる。その場合は新しい
                // 記録で 1 回だけやり直す（本当の破損なら再試行でも失敗し、
                // そのまま EIO を返す）。
                if e == Errno::EIO {
                    match attempt(&self.runtime) {
                        Ok(out) => reply.data(&out),
                        Err(e2) => reply.error(e2),
                    }
                } else {
                    reply.error(e);
                }
            }
        }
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
        if let Err(e) = self.ensure_writable() {
            reply.error(e);
            return;
        }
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
        // シャード大きさの決定（第4弾）。空のファイルへの最初の
        // 書き込みで、その書き込みの大きさから決める（1MiB 以上
        // なら 1MiB、2MiB 以上なら 2MiB。それ未満は従来の
        // 512KiB のまま）。根拠とプロファイルは
        // SHARD-OPTIMIZATION-4.md。
        // 条件を「大きさ 0・マニフェストに記録なし・ジャーナルに
        // 未反映なし」に限るのは、番号＝オフセットの対応を
        // 決め直して安全なのは、過去の書き込みがどこにも残って
        // いないときだけだから。一度決めたらファイルの生存中は
        // 変えない（切り詰めて書き直しても大きさは残る）。
        // 実体は論理長ちょうどで保存するため、小さいファイルが
        // 大きい区分に入っても容量は増えない（増えるのは部分
        // 上書き時の読み戻し単位だけ）。
        if old_size == 0 {
            let entry = manifest.entries.get(&id);
            let undecided = entry
                .map(|e| e.chunk_size() == SHARD_SIZE_BYTES && e.chunks.is_empty())
                .unwrap_or(false);
            if undecided && !self.runtime.journal.has_pending_for(id) {
                if let Some(tier) = large_chunk_tier(data.len() as u64) {
                    if let Some(entry) = manifest.entries.get_mut(&id) {
                        entry.chunk_bytes = tier;
                    }
                }
            }
        }
        let chunk_bytes = manifest
            .entries
            .get(&id)
            .map(|e| e.chunk_size())
            .unwrap_or(SHARD_SIZE_BYTES);
        let end = offset + data.len() as u64;
        // クォータ: 伸びる分だけ総量に効く。
        let new_total = manifest.total_file_bytes() - old_size + old_size.max(end);
        if new_total > self.runtime.quota_bytes {
            reply.error(Errno::ENOSPC);
            return;
        }
        let first = offset / chunk_bytes;
        let last = (end - 1) / chunk_bytes;
        // 触るシャードの計画（位置と既存の記録）だけを先に取り出す
        // （エントリ全体の複製はシャード数ぶんの割り当てになるため避ける）。
        struct WritePiece {
            index: u64,
            from: usize,
            to: usize,
            current_len: usize,
            logical_len: usize,
            meta: Option<ChunkMeta>,
        }
        let pieces: Vec<WritePiece> = (first..=last)
            .map(|index| {
                let chunk_start = index * chunk_bytes;
                WritePiece {
                    index,
                    from: (offset.max(chunk_start) - chunk_start) as usize,
                    to: (end.min(chunk_start + chunk_bytes) - chunk_start) as usize,
                    current_len: (old_size.saturating_sub(chunk_start)).min(chunk_bytes) as usize,
                    logical_len: (old_size.max(end).min(chunk_start + chunk_bytes) - chunk_start)
                        as usize,
                    meta: manifest
                        .entries
                        .get(&id)
                        .and_then(|entry| entry.chunks.get(&index).cloned()),
                }
            })
            .collect();
        // 準備段：論理内容の組み立て（部分上書きの読み戻しを含む）と
        // 暗号化は副作用がないため、複数シャードにまたがる書き込みでは
        // 並行に回す（第3弾プロファイル：費用の中心は暗号化＋ハッシュで、
        // 1MiB の書き込み要求は 2 シャードにまたがる）。マニフェストの
        // ロックは従来どおり書き込み全体で保持し、他の操作との直列化は
        // 変えない。準備が失敗したら何も反映せずにエラーにする。
        let assemble = |piece: &WritePiece| -> Result<(Vec<u8>, PreparedStore), Errno> {
            let chunk_start = piece.index * chunk_bytes;
            let mut logical = if piece.from == 0 && piece.to >= piece.current_len {
                // 既存の論理内容を丸ごと覆うなら、読み戻し（復号）を
                // 省いてゼロから組み立てる。
                vec![0u8; piece.logical_len]
            } else {
                let mut v = read_chunk_logical(
                    &self.runtime,
                    id,
                    old_size,
                    chunk_bytes,
                    piece.index,
                    piece.meta.as_ref(),
                )?;
                // 書き込み位置が既存の論理長より先（まばらな書き込み）
                // なら、間をゼロで延ばす。
                if v.len() < piece.to {
                    v.resize(piece.to, 0);
                }
                v.truncate(piece.logical_len);
                v
            };
            logical[piece.from..piece.to].copy_from_slice(
                &data[(chunk_start + piece.from as u64 - offset) as usize
                    ..(chunk_start + piece.to as u64 - offset) as usize],
            );
            // 版の引き継ぎはジャーナルの未反映分も含めた最新から
            // （マニフェストの記録は反映まで古い版のまま）。
            let previous = self
                .runtime
                .journal
                .latest_meta(id, piece.index)
                .map(|(version, hash)| ChunkMeta { version, hash })
                .or_else(|| piece.meta.clone());
            let prepared = prepare_store(&logical, previous.as_ref())?;
            Ok((logical, prepared))
        };
        let prepared: Vec<(u64, Vec<u8>, PreparedStore)> = if pieces.len() >= 2 {
            let scoped = std::thread::scope(|scope| {
                let handles: Vec<_> = pieces
                    .iter()
                    .map(|piece| scope.spawn(|| assemble(piece)))
                    .collect();
                let mut out = Vec::with_capacity(handles.len());
                for (piece, handle) in pieces.iter().zip(handles) {
                    match handle.join() {
                        Ok(Ok((logical, prepared))) => out.push((piece.index, logical, prepared)),
                        Ok(Err(e)) => return Err(e),
                        Err(_) => return Err(Errno::EIO),
                    }
                }
                Ok(out)
            });
            match scoped {
                Ok(v) => v,
                Err(e) => {
                    reply.error(e);
                    return;
                }
            }
        } else {
            let mut out = Vec::with_capacity(pieces.len());
            for piece in &pieces {
                match assemble(piece) {
                    Ok((logical, prepared)) => out.push((piece.index, logical, prepared)),
                    Err(e) => {
                        reply.error(e);
                        return;
                    }
                }
            }
            out
        };
        // 追記段：ジャーナルへの追記は直列に、シャードの昇順で
        // 行う（失敗時は前方が追記済み・後方は未追記になる）。
        // 実体とマニフェストへの反映はジャーナルスレッドが後から
        // 行うため、ここではエントリの大きさと更新時刻だけを
        // その場で進める（名前空間の見た目を保つため）。
        let direct = chunk_bytes >= DIRECT_MIN_CHUNK_BYTES;
        for (index, logical, prepared) in prepared {
            if let Err(e) = journal_store(&self.runtime, id, index, prepared, &logical, direct) {
                reply.error(e);
                return;
            }
        }
        if let Some(entry) = manifest.entries.get_mut(&id) {
            entry.size = entry.size.max(end);
            entry.mtime = now_secs();
        }
        manifest.adjust_total_bytes(old_size, old_size.max(end));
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
        mode: u32,
        umask: u32,
        _flags: i32,
        _kill_suid_gid: bool,
        owner: fuser::Owner,
        reply: ReplyCreate,
    ) {
        if let Err(e) = self.ensure_writable() {
            reply.error(e);
            return;
        }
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
            Some(EntryKind::File) | Some(EntryKind::Symlink) => {
                reply.error(Errno::ENOTDIR);
                return;
            }
            Some(EntryKind::Dir) => {}
        }
        // 既存ファイルの create は、そのまま開いた形で返す（cp 等の素直な動作）。
        if let Some(existing) = manifest.child(parent_id, name) {
            match existing.kind {
                EntryKind::File => {
                    let attr = attr_of(existing);
                    let fh = FileHandle(ino_of(existing.id).0);
                    reply.created(
                        &TTL_ZERO,
                        &attr,
                        Generation(0),
                        fh,
                        FopenFlags::FOPEN_KEEP_CACHE,
                    );
                    return;
                }
                EntryKind::Dir => {
                    reply.error(Errno::EISDIR);
                    return;
                }
                EntryKind::Symlink => {
                    reply.error(Errno::EEXIST);
                    return;
                }
            }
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
            link_target: None,
            chunk_bytes: 0,
            // 所有者は作成者、モードは要求モードへ umask を適用した
            // 値（SHARD-PERMISSIONS.md）。
            uid: owner.uid,
            gid: owner.gid,
            mode: Some(mode & !umask & 0o7777),
        };
        manifest.index_insert(&entry);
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
            FopenFlags::FOPEN_KEEP_CACHE,
        );
    }

    /// ディレクトリ作成。
    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        owner: fuser::Owner,
        reply: ReplyEntry,
    ) {
        if let Err(e) = self.ensure_writable() {
            reply.error(e);
            return;
        }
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
            Some(EntryKind::File) | Some(EntryKind::Symlink) => {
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
        let entry = ManifestEntry {
            id,
            parent: parent_id,
            name: name.to_string(),
            kind: EntryKind::Dir,
            size: 0,
            mtime: now_secs(),
            chunks: Default::default(),
            link_target: None,
            chunk_bytes: 0,
            // ファイル作成と同じく、作成者と要求モード（umask 適用後）。
            uid: owner.uid,
            gid: owner.gid,
            mode: Some(mode & !umask & 0o7777),
        };
        manifest.index_insert(&entry);
        manifest.entries.insert(id, entry);
        if let Err(e) = self.persist(&mut manifest) {
            reply.error(e);
            return;
        }
        let attr = attr_of(manifest.entries.get(&id).unwrap());
        reply.entry(&TTL_ZERO, &attr, Generation(0));
    }

    /// シンボリックリンク作成。
    ///
    /// リンク先は名前と同じく UTF-8 の範囲で扱う（この FS の名前空間が
    /// UTF-8 前提のため）。解決はカーネル側が行い、ここでは保持だけする。
    fn symlink(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        link: &Path,
        owner: fuser::Owner,
        reply: ReplyEntry,
    ) {
        if let Err(e) = self.ensure_writable() {
            reply.error(e);
            return;
        }
        let (Some(name), Some(target)) = (name.to_str(), link.to_str()) else {
            reply.error(Errno::EINVAL);
            return;
        };
        let mut manifest = self.runtime.manifest.lock().unwrap();
        match self.create_symlink(
            &mut manifest,
            id_of(parent),
            name,
            target,
            owner.uid,
            owner.gid,
        ) {
            Ok(entry) => reply.entry(&TTL_ZERO, &attr_of(&entry), Generation(0)),
            Err(e) => reply.error(e),
        }
    }

    /// シンボリックリンクのリンク先読み取り。
    fn readlink(&self, _req: &Request, ino: INodeNo, reply: ReplyData) {
        let manifest = self.runtime.manifest.lock().unwrap();
        match Self::readlink_target(&manifest, id_of(ino)) {
            Ok(target) => reply.data(target.as_bytes()),
            Err(e) => reply.error(e),
        }
    }

    /// ファイル削除（シャード実体も消す）。リンクは実体を持たないので、
    /// エントリを落とすだけで済む（同じ経路で扱える）。
    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        if let Err(e) = self.ensure_writable() {
            reply.error(e);
            return;
        }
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
        if target.kind == EntryKind::File {
            manifest.adjust_total_bytes(target.size, 0);
        }
        manifest.index_remove(&target);
        match self.persist(&mut manifest) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    /// ディレクトリ削除（空のときだけ）。
    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        if let Err(e) = self.ensure_writable() {
            reply.error(e);
            return;
        }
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
        manifest.index_remove(&target);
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
        if let Err(e) = self.ensure_writable() {
            reply.error(e);
            return;
        }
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
            Some(EntryKind::File) | Some(EntryKind::Symlink) => {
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
            // ファイルとリンクは「葉」同士で置き換え合える。ディレクトリが
            // 絡む場合は、相手の種別でエラーの意味が決まる（POSIX の素直な意味）。
            let src_is_dir = src.kind == EntryKind::Dir;
            let target_is_dir = target.kind == EntryKind::Dir;
            match (src_is_dir, target_is_dir) {
                (false, false) => {
                    delete_entry_chunks(&self.runtime, &target);
                    manifest.entries.remove(&target.id);
                    if target.kind == EntryKind::File {
                        manifest.adjust_total_bytes(target.size, 0);
                    }
                    manifest.index_remove(&target);
                }
                (true, true) => {
                    let has_children = manifest
                        .entries
                        .values()
                        .any(|e| e.parent == target.id && e.id != target.id);
                    if has_children {
                        reply.error(Errno::ENOTEMPTY);
                        return;
                    }
                    manifest.entries.remove(&target.id);
                    manifest.index_remove(&target);
                }
                (false, true) => {
                    reply.error(Errno::EISDIR);
                    return;
                }
                (true, false) => {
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
        manifest.index_move(src.id, src.parent, &src.name, newparent_id, newname);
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
        let mut manifest = self.runtime.manifest.lock().unwrap();
        let Some(entry) = manifest.entries.get(&id) else {
            reply.error(Errno::ENOENT);
            return;
        };
        if entry.kind != EntryKind::Dir {
            reply.error(Errno::ENOTDIR);
            return;
        }
        let parent_of = entry.parent;
        let mut listing: Vec<(u64, String, FileType)> = vec![
            (id, ".".to_string(), FileType::Directory),
            (parent_of, "..".to_string(), FileType::Directory),
        ];
        // 子一覧は索引経由（ID 昇順）。全エントリ走査はしない。
        let children: Vec<(u64, String, EntryKind)> = manifest
            .children(id)
            .iter()
            .map(|e| (e.id, e.name.clone(), e.kind))
            .collect();
        for (child_id, name, kind) in children {
            listing.push((
                child_id,
                name,
                match kind {
                    EntryKind::File => FileType::RegularFile,
                    EntryKind::Dir => FileType::Directory,
                    EntryKind::Symlink => FileType::Symlink,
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

    /// フラッシュ（ファイルハンドルを閉じるたびに呼ばれる）。
    ///
    /// 耐久性はジャーナルへの追記（とグループコミット）が担って
    /// いるため、ここでは反映の要求だけを立てて即座に返す。
    /// 同期的な全フラッシュは fsync とボリュームの close が担う。
    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _lock_owner: fuser::LockOwner,
        reply: ReplyEmpty,
    ) {
        self.runtime.journal.request_flush();
        reply.ok();
    }

    /// 同期。fsync を呼ぶ側の「ここまでは永続化したい」に応える
    /// 同期点：ジャーナルをコミット（fsync）し、続いてマニフェスト
    /// を即時保存する。実体への反映はその場では行わない（コミット
    /// 済みの記録は再 open 時の再生で必ず反映されるため、fsync の
    /// 保証はこれで満たせる。SHARD-WRITEBACK.md §1・§4）。
    /// 例外は未反映の直接書き込みがある場合で、そのときは反映
    /// まで完了させてからマニフェストを保存する
    /// （SHARD-DIRECT-WRITE-DESIGN.md §6）。
    /// 対象ファイル分だけではなくボリューム全体を対象にする
    /// （未反映の上限が小さいための単純化）。
    fn fsync(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        // 未反映の直接書き込みがある場合は、fsync の保証
        // （SHARD-DIRECT-WRITE-DESIGN.md §4.1・§6）を満たすため
        // 「コミット→反映まで完了→マニフェスト保存」を直列に
        // 行う。応答時点で、対象データは fsync 済みの実体として
        // 置き場にあり、マニフェストにも前進済みになる。
        if self.runtime.journal.has_unreflected_direct() {
            let result = self
                .runtime
                .commit_journal()
                .and_then(|_| self.runtime.flush_journal())
                .and_then(|_| self.runtime.flush_manifest());
            match result {
                Ok(()) => reply.ok(),
                Err(_) => reply.error(Errno::EIO),
            }
            return;
        }
        // コミットとマニフェスト保存は互いに依存しない（マニフェスト
        // が先に保存されても、チャンク情報は未反映のままで、再生が
        // 橋渡しする）。直列に行うと fsync の往復が2回分になるため、
        // 並行に発行して重ねる（同じジャーナルコミットに相乗り
        // できる場合もある）。
        let result = std::thread::scope(|scope| {
            let commit = scope.spawn(|| self.runtime.commit_journal());
            let manifest_result = self.runtime.flush_manifest();
            let commit_result = match commit.join() {
                Ok(result) => result,
                Err(_) => Err(anyhow::anyhow!("コミットスレッドが異常終了しました")),
            };
            commit_result.and(manifest_result)
        });
        match result {
            Ok(()) => reply.ok(),
            Err(_) => reply.error(Errno::EIO),
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use liru_cluster_common::config::AgentConfig;

    /// テスト用のエージェント設定を作る（shardstore 側のテストと同じ形）。
    fn temp_config() -> (std::path::PathBuf, AgentConfig) {
        let dir = shardstore::temp_dir_for_test();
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

    /// テスト用のデータ鍵（32 バイト固定値）。
    fn test_key() -> Vec<u8> {
        (0u8..32).collect()
    }

    /// リンク35件規模のツリーを作り、保存→読み戻し（再マウント相当）でも
    /// リンク先（相対・絶対）が一致すること、エラー系の切り分けを確認する。
    #[test]
    fn symlink_tree_survives_reload() {
        let (dir, config) = temp_config();
        let runtime = ShardRuntime::new_for_test(config.clone(), "vol-link", None);
        let fs = ShardFs {
            runtime: runtime.clone(),
        };
        let mut expected: Vec<(u64, String)> = Vec::new();
        {
            let mut manifest = runtime.manifest.lock().unwrap();
            // 既存機能の範囲で、置き場のディレクトリだけ先に作る。
            let add_dir = |manifest: &mut Manifest, parent: u64, name: &str| {
                let id = manifest.next_file_id;
                manifest.next_file_id += 1;
                manifest.entries.insert(
                    id,
                    ManifestEntry {
                        id,
                        parent,
                        name: name.to_string(),
                        kind: EntryKind::Dir,
                        size: 0,
                        mtime: 1,
                        chunks: Default::default(),
                        link_target: None,
                        chunk_bytes: 0,
                        uid: 0,
                        gid: 0,
                        mode: None,
                    },
                );
                id
            };
            let nm = add_dir(&mut manifest, shardstore::ROOT_FILE_ID, "node_modules");
            let bin = add_dir(&mut manifest, nm, ".bin");
            // 相対リンク34件＋絶対リンク1件。
            for i in 0..35u64 {
                let target = if i == 34 {
                    "/opt/tools/bin/cli.js".to_string()
                } else {
                    format!("../pkg-{i}/bin/cli.js")
                };
                let entry = fs
                    .create_symlink(&mut manifest, bin, &format!("link-{i}"), &target, 0, 0)
                    .expect("リンクを作れるはずです");
                assert_eq!(entry.kind, EntryKind::Symlink);
                assert_eq!(entry.size, target.len() as u64);
                let attr = attr_of(&entry);
                assert_eq!(attr.kind, FileType::Symlink);
                assert_eq!(attr.perm, 0o777);
                expected.push((entry.id, target));
            }
            // 同名は EEXIST、親がディレクトリでない場合は ENOTDIR。
            assert_eq!(
                fs.create_symlink(&mut manifest, bin, "link-0", "../x", 0, 0),
                Err(Errno::EEXIST)
            );
            let (link0_id, _) = expected[0];
            assert_eq!(
                fs.create_symlink(&mut manifest, link0_id, "nested", "../x", 0, 0),
                Err(Errno::ENOTDIR)
            );
            // その場の読み戻し。
            for (id, target) in &expected {
                assert_eq!(
                    ShardFs::readlink_target(&manifest, *id).as_deref(),
                    Ok(target.as_str())
                );
            }
            // ディレクトリへの readlink は EINVAL、無い ID は ENOENT。
            assert_eq!(ShardFs::readlink_target(&manifest, nm), Err(Errno::EINVAL));
            assert_eq!(
                ShardFs::readlink_target(&manifest, 999_999),
                Err(Errno::ENOENT)
            );
        }

        // マニフェストは書き戻し方式になったため、実体を読む前に
        // 同期保存する（永続化の同期点は fsync・close・複製同期）。
        runtime.flush_manifest().unwrap();

        // ディスク上のマニフェスト実体は平文 JSON（平文化以降）。
        let raw = std::fs::read(config.shard_manifest_path("vol-link")).unwrap();
        assert_eq!(raw.first(), Some(&b'{'));

        // 再マウント相当：マニフェストを読み直して、全リンクが戻ること。
        let loaded = shardstore::load_manifest(&config, "vol-link", None)
            .expect("マニフェストを読み戻せるはずです");
        assert_eq!(loaded.entries.len(), expected.len() + 3); // ルート＋2ディレクトリ＋リンク群
        for (id, target) in &expected {
            assert_eq!(
                ShardFs::readlink_target(&loaded, *id).as_deref(),
                Ok(target.as_str())
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// パーミッション保持：保持値が属性へ提示され、旧形式（保持値
    /// なし）は従来の既定に倒れること（SHARD-PERMISSIONS.md）。
    #[test]
    fn attr_presents_stored_permissions() {
        let mut entry = ManifestEntry {
            id: 5,
            parent: shardstore::ROOT_FILE_ID,
            name: "data".to_string(),
            kind: EntryKind::Dir,
            size: 0,
            mtime: 1,
            chunks: Default::default(),
            link_target: None,
            chunk_bytes: 0,
            uid: 999,
            gid: 999,
            mode: Some(0o700),
        };
        let attr = attr_of(&entry);
        assert_eq!(attr.uid, 999);
        assert_eq!(attr.gid, 999);
        assert_eq!(attr.perm, 0o700);

        // 旧マニフェスト由来（保持値なし）は従来どおり root・種別既定。
        entry.uid = 0;
        entry.gid = 0;
        entry.mode = None;
        let attr = attr_of(&entry);
        assert_eq!(attr.uid, 0);
        assert_eq!(attr.gid, 0);
        assert_eq!(attr.perm, 0o755);
        entry.kind = EntryKind::File;
        assert_eq!(attr_of(&entry).perm, 0o644);
    }

    /// パーミッション保持：作成時の記録と setattr 相当の変更が、
    /// マニフェストの保存→読み戻し（再マウント相当）を越えて
    /// 保持されること。変更は setattr と同じくエントリを書き換えて
    /// `persist` の経路に乗せる形で模す。
    #[test]
    fn permissions_survive_manifest_reload() {
        let (dir, config) = temp_config();
        let runtime = ShardRuntime::new_for_test(config.clone(), "vol-perm", None);
        let fs = ShardFs {
            runtime: runtime.clone(),
        };
        let (dir_id, file_id) = {
            let mut manifest = runtime.manifest.lock().unwrap();
            let dir_id = manifest.next_file_id;
            manifest.next_file_id += 1;
            manifest.entries.insert(
                dir_id,
                ManifestEntry {
                    id: dir_id,
                    parent: shardstore::ROOT_FILE_ID,
                    name: "data".to_string(),
                    kind: EntryKind::Dir,
                    size: 0,
                    mtime: 1,
                    chunks: Default::default(),
                    link_target: None,
                    chunk_bytes: 0,
                    uid: 999,
                    gid: 999,
                    mode: Some(0o700),
                },
            );
            let file_id = manifest.next_file_id;
            manifest.next_file_id += 1;
            manifest.entries.insert(
                file_id,
                ManifestEntry {
                    id: file_id,
                    parent: dir_id,
                    name: "PG_VERSION".to_string(),
                    kind: EntryKind::File,
                    size: 3,
                    mtime: 1,
                    chunks: Default::default(),
                    link_target: None,
                    chunk_bytes: 0,
                    uid: 999,
                    gid: 999,
                    mode: Some(0o600),
                },
            );
            fs.persist(&mut manifest).unwrap();
            (dir_id, file_id)
        };
        runtime.flush_manifest().unwrap();
        let loaded = shardstore::load_manifest(&config, "vol-perm", None)
            .expect("マニフェストを読み戻せるはずです");
        assert_eq!(loaded.entries[&dir_id].uid, 999);
        assert_eq!(loaded.entries[&dir_id].perm_mode(), 0o700);
        assert_eq!(loaded.entries[&file_id].gid, 999);
        assert_eq!(loaded.entries[&file_id].perm_mode(), 0o600);

        // setattr 相当の変更（chmod 0750・chown 1000:1000）も
        // 同じ経路で保持されること。
        {
            let mut manifest = runtime.manifest.lock().unwrap();
            let entry = manifest.entries.get_mut(&dir_id).unwrap();
            entry.mode = Some(0o750);
            entry.uid = 1000;
            entry.gid = 1000;
            fs.persist(&mut manifest).unwrap();
        }
        runtime.flush_manifest().unwrap();
        let loaded = shardstore::load_manifest(&config, "vol-perm", None)
            .expect("マニフェストを読み戻せるはずです");
        assert_eq!(loaded.entries[&dir_id].uid, 1000);
        assert_eq!(loaded.entries[&dir_id].gid, 1000);
        assert_eq!(loaded.entries[&dir_id].perm_mode(), 0o750);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// テスト用のファイルエントリを 1 件入れる。
    fn insert_file_entry(manifest: &mut Manifest, id: u64, size: u64) {
        manifest.entries.insert(
            id,
            ManifestEntry {
                id,
                parent: shardstore::ROOT_FILE_ID,
                name: format!("f{id}"),
                kind: EntryKind::File,
                size,
                mtime: 1,
                chunks: Default::default(),
                link_target: None,
                chunk_bytes: 0,
                uid: 0,
                gid: 0,
                mode: None,
            },
        );
    }

    /// ライトバック：書き込みはジャーナルにだけ入り、マニフェストの
    /// チャンク情報は反映まで進まないこと。読みは未反映でも最新が
    /// 返ること。反映後は実体から読めること。
    #[test]
    fn writeback_defers_manifest_until_reflect() {
        let (dir, config) = temp_config();
        let runtime = ShardRuntime::new_for_test(config.clone(), "vol-wb", None);
        let data = vec![9u8; 4096];
        {
            let mut manifest = runtime.manifest.lock().unwrap();
            insert_file_entry(&mut manifest, 1, data.len() as u64);
            store_chunk(&runtime, &mut manifest, 1, 0, &data).unwrap();
            // 反映前：マニフェストにチャンク情報は無い。dirty は 1 件。
            assert!(manifest.entries[&1].chunks.is_empty());
        }
        assert_eq!(runtime.journal_stats().chunks, 1);
        // 未反映でも読みは最新を返す（ジャーナル優先）。
        let read =
            read_chunk_logical(&runtime, 1, data.len() as u64, SHARD_SIZE_BYTES, 0, None).unwrap();
        assert_eq!(read, data);
        // 反映するとマニフェストへ進み、実体から読める。
        runtime.reflect_pending().unwrap();
        assert_eq!(runtime.journal_stats().chunks, 0);
        let meta = {
            let manifest = runtime.manifest.lock().unwrap();
            manifest.entries[&1].chunks[&0].clone()
        };
        let stored = shardstore::get_chunk(&config, "vol-wb", 1, 0, &meta, data.len() as u64, None)
            .unwrap()
            .expect("反映後は実体があるはず");
        assert_eq!(stored, data);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 直接書き込み：大きい区分のファイルでは、実体はジャーナル
    /// ではなくステージングへ入り、マニフェストは反映まで進まない
    /// こと。反映はコミット済みの記録まで（順序の門）で、コミット
    /// 前の反映では進まず、コミット後に実体へ繰り入れられること。
    #[test]
    fn direct_write_defers_until_commit_then_reflects() {
        let (dir, config) = temp_config();
        let runtime = ShardRuntime::new_for_test(config.clone(), "vol-direct", None);
        let tier = 1024 * 1024u64;
        let data: Vec<u8> = (0..tier as u32).map(|i| (i % 253) as u8).collect();
        {
            let mut manifest = runtime.manifest.lock().unwrap();
            insert_file_entry_sized(&mut manifest, 1, data.len() as u64, tier);
            store_chunk(&runtime, &mut manifest, 1, 0, &data).unwrap();
            assert!(manifest.entries[&1].chunks.is_empty());
        }
        assert_eq!(runtime.journal_stats().chunks, 1);
        // 実体はステージングにあり、置き場にはまだ無い。
        assert!(config.shard_staging_path("vol-direct", 1, 0).exists());
        assert!(!config.shard_chunk_path("vol-direct", 1, 0).exists());
        // 未反映でも読みは最新を返す（ステージング／キャッシュ）。
        let read = read_chunk_logical(&runtime, 1, data.len() as u64, tier, 0, None).unwrap();
        assert_eq!(read, data);
        // 順序の門：コミット前の反映では進まない。
        runtime.reflect_pending().unwrap();
        {
            let manifest = runtime.manifest.lock().unwrap();
            assert!(manifest.entries[&1].chunks.is_empty());
        }
        assert!(config.shard_staging_path("vol-direct", 1, 0).exists());
        // コミット→反映で繰り入れられ、マニフェストも進む。
        runtime.journal.commit().unwrap();
        runtime.reflect_pending().unwrap();
        assert_eq!(runtime.journal_stats().chunks, 0);
        assert!(!config.shard_staging_path("vol-direct", 1, 0).exists());
        let meta = {
            let manifest = runtime.manifest.lock().unwrap();
            manifest.entries[&1].chunks[&0].clone()
        };
        let stored =
            shardstore::get_chunk(&config, "vol-direct", 1, 0, &meta, data.len() as u64, None)
                .unwrap()
                .expect("反映後は実体があるはず");
        assert_eq!(stored, data);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 直接書き込みの異常終了の模擬：反映前に落ちても、ステージング
    /// とジャーナルの再生で戻ること。
    #[test]
    fn direct_write_replay_recovers() {
        let (dir, config) = temp_config();
        let tier = 1024 * 1024u64;
        let data: Vec<u8> = (0..tier as u32).map(|i| (i % 239) as u8).collect();
        // 1 代目：書いてコミットし、反映せずに落とす。
        {
            let runtime = ShardRuntime::new_for_test(config.clone(), "vol-dcrash", None);
            let mut manifest = runtime.manifest.lock().unwrap();
            insert_file_entry_sized(&mut manifest, 1, data.len() as u64, tier);
            store_chunk(&runtime, &mut manifest, 1, 0, &data).unwrap();
            runtime.journal.commit().unwrap();
        }
        // ジャーナルを再生すると DirectPut が戻る。
        let path = config.shard_journal_path("vol-dcrash");
        let (_epoch, records, truncated) = crate::shardjournal::Journal::replay(&path).unwrap();
        assert!(!truncated);
        assert_eq!(records.len(), 1);
        assert!(matches!(
            records[0],
            crate::shardjournal::JournalRecord::DirectPut { .. }
        ));
        // 2 代目：取り込んで反映すると、実体へ繰り入れられる
        // （ステージングは同じ設定の置き場に残っている）。
        let runtime = ShardRuntime::new_for_test(config.clone(), "vol-dcrash", None);
        {
            let mut manifest = runtime.manifest.lock().unwrap();
            insert_file_entry_sized(&mut manifest, 1, data.len() as u64, tier);
        }
        runtime.journal.adopt(records).unwrap();
        runtime.reflect_pending().unwrap();
        let meta = {
            let manifest = runtime.manifest.lock().unwrap();
            manifest.entries[&1].chunks[&0].clone()
        };
        let stored =
            shardstore::get_chunk(&config, "vol-dcrash", 1, 0, &meta, data.len() as u64, None)
                .unwrap()
                .expect("再生の反映後は実体があるはず");
        assert_eq!(stored, data);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 異常終了の模擬：反映前に落ちた書き込みが、ジャーナルの
    /// 再生（replay → adopt → reflect）で戻ること。
    #[test]
    fn writeback_replay_recovers_unreflected_writes() {
        let (dir, config) = temp_config();
        let data = vec![5u8; 2048];
        // 1 代目：書き込んで、反映せずに落とす（ジャーナルファイル
        // だけが残る）。
        {
            let runtime = ShardRuntime::new_for_test(config.clone(), "vol-crash", None);
            let mut manifest = runtime.manifest.lock().unwrap();
            insert_file_entry(&mut manifest, 1, data.len() as u64);
            store_chunk(&runtime, &mut manifest, 1, 0, &data).unwrap();
            runtime.journal.commit().unwrap();
        }
        // ジャーナルファイルから再生する（open_runtime の手順）。
        let path = config.shard_journal_path("vol-crash");
        let (epoch, records, truncated) = crate::shardjournal::Journal::replay(&path).unwrap();
        assert!(!truncated);
        assert_eq!(records.len(), 1);
        // 2 代目：新しいジャーナルへ取り込むと、記録が表に見える
        // （open_runtime はこの後 reflect_pending で反映まで行う。
        // 反映自体の検証は writeback_defers_manifest_until_reflect、
        // open 経路全体の検証は実機の kill テストが担う）。
        let journal2 = crate::shardjournal::Journal::create(
            &config.shard_journal_path("vol-crash2"),
            epoch + 1,
        )
        .unwrap();
        journal2.adopt(records).unwrap();
        assert!(matches!(
            journal2.latest_chunk(1, 0),
            Some(LatestChunk::Put { .. })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// テスト用のファイルエントリを、シャード大きさ指定で入れる。
    fn insert_file_entry_sized(manifest: &mut Manifest, id: u64, size: u64, chunk_bytes: u64) {
        insert_file_entry(manifest, id, size);
        if let Some(entry) = manifest.entries.get_mut(&id) {
            entry.chunk_bytes = chunk_bytes;
        }
    }

    /// シャード大きさの区分の境界（第4弾）。
    #[test]
    fn large_chunk_tier_boundaries() {
        assert_eq!(large_chunk_tier(0), None);
        assert_eq!(large_chunk_tier(512 * 1024), None);
        assert_eq!(large_chunk_tier(1024 * 1024 - 1), None);
        assert_eq!(large_chunk_tier(1024 * 1024), Some(1024 * 1024));
        assert_eq!(large_chunk_tier(2 * 1024 * 1024 - 1), Some(1024 * 1024));
        assert_eq!(large_chunk_tier(2 * 1024 * 1024), Some(2 * 1024 * 1024));
        assert_eq!(large_chunk_tier(4 * 1024 * 1024), Some(2 * 1024 * 1024));
    }

    /// 大きいシャードのファイルと従来の 512KiB のファイルが、
    /// 同じボリュームに混在して往復すること（第4弾）。
    ///
    /// 5MiB を 2MiB 区分で 3 シャード（2MiB＋2MiB＋1MiB）に切り、
    /// 600KiB を従来区分で 2 シャードに切って、両方とも
    /// 反映→読み戻しで一致することを確かめる。実体の件数も
    /// 区分どおり（3 件と 2 件）になる。
    #[test]
    fn large_and_legacy_chunks_coexist() {
        let (dir, config) = temp_config();
        let runtime = ShardRuntime::new_for_test(config.clone(), "vol-mix", None);
        // 大きいファイル（2MiB 区分）：中身は位置が分かる模様にする。
        let big: Vec<u8> = (0..5 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
        // 従来ファイル（512KiB 区分）。
        let small: Vec<u8> = (0..600 * 1024u32).map(|i| (i % 241) as u8).collect();
        {
            let mut manifest = runtime.manifest.lock().unwrap();
            insert_file_entry_sized(&mut manifest, 2, big.len() as u64, 2 * 1024 * 1024);
            insert_file_entry(&mut manifest, 1, small.len() as u64);
            for (index, slice) in [
                &big[0..2 * 1024 * 1024],
                &big[2 * 1024 * 1024..4 * 1024 * 1024],
                &big[4 * 1024 * 1024..],
            ]
            .iter()
            .enumerate()
            {
                store_chunk(&runtime, &mut manifest, 2, index as u64, slice).unwrap();
            }
            store_chunk(&runtime, &mut manifest, 1, 0, &small[..512 * 1024]).unwrap();
            store_chunk(&runtime, &mut manifest, 1, 1, &small[512 * 1024..]).unwrap();
        }
        // 大きいファイル分は直接書き込み（DirectPut）になるため、
        // 反映の前にジャーナルをコミットする（順序の門。
        // SHARD-DIRECT-WRITE-DESIGN.md §2）。
        runtime.journal.commit().unwrap();
        runtime.reflect_pending().unwrap();
        // マニフェストの記録件数と、論理長の導出が区分どおりか。
        {
            let manifest = runtime.manifest.lock().unwrap();
            assert_eq!(manifest.entries[&2].chunks.len(), 3);
            assert_eq!(manifest.entries[&1].chunks.len(), 2);
            assert_eq!(manifest.entries[&2].chunk_size(), 2 * 1024 * 1024);
            assert_eq!(manifest.entries[&1].chunk_size(), SHARD_SIZE_BYTES);
        }
        assert_eq!(
            chunk_logical_len(big.len() as u64, 2, 2 * 1024 * 1024),
            1024 * 1024
        );
        assert_eq!(
            chunk_logical_len(small.len() as u64, 1, SHARD_SIZE_BYTES),
            88 * 1024
        );
        // 読み戻し（反映後の実体から）が両方とも一致する。
        let mut back_big = Vec::new();
        for index in 0..3u64 {
            let meta = {
                let manifest = runtime.manifest.lock().unwrap();
                manifest.entries[&2].chunks[&index].clone()
            };
            let logical = read_chunk_logical(
                &runtime,
                2,
                big.len() as u64,
                2 * 1024 * 1024,
                index,
                Some(&meta),
            )
            .unwrap();
            back_big.extend_from_slice(&logical);
        }
        assert_eq!(back_big, big);
        let mut back_small = Vec::new();
        for index in 0..2u64 {
            let meta = {
                let manifest = runtime.manifest.lock().unwrap();
                manifest.entries[&1].chunks[&index].clone()
            };
            let logical = read_chunk_logical(
                &runtime,
                1,
                small.len() as u64,
                SHARD_SIZE_BYTES,
                index,
                Some(&meta),
            )
            .unwrap();
            back_small.extend_from_slice(&logical);
        }
        assert_eq!(back_small, small);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 反映の並列化（第4弾）：Put の連続区間に Remove／FileDrop の
    /// 柵が混ざっても、最終状態が通し番号順の意味どおりになること。
    /// あわせて、同じシャードへの連続書き込みは最新の版だけが
    /// 実体になること（上書き済みの反映は飛ばされる）。
    #[test]
    fn reflect_mixed_batch_keeps_order_semantics() {
        let (dir, config) = temp_config();
        let runtime = ShardRuntime::new_for_test(config.clone(), "vol-par", None);
        let data_a = vec![1u8; 2048];
        let data_b = vec![2u8; 2048];
        let data_b2 = vec![3u8; 2048];
        let data_c = vec![4u8; 2048];
        {
            let mut manifest = runtime.manifest.lock().unwrap();
            insert_file_entry(&mut manifest, 1, 4096);
            insert_file_entry(&mut manifest, 2, 2048);
            // ファイル1：シャード0・1を書く。1 は続けて上書きする。
            store_chunk(&runtime, &mut manifest, 1, 0, &data_a).unwrap();
            store_chunk(&runtime, &mut manifest, 1, 1, &data_b).unwrap();
            store_chunk(&runtime, &mut manifest, 1, 1, &data_b2).unwrap();
            // ファイル2：書いてから丸ごと破棄する（FileDrop の柵）。
            store_chunk(&runtime, &mut manifest, 2, 0, &data_c).unwrap();
            let entry2 = manifest.entries[&2].clone();
            delete_entry_chunks(&runtime, &entry2);
            // ファイル1のシャード1を取り消す（Remove の柵）。
            runtime
                .journal
                .append(crate::shardjournal::JournalRecord::Remove {
                    file_id: 1,
                    index: 1,
                })
                .unwrap();
        }
        runtime.reflect_pending().unwrap();
        assert_eq!(runtime.journal_stats().chunks, 0);
        // ファイル1：シャード0だけが残り、中身は A。シャード1は
        // 上書き→取り消しの順序どおり消えている。
        {
            let manifest = runtime.manifest.lock().unwrap();
            assert_eq!(manifest.entries[&1].chunks.len(), 1);
            assert!(manifest.entries[&1].chunks.contains_key(&0));
        }
        let stored_a = shardstore::get_chunk_raw(&config, "vol-par", 1, 0)
            .unwrap()
            .expect("シャード0の実体があるはず");
        assert_eq!(stored_a, data_a);
        assert!(
            shardstore::get_chunk_raw(&config, "vol-par", 1, 1)
                .unwrap()
                .is_none(),
            "取り消したシャードの実体は残らないはず"
        );
        // ファイル2：FileDrop で実体が残らない。
        assert!(
            shardstore::get_chunk_raw(&config, "vol-par", 2, 0)
                .unwrap()
                .is_none(),
            "破棄したファイルの実体は残らないはず"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 第2弾プロファイル用の単体ベンチ（通常のテスト実行では回さない）。
    ///
    /// 小ファイル経路の内訳を分けるため、チャンク読み（キャッシュ
    /// 命中／不一致）、チャンク書き、マニフェストの名前引きと複製を
    /// 個別に計る。FUSE 往復は含まない（実機側の数字と突き合わせる）。
    #[test]
    #[ignore]
    fn profile_small_file_paths() {
        let (dir, config) = temp_config();
        let runtime = ShardRuntime::new_for_test(config.clone(), "vol-prof", None);
        let data = vec![7u8; 1024];
        {
            let mut manifest = runtime.manifest.lock().unwrap();
            manifest.entries.insert(
                1,
                ManifestEntry {
                    id: 1,
                    parent: shardstore::ROOT_FILE_ID,
                    name: "f".to_string(),
                    kind: EntryKind::File,
                    size: data.len() as u64,
                    mtime: 1,
                    chunks: Default::default(),
                    link_target: None,
                    chunk_bytes: 0,
                    uid: 0,
                    gid: 0,
                    mode: None,
                },
            );
            store_chunk(&runtime, &mut manifest, 1, 0, &data).unwrap();
        }
        let entry = runtime
            .manifest
            .lock()
            .unwrap()
            .entries
            .get(&1)
            .cloned()
            .unwrap();

        let n_hit = 20_000;
        let start = std::time::Instant::now();
        let mut total = 0usize;
        for _ in 0..n_hit {
            total += read_chunk_logical(
                &runtime,
                1,
                entry.size,
                SHARD_SIZE_BYTES,
                0,
                entry.chunks.get(&0),
            )
            .unwrap()
            .len();
        }
        eprintln!(
            "read hit: {n_hit} ops in {:?} ({:.0} ops/s)",
            start.elapsed(),
            n_hit as f64 / start.elapsed().as_secs_f64()
        );
        assert_eq!(total, n_hit * data.len());

        let n_miss = 2_000;
        let start = std::time::Instant::now();
        for _ in 0..n_miss {
            runtime.chunk_cache.lock().unwrap().remove(1, 0);
            let _ = read_chunk_logical(
                &runtime,
                1,
                entry.size,
                SHARD_SIZE_BYTES,
                0,
                entry.chunks.get(&0),
            )
            .unwrap();
        }
        eprintln!(
            "read miss: {n_miss} ops in {:?} ({:.0} ops/s)",
            start.elapsed(),
            n_miss as f64 / start.elapsed().as_secs_f64()
        );

        let n_write = 2_000;
        let start = std::time::Instant::now();
        {
            let mut manifest = runtime.manifest.lock().unwrap();
            for _ in 0..n_write {
                store_chunk(&runtime, &mut manifest, 1, 0, &data).unwrap();
            }
        }
        eprintln!(
            "store chunk 1KiB: {n_write} ops in {:?} ({:.0} ops/s)",
            start.elapsed(),
            n_write as f64 / start.elapsed().as_secs_f64()
        );

        // 1万エントリでの名前引きと、マニフェスト複製（保存スレッドの
        // スナップショット）の費用。
        let mut big = Manifest::new_empty();
        for i in 1..=10_000u64 {
            big.entries.insert(
                i,
                ManifestEntry {
                    id: i,
                    parent: shardstore::ROOT_FILE_ID,
                    name: format!("f{i}"),
                    kind: EntryKind::File,
                    size: 1024,
                    mtime: 1,
                    chunks: Default::default(),
                    link_target: None,
                    chunk_bytes: 0,
                    uid: 0,
                    gid: 0,
                    mode: None,
                },
            );
        }
        let n_lookup = 20_000;
        let start = std::time::Instant::now();
        for _ in 0..n_lookup {
            assert!(big.child(shardstore::ROOT_FILE_ID, "f10000").is_some());
            assert!(big.child(shardstore::ROOT_FILE_ID, "nope").is_none());
        }
        eprintln!(
            "child lookup x2: {n_lookup} iters in {:?} ({:.0} iters/s)",
            start.elapsed(),
            n_lookup as f64 / start.elapsed().as_secs_f64()
        );
        let n_clone = 50;
        let start = std::time::Instant::now();
        for _ in 0..n_clone {
            let _ = big.clone();
        }
        eprintln!(
            "manifest clone 10k entries: {n_clone} ops in {:?} ({:.1} ms/op)",
            start.elapsed(),
            start.elapsed().as_secs_f64() * 1000.0 / n_clone as f64
        );
        let start = std::time::Instant::now();
        for _ in 0..n_clone {
            let _ = big.persistence_snapshot();
        }
        eprintln!(
            "manifest snapshot 10k entries: {n_clone} ops in {:?} ({:.1} ms/op)",
            start.elapsed(),
            start.elapsed().as_secs_f64() * 1000.0 / n_clone as f64
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
