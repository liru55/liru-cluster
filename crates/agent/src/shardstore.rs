//! シャード実体の保存層（フェーズ3後半：シャード層）。
//!
//! 役割は「シャード実体とマニフェストを、ノードのディスクへ
//! 読み書きする」ことに絞る。FUSE の提示（`shardfs`）と、複製の
//! やり取り（`shard`）は、この層の上に乗る。
//!
//! 形（DESIGN.md 第5.2節。暗号化は 2026-12-12 の決定で撤去、
//! ENCRYPTION-REMOVAL.md）：
//! - ボリュームの実体は、ファイルごとのシャード大きさ（既定は
//!   512KiB＝[`SHARD_SIZE_BYTES`]、大きいファイルでは 1MiB／2MiB。
//!   第4弾で導入、[`ManifestEntry::chunk_size`]）単位に切る。
//! - シャードはファイルごとに連番のファイル ID を持ち、ファイル内の
//!   通し番号（インデックス）で並ぶ。実体ファイルは
//!   `<volumes_dir>/.shards/<名前>/<ファイルID>/<番号>.shard`。
//! - シャードの中身は平文そのもの。完全性は、マニフェストに持つ
//!   実体の SHA-256（[`ChunkMeta`]）との照合で担保する。
//! - ファイル構成（名前・大きさ・各シャードの版とハッシュ）は
//!   マニフェストに持ち、JSON のまま
//!   `<volumes_dir>/.shardmeta/<名前>.enc` に置く（ファイル名の
//!   `.enc` は暗号化時代の名残で、退避 tar のパスと揃えるために
//!   残している。中身は平文 JSON）。
//! - 複製ノードは実体をそのまま保持する（主・複製で同じ形式）。
//!
//! 移行期間の読み：平文化より前の実体（ノンス＋暗号文）と暗号化
//! マニフェストが残っているボリュームについては、open 時に渡される
//! 移行用鍵で復号して読める（[`decode_chunk_blob`] と
//! [`load_manifest`]）。新規の書き込みは常に平文。

use anyhow::{anyhow, Context, Result};
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;

use liru_cluster_common::config::AgentConfig;
use liru_cluster_common::types::{
    ShardChunkDelete, ShardHeldChunk, ShardListResponse, SHARD_MAX_BYTES, SHARD_SIZE_BYTES,
};

/// XChaCha20-Poly1305 のノンス長（バイト）。
const NONCE_BYTES: usize = 24;

/// XChaCha20-Poly1305 の認証タグ長（バイト）。
const TAG_BYTES: usize = 16;

/// 実体が平文より大きくなる分（バイト）。
/// 平文化（2026-12-12）以降は 0（実体＝平文）。移行前の暗号形式では
/// ノンス＋タグで 40 バイトだった。分布表示の集計で使う。
pub const BLOB_OVERHEAD_BYTES: u64 = 0;

/// 移行前の暗号形式の実体が平文より大きくなる分（バイト）。
/// 読み側の形式判別（平文長＋この値なら暗号形式）と、移行の
/// 分類にだけ使う。
pub const LEGACY_BLOB_OVERHEAD_BYTES: u64 = (NONCE_BYTES + TAG_BYTES) as u64;

/// ファイルサイズとシャード番号から、そのシャードの平文長を導出する。
///
/// シャードはオフセット基準の密な分割（番号 = オフセット /
/// そのファイルのシャード大きさ）で、書き込み経路は各シャードの
/// 平文長を「そのシャードの範囲内でファイルサイズが届いている
/// 所まで」に保つ。そのため現在のファイルサイズから正確に復元
/// できる（最終シャードだけが短い）。
/// `chunk_bytes` はそのファイルのシャード大きさ
/// （[`ManifestEntry::chunk_size`]）。
pub fn chunk_plaintext_len(file_size: u64, index: u64, chunk_bytes: u64) -> u64 {
    let start = index.saturating_mul(chunk_bytes);
    file_size.saturating_sub(start).min(chunk_bytes)
}

/// ファイルサイズとシャード番号から、実体の大きさを導出する。
/// ディスク上のシャードファイルの長さと一致する（平文化以降は
/// 平文長そのもの。移行前の暗号形式の実体は +40 バイトだったため、
/// 移行期間中の未移行チャンクでは実ファイルより小さく出る）。
pub fn chunk_stored_len(file_size: u64, index: u64, chunk_bytes: u64) -> u64 {
    chunk_plaintext_len(file_size, index, chunk_bytes) + BLOB_OVERHEAD_BYTES
}

/// ルートディレクトリのファイル ID。実ファイルは 1 から振る。
pub const ROOT_FILE_ID: u64 = 0;

/// `/dev/urandom` から乱数バイト列を取る。
fn random_bytes(len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    std::fs::File::open("/dev/urandom")
        .context("乱数源を開けません")?
        .read_exact(&mut buf)
        .context("乱数の読み取りに失敗しました")?;
    Ok(buf)
}

/// バイト列の SHA-256 を 16 進文字列で返す。
pub fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// シャードの追加認証データ（AAD）。暗号文と位置を結び付ける。
fn chunk_aad(volume: &str, file_id: u64, index: u64) -> Vec<u8> {
    format!("liru-cluster-shard:{}:{}:{}", volume, file_id, index).into_bytes()
}

/// マニフェストの追加認証データ（AAD）。
fn manifest_aad(volume: &str) -> Vec<u8> {
    format!("liru-cluster-manifest:{}", volume).into_bytes()
}

/// データ鍵で平文を暗号化し、「ノンス＋暗号文」のバイト列を返す。
///
/// 平文化（2026-12-12）以降、本番経路では使わない。移行前の形式の
/// 実体をテストで作るためにだけ残す（復号側は [`decrypt_blob`]）。
#[cfg(test)]
fn encrypt_blob(key: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher =
        XChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("データ鍵の長さが不正です"))?;
    let nonce_bytes = random_bytes(NONCE_BYTES)?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| anyhow!("暗号化に失敗しました"))?;
    let mut blob = nonce_bytes;
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

/// テスト用：移行前の暗号形式のチャンク実体を作る。
#[cfg(test)]
pub(crate) fn encrypt_legacy_chunk_for_test(
    key: &[u8],
    volume: &str,
    file_id: u64,
    index: u64,
    plaintext: &[u8],
) -> Vec<u8> {
    encrypt_blob(key, &chunk_aad(volume, file_id, index), plaintext).expect("テスト用暗号化に失敗")
}

/// 移行前の暗号形式のチャンク実体を復号する（平文移行専用の入口）。
///
/// AAD の組み立てはこの層の内側に閉じる。復号のタグ検証が、
/// 変換前の内容の完全性証明になる（ENCRYPTION-REMOVAL.md §1）。
pub fn decrypt_legacy_chunk(
    key: &[u8],
    volume: &str,
    file_id: u64,
    index: u64,
    blob: &[u8],
) -> Result<Vec<u8>> {
    decrypt_blob(key, &chunk_aad(volume, file_id, index), blob)
}

/// 「ノンス＋暗号文」のバイト列を復号する。
fn decrypt_blob(key: &[u8], aad: &[u8], blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() <= NONCE_BYTES {
        anyhow::bail!("暗号化データが短すぎます");
    }
    let (nonce_bytes, ciphertext) = blob.split_at(NONCE_BYTES);
    let cipher =
        XChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("データ鍵の長さが不正です"))?;
    cipher
        .decrypt(
            XNonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| anyhow!("復号に失敗しました（改ざんか鍵違い）"))
}

/// マニフェスト内のエントリ種別。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    /// 通常ファイル。
    File,
    /// ディレクトリ。
    Dir,
    /// シンボリックリンク（リンク先はエントリの `link_target` に持つ）。
    Symlink,
}

/// シャード 1 個分のマニフェスト記録。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkMeta {
    /// 版。書き込むたびに 1 増える。
    pub version: u64,
    /// 実体の SHA-256（16 進）。平文化以降は平文そのもののハッシュ。
    /// 複製ノードの保持分と突き合わせて、同期済みかを判定する。
    pub hash: String,
}

/// マニフェスト内のエントリ（ファイルまたはディレクトリ）1 件分。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ManifestEntry {
    /// ファイル ID。
    pub id: u64,
    /// 親ディレクトリのファイル ID。
    pub parent: u64,
    /// 名前（パス区切りを含まない 1 要素）。
    pub name: String,
    /// 種別。
    pub kind: EntryKind,
    /// ファイルの大きさ（バイト）。ディレクトリでは 0。
    #[serde(default)]
    pub size: u64,
    /// 更新時刻（UNIX 秒）。
    #[serde(default)]
    pub mtime: i64,
    /// シャードの記録（インデックス→記録）。ファイルだけが持つ。
    #[serde(default)]
    pub chunks: BTreeMap<u64, ChunkMeta>,
    /// リンク先（シンボリックリンクだけが持つ）。相対・絶対の別は問わない。
    ///
    /// 旧形式（この項目が無い）マニフェストも読めるよう `default` を
    /// 付け、無い場合は「リンク先なし」として扱う。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
    /// このファイルのシャードの大きさ（バイト）。
    ///
    /// 第4弾（SHARD-OPTIMIZATION-4.md）で導入した、ファイルごとの
    /// 可変チャンク。従来は全ファイル一律 512KiB
    /// （[`SHARD_SIZE_BYTES`]）だったが、大きいファイルでは
    /// チャンク件数に比例する固定費（ジャーナルフレーム・実体
    /// ファイル作成・索引 DB 記録・fsync 共有分）が支配的になる
    /// ため、書き込みの様子から決めた大きさをファイルごとに持つ。
    /// 旧マニフェストには無いため `default`（0）で読み、意味は
    /// [`ManifestEntry::chunk_size`] が「0 なら従来の 512KiB」と
    /// 解釈する。一度決めた大きさはファイルの生存中は変えない
    /// （番号＝オフセットの対応がファイル内で一貫するためで、
    /// ジャーナルの未反映分や複製との間で番号の意味がずれない）。
    #[serde(default)]
    pub chunk_bytes: u64,
    /// 所有者のユーザー ID。
    ///
    /// パーミッション保持（SHARD-PERMISSIONS.md）で導入した。
    /// 旧マニフェストには無いため `default`（0＝root）で読み、
    /// 従来の提示（全エントリが root 所有）と一致させる。
    #[serde(default)]
    pub uid: u32,
    /// 所有者のグループ ID。`uid` と同じ扱い（旧形式は 0）。
    #[serde(default)]
    pub gid: u32,
    /// パーミッションビット（0o7777 の範囲。suid／sgid／sticky を含む）。
    ///
    /// 旧マニフェストには無いため `None` で読み、提示時は種別ごとの
    /// 従来の既定に倒す（[`ManifestEntry::perm_mode`]）。`Option` なのは、
    /// 0o000 が正当なモードであり「未記録」と区別する必要があるため。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
}

impl ManifestEntry {
    /// このファイルのシャードの大きさ（バイト）。
    ///
    /// `chunk_bytes` が 0（旧マニフェスト由来・未設定）なら従来の
    /// 512KiB を返す。それ以外は記録どおりの値を返す。
    pub fn chunk_size(&self) -> u64 {
        if self.chunk_bytes == 0 {
            SHARD_SIZE_BYTES
        } else {
            self.chunk_bytes
        }
    }

    /// 提示用のパーミッションビット。
    ///
    /// 記録があればその値を、無ければ（旧マニフェスト由来なら）
    /// 種別ごとの従来の既定（ディレクトリ 0o755／ファイル 0o644／
    /// リンク 0o777）を返す。
    pub fn perm_mode(&self) -> u32 {
        self.mode.unwrap_or(match self.kind {
            EntryKind::Dir => 0o755,
            EntryKind::File => 0o644,
            EntryKind::Symlink => 0o777,
        }) & 0o7777
    }
}

/// 名前引き・子一覧の索引（マニフェストの派生データ。永続化しない）。
///
/// `entries` 全体を走査する名前引きは、ファイル数が増えると線形に
/// 遅くなるため、初回参照時に組み立てて使い回す。構造変更
/// （追加・削除・改名）のたびに `fresh` を落とし、次回参照時に
/// 組み直す（組み直し自体も全走査だが、変更なしの読み取り経路では
/// 払わずに済む）。
///
/// 名前引きは親 ID→（名前→ファイル ID）の二段にし、引く側は
/// `&str` のまま探せる（キー用の `String` を毎回作らない）。
#[derive(Debug, Clone, Default)]
struct ManifestIndex {
    /// 索引が現在の `entries` を反映しているか。
    fresh: bool,
    /// 親 ID→（名前→ファイル ID）。
    by_name: std::collections::HashMap<u64, std::collections::HashMap<String, u64>>,
    /// 親 ID→子のファイル ID 群（ID 昇順）。
    children: std::collections::HashMap<u64, Vec<u64>>,
}

/// ボリュームのマニフェスト全体。
///
/// そのまま JSON 化してディスクへ置く（平文化以降。移行前は
/// 暗号化して置いていた）。
/// `seq` は保存のたびに増え、古い保存との取り違え検出に使う。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    /// 保存の通し番号。
    #[serde(default)]
    pub seq: u64,
    /// 次に振るファイル ID。
    pub next_file_id: u64,
    /// 全エントリ（ファイル ID→エントリ）。ルート（ID 0）は必ずある。
    pub entries: BTreeMap<u64, ManifestEntry>,
    /// 名前引き・子一覧の索引（派生データ。永続化しない）。
    #[serde(skip)]
    index: ManifestIndex,
    /// 全ファイル容量の合計（派生データ。永続化しない）。
    ///
    /// 書き込みのたびに全エントリを走査して合計し直すのを避けるため、
    /// ロード時に再計算し、以後は大きさの変更箇所で差分を保つ。
    #[serde(skip)]
    total_bytes: u64,
}

/// マニフェストの同一性は永続化される中身（seq・next_file_id・entries）
/// だけで決まる。索引と容量合計は派生データなので比較に入れない。
impl PartialEq for Manifest {
    fn eq(&self, other: &Self) -> bool {
        self.seq == other.seq
            && self.next_file_id == other.next_file_id
            && self.entries == other.entries
    }
}

impl Manifest {
    /// 空のマニフェスト（ルートディレクトリだけ）を作る。
    pub fn new_empty() -> Self {
        let mut entries = BTreeMap::new();
        entries.insert(
            ROOT_FILE_ID,
            ManifestEntry {
                id: ROOT_FILE_ID,
                parent: ROOT_FILE_ID,
                name: String::new(),
                kind: EntryKind::Dir,
                size: 0,
                mtime: 0,
                chunks: BTreeMap::new(),
                link_target: None,
                chunk_bytes: 0,
                uid: 0,
                gid: 0,
                mode: None,
            },
        );
        Manifest {
            seq: 0,
            next_file_id: 1,
            entries,
            index: ManifestIndex::default(),
            total_bytes: 0,
        }
    }

    /// 索引を現在の `entries` から組み直す（古いときだけ）。
    fn ensure_index(&mut self) {
        if self.index.fresh {
            return;
        }
        let mut by_name: std::collections::HashMap<u64, std::collections::HashMap<String, u64>> =
            std::collections::HashMap::new();
        let mut children: std::collections::HashMap<u64, Vec<u64>> =
            std::collections::HashMap::new();
        for entry in self.entries.values() {
            if entry.id != entry.parent {
                by_name
                    .entry(entry.parent)
                    .or_default()
                    .insert(entry.name.clone(), entry.id);
                children.entry(entry.parent).or_default().push(entry.id);
            }
        }
        for ids in children.values_mut() {
            ids.sort_unstable();
        }
        self.index = ManifestIndex {
            fresh: true,
            by_name,
            children,
        };
    }

    /// 構造変更（エントリの追加・削除・改名）の通知。索引を古くする。
    ///
    /// 差分更新（`index_insert` など）で追随できない変更があった
    /// 場合の安全弁。次回参照時に組み直す。
    pub fn invalidate_index(&mut self) {
        self.index.fresh = false;
    }

    /// 索引へエントリ 1 件を差分追加する（追加の通知）。
    ///
    /// 索引が未構築なら何もしない（初回参照時にまとめて組む）。
    /// 変更のたびに索引全体を組み直すと、ファイル数に比例する
    /// 費用が 1 操作ごとに乗るため、通常の変更はこの差分で保つ。
    pub fn index_insert(&mut self, entry: &ManifestEntry) {
        if !self.index.fresh || entry.id == entry.parent {
            return;
        }
        self.index
            .by_name
            .entry(entry.parent)
            .or_default()
            .insert(entry.name.clone(), entry.id);
        let ids = self.index.children.entry(entry.parent).or_default();
        // 子一覧は ID 昇順を保つ。
        let pos = ids.binary_search(&entry.id).unwrap_or_else(|p| p);
        ids.insert(pos, entry.id);
    }

    /// 索引からエントリ 1 件を差分削除する（削除の通知）。
    pub fn index_remove(&mut self, entry: &ManifestEntry) {
        if !self.index.fresh || entry.id == entry.parent {
            return;
        }
        if let Some(names) = self.index.by_name.get_mut(&entry.parent) {
            names.remove(&entry.name);
        }
        if let Some(ids) = self.index.children.get_mut(&entry.parent) {
            ids.retain(|id| *id != entry.id);
        }
    }

    /// 索引上でエントリを移動／改名する（改名・移動の通知）。
    pub fn index_move(
        &mut self,
        entry_id: u64,
        old_parent: u64,
        old_name: &str,
        new_parent: u64,
        new_name: &str,
    ) {
        if !self.index.fresh {
            return;
        }
        if let Some(names) = self.index.by_name.get_mut(&old_parent) {
            names.remove(old_name);
        }
        self.index
            .by_name
            .entry(new_parent)
            .or_default()
            .insert(new_name.to_string(), entry_id);
        if old_parent != new_parent {
            if let Some(ids) = self.index.children.get_mut(&old_parent) {
                ids.retain(|id| *id != entry_id);
            }
            let ids = self.index.children.entry(new_parent).or_default();
            let pos = ids.binary_search(&entry_id).unwrap_or_else(|p| p);
            ids.insert(pos, entry_id);
        }
    }

    /// 索引経由で子エントリの ID を引く（名前は `&str` のまま探す）。
    fn child_id(&self, parent: u64, name: &str) -> Option<u64> {
        self.index.by_name.get(&parent)?.get(name).copied()
    }

    /// 子エントリを（親 ID, 名前）で引く。索引経由で定数時間。
    ///
    /// 索引が指す先が実物と食い違う場合（構造変更の通知漏れが
    /// あった場合）は、索引を組み直して引き直す安全側の確認も行う。
    pub fn child(&mut self, parent: u64, name: &str) -> Option<&ManifestEntry> {
        self.ensure_index();
        let id = self.child_id(parent, name)?;
        let consistent = self
            .entries
            .get(&id)
            .map(|entry| entry.parent == parent && entry.name == name)
            .unwrap_or(false);
        if !consistent {
            self.index.fresh = false;
            self.ensure_index();
            let id = self.child_id(parent, name)?;
            return self.entries.get(&id);
        }
        self.entries.get(&id)
    }

    /// 子エントリを ID 昇順で返す（ディレクトリ読み取り用）。
    pub fn children(&mut self, parent: u64) -> Vec<&ManifestEntry> {
        self.ensure_index();
        let ids = self
            .index
            .children
            .get(&parent)
            .cloned()
            .unwrap_or_default();
        ids.iter().filter_map(|id| self.entries.get(id)).collect()
    }

    /// エントリのフルパス（`/a/b.txt` 形式）を組み立てる。ルートは `/`。
    pub fn full_path(&self, mut id: u64) -> String {
        let mut parts = Vec::new();
        while id != ROOT_FILE_ID {
            match self.entries.get(&id) {
                Some(entry) => {
                    parts.push(entry.name.clone());
                    id = entry.parent;
                }
                None => break,
            }
        }
        parts.reverse();
        format!("/{}", parts.join("/"))
    }

    /// 全ファイルの論理容量合計（クォータ判定用）。
    ///
    /// ロード時に再計算したキャッシュを返す（定数時間）。ファイルの
    /// 大きさを変えた側は [`Manifest::adjust_total_bytes`] で差分を
    /// 反映すること。
    pub fn total_file_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// 容量合計のキャッシュへ、1ファイルの大きさの変化を反映する。
    pub fn adjust_total_bytes(&mut self, old_size: u64, new_size: u64) {
        let total = self.total_bytes as i128 + new_size as i128 - old_size as i128;
        self.total_bytes = total.max(0) as u64;
    }

    /// 容量合計のキャッシュを `entries` から再計算する（ロード時用）。
    fn recompute_total_bytes(&mut self) {
        self.total_bytes = self
            .entries
            .values()
            .filter(|entry| entry.kind == EntryKind::File)
            .map(|entry| entry.size)
            .sum();
    }

    /// 保存専用の複製を作る（書き戻し保存スレッド用）。
    ///
    /// 永続化される中身（seq・next_file_id・entries）はそのままに、
    /// 派生データの索引は複製しない。保存スレッドが 200ms 間隔で
    /// スナップショットを取るたびに索引（エントリ数比例のハッシュ
    /// 表 2 つ）まで複製するのは無駄で、実マニフェストのロックを
    /// 保持する時間も延びるため、ここで切り離す。容量合計は値の
    /// コピーだけなので、そのまま引き継ぐ。
    pub fn persistence_snapshot(&self) -> Manifest {
        Manifest {
            seq: self.seq,
            next_file_id: self.next_file_id,
            entries: self.entries.clone(),
            index: ManifestIndex::default(),
            total_bytes: self.total_bytes,
        }
    }
}

/// ファイルを原子的（書き込み→rename）に置き換える。
///
/// 親ディレクトリが既にある場合は `create_dir_all` を省く
/// （チャンク書き込みはファイルごとにここを通るため、毎回の
/// ディレクトリ走査が小ファイル書き込みの固定費になっていた）。
fn write_atomic(path: &std::path::Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.exists() {
            std::fs::create_dir_all(parent).context("保存先ディレクトリを作れません")?;
        }
    }
    let tmp = path.with_extension("tmp-write");
    std::fs::write(&tmp, data).with_context(|| format!("書けません: {}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .with_context(|| format!("置き換えられません: {}", path.display()))?;
    Ok(())
}

/// [`write_atomic`] に加えて、ファイルと親ディレクトリの fsync まで
/// 行う版。マニフェスト専用（保存は間引かれるため回数が少なく、
/// fsync の同期点としての意味を電源断に対しても保つため）。
///
/// チャンク実体は従来どおり fsync なし（書き込みごとの fsync は
/// 小ファイル性能を大きく落とす。電源断に対する境界は
/// SHARD-OPTIMIZATION-2.md に明記）。
fn write_atomic_synced(path: &std::path::Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        if !parent.exists() {
            std::fs::create_dir_all(parent).context("保存先ディレクトリを作れません")?;
        }
    }
    let tmp = path.with_extension("tmp-write");
    {
        let mut file = std::fs::File::create(&tmp)
            .with_context(|| format!("書けません: {}", tmp.display()))?;
        file.write_all(data)
            .with_context(|| format!("書けません: {}", tmp.display()))?;
        file.sync_all()
            .context("マニフェストの一時ファイルを同期できません")?;
    }
    std::fs::rename(&tmp, path)
        .with_context(|| format!("置き換えられません: {}", path.display()))?;
    if let Some(parent) = path.parent() {
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// シャード実体を保存先へ書く（暗号文のまま）。主・複製の共通処理。
///
/// 順序は「実体を書く→索引 DB へ記録する」で固定する
/// （CHUNK-DB-DESIGN.md §1：途中落ちでは索引が古い側に倒れ、
/// 修復計画の不一致として自己回復する）。
pub fn put_chunk_raw(
    config: &AgentConfig,
    volume: &str,
    file_id: u64,
    index: u64,
    blob: &[u8],
) -> Result<()> {
    put_chunk_raw_hashed(config, volume, file_id, index, blob, None)
}

/// [`put_chunk_raw`] のうち、実体の SHA-256 を計算済みの場合に
/// それを使い回す版。大きいチャンクではハッシュ計算が無視できない
/// 費用で、暗号化側（[`put_chunk`]）が版管理のために同じ値を
/// 計算しているため、二重計算を避ける（第3弾プロファイル）。
/// 渡すハッシュは `blob` の SHA-256 そのものでなければならない。
pub fn put_chunk_raw_hashed(
    config: &AgentConfig,
    volume: &str,
    file_id: u64,
    index: u64,
    blob: &[u8],
    hash: Option<&str>,
) -> Result<()> {
    let path = config.shard_chunk_path(volume, file_id, index);
    write_atomic(&path, blob)?;
    if let Some(db) = crate::chunkdb::index_for(config, volume) {
        let computed;
        let hash = match hash {
            Some(h) => h,
            None => {
                computed = sha256_hex(blob);
                &computed
            }
        };
        db.note_put(file_id, index, blob.len() as u64, hash);
    }
    Ok(())
}

/// 直接書き込みの実体をステージングへ書く（SHARD-DIRECT-WRITE-DESIGN.md §2）。
///
/// 正規の置き場はまだ触らない。fsync もしない（耐久化は反映時の
/// 「照合→fsync→rename」の順で行う）。書き方は置き場と同じ
/// tmp＋rename の原子的書きで、途中落ちでは一時ファイルだけが
/// 残る（open 時の回収対象）。
pub fn stage_chunk(
    config: &AgentConfig,
    volume: &str,
    file_id: u64,
    index: u64,
    blob: &[u8],
) -> Result<()> {
    let path = config.shard_staging_path(volume, file_id, index);
    write_atomic(&path, blob)
}

/// ステージング中の実体を読む。無ければ `None`。
pub fn get_staged_raw(
    config: &AgentConfig,
    volume: &str,
    file_id: u64,
    index: u64,
) -> Result<Option<Vec<u8>>> {
    let path = config.shard_staging_path(volume, file_id, index);
    match std::fs::read(&path) {
        Ok(data) => Ok(Some(data)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => {
            Err(err).with_context(|| format!("ステージングを読めません: {}", path.display()))
        }
    }
}

/// ステージング中の実体を fsync する（反映の確定手順）。
///
/// この fsync が通ってから rename で正規の置き場へ繰り入れる
/// ことで、置き場の実体は常に「fsync 済みの完全な内容」だけに
/// なる（電源断で途中状態が正規の置き場に現れない）。
pub fn sync_staged_chunk(
    config: &AgentConfig,
    volume: &str,
    file_id: u64,
    index: u64,
) -> Result<()> {
    let path = config.shard_staging_path(volume, file_id, index);
    let file = std::fs::File::open(&path)
        .with_context(|| format!("ステージングを開けません: {}", path.display()))?;
    file.sync_all().context("ステージングを fsync できません")?;
    Ok(())
}

/// 照合と fsync が済んだステージングを、正規の置き場へ繰り入れる。
///
/// rename（同じファイルシステム内の移動、データの書き直しなし）
/// の後に索引 DB へ記録する（順序は CHUNK-DB-DESIGN.md §1 の
/// put と同じ＝実体が先、DB が後）。
pub fn commit_staged_chunk(
    config: &AgentConfig,
    volume: &str,
    file_id: u64,
    index: u64,
    hash: &str,
) -> Result<()> {
    let staged = config.shard_staging_path(volume, file_id, index);
    let size = std::fs::metadata(&staged)
        .with_context(|| format!("ステージングを確認できません: {}", staged.display()))?
        .len();
    let target = config.shard_chunk_path(volume, file_id, index);
    if let Some(parent) = target.parent() {
        if !parent.exists() {
            std::fs::create_dir_all(parent).context("保存先ディレクトリを作れません")?;
        }
    }
    std::fs::rename(&staged, &target)
        .with_context(|| format!("実体を繰り入れられません: {}", target.display()))?;
    if let Some(db) = crate::chunkdb::index_for(config, volume) {
        db.note_put(file_id, index, size, hash);
    }
    Ok(())
}

/// ステージング中の実体を消す。無ければ成功として扱う
/// （反映不要になった分と、照合で弾いた分の後始末）。
pub fn delete_staged_chunk(config: &AgentConfig, volume: &str, file_id: u64, index: u64) {
    let path = config.shard_staging_path(volume, file_id, index);
    let _ = std::fs::remove_file(&path);
}

/// そのファイルのステージングを全部消す（FileDrop の反映用）。
pub fn delete_staged_file(config: &AgentConfig, volume: &str, file_id: u64) {
    let dir = config.shard_staging_dir(volume).join(file_id.to_string());
    if dir.exists() {
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// ステージング置き場を丸ごと消す（open 時の孤児回収と、
/// ボリューム削除用）。正規の手順では、閉じたボリュームに
/// ステージングは残らない（SHARD-DIRECT-WRITE-DESIGN.md §8）。
pub fn clear_staging(config: &AgentConfig, volume: &str) {
    let dir = config.shard_staging_dir(volume);
    if dir.exists() {
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// シャード実体を読む。無ければ `None`。
pub fn get_chunk_raw(
    config: &AgentConfig,
    volume: &str,
    file_id: u64,
    index: u64,
) -> Result<Option<Vec<u8>>> {
    let path = config.shard_chunk_path(volume, file_id, index);
    match std::fs::read(&path) {
        Ok(data) => Ok(Some(data)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("シャードを読めません: {}", path.display())),
    }
}

/// シャード実体を消す。無ければ成功として扱う。
///
/// `index` が `None` なら、そのファイルの全シャードと置き場を消す。
/// 順序は「索引 DB の行を消す→実体を消す」で固定する
/// （CHUNK-DB-DESIGN.md §1：途中落ちでは実体だけが孤児として残り、
/// 索引からは見えない無害側に倒れる）。
pub fn delete_chunk_raw(
    config: &AgentConfig,
    volume: &str,
    delete: &ShardChunkDelete,
) -> Result<()> {
    if let Some(db) = crate::chunkdb::index_for(config, volume) {
        db.note_delete(delete.file_id, delete.index);
    }
    match delete.index {
        Some(index) => {
            let path = config.shard_chunk_path(volume, delete.file_id, index);
            if path.exists() {
                std::fs::remove_file(&path).context("シャードを消せません")?;
            }
        }
        None => {
            let dir = config
                .shard_store_dir(volume)
                .join(delete.file_id.to_string());
            if dir.exists() {
                std::fs::remove_dir_all(&dir).context("シャード置き場を消せません")?;
            }
        }
    }
    Ok(())
}

/// このノードが保持しているシャードの一覧（ハッシュ付き）。
///
/// チャンク索引 DB（[`crate::chunkdb`]）から組み立てる。DB が正本で、
/// 実体の読み直しはしない。DB を開けない場合は空の一覧を返す
/// （修復計画側では「何も持っていない」として扱われ、送り直しの
/// 対象になる安全側）。
pub fn list_chunks(config: &AgentConfig, volume: &str) -> Vec<ShardHeldChunk> {
    match crate::chunkdb::index_for(config, volume) {
        Some(db) => db.list(),
        None => Vec::new(),
    }
}

/// 保持索引を捨てる（外部向け）。
///
/// 置き場の中身をこの層を通さずに差し替えた場合（リストアの tar
/// 展開など）に、展開の完了時点で呼ぶ。索引 DB ごと捨てられ、
/// 次回の参照で実態から作り直される。
pub fn invalidate_held_chunks(config: &AgentConfig, volume: &str) {
    crate::chunkdb::forget(config, volume);
}

/// 明示的な修復操作：チャンク索引 DB を完全走査で作り直す。
///
/// 通常経路からは呼ばない（CHUNK-DB-DESIGN.md §1：完全走査は
/// 初回構築と修復操作に限る）。
pub fn repair_chunk_index(config: &AgentConfig, volume: &str) -> Result<(u64, u64)> {
    crate::chunkdb::repair(config, volume)
}

/// チャンク索引の状態（修復操作の応答用）。
/// （状態, 件数, 合計バイト）を返す。開けなければ `None`。
pub fn chunk_index_state(config: &AgentConfig, volume: &str) -> Option<(String, u64, u64)> {
    crate::chunkdb::index_state(config, volume)
}

/// マニフェストの実体（保存バイト列そのまま）を読む。無ければ `None`。
pub fn get_manifest_raw(config: &AgentConfig, volume: &str) -> Result<Option<Vec<u8>>> {
    let path = config.shard_manifest_path(volume);
    match std::fs::read(&path) {
        Ok(data) => Ok(Some(data)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => {
            Err(err).with_context(|| format!("マニフェストを読めません: {}", path.display()))
        }
    }
}

/// マニフェストの実体を保存する（バイト列のまま）。主・複製の共通処理。
///
/// マニフェストは名前空間の唯一の記録で、fsync・close が約束する
/// 同期点の対象そのものなので、fsync 付きで保存する。
pub fn put_manifest_raw(config: &AgentConfig, volume: &str, blob: &[u8]) -> Result<()> {
    write_atomic_synced(&config.shard_manifest_path(volume), blob)
}

/// マニフェストを読み込む（JSON を解く）。
///
/// 実体が無ければ空のマニフェストを返す（新規ボリュームの初回 open）。
/// 平文 JSON が現行形式。移行前の暗号化マニフェストが残っている
/// 場合は、移行用鍵（`legacy_key`）で復号してから解く。鍵が無く
/// 暗号形式だった場合はエラーにする（黙って空として扱わない）。
pub fn load_manifest(
    config: &AgentConfig,
    volume: &str,
    legacy_key: Option<&[u8]>,
) -> Result<Manifest> {
    match get_manifest_raw(config, volume)? {
        None => Ok(Manifest::new_empty()),
        Some(blob) => parse_manifest_raw(volume, &blob, legacy_key),
    }
}

/// マニフェストの保存バイト列を、そのまま [`Manifest`] へ解く。
///
/// 置き場に実体を持たない読み手（分散配置ステージ1のゲートウェイ）が、
/// ピア経路で受け取ったバイト列を解釈するために使う。
/// [`load_manifest`] と解釈規則は同一（平文 JSON が現行形式、
/// 暗号形式が残っていれば移行用鍵で復号する）。
pub fn parse_manifest_raw(
    volume: &str,
    blob: &[u8],
    legacy_key: Option<&[u8]>,
) -> Result<Manifest> {
    let plaintext = decode_manifest_blob(volume, blob, legacy_key)?;
    let mut manifest: Manifest =
        serde_json::from_slice(&plaintext).context("マニフェストの形式が不正です")?;
    // 派生データ（容量合計のキャッシュ）は永続化していないので
    // ここで再計算する。索引は初回参照時に組み立てる。
    manifest.recompute_total_bytes();
    Ok(manifest)
}

/// マニフェストの保存バイト列を、JSON のバイト列へ変換する。
///
/// 先頭が `{` なら平文 JSON（現行形式）。そうでなければ移行前の
/// 暗号形式とみなし、移行用鍵で復号する。
pub fn decode_manifest_blob(
    volume: &str,
    blob: &[u8],
    legacy_key: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let trimmed = blob
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|pos| &blob[pos..])
        .unwrap_or(&[]);
    if trimmed.first() == Some(&b'{') {
        return Ok(blob.to_vec());
    }
    match legacy_key {
        Some(key) => decrypt_blob(key, &manifest_aad(volume), blob)
            .context("マニフェストを復号できません（鍵違いの可能性）"),
        None => Err(anyhow!(
            "マニフェストが暗号化形式で残っていますが、移行用鍵がありません"
        )),
    }
}

/// マニフェストを保存する（JSON 化→原子的に配置）。
///
/// 戻り値は、保存したバイト列そのものと、その SHA-256。
/// 複製へは、このバイト列をそのまま送る（複製側は中身を解釈しない）。
pub fn save_manifest(
    config: &AgentConfig,
    volume: &str,
    manifest: &mut Manifest,
) -> Result<(Vec<u8>, String)> {
    manifest.seq += 1;
    let blob = serde_json::to_vec(manifest).context("マニフェストの JSON 化に失敗しました")?;
    let hash = sha256_hex(&blob);
    put_manifest_raw(config, volume, &blob)?;
    Ok((blob, hash))
}

/// 平文シャードを保存し、新しい [`ChunkMeta`] を返す。
pub fn put_chunk(
    config: &AgentConfig,
    volume: &str,
    file_id: u64,
    index: u64,
    plaintext: &[u8],
    previous: Option<&ChunkMeta>,
) -> Result<ChunkMeta> {
    let (blob, meta) = prepare_chunk(plaintext, previous)?;
    put_chunk_raw_hashed(config, volume, file_id, index, &blob, Some(&meta.hash))?;
    Ok(meta)
}

/// 平文シャードの実体バイト列と新しい [`ChunkMeta`] を返す
/// （保存はしない）。実体は平文そのもので、この段の費用は
/// ハッシュ計算だけになる。副作用がないため、呼び出し側で
/// 複数シャード分を並行に回せる（第3弾：大きい書き込みの並行化）。
/// 保存は [`put_chunk_raw_hashed`] に `meta.hash` を渡して行うこと。
pub fn prepare_chunk(
    plaintext: &[u8],
    previous: Option<&ChunkMeta>,
) -> Result<(Vec<u8>, ChunkMeta)> {
    if plaintext.len() as u64 > SHARD_MAX_BYTES {
        anyhow::bail!("シャードの大きさを超えています: {}", plaintext.len());
    }
    let hash = sha256_hex(plaintext);
    Ok((
        plaintext.to_vec(),
        ChunkMeta {
            version: previous.map(|meta| meta.version + 1).unwrap_or(1),
            hash,
        },
    ))
}

/// シャードを読み、平文を返す。
///
/// 実体が無い場合は `None`、ハッシュがマニフェストと合わない場合や
/// （移行前の暗号形式で）復号できない場合はエラー
/// （呼び出し側で複製からの復旧を試す材料）。
/// `plaintext_len` はそのチャンクの平文長（ファイルサイズから導出）。
/// 形式の判別に使う。
pub fn get_chunk(
    config: &AgentConfig,
    volume: &str,
    file_id: u64,
    index: u64,
    expected: &ChunkMeta,
    plaintext_len: u64,
    legacy_key: Option<&[u8]>,
) -> Result<Option<Vec<u8>>> {
    let Some(blob) = get_chunk_raw(config, volume, file_id, index)? else {
        return Ok(None);
    };
    Ok(Some(decode_chunk_blob(
        legacy_key,
        volume,
        file_id,
        index,
        &blob,
        expected,
        plaintext_len,
    )?))
}

/// 実体バイト列を、ハッシュ照合つきで平文へ変換する。
///
/// 置き場から読んだ実体でも、ライトバックジャーナルに残っている
/// 未反映の実体でも、検証と変換の手続きは同じため共通化する
/// （SHARD-WRITEBACK.md §2：読みは dirty 優先でジャーナル側を先に見る）。
///
/// 形式の判別：ハッシュ照合を通った上で、実体長が平文長と一致
/// すれば平文（現行形式）。一致しなければ移行前の暗号形式とみなし、
/// 移行用鍵で復号する（鍵が無ければエラー）。
pub fn decode_chunk_blob(
    legacy_key: Option<&[u8]>,
    volume: &str,
    file_id: u64,
    index: u64,
    blob: &[u8],
    expected: &ChunkMeta,
    plaintext_len: u64,
) -> Result<Vec<u8>> {
    if sha256_hex(blob) != expected.hash {
        anyhow::bail!(
            "シャードのハッシュがマニフェストと一致しません: {}/{}",
            file_id,
            index
        );
    }
    if blob.len() as u64 == plaintext_len {
        return Ok(blob.to_vec());
    }
    match legacy_key {
        Some(key) => decrypt_blob(key, &chunk_aad(volume, file_id, index), blob)
            .context("シャードを復号できません（移行前の暗号形式で、鍵違いの可能性）"),
        None => Err(anyhow!(
            "シャードが暗号化形式で残っていますが、移行用鍵がありません: {}/{}",
            file_id,
            index
        )),
    }
}

/// 反映で書いた実体の一群をまとめて耐久化する（耐久性バリア）。
///
/// ファイルごとの fsync と、親ディレクトリの fsync（rename の
/// 永続化用、ディレクトリごとに 1 回）を行う。マニフェストの
/// チャンク情報は、このバリアを通った後にだけ進める
/// （SHARD-WRITEBACK.md §4：fsync 付きで保存されたマニフェストが、
/// 電源断で失われた実体を指さないようにするため）。
/// チャンクごとにディレクトリ fsync まで行うと、大きい書き込みの
/// 反映が fsync の往復で律速されるため（実測で約60MB/s まで低下）、
/// バリアはフラッシュ単位でまとめる。
pub fn sync_chunk_files(config: &AgentConfig, volume: &str, keys: &[(u64, u64)]) -> Result<()> {
    // ファイルごとの fsync は並行に行う。逐次だと fsync のたびに
    // ジャーナル（ext4）のコミットが1件ずつ起きて律速されるが、
    // 並行に発行すると同じコミットに相乗りできる（実測で確認）。
    let workers = keys.len().min(8);
    if workers > 1 {
        let chunk_len = keys.len().div_ceil(workers);
        let result = std::thread::scope(|scope| {
            let handles: Vec<_> = keys
                .chunks(chunk_len)
                .map(|part| {
                    scope.spawn(move || {
                        for (file_id, index) in part {
                            let path = config.shard_chunk_path(volume, *file_id, *index);
                            let file = std::fs::File::open(&path).with_context(|| {
                                format!("反映したシャードを開けません: {}", path.display())
                            })?;
                            file.sync_all()
                                .context("反映したシャードを fsync できません")?;
                        }
                        Ok::<(), anyhow::Error>(())
                    })
                })
                .collect();
            for handle in handles {
                match handle.join() {
                    Ok(result) => result?,
                    Err(_) => anyhow::bail!("fsync スレッドが異常終了しました"),
                }
            }
            Ok::<(), anyhow::Error>(())
        });
        result?;
    } else {
        for (file_id, index) in keys {
            let path = config.shard_chunk_path(volume, *file_id, *index);
            let file = std::fs::File::open(&path)
                .with_context(|| format!("反映したシャードを開けません: {}", path.display()))?;
            file.sync_all()
                .context("反映したシャードを fsync できません")?;
        }
    }
    let mut dirs = std::collections::HashSet::new();
    for (file_id, index) in keys {
        let path = config.shard_chunk_path(volume, *file_id, *index);
        if let Some(parent) = path.parent() {
            dirs.insert(parent.to_path_buf());
        }
    }
    for dir in dirs {
        if let Ok(handle) = std::fs::File::open(&dir) {
            let _ = handle.sync_all();
        }
    }
    Ok(())
}

/// 復号済みシャードのメモリキャッシュ（ノード側チャンクキャッシュ）。
///
/// よく読むシャードの平文をメモリに置き、ディスク読み＋ハッシュ
/// 照合＋復号を省く。平文はもともと読み取りのたびにメモリへ載る
/// もので、ディスク上の実体は従来どおり暗号化されたまま（保存時の
/// 暗号化の前提は変えない）。ヒットはマニフェスト側のハッシュと
/// 一致したときだけに限るため、書き込みで版が進んだ古いキャッシュは
/// ハッシュ不一致で自然に外れる。
pub struct ChunkCache {
    /// （ファイル ID, インデックス）→（実体ハッシュ, 平文）。
    map: std::collections::HashMap<(u64, u64), (String, std::sync::Arc<Vec<u8>>)>,
    /// 参照順（先頭が最も古い）。LRU の追い出し用。
    order: std::collections::VecDeque<(u64, u64)>,
    /// 現在の合計バイト数。
    bytes: usize,
    /// 上限バイト数。
    capacity: usize,
}

impl ChunkCache {
    /// 上限バイト数を指定して空のキャッシュを作る。
    pub fn new(capacity: usize) -> Self {
        ChunkCache {
            map: std::collections::HashMap::new(),
            order: std::collections::VecDeque::new(),
            bytes: 0,
            capacity,
        }
    }

    /// ハッシュが一致する平文が載っているかだけを見る
    /// （参照順は動かさず、実体も複製しない）。
    ///
    /// `get` は参照順の付け替え（`order` の走査）を伴うため、載って
    /// いるかの確認だけで呼ぶと、エントリ数が多いときに無駄な走査が
    /// 積み重なる（第3弾で読み取り側の事前確認がそれを踏み、木コピー
    /// が約2割落ちた）。実体が要らない判定はこちらのを使うこと。
    pub fn contains(&self, file_id: u64, index: u64, hash: &str) -> bool {
        matches!(
            self.map.get(&(file_id, index)),
            Some((stored, _)) if stored == hash
        )
    }

    /// ハッシュが一致すれば平文を返す（参照順を新しい側へ移す）。
    pub fn get(&mut self, file_id: u64, index: u64, hash: &str) -> Option<std::sync::Arc<Vec<u8>>> {
        let key = (file_id, index);
        let hit = match self.map.get(&key) {
            Some((stored_hash, data)) if stored_hash == hash => data.clone(),
            _ => return None,
        };
        self.order.retain(|k| *k != key);
        self.order.push_back(key);
        Some(hit)
    }

    /// 平文を載せる（同じキーは差し替える）。上限を超えた分は
    /// 古い順に落とす。1件が上限より大きい場合は載せない。
    pub fn put(&mut self, file_id: u64, index: u64, hash: String, data: Vec<u8>) {
        let key = (file_id, index);
        if data.len() > self.capacity {
            self.remove(file_id, index);
            return;
        }
        let len = data.len();
        if let Some((_, old)) = self.map.insert(key, (hash, std::sync::Arc::new(data))) {
            self.bytes -= old.len();
            self.order.retain(|k| *k != key);
        }
        self.bytes += len;
        self.order.push_back(key);
        while self.bytes > self.capacity {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some((_, evicted)) = self.map.remove(&oldest) {
                self.bytes -= evicted.len();
            }
        }
    }

    /// 1シャード分を落とす（削除・ゼロ畳み用）。
    pub fn remove(&mut self, file_id: u64, index: u64) {
        let key = (file_id, index);
        if let Some((_, data)) = self.map.remove(&key) {
            self.bytes -= data.len();
            self.order.retain(|k| *k != key);
        }
    }
}

/// ボリュームのシャード置き場とマニフェストを丸ごと消す（ボリューム削除用）。
pub fn remove_store(config: &AgentConfig, volume: &str) -> Result<()> {
    // 置き場が無くなるので保持索引も捨てる（リストアはこの後に
    // 展開するため、次回の参照で実態から組み直される）。
    crate::chunkdb::forget(config, volume);
    let store_dir = config.shard_store_dir(volume);
    if store_dir.exists() {
        std::fs::remove_dir_all(&store_dir).context("シャード置き場を消せません")?;
    }
    let manifest = config.shard_manifest_path(volume);
    if manifest.exists() {
        std::fs::remove_file(&manifest).context("マニフェストを消せません")?;
    }
    // ライトバックジャーナルも消す（未反映分はボリュームごと消える
    // 意味になるため、実体・マニフェストと同じ扱いにする）。
    let journal = config.shard_journal_path(volume);
    if journal.exists() {
        std::fs::remove_file(&journal).context("ジャーナルを消せません")?;
    }
    // 直接書き込みのステージングも消す（同じ理由）。
    clear_staging(config, volume);
    Ok(())
}

/// 置き場に残っているシャード実体の合計バイト数（使用量の報告用）。
///
/// 60秒ごとの報告経路から呼ばれるため、実体の中身は一切読まない。
/// 正本はチャンク索引 DB の追跡値。DB を開けない場合だけ、置き場の
/// ファイル長だけを走査して合計する（stat のみ）経路へ倒す。
pub fn stored_bytes(config: &AgentConfig, volume: &str) -> u64 {
    if let Some(db) = crate::chunkdb::index_for(config, volume) {
        return db.total_bytes();
    }
    let store_dir = config.shard_store_dir(volume);
    let mut total = 0u64;
    let Ok(file_dirs) = std::fs::read_dir(&store_dir) else {
        return 0;
    };
    for file_dir in file_dirs.flatten() {
        if file_dir
            .file_name()
            .to_string_lossy()
            .parse::<u64>()
            .is_err()
        {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(file_dir.path()) else {
            continue;
        };
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().ends_with(".shard") {
                if let Ok(meta) = entry.metadata() {
                    total += meta.len();
                }
            }
        }
    }
    total
}

/// 修復（再複製）の計画。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncPlan {
    /// 複製へ送るべきシャード（不足しているか、ハッシュが違うもの）。
    pub pushes: Vec<(u64, u64)>,
    /// 複製から消すべきシャード（マニフェストに無い余分）。
    pub deletes: Vec<ShardChunkDelete>,
    /// マニフェストも送り直すべきか。
    pub push_manifest: bool,
}

/// マニフェストと複製の保持一覧から、修復計画を立てる純粋関数。
///
/// - マニフェストにあるシャードで、複製が持っていない／ハッシュが
///   違うものは送る。
/// - 複製にあるがマニフェストに無いものは消す（ファイル削除の反映）。
/// - マニフェストのハッシュが複製と違えば、マニフェストも送る
///   （シャードを全部送り終えた後に送るのが呼び出し側の約束）。
pub fn plan_sync(
    manifest: &Manifest,
    local_manifest_hash: &str,
    replica: &ShardListResponse,
) -> SyncPlan {
    let replica_map: std::collections::HashMap<(u64, u64), &str> = replica
        .chunks
        .iter()
        .map(|chunk| ((chunk.file_id, chunk.index), chunk.hash.as_str()))
        .collect();
    let mut pushes = Vec::new();
    let mut local_keys = std::collections::HashSet::new();
    for entry in manifest.entries.values() {
        for (index, meta) in &entry.chunks {
            let key = (entry.id, *index);
            local_keys.insert(key);
            match replica_map.get(&key) {
                Some(hash) if *hash == meta.hash => {}
                _ => pushes.push(key),
            }
        }
    }
    let mut deletes = Vec::new();
    for chunk in &replica.chunks {
        if !local_keys.contains(&(chunk.file_id, chunk.index)) {
            deletes.push(ShardChunkDelete {
                file_id: chunk.file_id,
                index: Some(chunk.index),
            });
        }
    }
    SyncPlan {
        pushes,
        deletes,
        push_manifest: replica.manifest_hash.as_deref() != Some(local_manifest_hash),
    }
}

/// Base64 の往復が必要な場所（HTTP 配送）向けの薄いヘルパー。
pub fn encode_b64(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// Base64 をバイト列へ戻す。
pub fn decode_b64(text: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .context("Base64 が不正です")
}

/// 一時ディレクトリのパスを作る（単体テスト用）。
#[cfg(test)]
pub fn temp_dir_for_test() -> std::path::PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "liru-cluster-shard-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    path
}

#[cfg(test)]
mod tests {
    use super::*;
    use liru_cluster_common::config::AgentConfig;

    /// テスト用のエージェント設定を作る。
    fn temp_config() -> (std::path::PathBuf, AgentConfig) {
        let dir = temp_dir_for_test();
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

    /// 平文長から導出した実体長が、実際に保存された実体ファイルの
    /// 長さと一致すること（分布表示の集計の前提）を確かめる。
    #[test]
    fn chunk_stored_len_matches_blob() -> Result<()> {
        let (dir, config) = temp_config();
        // 600KiB のファイルを 2 シャードで書いた場合に相当する長さ。
        let file_size = 600 * 1024;
        let first = vec![7u8; SHARD_SIZE_BYTES as usize];
        put_chunk(&config, "vol-a", 1, 0, &first, None)?;
        let blob0 = get_chunk_raw(&config, "vol-a", 1, 0)?.expect("実体があるはずです");
        assert_eq!(
            blob0.len() as u64,
            chunk_stored_len(file_size, 0, SHARD_SIZE_BYTES)
        );
        let rest = vec![9u8; (file_size - SHARD_SIZE_BYTES) as usize];
        put_chunk(&config, "vol-a", 1, 1, &rest, None)?;
        let blob1 = get_chunk_raw(&config, "vol-a", 1, 1)?.expect("実体があるはずです");
        assert_eq!(
            blob1.len() as u64,
            chunk_stored_len(file_size, 1, SHARD_SIZE_BYTES)
        );
        // 範囲外の番号は平文長 0（実体としては存在しない）。
        assert_eq!(chunk_plaintext_len(file_size, 2, SHARD_SIZE_BYTES), 0);
        let _ = dir;
        Ok(())
    }

    /// 旧形式マニフェスト（`chunk_bytes` の無いエントリ）は従来の
    /// 512KiB として読み、項目がある場合はその値で読むこと（第4弾）。
    #[test]
    fn manifest_chunk_bytes_defaults_to_legacy() -> Result<()> {
        let legacy = br#"{
            "seq": 3,
            "next_file_id": 2,
            "entries": {
                "0": {"id": 0, "parent": 0, "name": "", "kind": "dir", "size": 0, "mtime": 0, "chunks": {}},
                "1": {"id": 1, "parent": 0, "name": "a.bin", "kind": "file", "size": 10, "mtime": 0, "chunks": {}}
            }
        }"#;
        let manifest: Manifest = serde_json::from_slice(legacy)?;
        assert_eq!(manifest.entries[&1].chunk_size(), SHARD_SIZE_BYTES);
        assert_eq!(
            chunk_plaintext_len(5 * 1024 * 1024, 2, SHARD_SIZE_BYTES),
            SHARD_SIZE_BYTES
        );

        let sized = br#"{
            "seq": 3,
            "next_file_id": 2,
            "entries": {
                "0": {"id": 0, "parent": 0, "name": "", "kind": "dir", "size": 0, "mtime": 0, "chunks": {}},
                "1": {"id": 1, "parent": 0, "name": "a.bin", "kind": "file", "size": 10, "mtime": 0, "chunks": {}, "chunk_bytes": 2097152}
            }
        }"#;
        let manifest: Manifest = serde_json::from_slice(sized)?;
        assert_eq!(manifest.entries[&1].chunk_size(), 2 * 1024 * 1024);
        // 2MiB 区分での平文長の導出（最終シャードは残り分だけ）。
        assert_eq!(
            chunk_plaintext_len(5 * 1024 * 1024, 2, 2 * 1024 * 1024),
            1024 * 1024
        );
        Ok(())
    }

    /// 旧形式マニフェスト（`uid`／`gid`／`mode` の無いエントリ）は
    /// 所有者 root・種別ごとの既定モードで読み、保持値がある場合は
    /// その値で読み書きが往復すること（SHARD-PERMISSIONS.md）。
    #[test]
    fn manifest_perm_fields_default_to_legacy() -> Result<()> {
        let legacy = br#"{
            "seq": 3,
            "next_file_id": 4,
            "entries": {
                "0": {"id": 0, "parent": 0, "name": "", "kind": "dir", "size": 0, "mtime": 0, "chunks": {}},
                "1": {"id": 1, "parent": 0, "name": "data", "kind": "dir", "size": 0, "mtime": 0, "chunks": {}},
                "2": {"id": 2, "parent": 1, "name": "PG_VERSION", "kind": "file", "size": 3, "mtime": 0, "chunks": {}},
                "3": {"id": 3, "parent": 0, "name": "link", "kind": "symlink", "size": 4, "mtime": 0, "chunks": {}, "link_target": "data"}
            }
        }"#;
        let manifest: Manifest = serde_json::from_slice(legacy)?;
        for entry in manifest.entries.values() {
            assert_eq!(entry.uid, 0);
            assert_eq!(entry.gid, 0);
            assert_eq!(entry.mode, None);
        }
        assert_eq!(manifest.entries[&1].perm_mode(), 0o755);
        assert_eq!(manifest.entries[&2].perm_mode(), 0o644);
        assert_eq!(manifest.entries[&3].perm_mode(), 0o777);

        // 保持値（uid 999・mode 0700／0600）が JSON を往復すること。
        // mode は 0o000 も正当な値として往復しなければならない。
        let owned = br#"{
            "seq": 4,
            "next_file_id": 3,
            "entries": {
                "0": {"id": 0, "parent": 0, "name": "", "kind": "dir", "size": 0, "mtime": 0, "chunks": {}},
                "1": {"id": 1, "parent": 0, "name": "data", "kind": "dir", "size": 0, "mtime": 0, "chunks": {}, "uid": 999, "gid": 999, "mode": 448},
                "2": {"id": 2, "parent": 1, "name": "zero", "kind": "file", "size": 0, "mtime": 0, "chunks": {}, "uid": 999, "gid": 1000, "mode": 0}
            }
        }"#;
        let manifest: Manifest = serde_json::from_slice(owned)?;
        assert_eq!(manifest.entries[&1].uid, 999);
        assert_eq!(manifest.entries[&1].gid, 999);
        assert_eq!(manifest.entries[&1].perm_mode(), 0o700);
        assert_eq!(manifest.entries[&2].perm_mode(), 0o000);
        let bytes = serde_json::to_vec(&manifest)?;
        let back: Manifest = serde_json::from_slice(&bytes)?;
        assert_eq!(back, manifest);
        Ok(())
    }

    /// シャードの保存→読み戻しが往復し、実体が平文そのものである
    /// ことを確かめる（平文化 2026-12-12 以降の形式）。
    #[test]
    fn chunk_roundtrip_plaintext_stored() -> Result<()> {
        let (dir, config) = temp_config();
        let plaintext = b"shard-plain-marker-0123456789".repeat(100);
        let meta = put_chunk(&config, "vol-a", 1, 0, &plaintext, None)?;
        assert_eq!(meta.version, 1);
        let back = get_chunk(&config, "vol-a", 1, 0, &meta, plaintext.len() as u64, None)?
            .expect("シャードがあるはずです");
        assert_eq!(back, plaintext);

        // 実体ファイルは平文そのもの（暗号化の名残の付加バイトが無い）。
        let blob = get_chunk_raw(&config, "vol-a", 1, 0)?.expect("実体があるはずです");
        assert_eq!(blob, plaintext);

        // 書き直すと版が増える。
        let meta2 = put_chunk(&config, "vol-a", 1, 0, b"second", Some(&meta))?;
        assert_eq!(meta2.version, 2);
        let back2 = get_chunk(&config, "vol-a", 1, 0, &meta2, 6, None)?.unwrap();
        assert_eq!(back2, b"second".to_vec());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// 移行前の暗号形式の実体が、移行用鍵で読めること（移行期間の
    /// 二形式対応）。鍵が無ければエラーになることも確かめる。
    #[test]
    fn legacy_encrypted_chunk_reads_with_key() -> Result<()> {
        let (dir, config) = temp_config();
        let key = test_key();
        let plaintext = b"legacy-encrypted-chunk".repeat(10);
        let blob = encrypt_blob(&key, &chunk_aad("vol-legacy", 1, 0), &plaintext)?;
        let meta = ChunkMeta {
            version: 3,
            hash: sha256_hex(&blob),
        };
        put_chunk_raw_hashed(&config, "vol-legacy", 1, 0, &blob, Some(&meta.hash))?;

        // 鍵があれば復号して読める。
        let back = get_chunk(
            &config,
            "vol-legacy",
            1,
            0,
            &meta,
            plaintext.len() as u64,
            Some(&key),
        )?
        .expect("シャードがあるはずです");
        assert_eq!(back, plaintext);

        // 鍵が無ければエラー（平文と誤認しない）。
        assert!(get_chunk(
            &config,
            "vol-legacy",
            1,
            0,
            &meta,
            plaintext.len() as u64,
            None,
        )
        .is_err());

        // 別の位置の AAD では復号できない（置換の検出）。
        let wrong = decrypt_blob(&key, &chunk_aad("vol-legacy", 1, 9), &blob);
        assert!(wrong.is_err());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// 第3弾プロファイル用の単体ベンチ（通常のテスト実行では回さない）。
    ///
    /// 大きいファイル経路の内部費用を分けるため、512KiB チャンクの
    /// 保存（ハッシュ＋実体書き込み＋索引 DB 記録）と
    /// 読み戻し（実体読み＋ハッシュ照合）を個別に計る。
    /// FUSE 往復は含まない（実機側の数字と突き合わせる）。
    #[test]
    #[ignore]
    fn profile_large_chunk_paths() {
        let (dir, config) = temp_config();
        let key = test_key();
        let data = vec![7u8; SHARD_SIZE_BYTES as usize];
        // まず1件保存して索引 DB の初回構築を済ませる。
        let mut meta = put_chunk(&config, "vol-bench", 1, 0, &data, None).unwrap();

        let n = 100;
        let start = std::time::Instant::now();
        for _ in 0..n {
            meta = put_chunk(&config, "vol-bench", 1, 0, &data, Some(&meta)).unwrap();
        }
        let put_secs = start.elapsed().as_secs_f64();
        eprintln!(
            "put_chunk 512KiB: {n} ops in {:.3}s ({:.1} MB/s, {:.2} ms/op)",
            put_secs,
            (n as f64 * SHARD_SIZE_BYTES as f64 / 1_048_576.0) / put_secs,
            put_secs * 1000.0 / n as f64
        );

        let start = std::time::Instant::now();
        for _ in 0..n {
            let back = get_chunk(&config, "vol-bench", 1, 0, &meta, data.len() as u64, None)
                .unwrap()
                .unwrap();
            assert_eq!(back.len(), data.len());
        }
        let get_secs = start.elapsed().as_secs_f64();
        eprintln!(
            "get_chunk 512KiB: {n} ops in {:.3}s ({:.1} MB/s, {:.2} ms/op)",
            get_secs,
            (n as f64 * SHARD_SIZE_BYTES as f64 / 1_048_576.0) / get_secs,
            get_secs * 1000.0 / n as f64
        );

        // 旧形式の暗号化（移行前）の素の費用（参考として残す）。
        let start = std::time::Instant::now();
        for _ in 0..n {
            let blob = encrypt_blob(&key, &chunk_aad("vol-bench", 1, 0), &data).unwrap();
            std::hint::black_box(blob);
        }
        let enc_secs = start.elapsed().as_secs_f64();
        eprintln!(
            "encrypt_blob 512KiB: {n} ops in {:.3}s ({:.1} MB/s)",
            enc_secs,
            (n as f64 * SHARD_SIZE_BYTES as f64 / 1_048_576.0) / enc_secs
        );
        // ファイル書き込み（write_atomic）と索引 DB 記録（note_put）の費用。
        let blob = encrypt_blob(&key, &chunk_aad("vol-bench", 1, 0), &data).unwrap();
        let blob_hash = sha256_hex(&blob);
        let wpath = config.shard_chunk_path("vol-bench", 1, 99);
        let start = std::time::Instant::now();
        for _ in 0..n {
            write_atomic(&wpath, &blob).unwrap();
        }
        let wa_secs = start.elapsed().as_secs_f64();
        eprintln!(
            "write_atomic 512KiB: {n} ops in {:.3}s ({:.1} MB/s, {:.2} ms/op)",
            wa_secs,
            (n as f64 * SHARD_SIZE_BYTES as f64 / 1_048_576.0) / wa_secs,
            wa_secs * 1000.0 / n as f64
        );
        let db = crate::chunkdb::index_for(&config, "vol-bench").expect("索引 DB があるはずです");
        let start = std::time::Instant::now();
        for i in 0..n {
            db.note_put(1, 1000 + i as u64, blob.len() as u64, &blob_hash);
        }
        let db_secs = start.elapsed().as_secs_f64();
        eprintln!(
            "note_put: {n} ops in {:.3}s ({:.2} ms/op)",
            db_secs,
            db_secs * 1000.0 / n as f64
        );

        let start = std::time::Instant::now();
        for _ in 0..n {
            std::hint::black_box(sha256_hex(&data));
        }
        let hash_secs = start.elapsed().as_secs_f64();
        eprintln!(
            "sha256 512KiB: {n} ops in {:.3}s ({:.1} MB/s)",
            hash_secs,
            (n as f64 * SHARD_SIZE_BYTES as f64 / 1_048_576.0) / hash_secs
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 第4弾プロファイル用ベンチ（通常のテスト実行では回さない）。
    ///
    /// チャンクの大きさを変えたときの固定費の効き方を分けるため、
    /// 同じ総量（64MiB）を 512KiB／1MiB／2MiB／4MiB のチャンクで
    /// 保存（実体書き＋索引 DB 記録）・読み戻し（実体読み＋ハッシュ
    /// 照合）し、1件あたりと総量の両方を計る。ハッシュ計算そのものは
    /// バイト比例のはずで、差が出ればそれがチャンク件数比例の固定費。
    #[test]
    #[ignore]
    fn profile_chunk_sizes() {
        let (dir, config) = temp_config();
        // 索引 DB の初回構築を済ませる。
        let warm = vec![1u8; 1024];
        put_chunk_raw_hashed(&config, "vol-bench", 1, 0, &warm, None).unwrap();
        for size in [
            SHARD_SIZE_BYTES,
            1024 * 1024,
            2 * 1024 * 1024,
            4 * 1024 * 1024,
        ] {
            let total = 64 * 1024 * 1024u64;
            let n = total / size;
            let data = vec![7u8; size as usize];
            let hash = sha256_hex(&data);
            let meta = ChunkMeta {
                version: 1,
                hash: hash.clone(),
            };
            let start = std::time::Instant::now();
            for i in 0..n {
                put_chunk_raw_hashed(&config, "vol-bench", 2, i, &data, Some(&hash)).unwrap();
            }
            let put_secs = start.elapsed().as_secs_f64();
            let start = std::time::Instant::now();
            for i in 0..n {
                let back = get_chunk(&config, "vol-bench", 2, i, &meta, size, None)
                    .unwrap()
                    .unwrap();
                assert_eq!(back.len() as u64, size);
            }
            let get_secs = start.elapsed().as_secs_f64();
            eprintln!(
                "chunk {}KiB: put {:.2} ms/op ({:.0} MB/s total), get {:.2} ms/op ({:.0} MB/s total)",
                size / 1024,
                put_secs * 1000.0 / n as f64,
                total as f64 / 1_048_576.0 / put_secs,
                get_secs * 1000.0 / n as f64,
                total as f64 / 1_048_576.0 / get_secs,
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// マニフェストの保存→読み戻しと、パス組み立てを確かめる。
    #[test]
    fn manifest_roundtrip() -> Result<()> {
        let (dir, config) = temp_config();
        let mut manifest = Manifest::new_empty();
        manifest.entries.insert(
            1,
            ManifestEntry {
                id: 1,
                parent: ROOT_FILE_ID,
                name: "docs".to_string(),
                kind: EntryKind::Dir,
                size: 0,
                mtime: 10,
                chunks: BTreeMap::new(),
                link_target: None,
                chunk_bytes: 0,
                uid: 0,
                gid: 0,
                mode: None,
            },
        );
        manifest.entries.insert(
            2,
            ManifestEntry {
                id: 2,
                parent: 1,
                name: "a.txt".to_string(),
                kind: EntryKind::File,
                size: 3,
                mtime: 20,
                chunks: BTreeMap::new(),
                link_target: None,
                chunk_bytes: 0,
                uid: 0,
                gid: 0,
                mode: None,
            },
        );
        manifest.next_file_id = 3;
        let (_blob, hash) = save_manifest(&config, "vol-a", &mut manifest)?;
        assert_eq!(manifest.seq, 1);
        assert_eq!(hash.len(), 64);

        // 実体は平文 JSON（平文化以降）。
        let raw = get_manifest_raw(&config, "vol-a")?.unwrap();
        assert_eq!(raw.first(), Some(&b'{'));

        // 鍵なしで読める。
        let mut loaded = load_manifest(&config, "vol-a", None)?;
        assert_eq!(loaded, manifest);
        assert_eq!(loaded.full_path(2), "/docs/a.txt");
        assert_eq!(loaded.full_path(ROOT_FILE_ID), "/");
        assert_eq!(loaded.child(1, "a.txt").map(|e| e.id), Some(2));
        assert_eq!(loaded.total_file_bytes(), 3);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// 修復計画が、不足・不一致・余分・マニフェスト差分を切り分けることを確かめる。
    #[test]
    fn sync_plan_cases() {
        let mut manifest = Manifest::new_empty();
        let mut chunks = BTreeMap::new();
        chunks.insert(
            0,
            ChunkMeta {
                version: 1,
                hash: "aaa".to_string(),
            },
        );
        chunks.insert(
            1,
            ChunkMeta {
                version: 2,
                hash: "bbb".to_string(),
            },
        );
        manifest.entries.insert(
            1,
            ManifestEntry {
                id: 1,
                parent: ROOT_FILE_ID,
                name: "f".to_string(),
                kind: EntryKind::File,
                size: 10,
                mtime: 0,
                chunks,
                link_target: None,
                chunk_bytes: 0,
                uid: 0,
                gid: 0,
                mode: None,
            },
        );
        let replica = ShardListResponse {
            chunks: vec![
                // 0 は一致、1 はハッシュ違い、(9,0) は余分。
                ShardHeldChunk {
                    file_id: 1,
                    index: 0,
                    hash: "aaa".to_string(),
                },
                ShardHeldChunk {
                    file_id: 1,
                    index: 1,
                    hash: "xxx".to_string(),
                },
                ShardHeldChunk {
                    file_id: 9,
                    index: 0,
                    hash: "zzz".to_string(),
                },
            ],
            manifest_hash: Some("old".to_string()),
        };
        let plan = plan_sync(&manifest, "newhash", &replica);
        assert_eq!(plan.pushes, vec![(1, 1)]);
        assert_eq!(
            plan.deletes,
            vec![ShardChunkDelete {
                file_id: 9,
                index: Some(0)
            }]
        );
        assert!(plan.push_manifest);

        // 全部一致していれば計画は空。
        let replica_ok = ShardListResponse {
            chunks: vec![
                ShardHeldChunk {
                    file_id: 1,
                    index: 0,
                    hash: "aaa".to_string(),
                },
                ShardHeldChunk {
                    file_id: 1,
                    index: 1,
                    hash: "bbb".to_string(),
                },
            ],
            manifest_hash: Some("newhash".to_string()),
        };
        let plan = plan_sync(&manifest, "newhash", &replica_ok);
        assert!(plan.pushes.is_empty());
        assert!(plan.deletes.is_empty());
        assert!(!plan.push_manifest);
    }

    /// シンボリックリンクを含むツリー（リンク35件規模）が、マニフェストの
    /// 保存→読み戻しでリンク先（相対・絶対）までそのまま戻ることを確かめる。
    #[test]
    fn manifest_symlink_tree_roundtrip() -> Result<()> {
        let (dir, config) = temp_config();
        let mut manifest = Manifest::new_empty();
        // ツリー: /node_modules/<pkg>（実体ディレクトリ）と、
        // /node_modules/.bin/link-N（相対リンク35件）＋絶対リンク1件。
        let mut next_id = 1u64;
        let mut alloc = |manifest: &mut Manifest| {
            let id = next_id;
            next_id += 1;
            manifest.next_file_id = next_id;
            id
        };
        let nm = alloc(&mut manifest);
        manifest.entries.insert(
            nm,
            ManifestEntry {
                id: nm,
                parent: ROOT_FILE_ID,
                name: "node_modules".to_string(),
                kind: EntryKind::Dir,
                size: 0,
                mtime: 1,
                chunks: BTreeMap::new(),
                link_target: None,
                chunk_bytes: 0,
                uid: 0,
                gid: 0,
                mode: None,
            },
        );
        let bin = alloc(&mut manifest);
        manifest.entries.insert(
            bin,
            ManifestEntry {
                id: bin,
                parent: nm,
                name: ".bin".to_string(),
                kind: EntryKind::Dir,
                size: 0,
                mtime: 1,
                chunks: BTreeMap::new(),
                link_target: None,
                chunk_bytes: 0,
                uid: 0,
                gid: 0,
                mode: None,
            },
        );
        let mut expected: Vec<(u64, String)> = Vec::new();
        for i in 0..35u64 {
            let pkg = alloc(&mut manifest);
            manifest.entries.insert(
                pkg,
                ManifestEntry {
                    id: pkg,
                    parent: nm,
                    name: format!("pkg-{i}"),
                    kind: EntryKind::Dir,
                    size: 0,
                    mtime: 1,
                    chunks: BTreeMap::new(),
                    link_target: None,
                    chunk_bytes: 0,
                    uid: 0,
                    gid: 0,
                    mode: None,
                },
            );
            let target = format!("../pkg-{i}/bin/cli.js");
            let link = alloc(&mut manifest);
            manifest.entries.insert(
                link,
                ManifestEntry {
                    id: link,
                    parent: bin,
                    name: format!("link-{i}"),
                    kind: EntryKind::Symlink,
                    size: target.len() as u64,
                    mtime: 2,
                    chunks: BTreeMap::new(),
                    link_target: Some(target.clone()),
                    chunk_bytes: 0,
                    uid: 0,
                    gid: 0,
                    mode: None,
                },
            );
            expected.push((link, target));
        }
        // 絶対リンクも1件。
        let abs_target = "/usr/lib/node_modules/tool/bin.js".to_string();
        let abs_link = alloc(&mut manifest);
        manifest.entries.insert(
            abs_link,
            ManifestEntry {
                id: abs_link,
                parent: ROOT_FILE_ID,
                name: "abs-link".to_string(),
                kind: EntryKind::Symlink,
                size: abs_target.len() as u64,
                mtime: 2,
                chunks: BTreeMap::new(),
                link_target: Some(abs_target.clone()),
                chunk_bytes: 0,
                uid: 0,
                gid: 0,
                mode: None,
            },
        );
        expected.push((abs_link, abs_target));

        let (_blob, _hash) = save_manifest(&config, "vol-a", &mut manifest)?;

        // 実体は平文 JSON（平文化以降）。
        let raw = get_manifest_raw(&config, "vol-a")?.unwrap();
        assert_eq!(raw.first(), Some(&b'{'));

        let loaded = load_manifest(&config, "vol-a", None)?;
        assert_eq!(loaded, manifest);
        for (id, target) in &expected {
            let entry = loaded.entries.get(id).expect("リンクがあるはずです");
            assert_eq!(entry.kind, EntryKind::Symlink);
            assert_eq!(entry.link_target.as_deref(), Some(target.as_str()));
            assert_eq!(entry.size, target.len() as u64);
        }
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// 移行前の暗号化マニフェスト（かつ `link_target` 項目が無い旧形式 JSON）が、
    /// 移行用鍵で読み込めることを確かめる。鍵なしではエラーになる。
    #[test]
    fn manifest_old_format_without_link_target_loads() -> Result<()> {
        let (dir, config) = temp_config();
        let key = test_key();
        // 旧形式の JSON を手で組み、暗号化して実体として置く。
        let old_json = br#"{
            "seq": 7,
            "next_file_id": 2,
            "entries": {
                "0": {"id": 0, "parent": 0, "name": "", "kind": "dir", "size": 0, "mtime": 0, "chunks": {}},
                "1": {"id": 1, "parent": 0, "name": "a.txt", "kind": "file", "size": 3, "mtime": 5, "chunks": {}}
            }
        }"#;
        let blob = encrypt_blob(&key, &manifest_aad("vol-old"), old_json)?;
        put_manifest_raw(&config, "vol-old", &blob)?;
        let loaded = load_manifest(&config, "vol-old", Some(&key))?;
        assert!(load_manifest(&config, "vol-old", None).is_err());
        assert_eq!(loaded.seq, 7);
        let entry = loaded.entries.get(&1).expect("ファイルがあるはずです");
        assert_eq!(entry.kind, EntryKind::File);
        assert_eq!(entry.link_target, None);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// 保持索引が、書き込み・削除をその場で反映すること
    /// （全件の読み直し＋ハッシュ再計算に頼らない形の確認）。
    /// 索引はプロセス全体でボリューム名ごとに持つため、このテスト群は
    /// テストごとに別名のボリュームを使う。
    #[test]
    fn held_index_tracks_puts_and_deletes() -> Result<()> {
        let (dir, config) = temp_config();
        let vol = "vol-held-a";
        put_chunk_raw(&config, vol, 1, 0, b"aaaa")?;
        put_chunk_raw(&config, vol, 1, 1, b"bb")?;
        put_chunk_raw(&config, vol, 2, 0, b"cccccc")?;
        let held = list_chunks(&config, vol);
        assert_eq!(held.len(), 3);
        assert_eq!(held[0].hash, sha256_hex(b"aaaa"));
        assert_eq!(held[1].hash, sha256_hex(b"bb"));
        assert_eq!(held[2].hash, sha256_hex(b"cccccc"));
        assert_eq!(stored_bytes(&config, vol), 4 + 2 + 6);
        // 1件消すと索引と使用量の両方へ即時に反映される。
        delete_chunk_raw(
            &config,
            vol,
            &ShardChunkDelete {
                file_id: 1,
                index: Some(1),
            },
        )?;
        assert_eq!(list_chunks(&config, vol).len(), 2);
        assert_eq!(stored_bytes(&config, vol), 4 + 6);
        // ファイルごとの全消しも反映される。
        delete_chunk_raw(
            &config,
            vol,
            &ShardChunkDelete {
                file_id: 1,
                index: None,
            },
        )?;
        let held = list_chunks(&config, vol);
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].file_id, 2);
        assert_eq!(stored_bytes(&config, vol), 6);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// 索引が無い状態で置かれた既存チャンク（旧版が書いた分）は、
    /// 初回参照時の全走査で取り込まれ、その後の書き込みも漏れない。
    #[test]
    fn held_index_built_by_scan_then_updated() -> Result<()> {
        let (dir, config) = temp_config();
        let vol = "vol-held-b";
        // put_chunk_raw を通さずに直接置く（旧版の書き込みを模す）。
        let path = config.shard_chunk_path(vol, 5, 0);
        std::fs::create_dir_all(path.parent().unwrap())?;
        std::fs::write(&path, b"legacy")?;
        let held = list_chunks(&config, vol);
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].hash, sha256_hex(b"legacy"));
        // 走査の後に書いた分も索引へ入る。
        put_chunk_raw(&config, vol, 5, 1, b"new")?;
        let held = list_chunks(&config, vol);
        assert_eq!(held.len(), 2);
        assert_eq!(stored_bytes(&config, vol), 6 + 3);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// 置き場ごとの削除で保持索引も捨てられ、作り直した置き場の
    /// 実態で組み直されること（リストア経路の前提）。
    #[test]
    fn remove_store_forgets_held_index() -> Result<()> {
        let (dir, config) = temp_config();
        let vol = "vol-held-c";
        put_chunk_raw(&config, vol, 1, 0, b"old")?;
        assert_eq!(list_chunks(&config, vol).len(), 1);
        remove_store(&config, vol)?;
        assert_eq!(list_chunks(&config, vol).len(), 0);
        // 別の実体を直接置き（リストアの tar 展開を模す）、展開側の
        // 作法どおり索引を捨てると、古い索引ではなく実態が返る。
        let path = config.shard_chunk_path(vol, 9, 0);
        std::fs::create_dir_all(path.parent().unwrap())?;
        std::fs::write(&path, b"restored")?;
        invalidate_held_chunks(&config, vol);
        let held = list_chunks(&config, vol);
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].file_id, 9);
        assert_eq!(held[0].hash, sha256_hex(b"restored"));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// 索引が無い状態の使用量は、実体を読まずにファイル長だけで
    /// 合計されること（`.shard` 以外の一時ファイルは数えない）。
    #[test]
    fn stored_bytes_counts_file_lengths() -> Result<()> {
        let (dir, config) = temp_config();
        let vol = "vol-held-d";
        let path = config.shard_chunk_path(vol, 3, 0);
        std::fs::create_dir_all(path.parent().unwrap())?;
        std::fs::write(&path, vec![1u8; 100])?;
        let path2 = config.shard_chunk_path(vol, 3, 1);
        std::fs::write(&path2, vec![2u8; 50])?;
        // 書き込み途上の一時ファイルは使用量に含めない。
        std::fs::write(path2.with_extension("tmp-write"), vec![3u8; 999])?;
        assert_eq!(stored_bytes(&config, vol), 150);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// 使用量は初回の走査で種を作った後は put／delete の差分だけで
    /// 維持され、再走査しないこと（報告経路が毎回歩かない担保）。
    #[test]
    fn stored_bytes_tracks_deltas_after_seed() -> Result<()> {
        let (dir, config) = temp_config();
        let vol = "vol-held-e";
        put_chunk_raw(&config, vol, 1, 0, b"aaaa")?;
        // 初回は走査して種を作る。
        assert_eq!(stored_bytes(&config, vol), 4);
        // 経路を通さず直接置いた分は数えない（再走査していない証拠）。
        let path = config.shard_chunk_path(vol, 1, 1);
        std::fs::write(&path, b"zzzzzz")?;
        assert_eq!(stored_bytes(&config, vol), 4);
        // put の差分（新規＋6、上書きは 4→2 で −2）が反映される。
        put_chunk_raw(&config, vol, 2, 0, b"cccccc")?;
        assert_eq!(stored_bytes(&config, vol), 10);
        put_chunk_raw(&config, vol, 1, 0, b"dd")?;
        assert_eq!(stored_bytes(&config, vol), 8);
        // delete の差分：索引に載っている分だけが差し引かれる
        // （file 1 の index 0 = 2 バイト）。直接置いた index 1 は索引に
        // 載っていないため、実ファイルが消えても使用量は動かない
        // ——索引 DB が正本という今回の意味付け（CHUNK-DB-DESIGN.md）。
        // 残るのは file 2 の 6 バイト。
        delete_chunk_raw(
            &config,
            vol,
            &ShardChunkDelete {
                file_id: 1,
                index: None,
            },
        )?;
        assert_eq!(stored_bytes(&config, vol), 6);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}

#[cfg(test)]
mod index_cache_tests {
    use super::*;

    /// エントリを直接入れたマニフェスト（索引は未構築の状態）。
    fn sample_manifest() -> Manifest {
        let mut m = Manifest::new_empty();
        m.entries.insert(
            1,
            ManifestEntry {
                id: 1,
                parent: ROOT_FILE_ID,
                name: "docs".to_string(),
                kind: EntryKind::Dir,
                size: 0,
                mtime: 0,
                chunks: BTreeMap::new(),
                link_target: None,
                chunk_bytes: 0,
                uid: 0,
                gid: 0,
                mode: None,
            },
        );
        m.entries.insert(
            2,
            ManifestEntry {
                id: 2,
                parent: 1,
                name: "a.txt".to_string(),
                kind: EntryKind::File,
                size: 3,
                mtime: 0,
                chunks: BTreeMap::new(),
                link_target: None,
                chunk_bytes: 0,
                uid: 0,
                gid: 0,
                mode: None,
            },
        );
        m.entries.insert(
            3,
            ManifestEntry {
                id: 3,
                parent: 1,
                name: "b.txt".to_string(),
                kind: EntryKind::File,
                size: 5,
                mtime: 0,
                chunks: BTreeMap::new(),
                link_target: None,
                chunk_bytes: 0,
                uid: 0,
                gid: 0,
                mode: None,
            },
        );
        m.next_file_id = 4;
        m
    }

    /// 索引経由の名前引きと子一覧が、全走査と同じ結果を返すこと。
    /// 構造変更→invalidate→再構築でも追随すること。
    #[test]
    fn index_child_and_children() {
        let mut m = sample_manifest();
        assert_eq!(m.child(1, "a.txt").map(|e| e.id), Some(2));
        assert_eq!(m.child(1, "none.txt"), None);
        assert_eq!(m.child(ROOT_FILE_ID, "docs").map(|e| e.id), Some(1));
        let kids: Vec<u64> = m.children(1).iter().map(|e| e.id).collect();
        assert_eq!(kids, vec![2, 3]);

        // 改名（構造変更）: invalidate しないと古い索引が残る前提で、
        // 変更側が invalidate すれば追随する。
        m.entries.get_mut(&2).unwrap().name = "renamed.txt".to_string();
        m.invalidate_index();
        assert_eq!(m.child(1, "a.txt"), None);
        assert_eq!(m.child(1, "renamed.txt").map(|e| e.id), Some(2));

        // 削除。
        m.entries.remove(&3);
        m.invalidate_index();
        let kids: Vec<u64> = m.children(1).iter().map(|e| e.id).collect();
        assert_eq!(kids, vec![2]);
    }

    /// 容量合計キャッシュの差分反映。
    #[test]
    fn total_bytes_adjust() {
        let mut m = sample_manifest();
        // 直接入れただけではキャッシュは 0（ロード時に再計算される）。
        assert_eq!(m.total_file_bytes(), 0);
        m.adjust_total_bytes(0, 3);
        m.adjust_total_bytes(0, 5);
        assert_eq!(m.total_file_bytes(), 8);
        m.adjust_total_bytes(3, 10);
        assert_eq!(m.total_file_bytes(), 15);
        m.adjust_total_bytes(5, 0);
        assert_eq!(m.total_file_bytes(), 10);
    }

    /// チャンクキャッシュ: ハッシュ一致だけがヒットし、上限で
    /// 古い順に落ちること。
    #[test]
    fn chunk_cache_hit_miss_evict() {
        let mut cache = ChunkCache::new(100);
        cache.put(1, 0, "h1".to_string(), vec![1u8; 40]);
        cache.put(1, 1, "h2".to_string(), vec![2u8; 40]);
        assert_eq!(cache.get(1, 0, "h1").map(|d| d.len()), Some(40));
        // ハッシュが違えば外れる（版が進んだ古いキャッシュ）。
        assert!(cache.get(1, 0, "other").is_none());
        // (1,0) を触った直後に 40 バイト追加すると、上限 100 を超え、
        // 最も古い (1,1) が落ちる。
        cache.put(2, 0, "h3".to_string(), vec![3u8; 40]);
        assert!(cache.get(1, 1, "h2").is_none());
        assert!(cache.get(1, 0, "h1").is_some());
        assert!(cache.get(2, 0, "h3").is_some());
        // 削除。
        cache.remove(1, 0);
        assert!(cache.get(1, 0, "h1").is_none());
        // 上限より大きいものは載らない。
        cache.put(9, 9, "big".to_string(), vec![0u8; 101]);
        assert!(cache.get(9, 9, "big").is_none());
    }
}

#[cfg(test)]
mod index_delta_tests {
    use super::*;

    fn entry(id: u64, parent: u64, name: &str, kind: EntryKind) -> ManifestEntry {
        ManifestEntry {
            id,
            parent,
            name: name.to_string(),
            kind,
            size: 0,
            mtime: 0,
            chunks: BTreeMap::new(),
            link_target: None,
            chunk_bytes: 0,
            uid: 0,
            gid: 0,
            mode: None,
        }
    }

    /// 差分更新（追加・削除・移動）だけで索引が追随すること。
    #[test]
    fn index_deltas_track_changes() {
        let mut m = Manifest::new_empty();
        let dir = entry(1, ROOT_FILE_ID, "d", EntryKind::Dir);
        m.index_insert(&dir);
        m.entries.insert(1, dir);
        let f = entry(2, 1, "a.txt", EntryKind::File);
        m.index_insert(&f);
        m.entries.insert(2, f);
        // ここで初回参照（索引が組まれる）。
        assert_eq!(m.child(1, "a.txt").map(|e| e.id), Some(2));

        // 追加（組み直しなしで見える）。
        let g = entry(3, 1, "b.txt", EntryKind::File);
        m.index_insert(&g);
        m.entries.insert(3, g);
        assert_eq!(m.child(1, "b.txt").map(|e| e.id), Some(3));
        let kids: Vec<u64> = m.children(1).iter().map(|e| e.id).collect();
        assert_eq!(kids, vec![2, 3]);

        // 移動＋改名。
        m.index_move(3, 1, "b.txt", ROOT_FILE_ID, "moved.txt");
        if let Some(e) = m.entries.get_mut(&3) {
            e.parent = ROOT_FILE_ID;
            e.name = "moved.txt".to_string();
        }
        assert_eq!(m.child(1, "b.txt"), None);
        assert_eq!(m.child(ROOT_FILE_ID, "moved.txt").map(|e| e.id), Some(3));
        let kids: Vec<u64> = m.children(1).iter().map(|e| e.id).collect();
        assert_eq!(kids, vec![2]);

        // 削除。
        let f2 = m.entries.get(&2).unwrap().clone();
        m.index_remove(&f2);
        m.entries.remove(&2);
        assert_eq!(m.child(1, "a.txt"), None);
        assert!(m.children(1).is_empty());
    }

    /// 保存専用スナップショットが、永続化される中身と一致すること。
    #[test]
    fn persistence_snapshot_matches_original() -> Result<()> {
        let (dir, config) = {
            let dir = temp_dir_for_test();
            std::fs::create_dir_all(&dir)?;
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
        };
        let key = (0u8..32).collect::<Vec<u8>>();
        let mut m = Manifest::new_empty();
        let f = entry(1, ROOT_FILE_ID, "a.txt", EntryKind::File);
        m.index_insert(&f);
        m.entries.insert(1, f);
        // 索引を組んだ状態（fresh）からスナップショットを取る。
        assert!(m.child(ROOT_FILE_ID, "a.txt").is_some());
        let mut snapshot = m.persistence_snapshot();
        assert_eq!(snapshot, m);
        // スナップショットを保存→読み戻ししても中身が一致する
        // （保存で seq が 1 進む分だけが差になる）。
        save_manifest(&config, "vol-snap", &mut snapshot)?;
        let loaded = load_manifest(&config, "vol-snap", None)?;
        let mut expected = m.clone();
        expected.seq += 1;
        assert_eq!(loaded, expected);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
