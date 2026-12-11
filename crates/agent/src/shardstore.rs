//! シャード実体の保存層（フェーズ3後半：シャード層）。
//!
//! 役割は「暗号化済みシャードとマニフェストを、ノードのディスクへ
//! 読み書きする」ことに絞る。FUSE の提示（`shardfs`）と、複製の
//! やり取り（`shard`）は、この層の上に乗る。
//!
//! 形（DESIGN.md 第5.2節、PHASE1.md の暗号化節）：
//! - ボリュームの実体は 512KiB（[`SHARD_SIZE_BYTES`]）単位のシャードに切る。
//! - シャードはファイルごとに連番のファイル ID を持ち、ファイル内の
//!   通し番号（インデックス）で並ぶ。実体ファイルは
//!   `<volumes_dir>/.shards/<名前>/<ファイルID>/<番号>.shard`。
//! - シャードの中身は、ボリュームのデータ鍵でチャンク単位に暗号化した
//!   「ノンス（24バイト）＋暗号文」。追加認証データ（AAD）に
//!   ボリューム名・ファイル ID・インデックスを入れて、別シャードの
//!   実体へ差し替える攻撃（置換）を検出できるようにする。
//! - ファイル構成（名前・大きさ・各シャードの版とハッシュ）は
//!   マニフェストに持ち、マニフェスト自体もデータ鍵で暗号化して
//!   `<volumes_dir>/.shardmeta/<名前>.enc` に置く。ファイル名も
//!   ノードのディスク上では平文にならない。
//! - 複製ノードは暗号文をそのまま保持するだけで、この層の復号は使わない
//!   （鍵を持たない）。復号できるのは主ノード（open 中だけ鍵を保持）と、
//!   昇格したコントローラだけ。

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
    ShardChunkDelete, ShardHeldChunk, ShardListResponse, SHARD_SIZE_BYTES,
};

/// XChaCha20-Poly1305 のノンス長（バイト）。
const NONCE_BYTES: usize = 24;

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
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{:02x}", byte));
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
fn encrypt_blob(key: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| anyhow!("データ鍵の長さが不正です"))?;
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

/// 「ノンス＋暗号文」のバイト列を復号する。
fn decrypt_blob(key: &[u8], aad: &[u8], blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() <= NONCE_BYTES {
        anyhow::bail!("暗号化データが短すぎます");
    }
    let (nonce_bytes, ciphertext) = blob.split_at(NONCE_BYTES);
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| anyhow!("データ鍵の長さが不正です"))?;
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
}

/// シャード 1 個分のマニフェスト記録。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkMeta {
    /// 版。書き込むたびに 1 増える。
    pub version: u64,
    /// 実体（ノンス＋暗号文）の SHA-256（16 進）。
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
}

/// ボリュームのマニフェスト全体。
///
/// そのまま JSON 化し、データ鍵で暗号化してディスクへ置く。
/// `seq` は保存のたびに増え、古い暗号文との取り違え検出に使う。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    /// 保存の通し番号。
    #[serde(default)]
    pub seq: u64,
    /// 次に振るファイル ID。
    pub next_file_id: u64,
    /// 全エントリ（ファイル ID→エントリ）。ルート（ID 0）は必ずある。
    pub entries: BTreeMap<u64, ManifestEntry>,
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
            },
        );
        Manifest {
            seq: 0,
            next_file_id: 1,
            entries,
        }
    }

    /// 子エントリを（親 ID, 名前）で引く。
    pub fn child(&self, parent: u64, name: &str) -> Option<&ManifestEntry> {
        self.entries
            .values()
            .find(|entry| entry.parent == parent && entry.id != entry.parent && entry.name == name)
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
    pub fn total_file_bytes(&self) -> u64 {
        self.entries
            .values()
            .filter(|entry| entry.kind == EntryKind::File)
            .map(|entry| entry.size)
            .sum()
    }
}

/// ファイルを原子的（書き込み→rename）に置き換える。
fn write_atomic(path: &std::path::Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).context("保存先ディレクトリを作れません")?;
    }
    let tmp = path.with_extension("tmp-write");
    std::fs::write(&tmp, data).with_context(|| format!("書けません: {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("置き換えられません: {}", path.display()))?;
    Ok(())
}

/// シャード実体を保存先へ書く（暗号文のまま）。主・複製の共通処理。
pub fn put_chunk_raw(config: &AgentConfig, volume: &str, file_id: u64, index: u64, blob: &[u8]) -> Result<()> {
    write_atomic(&config.shard_chunk_path(volume, file_id, index), blob)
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
pub fn delete_chunk_raw(
    config: &AgentConfig,
    volume: &str,
    delete: &ShardChunkDelete,
) -> Result<()> {
    match delete.index {
        Some(index) => {
            let path = config.shard_chunk_path(volume, delete.file_id, index);
            if path.exists() {
                std::fs::remove_file(&path).context("シャードを消せません")?;
            }
        }
        None => {
            let dir = config.shard_store_dir(volume).join(delete.file_id.to_string());
            if dir.exists() {
                std::fs::remove_dir_all(&dir).context("シャード置き場を消せません")?;
            }
        }
    }
    Ok(())
}

/// このノードが保持しているシャードの一覧（ハッシュ付き）。
///
/// 置き場を走査して組み立てる。走査できない場合は空を返す
/// （報告・修復計画側で「何も持っていない」として扱えるように）。
pub fn list_chunks(config: &AgentConfig, volume: &str) -> Vec<ShardHeldChunk> {
    let store_dir = config.shard_store_dir(volume);
    let mut held = Vec::new();
    let Ok(file_dirs) = std::fs::read_dir(&store_dir) else {
        return held;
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
                held.push(ShardHeldChunk {
                    file_id,
                    index,
                    hash: sha256_hex(&data),
                });
            }
        }
    }
    held.sort_by_key(|chunk| (chunk.file_id, chunk.index));
    held
}

/// 暗号化マニフェストの実体を読む。無ければ `None`。
pub fn get_manifest_raw(config: &AgentConfig, volume: &str) -> Result<Option<Vec<u8>>> {
    let path = config.shard_manifest_path(volume);
    match std::fs::read(&path) {
        Ok(data) => Ok(Some(data)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("マニフェストを読めません: {}", path.display())),
    }
}

/// 暗号化マニフェストの実体を保存する（暗号文のまま）。主・複製の共通処理。
pub fn put_manifest_raw(config: &AgentConfig, volume: &str, blob: &[u8]) -> Result<()> {
    write_atomic(&config.shard_manifest_path(volume), blob)
}

/// マニフェストを読み込む（復号して JSON を解く）。
///
/// 実体が無ければ空のマニフェストを返す（新規ボリュームの初回 open）。
pub fn load_manifest(config: &AgentConfig, volume: &str, key: &[u8]) -> Result<Manifest> {
    match get_manifest_raw(config, volume)? {
        None => Ok(Manifest::new_empty()),
        Some(blob) => {
            let plaintext = decrypt_blob(key, &manifest_aad(volume), &blob)
                .context("マニフェストを復号できません（鍵違いの可能性）")?;
            serde_json::from_slice(&plaintext).context("マニフェストの形式が不正です")
        }
    }
}

/// マニフェストを保存する（JSON 化→暗号化→原子的に配置）。
///
/// 戻り値は、保存した暗号文そのものと、その SHA-256。
/// 複製へは、この暗号文をそのまま送る（複製側は復号しない）。
pub fn save_manifest(
    config: &AgentConfig,
    volume: &str,
    key: &[u8],
    manifest: &mut Manifest,
) -> Result<(Vec<u8>, String)> {
    manifest.seq += 1;
    let plaintext = serde_json::to_vec(manifest).context("マニフェストの JSON 化に失敗しました")?;
    let blob = encrypt_blob(key, &manifest_aad(volume), &plaintext)?;
    let hash = sha256_hex(&blob);
    put_manifest_raw(config, volume, &blob)?;
    Ok((blob, hash))
}

/// 平文シャードを暗号化して保存し、新しい [`ChunkMeta`] を返す。
pub fn put_chunk(
    config: &AgentConfig,
    volume: &str,
    key: &[u8],
    file_id: u64,
    index: u64,
    plaintext: &[u8],
    previous: Option<&ChunkMeta>,
) -> Result<ChunkMeta> {
    if plaintext.len() as u64 > SHARD_SIZE_BYTES {
        anyhow::bail!("シャードの大きさを超えています: {}", plaintext.len());
    }
    let blob = encrypt_blob(key, &chunk_aad(volume, file_id, index), plaintext)?;
    let hash = sha256_hex(&blob);
    put_chunk_raw(config, volume, file_id, index, &blob)?;
    Ok(ChunkMeta {
        version: previous.map(|meta| meta.version + 1).unwrap_or(1),
        hash,
    })
}

/// シャードを復号して平文を返す。
///
/// 実体が無い場合は `None`、ハッシュがマニフェストと合わない場合や
/// 復号できない場合はエラー（呼び出し側で複製からの復旧を試す材料）。
pub fn get_chunk(
    config: &AgentConfig,
    volume: &str,
    key: &[u8],
    file_id: u64,
    index: u64,
    expected: &ChunkMeta,
) -> Result<Option<Vec<u8>>> {
    let Some(blob) = get_chunk_raw(config, volume, file_id, index)? else {
        return Ok(None);
    };
    if sha256_hex(&blob) != expected.hash {
        anyhow::bail!(
            "シャードのハッシュがマニフェストと一致しません: {}/{}",
            file_id,
            index
        );
    }
    let plaintext = decrypt_blob(key, &chunk_aad(volume, file_id, index), &blob)?;
    Ok(Some(plaintext))
}

/// ボリュームのシャード置き場とマニフェストを丸ごと消す（ボリューム削除用）。
pub fn remove_store(config: &AgentConfig, volume: &str) -> Result<()> {
    let store_dir = config.shard_store_dir(volume);
    if store_dir.exists() {
        std::fs::remove_dir_all(&store_dir).context("シャード置き場を消せません")?;
    }
    let manifest = config.shard_manifest_path(volume);
    if manifest.exists() {
        std::fs::remove_file(&manifest).context("マニフェストを消せません")?;
    }
    Ok(())
}

/// 置き場に残っているシャード実体の合計バイト数（使用量の報告用）。
pub fn stored_bytes(config: &AgentConfig, volume: &str) -> u64 {
    list_chunks(config, volume)
        .iter()
        .map(|chunk| {
            std::fs::metadata(config.shard_chunk_path(volume, chunk.file_id, chunk.index))
                .map(|meta| meta.len())
                .unwrap_or(0)
        })
        .sum()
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

    /// シャードの暗号化→保存→復号が往復し、実体に平文が出ないことを確かめる。
    #[test]
    fn chunk_roundtrip_and_no_plaintext() -> Result<()> {
        let (dir, config) = temp_config();
        let key = test_key();
        let plaintext = b"shard-secret-marker-0123456789".repeat(100);
        let meta = put_chunk(&config, "vol-a", &key, 1, 0, &plaintext, None)?;
        assert_eq!(meta.version, 1);
        let back = get_chunk(&config, "vol-a", &key, 1, 0, &meta)?.expect("シャードがあるはずです");
        assert_eq!(back, plaintext);

        // 実体ファイルに平文の断片が含まれないこと。
        let blob = get_chunk_raw(&config, "vol-a", 1, 0)?.expect("実体があるはずです");
        assert!(!blob
            .windows(b"shard-secret-marker".len())
            .any(|w| w == b"shard-secret-marker"));

        // 書き直すと版が増える。
        let meta2 = put_chunk(&config, "vol-a", &key, 1, 0, b"second", Some(&meta))?;
        assert_eq!(meta2.version, 2);
        let back2 = get_chunk(&config, "vol-a", &key, 1, 0, &meta2)?.unwrap();
        assert_eq!(back2, b"second".to_vec());

        // 別の位置の AAD では復号できない（置換の検出）。
        let wrong = decrypt_blob(&key, &chunk_aad("vol-a", 1, 9), &blob);
        assert!(wrong.is_err());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// マニフェストの保存→読み戻しと、パス組み立てを確かめる。
    #[test]
    fn manifest_roundtrip() -> Result<()> {
        let (dir, config) = temp_config();
        let key = test_key();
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
            },
        );
        manifest.next_file_id = 3;
        let (_blob, hash) = save_manifest(&config, "vol-a", &key, &mut manifest)?;
        assert_eq!(manifest.seq, 1);
        assert_eq!(hash.len(), 64);

        // 実体にファイル名の平文が出ないこと。
        let raw = get_manifest_raw(&config, "vol-a")?.unwrap();
        assert!(!raw.windows(4).any(|w| w == b"docs"));

        let loaded = load_manifest(&config, "vol-a", &key)?;
        assert_eq!(loaded, manifest);
        assert_eq!(loaded.full_path(2), "/docs/a.txt");
        assert_eq!(loaded.full_path(ROOT_FILE_ID), "/");
        assert_eq!(loaded.child(1, "a.txt").map(|e| e.id), Some(2));
        assert_eq!(loaded.total_file_bytes(), 3);

        // 鍵違いでは読めない。
        let other_key: Vec<u8> = (100u8..132).collect();
        assert!(load_manifest(&config, "vol-a", &other_key).is_err());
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
}
