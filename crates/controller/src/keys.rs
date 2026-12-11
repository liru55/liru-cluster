//! ボリューム鍵の管理（コントローラ側）。
//!
//! PHASE1.md「鍵の置き場」の実装：
//! - マスター鍵はコントローラの状態ディレクトリに専用ファイル（0600）で置き、
//!   台帳 DB とは別管理にする。
//! - ボリュームごとのデータ鍵は、マスター鍵でラップ（XChaCha20-Poly1305）して
//!   鍵ストアファイル（0600）に保管する。台帳に持つのは鍵の識別子だけ。
//! - データ鍵の平文は、生成時とエージェントへの配送時（mTLS 越し）にしか
//!   現れない。ログにも台帳にも出さない。
//!
//! 鍵ストアは台帳レプリケーションと同じ mTLS 経路でスレーブへ配送される
//! （フェーズ3後半で実装。[`crate::replication`] の配送ループが内容の
//! ハッシュ変化を見て送る）。そのため昇格したスレーブでも、既存ボリュームの
//! 鍵をそのまま開ける。配送の形は [`KeyStoreBundle`]（マスター鍵と
//! ラップ済み鍵ストアの写し）で、平文のデータ鍵は含まれない。

use anyhow::{Context, Result};
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;

use liru_cluster_common::config::ControllerConfig;
use liru_cluster_common::types::KeyStoreBundle;

use crate::ca::write_secret;

/// データ鍵の長さ（バイト）。
const DATA_KEY_BYTES: usize = 32;
/// マスター鍵の長さ（バイト）。XChaCha20-Poly1305 の鍵長に合わせる。
const MASTER_KEY_BYTES: usize = 32;
/// XChaCha20-Poly1305 のノンス長（バイト）。
const NONCE_BYTES: usize = 24;

/// `/dev/urandom` から乱数バイト列を取る。
fn random_bytes(len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    std::fs::File::open("/dev/urandom")
        .context("乱数源を開けません")?
        .read_exact(&mut buf)
        .context("乱数の読み取りに失敗しました")?;
    Ok(buf)
}

/// マスター鍵ファイルのパス（状態ディレクトリ内、台帳とは別ファイル）。
fn master_key_path(config: &ControllerConfig) -> PathBuf {
    config.state_dir.join("master.key")
}

/// 鍵ストアファイルのパス（状態ディレクトリ内、台帳とは別ファイル）。
fn key_store_path(config: &ControllerConfig) -> PathBuf {
    config.state_dir.join("volume-keys.json")
}

/// バックアップ鍵ファイルのパス（状態ディレクトリ内、0600）。
///
/// 中身は「マスター鍵でラップ済みのバックアップ鍵」（JSON）。
/// バックアップ鍵はフェーズ4の退避データ全体を暗号化する鍵で、
/// ボリューム鍵と同じ約束（平文はメモリ内だけ、台帳に書かない）で扱う。
fn backup_key_path(config: &ControllerConfig) -> PathBuf {
    config.state_dir.join("backup-key.json")
}

/// バックアップ鍵ファイルの形。
#[derive(Debug, Serialize, Deserialize)]
struct BackupKeyFile {
    /// ラップ済みバックアップ鍵（Base64。先頭 24 バイトがノンス）。
    wrapped_b64: String,
}

/// 任意の鍵でバイト列をラップする（ノンス || 暗号文 を Base64 で返す）。
fn wrap_with(key: &[u8], data: &[u8]) -> Result<String> {
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("ラップ用鍵の長さが不正です"))?;
    let nonce_bytes = random_bytes(NONCE_BYTES)?;
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, data)
        .map_err(|_| anyhow::anyhow!("ラップに失敗しました"))?;
    let mut blob = nonce_bytes;
    blob.extend_from_slice(&ciphertext);
    Ok(base64::engine::general_purpose::STANDARD.encode(blob))
}

/// [`wrap_with`] でラップした値を開封する。
fn unwrap_with(key: &[u8], wrapped_b64: &str) -> Result<Vec<u8>> {
    let blob = base64::engine::general_purpose::STANDARD
        .decode(wrapped_b64)
        .context("ラップ済み値の形式が不正です")?;
    if blob.len() <= NONCE_BYTES {
        anyhow::bail!("ラップ済み値が短すぎます");
    }
    let (nonce_bytes, ciphertext) = blob.split_at(NONCE_BYTES);
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("開封用鍵の長さが不正です"))?;
    cipher
        .decrypt(XNonce::from_slice(nonce_bytes), ciphertext)
        .map_err(|_| anyhow::anyhow!("開封に失敗しました（改ざんか鍵違い）"))
}

/// バックアップ鍵を用意し、（平文, ラップ済み表現）を返す。
///
/// ファイルがあれば読み込んで開封し、無ければ生成して 0600 で保存する。
fn ensure_backup_key(config: &ControllerConfig, master_key: &[u8]) -> Result<(Vec<u8>, String)> {
    let path = backup_key_path(config);
    if path.exists() {
        let text = std::fs::read_to_string(&path).context("バックアップ鍵を読めません")?;
        let file: BackupKeyFile =
            serde_json::from_str(&text).context("バックアップ鍵の形式が不正です")?;
        let key = unwrap_with(master_key, &file.wrapped_b64)?;
        if key.len() != DATA_KEY_BYTES {
            anyhow::bail!("バックアップ鍵の長さが不正です: {} バイト", key.len());
        }
        return Ok((key, file.wrapped_b64));
    }
    let key = random_bytes(DATA_KEY_BYTES)?;
    let wrapped_b64 = wrap_with(master_key, &key)?;
    let text = serde_json::to_string_pretty(&BackupKeyFile {
        wrapped_b64: wrapped_b64.clone(),
    })
    .context("バックアップ鍵の JSON 化に失敗しました")?;
    write_secret(&path, &text)?;
    Ok((key, wrapped_b64))
}

/// マスター鍵を用意し、そのバイト列を返す。
///
/// 無ければ生成して 0600 で保存する。あれば読み込む。
/// 値は呼び出し側のメモリ内だけに留め、ログへ出さない。
pub fn ensure_master_key(config: &ControllerConfig) -> Result<Vec<u8>> {
    let path = master_key_path(config);
    if path.exists() {
        let text = std::fs::read_to_string(&path).context("マスター鍵を読めません")?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(text.trim())
            .context("マスター鍵の形式が不正です")?;
        if bytes.len() != MASTER_KEY_BYTES {
            anyhow::bail!("マスター鍵の長さが不正です: {} バイト", bytes.len());
        }
        return Ok(bytes);
    }
    std::fs::create_dir_all(&config.state_dir).context("状態ディレクトリを作れません")?;
    let bytes = random_bytes(MASTER_KEY_BYTES)?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(&bytes);
    write_secret(&path, &encoded)?;
    Ok(bytes)
}

/// 鍵ストアに記録された 1 件分。ラップ済みデータ鍵だけを持ち、平文は持たない。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct KeyEntry {
    /// 対象ボリューム名（鍵の棚卸し用。台帳側の名前と突き合わせる）。
    volume: String,
    /// ラップ済みデータ鍵（Base64。先頭 24 バイトがノンス、残りが暗号文）。
    wrapped_b64: String,
}

/// 鍵ストアファイル全体の形。
#[derive(Debug, Default, Serialize, Deserialize)]
struct KeyStoreFile {
    /// 鍵識別子 → エントリ。
    keys: BTreeMap<String, KeyEntry>,
}

/// ボリューム鍵の保管庫。ファイルへの読み書きと、ラップ／開封を担う。
pub struct KeyStore {
    /// マスター鍵（メモリ内のみ）。
    master_key: Vec<u8>,
    /// 読み込んだエントリ。
    entries: BTreeMap<String, KeyEntry>,
    /// 保存先パス。
    path: PathBuf,
    /// バックアップ鍵（メモリ内のみ。フェーズ4）。
    backup_key: Vec<u8>,
    /// バックアップ鍵のラップ済み表現（鍵束の配送に使う）。
    backup_key_wrapped: String,
}

impl KeyStore {
    /// 鍵ストアを開く。ファイルが無ければ空として扱う
    /// （マスター鍵とバックアップ鍵はこの時点で用意される）。
    pub fn open(config: &ControllerConfig) -> Result<Self> {
        let master_key = ensure_master_key(config)?;
        let path = key_store_path(config);
        let entries = if path.exists() {
            let text = std::fs::read_to_string(&path).context("鍵ストアを読めません")?;
            let file: KeyStoreFile =
                serde_json::from_str(&text).context("鍵ストアの形式が不正です")?;
            file.keys
        } else {
            BTreeMap::new()
        };
        let (backup_key, backup_key_wrapped) = ensure_backup_key(config, &master_key)?;
        Ok(KeyStore {
            master_key,
            entries,
            path,
            backup_key,
            backup_key_wrapped,
        })
    }

    /// 現在の内容を鍵ストアファイルへ 0600 で書き出す。
    fn save(&self) -> Result<()> {
        let file = KeyStoreFile {
            keys: self.entries.clone(),
        };
        let text = serde_json::to_string_pretty(&file).context("鍵ストアの JSON 化に失敗しました")?;
        write_secret(&self.path, &text)
    }

    /// データ鍵をラップする（ノンス || 暗号文 を Base64 で返す）。
    fn wrap(&self, data_key: &[u8]) -> Result<String> {
        let cipher = XChaCha20Poly1305::new_from_slice(&self.master_key)
            .map_err(|_| anyhow::anyhow!("マスター鍵の長さが不正です"))?;
        let nonce_bytes = random_bytes(NONCE_BYTES)?;
        let nonce = XNonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, data_key)
            .map_err(|_| anyhow::anyhow!("データ鍵のラップに失敗しました"))?;
        let mut blob = nonce_bytes;
        blob.extend_from_slice(&ciphertext);
        Ok(base64::engine::general_purpose::STANDARD.encode(blob))
    }

    /// ラップ済みデータ鍵を開封する。
    fn unwrap(&self, wrapped_b64: &str) -> Result<Vec<u8>> {
        let blob = base64::engine::general_purpose::STANDARD
            .decode(wrapped_b64)
            .context("ラップ済み鍵の形式が不正です")?;
        if blob.len() <= NONCE_BYTES {
            anyhow::bail!("ラップ済み鍵が短すぎます");
        }
        let (nonce_bytes, ciphertext) = blob.split_at(NONCE_BYTES);
        let cipher = XChaCha20Poly1305::new_from_slice(&self.master_key)
            .map_err(|_| anyhow::anyhow!("マスター鍵の長さが不正です"))?;
        cipher
            .decrypt(XNonce::from_slice(nonce_bytes), ciphertext)
            .map_err(|_| anyhow::anyhow!("データ鍵の開封に失敗しました（改ざんか鍵違い）"))
    }

    /// 新しいデータ鍵を生成して保管し、（鍵識別子, データ鍵）を返す。
    ///
    /// データ鍵の平文はこの戻り値でしか呼び出し側へ渡らない
    /// （エージェントへの配送に使う。呼び出し側で保存しないこと）。
    pub fn create_volume_key(
        &mut self,
        volume_name: &str,
    ) -> Result<(String, Vec<u8>)> {
        let data_key = random_bytes(DATA_KEY_BYTES)?;
        let id_suffix = random_bytes(8)?;
        let mut key_id = String::from("volkey-");
        for byte in &id_suffix {
            key_id.push_str(&format!("{:02x}", byte));
        }
        let wrapped_b64 = self.wrap(&data_key)?;
        self.entries.insert(
            key_id.clone(),
            KeyEntry {
                volume: volume_name.to_string(),
                wrapped_b64,
            },
        );
        self.save()?;
        Ok((key_id, data_key))
    }

    /// 鍵識別子からデータ鍵を取り出す。無ければ `None`。
    pub fn volume_key(&self, key_id: &str) -> Result<Option<Vec<u8>>> {
        match self.entries.get(key_id) {
            Some(entry) => Ok(Some(self.unwrap(&entry.wrapped_b64)?)),
            None => Ok(None),
        }
    }

    /// 鍵識別子のエントリを消す（ボリューム削除時）。
    pub fn remove_volume_key(&mut self, key_id: &str) -> Result<()> {
        if self.entries.remove(key_id).is_some() {
            self.save()?;
        }
        Ok(())
    }

    /// 保管中の鍵識別子の一覧（棚卸し・テスト用）。
    pub fn key_ids(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }

    /// バックアップ鍵（平文）を取り出す。メモリ内だけに留めること。
    pub fn backup_key(&self) -> &[u8] {
        &self.backup_key
    }

    /// マスター鍵を Base64 で取り出す（復旧用の書き出しだけに使う）。
    pub fn master_key_b64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(&self.master_key)
    }

    /// ラップ済みエントリをそのまま取り込む（バックアップからのリストア用）。
    ///
    /// 開封できることを確認してから登録する。同じ識別子で違う値が
    /// 既にある場合は、鍵の取り違えとしてエラーにする。
    pub fn import_entry(
        &mut self,
        key_id: &str,
        volume_name: &str,
        wrapped_b64: &str,
    ) -> Result<()> {
        // 開封できること＝このマスター鍵で作られたエントリであること。
        self.unwrap(wrapped_b64)?;
        if let Some(existing) = self.entries.get(key_id) {
            if existing.wrapped_b64 != wrapped_b64 {
                anyhow::bail!(
                    "鍵識別子 {} は別の値で既に登録されています",
                    key_id
                );
            }
            return Ok(());
        }
        self.entries.insert(
            key_id.to_string(),
            KeyEntry {
                volume: volume_name.to_string(),
                wrapped_b64: wrapped_b64.to_string(),
            },
        );
        self.save()
    }

    /// スレーブ配送用の鍵束を組み立てる。
    ///
    /// 中身はマスター鍵そのものと、鍵ストアファイルの現在の写し。
    /// データ鍵はラップ済みの形のまま入るため、平文は現れない。
    /// 鍵ストアファイルがまだ無い（ボリューム未作成）場合は `None`。
    pub fn export_bundle(&self) -> Result<KeyStoreBundle> {
        let key_store_text = if self.path.exists() {
            Some(std::fs::read_to_string(&self.path).context("鍵ストアを読めません")?)
        } else {
            None
        };
        Ok(KeyStoreBundle {
            master_key_b64: base64::engine::general_purpose::STANDARD.encode(&self.master_key),
            key_store_text,
            backup_key_wrapped_b64: Some(self.backup_key_wrapped.clone()),
        })
    }
}

/// 鍵束を検証する（マスター鍵の長さと、鍵ストアの JSON 形式）。
fn validate_bundle(bundle: &KeyStoreBundle) -> Result<()> {
    let master = base64::engine::general_purpose::STANDARD
        .decode(bundle.master_key_b64.trim())
        .context("配送されたマスター鍵の形式が不正です")?;
    if master.len() != MASTER_KEY_BYTES {
        anyhow::bail!(
            "配送されたマスター鍵の長さが不正です: {} バイト",
            master.len()
        );
    }
    if let Some(text) = &bundle.key_store_text {
        let _: KeyStoreFile =
            serde_json::from_str(text).context("配送された鍵ストアの形式が不正です")?;
    }
    if let Some(wrapped) = &bundle.backup_key_wrapped_b64 {
        let blob = base64::engine::general_purpose::STANDARD
            .decode(wrapped)
            .context("配送されたバックアップ鍵の形式が不正です")?;
        // ノンス 24 + 暗号文（鍵 32 + タグ 16）で 72 バイトになるはず。
        if blob.len() != NONCE_BYTES + DATA_KEY_BYTES + 16 {
            anyhow::bail!(
                "配送されたバックアップ鍵の長さが不正です: {} バイト",
                blob.len()
            );
        }
    }
    Ok(())
}

/// 配送された鍵束を、スレーブ側の状態ディレクトリへ書き出す（0600）。
///
/// 検証を通ったものだけを書く。鍵ストアが無い鍵束が届いた場合は、
/// 既存の鍵ストアファイルも消してマスター側の状態に揃える。
/// 昇格したスレーブは、この状態のまま [`KeyStore::open`] で開ける。
pub fn write_keystore_bundle(config: &ControllerConfig, bundle: &KeyStoreBundle) -> Result<()> {
    validate_bundle(bundle)?;
    std::fs::create_dir_all(&config.state_dir).context("状態ディレクトリを作れません")?;
    write_secret(&master_key_path(config), bundle.master_key_b64.trim())?;
    match &bundle.key_store_text {
        Some(text) => write_secret(&key_store_path(config), text)?,
        None => {
            let path = key_store_path(config);
            if path.exists() {
                std::fs::remove_file(&path).context("旧い鍵ストアを消せません")?;
            }
        }
    }
    // バックアップ鍵もマスター側の状態に揃える（フェーズ4）。
    // 鍵束に含まれない（旧版マスターからの配送）場合は、既存ファイルも
    // 消して「バックアップ鍵なし」の状態を正とする（次回 open で再生成
    // されるが、その鍵では旧世代は読めなくなるため、版を揃えた配備が前提）。
    match &bundle.backup_key_wrapped_b64 {
        Some(wrapped) => {
            let text = serde_json::to_string_pretty(&BackupKeyFile {
                wrapped_b64: wrapped.clone(),
            })
            .context("バックアップ鍵の JSON 化に失敗しました")?;
            write_secret(&backup_key_path(config), &text)?;
        }
        None => {
            let path = backup_key_path(config);
            if path.exists() {
                std::fs::remove_file(&path).context("旧いバックアップ鍵を消せません")?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// テスト用の一時設定を作る（ca.rs のテストと同じ形の最小構成）。
    fn temp_config_for_keys() -> (crate::ca::tempfile_dir::TempDir, ControllerConfig) {
        let dir = crate::ca::tempfile_dir::TempDir::new();
        let config = ControllerConfig {
            state_dir: dir.path().to_path_buf(),
            bind_ip: "100.64.0.1".to_string(),
            port: 47620,
            mode: "master".to_string(),
            self_name: None,
            slave_name: None,
            slave_ip: None,
            slave_port: None,
            replication_interval_secs: 30,
            wal_threshold_bytes: 4 * 1024 * 1024,
            cloudflare: None,
            backup: None,
        };
        (dir, config)
    }

    /// マスター鍵の生成→再読み込みで同じ値になることを確かめる。
    #[test]
    fn master_key_roundtrip() -> Result<()> {
        let (_dir, config) = temp_config_for_keys();
        let first = ensure_master_key(&config)?;
        assert_eq!(first.len(), MASTER_KEY_BYTES);
        let second = ensure_master_key(&config)?;
        assert_eq!(first, second);
        // 0600 で置かれていること。
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(master_key_path(&config))?.permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        Ok(())
    }

    /// データ鍵の生成→保管→開封が往復し、識別子が一意になることを確かめる。
    #[test]
    fn volume_key_roundtrip() -> Result<()> {
        let (_dir, config) = temp_config_for_keys();
        let mut store = KeyStore::open(&config)?;
        let (id1, key1) = store.create_volume_key("vol-a")?;
        let (id2, _key2) = store.create_volume_key("vol-b")?;
        assert_ne!(id1, id2);
        assert_eq!(key1.len(), DATA_KEY_BYTES);

        // 開き直しても同じ鍵が取り出せる（ファイルへ保管されている）。
        let reopened = KeyStore::open(&config)?;
        assert_eq!(reopened.volume_key(&id1)?.as_deref(), Some(key1.as_slice()));
        assert_eq!(reopened.volume_key("volkey-nonexistent")?, None);

        // 鍵ストアファイルに平文のデータ鍵（Base64）が現れないこと。
        let text = std::fs::read_to_string(key_store_path(&config))?;
        let plain_b64 = base64::engine::general_purpose::STANDARD.encode(&key1);
        assert!(!text.contains(&plain_b64));

        // 削除すると取り出せなくなる。
        let mut store = reopened;
        store.remove_volume_key(&id1)?;
        assert_eq!(store.volume_key(&id1)?, None);
        assert_eq!(store.key_ids(), vec![id2]);
        Ok(())
    }

    /// 鍵束の輸出→別ディレクトリへの書き出し→開封が往復すること
    /// （スレーブ複製と昇格の前提）を確かめる。
    #[test]
    fn keystore_bundle_roundtrip() -> Result<()> {
        let (_dir, config) = temp_config_for_keys();
        let mut store = KeyStore::open(&config)?;
        let (id, key) = store.create_volume_key("vol-a")?;
        let bundle = store.export_bundle()?;
        // 鍵束に平文のデータ鍵は現れない。
        let plain_b64 = base64::engine::general_purpose::STANDARD.encode(&key);
        assert!(!bundle.master_key_b64.contains(&plain_b64));
        assert!(!bundle
            .key_store_text
            .as_deref()
            .unwrap_or("")
            .contains(&plain_b64));

        // 別の状態ディレクトリへ書き出して開くと、同じ鍵が取り出せる。
        let dir2 = crate::ca::tempfile_dir::TempDir::new();
        let config2 = ControllerConfig {
            state_dir: dir2.path().to_path_buf(),
            ..temp_config_for_keys().1
        };
        write_keystore_bundle(&config2, &bundle)?;
        let reopened = KeyStore::open(&config2)?;
        assert_eq!(reopened.volume_key(&id)?.as_deref(), Some(key.as_slice()));

        // 壊れた鍵束は書き出し前に弾かれる。
        let bad = KeyStoreBundle {
            master_key_b64: "aGk=".to_string(),
            key_store_text: None,
            backup_key_wrapped_b64: None,
        };
        assert!(write_keystore_bundle(&config2, &bad).is_err());
        Ok(())
    }

    /// ラップ済み値の改ざんが開封エラーになることを確かめる（AEAD の完全性）。
    #[test]
    fn tampered_wrapped_key_rejected() -> Result<()> {
        let (_dir, config) = temp_config_for_keys();
        let mut store = KeyStore::open(&config)?;
        let (id, _key) = store.create_volume_key("vol-a")?;
        // 保存済みエントリの暗号文を 1 バイト書き換えて開き直す。
        let mut file: KeyStoreFile =
            serde_json::from_str(&std::fs::read_to_string(key_store_path(&config))?)?;
        let entry = file.keys.get_mut(&id).expect("エントリがあるはずです");
        let mut blob = base64::engine::general_purpose::STANDARD.decode(&entry.wrapped_b64)?;
        let last = blob.len() - 1;
        blob[last] ^= 0xff;
        entry.wrapped_b64 = base64::engine::general_purpose::STANDARD.encode(blob);
        std::fs::write(key_store_path(&config), serde_json::to_string(&file)?)?;
        let reopened = KeyStore::open(&config)?;
        assert!(reopened.volume_key(&id).is_err());
        Ok(())
    }
}
