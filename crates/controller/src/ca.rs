//! CA（認証局）と証明書発行の実装。
//!
//! コントローラ（マスター）が CA を保持する（PHASE1.md の mTLS 節）。
//! - CA 鍵はコントローラの状態ディレクトリに 0600 で置き、台帳とは別管理にする。
//! - ノード証明書は、エージェントが作った CSR を SSH 経由で受け取り（TOFU）、
//!   `issue` 操作で署名して発行する。
//! - 有効期限は 1 年。シリアルは台帳へ記録する（鍵そのものは記録しない）。

use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
};
use std::net::IpAddr;
use std::path::Path;
use time::{Duration, OffsetDateTime};

use liru_cluster_common::config::ControllerConfig;

/// ファイルを 0600 で書く（鍵素材用）。既存ファイルのパーミッションも付け直す。
pub(crate) fn write_secret(path: &Path, contents: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, contents)
        .with_context(|| format!("ファイルへ書けません: {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("パーミッションを設定できません: {}", path.display()))?;
    Ok(())
}

/// ファイルを通常権限で書く（証明書など公開情報用）。
pub(crate) fn write_public(path: &Path, contents: &str) -> Result<()> {
    std::fs::write(path, contents)
        .with_context(|| format!("ファイルへ書けません: {}", path.display()))?;
    Ok(())
}

/// 乱数バイト列を `/dev/urandom` から取る（シリアル生成用）。
fn random_u64() -> Result<u64> {
    let mut buf = [0u8; 8];
    use std::io::Read;
    std::fs::File::open("/dev/urandom")
        .context("乱数源を開けません")?
        .read_exact(&mut buf)
        .context("乱数の読み取りに失敗しました")?;
    // 先頭ビットを落として、正のシリアル（DER で符号なし扱い）にする。
    Ok(u64::from_be_bytes(buf) & 0x7fff_ffff_ffff_ffff)
}

/// CA が無ければ作成し、（CA 証明書 PEM, CA 鍵 PEM）を返す。
///
/// 既にある場合は読み込むだけ。CA 鍵は新規作成時に 0600 で保存する。
pub fn ensure_ca(config: &ControllerConfig) -> Result<(String, String)> {
    let cert_path = config.ca_cert_path();
    let key_path = config.ca_key_path();
    if cert_path.exists() && key_path.exists() {
        let cert_pem = std::fs::read_to_string(&cert_path).context("CA 証明書を読めません")?;
        let key_pem = std::fs::read_to_string(&key_path).context("CA 鍵を読めません")?;
        return Ok((cert_pem, key_pem));
    }

    std::fs::create_dir_all(&config.state_dir).context("状態ディレクトリを作れません")?;

    let key = KeyPair::generate().context("CA 鍵の生成に失敗しました")?;
    let mut params = CertificateParams::new(Vec::<String>::new())
        .context("CA 証明書パラメータの構築に失敗しました")?;
    params
        .distinguished_name
        .push(DnType::CommonName, "Liru Cluster CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.serial_number = Some(SerialNumber::from(random_u64()?));
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(1);
    // CA の寿命は長めに取る（ノード証明書の更新サイクルより十分長く）。
    params.not_after = now + Duration::days(3650);

    let cert = params
        .self_signed(&key)
        .context("CA 証明書の自己署名に失敗しました")?;
    write_public(&cert_path, &cert.pem())?;
    write_secret(&key_path, &key.serialize_pem())?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// CA から Issuer（署名者）を組み立てる。
fn load_issuer(ca_cert_pem: &str, ca_key_pem: &str) -> Result<Issuer<'static, KeyPair>> {
    let key = KeyPair::from_pem(ca_key_pem).context("CA 鍵の解析に失敗しました")?;
    Issuer::from_ca_cert_pem(ca_cert_pem, key).context("CA Issuer の構築に失敗しました")
}

/// コントローラ自身のサーバ証明書が無ければ発行する。
///
/// SAN には待ち受け IP と名前 `liru-controller` を入れる。
pub fn ensure_server_cert(config: &ControllerConfig) -> Result<()> {
    if config.server_cert_path().exists() && config.server_key_path().exists() {
        return Ok(());
    }
    let (ca_cert_pem, ca_key_pem) = ensure_ca(config)?;
    let issuer = load_issuer(&ca_cert_pem, &ca_key_pem)?;

    let key = KeyPair::generate().context("サーバ鍵の生成に失敗しました")?;
    let mut params = CertificateParams::new(Vec::<String>::new())
        .context("サーバ証明書パラメータの構築に失敗しました")?;
    params
        .distinguished_name
        .push(DnType::CommonName, "liru-controller");
    let mut sans: Vec<SanType> = vec![SanType::DnsName(
        "liru-controller".try_into().context("SAN の構築に失敗しました")?,
    )];
    if let Ok(ip) = config.bind_ip.parse::<IpAddr>() {
        sans.push(SanType::IpAddress(ip));
    }
    params.subject_alt_names = sans;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.serial_number = Some(SerialNumber::from(random_u64()?));
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(365);

    let cert = params
        .signed_by(&key, &issuer)
        .context("サーバ証明書の発行に失敗しました")?;
    write_public(&config.server_cert_path(), &cert.pem())?;
    write_secret(&config.server_key_path(), &key.serialize_pem())?;
    Ok(())
}

/// コントローラがエージェントへ接続するときに使うクライアント証明書が無ければ発行する。
///
/// CN と SAN はサーバ証明書と同じ `liru-controller` とし、
/// 用途（EKU）はクライアント認証のみに絞る。
/// エージェントはこの CN を見て「コントローラからの操作か」を判定する。
pub fn ensure_client_cert(config: &ControllerConfig) -> Result<()> {
    if config.client_cert_path().exists() && config.client_key_path().exists() {
        return Ok(());
    }
    let (ca_cert_pem, ca_key_pem) = ensure_ca(config)?;
    let issuer = load_issuer(&ca_cert_pem, &ca_key_pem)?;

    let key = KeyPair::generate().context("クライアント鍵の生成に失敗しました")?;
    let mut params = CertificateParams::new(Vec::<String>::new())
        .context("クライアント証明書パラメータの構築に失敗しました")?;
    params.distinguished_name.push(
        DnType::CommonName,
        liru_cluster_common::identity::CONTROLLER_NAME,
    );
    let mut sans: Vec<SanType> = vec![SanType::DnsName(
        liru_cluster_common::identity::CONTROLLER_NAME
            .try_into()
            .context("SAN の構築に失敗しました")?,
    )];
    if let Ok(ip) = config.bind_ip.parse::<IpAddr>() {
        sans.push(SanType::IpAddress(ip));
    }
    params.subject_alt_names = sans;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.serial_number = Some(SerialNumber::from(random_u64()?));
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(365);

    let cert = params
        .signed_by(&key, &issuer)
        .context("クライアント証明書の発行に失敗しました")?;
    write_public(&config.client_cert_path(), &cert.pem())?;
    write_secret(&config.client_key_path(), &key.serialize_pem())?;
    Ok(())
}

/// CSR に署名してノード証明書を発行し、（証明書 PEM, シリアル文字列）を返す。
///
/// 証明書の CN と SAN は、発行側でノード名と IP に固定する
/// （CSR 側の主張をそのまま信じない）。
/// 有効期限は 1 年（PHASE1.md の更新ルール：残り 30 日で再発行）。
pub fn sign_csr(
    config: &ControllerConfig,
    csr_pem: &str,
    node_name: &str,
    node_ip: &str,
) -> Result<(String, String)> {
    let (ca_cert_pem, ca_key_pem) = ensure_ca(config)?;
    let issuer = load_issuer(&ca_cert_pem, &ca_key_pem)?;

    let mut csr = CertificateSigningRequestParams::from_pem(csr_pem)
        .context("CSR の解析に失敗しました")?;

    let serial = random_u64()?;
    csr.params.distinguished_name = {
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(DnType::CommonName, node_name);
        dn
    };
    let mut sans: Vec<SanType> = vec![SanType::DnsName(
        node_name
            .to_string()
            .try_into()
            .context("ノード名を SAN にできません")?,
    )];
    if let Ok(ip) = node_ip.parse::<IpAddr>() {
        sans.push(SanType::IpAddress(ip));
    }
    csr.params.subject_alt_names = sans;
    csr.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    csr.params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ClientAuth,
        ExtendedKeyUsagePurpose::ServerAuth,
    ];
    csr.params.is_ca = IsCa::NoCa;
    csr.params.serial_number = Some(SerialNumber::from(serial));
    let now = OffsetDateTime::now_utc();
    csr.params.not_before = now - Duration::days(1);
    csr.params.not_after = now + Duration::days(365);

    let cert = csr
        .signed_by(&issuer)
        .context("ノード証明書の発行に失敗しました")?;
    Ok((cert.pem(), serial.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// テスト用の一時設定を作る。
    fn temp_config() -> (tempfile_dir::TempDir, ControllerConfig) {
        let dir = tempfile_dir::TempDir::new();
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

    /// CA 作成→CSR 署名→証明書が CA で検証できる形になっていることを確かめる。
    ///
    /// 検証は rustls-webpki ではなく、発行された PEM が解析でき、
    /// シリアルが返ることまでをこの単体テストの範囲とする
    /// （TLS ハンドシェイクでの検証は配備時の疎通確認で担保する）。
    #[test]
    fn ca_and_csr_signing() -> Result<()> {
        let (_dir, config) = temp_config();
        let (ca_pem, _key_pem) = ensure_ca(&config)?;
        assert!(ca_pem.contains("BEGIN CERTIFICATE"));

        // エージェント側のつもりで鍵と CSR を作る。
        let node_key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec!["node-x".to_string()])?;
        params
            .distinguished_name
            .push(DnType::CommonName, "node-x");
        let csr = params.serialize_request(&node_key)?;

        let (cert_pem, serial) = sign_csr(&config, &csr.pem()?, "node-x", "100.64.0.21")?;
        assert!(cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(!serial.is_empty());
        Ok(())
    }
}

/// テスト用の一時ディレクトリ（外部クレートを増やさないための最小実装）。
/// 他モジュールのテスト（keys.rs 等）からも使うため crate 内公開にする。
#[cfg(test)]
pub(crate) mod tempfile_dir {
    use std::path::PathBuf;

    /// 消し忘れても害のない一時ディレクトリ。Drop で削除する。
    pub struct TempDir(PathBuf);

    impl TempDir {
        /// 一意な一時ディレクトリを作る。
        pub fn new() -> Self {
            let mut path = std::env::temp_dir();
            path.push(format!(
                "liru-cluster-test-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            std::fs::create_dir_all(&path).expect("一時ディレクトリを作れません");
            TempDir(path)
        }

        /// 中のパスを返す。
        pub fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}
