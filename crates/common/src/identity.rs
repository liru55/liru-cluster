//! mTLS のピア証明書から接続元の識別名を取り出す処理。
//!
//! この基盤では、証明書の CN（Common Name）をそのままクラスタ内の識別名とする。
//! - ノード証明書：CN = ノード名（発行時にコントローラが固定する。`ca::sign_csr` 参照）
//! - コントローラのクライアント証明書：CN = [`CONTROLLER_NAME`]
//!
//! 受け手は「証明書の CN」と「相手が名乗った名前」が一致するときだけ
//! 報告や操作を受け付ける。これにより、あるノードの証明書で別ノードを
//! 名乗る報告・操作を拒否できる（フェーズ2の操作系の前提）。

use x509_parser::prelude::{FromDer, X509Certificate};

/// コントローラの識別名。コントローラのサーバ／クライアント証明書の CN であり、
///
/// エージェントへ接続するときの TLS サーバ名（SAN）でもある。
pub const CONTROLLER_NAME: &str = "liru-controller";

/// クラスタビューの識別名。ビューのクライアント証明書の CN。
///
/// ビューは読み取り専用の表示係であり、許可されるのは一覧取得だけ。
/// 操作系 API はコントローラ証明書を持つ接続だけに限る。
pub const VIEW_NAME: &str = "cluster-view";

/// DER 形式の証明書から CN（Common Name）を取り出す。
///
/// CN が無い、または証明書として解析できない場合は `None`。
pub fn peer_common_name(cert_der: &[u8]) -> Option<String> {
    let (_, cert) = X509Certificate::from_der(cert_der).ok()?;
    let cn = cert.subject().iter_common_name().next()?;
    cn.as_str().ok().map(|s| s.to_string())
}

/// ピア証明書の CN が、期待する識別名と一致するか。
///
/// 証明書が提示されなかった（`None`）場合は常に不一致として扱う。
pub fn identity_matches(peer_name: Option<&str>, expected: &str) -> bool {
    peer_name == Some(expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, DnType, KeyPair};

    /// 指定した CN の自己署名証明書を作り、DER バイト列を返す。
    fn cert_der_with_cn(cn: &str) -> Vec<u8> {
        let key = KeyPair::generate().expect("鍵生成に失敗しません");
        let mut params =
            CertificateParams::new(vec![cn.to_string()]).expect("パラメータ構築に失敗しません");
        params.distinguished_name.push(DnType::CommonName, cn);
        let cert = params.self_signed(&key).expect("自己署名に失敗しません");
        cert.der().to_vec()
    }

    /// 発行した証明書から CN がそのまま取り出せることを確かめる。
    #[test]
    fn extracts_common_name() {
        let der = cert_der_with_cn("node-a");
        assert_eq!(peer_common_name(&der).as_deref(), Some("node-a"));
    }

    /// 壊れたバイト列は証明書として扱わず `None` になることを確かめる。
    #[test]
    fn rejects_garbage() {
        assert_eq!(peer_common_name(b"not a certificate"), None);
        assert_eq!(peer_common_name(&[]), None);
    }

    /// 突合の成否（一致／不一致／証明書なし）を確かめる。
    #[test]
    fn matches_only_exact_name() {
        assert!(identity_matches(Some("node-a"), "node-a"));
        assert!(!identity_matches(Some("node-a"), "node-b"));
        assert!(!identity_matches(None, "node-a"));
        // 前後空白などの緩い一致は認めない。
        assert!(!identity_matches(Some("node-a "), "node-a"));
    }
}
