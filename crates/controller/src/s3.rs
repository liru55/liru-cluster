//! 最小 S3 クライアント（フェーズ4、バックアップ用）。
//!
//! DESIGN.md 第6節「アクセスは S3 API で直接行う（外部ツールに依存しない）」
//! の実装。バックアップで必要な操作だけに絞る：
//! 単品 PUT / GET（範囲指定含む）/ 一覧 / 削除と、大きな実体のための
//! マルチパートアップロード（作成・パート送信・確定・中止）。
//!
//! - 署名は AWS Signature Version 4（HMAC-SHA256 は sha2 で自前実装）。
//! - 宛先は virtual-hosted 形式（`<バケット>.<エンドポイントホスト>`）。
//! - 通信は rustls（WebPKI ルート）で直接行う（cloudflare.rs と同じ形）。
//! - 認証情報は CSV ファイルから読むだけで、値そのものは
//!   ログにもエラー文にも出さない。
//! - エンドポイントとリージョンは設定由来。ベンダー固有の分岐は持たない。

use anyhow::{anyhow, Context, Result};
use liru_cluster_common::config::BackupConfig;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// 応答ボディの読み取り上限（バイト）。範囲 GET の 1 チャンク分を十分に含む。
const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// HMAC-SHA256（鍵はブロック長より長い場合だけ先にハッシュする）。
/// バックアップの復旧エンベロープ（HKDF）からも使う。
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    const BLOCK: usize = 64;
    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let hashed = Sha256::digest(key);
        key_block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(BLOCK + data.len());
    inner.extend(key_block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(data);
    let inner_hash = Sha256::digest(&inner);
    let mut outer = Vec::with_capacity(BLOCK + inner_hash.len());
    outer.extend(key_block.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    Sha256::digest(&outer).to_vec()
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

/// SigV4 の署名鍵を導出する（日付→リージョン→サービス→`aws4_request`）。
fn derive_signing_key(secret: &str, date: &str, region: &str, service: &str) -> Vec<u8> {
    let k_date = hmac_sha256(format!("AWS4{}", secret).as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    hmac_sha256(&k_service, b"aws4_request")
}

/// URI コンポーネントの百分率エンコーディング（RFC 3986 の非予約文字以外）。
/// `keep_slash` のときは `/` を区切りとして残す（オブジェクトキー用）。
fn uri_encode(text: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        let unreserved = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'.' | b'_' | b'~')
            || (keep_slash && byte == b'/');
        if unreserved {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{:02X}", byte));
        }
    }
    out
}

/// 現在時刻から SigV4 用の日付文字列（`YYYYMMDD` と `YYYYMMDDTHHMMSSZ`）を作る。
fn amz_dates() -> (String, String) {
    let now = time::OffsetDateTime::now_utc();
    let date = format!(
        "{:04}{:02}{:02}",
        now.year(),
        now.month() as u8,
        now.day()
    );
    let stamp = format!(
        "{}T{:02}{:02}{:02}Z",
        date,
        now.hour(),
        now.minute(),
        now.second()
    );
    (date, stamp)
}

/// 認証情報 CSV を読む（レジストリ用スクリプトと同じ形式）。
///
/// 1 行目がヘッダー（`User Name,...`）の場合は読み飛ばす。
/// 戻り値は（アクセスキー, シークレットキー）。値は呼び出し側の
/// メモリ内だけに留め、ログへ出さないこと。
fn read_credentials(path: &std::path::Path) -> Result<(String, String)> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("認証情報 CSV を読めません: {}", path.display()))?;
    for line in text.lines() {
        let cols: Vec<&str> = line.split(',').collect();
        if cols.len() < 3 {
            continue;
        }
        if cols[0].trim().eq_ignore_ascii_case("user name") {
            continue;
        }
        let access = cols[1].trim().to_string();
        let secret = cols[2].trim().to_string();
        if access.is_empty() || secret.is_empty() {
            anyhow::bail!("認証情報 CSV のキーが空です");
        }
        return Ok((access, secret));
    }
    anyhow::bail!("認証情報 CSV にキー行がありません")
}

/// S3 クライアント。
pub struct S3Client {
    /// 接続先ホスト（`<バケット>.<エンドポイントホスト>`）。
    host: String,
    /// リージョン（署名用）。
    region: String,
    /// アクセスキー（値は出さない）。
    access_key: String,
    /// シークレットキー（値は出さない）。
    secret_key: String,
    /// TLS クライアント設定（WebPKI ルート）。
    tls: Arc<rustls::ClientConfig>,
}

impl S3Client {
    /// バックアップ設定からクライアントを作る。認証情報はファイルから読む。
    pub fn from_config(config: &BackupConfig) -> Result<Self> {
        let (access_key, secret_key) = read_credentials(&config.credentials_file)?;
        let endpoint = config.endpoint.trim_end_matches('/');
        let endpoint_host = endpoint
            .strip_prefix("https://")
            .context("S3 エンドポイントは https:// で始まる必要があります")?;
        let host = format!("{}.{}", config.bucket, endpoint_host);
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            host,
            region: config.region.clone(),
            access_key,
            secret_key,
            tls: Arc::new(tls),
        })
    }

    /// 署名付きリクエストを 1 回送り、（ステータス, ヘッダー, ボディ）を返す。
    ///
    /// `query` は（名前, 値）の列。署名対象ヘッダーは host /
    /// x-amz-content-sha256 / x-amz-date の 3 つに固定する。
    /// `extra_headers`（Range 等）は署名対象外としてそのまま送る。
    async fn request(
        &self,
        method: &str,
        key: &str,
        query: &[(&str, String)],
        extra_headers: &[(&str, String)],
        body: &[u8],
    ) -> Result<(u16, HashMap<String, String>, Vec<u8>)> {
        let (date, stamp) = amz_dates();
        let payload_hash = sha256_hex(body);
        let canonical_uri = format!("/{}", uri_encode(key, true));
        let mut query_pairs: Vec<(String, String)> = query
            .iter()
            .map(|(name, value)| (uri_encode(name, false), uri_encode(value, false)))
            .collect();
        query_pairs.sort();
        let canonical_query = query_pairs
            .iter()
            .map(|(name, value)| format!("{}={}", name, value))
            .collect::<Vec<_>>()
            .join("&");
        let canonical_headers = format!(
            "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
            self.host, payload_hash, stamp
        );
        let signed_headers = "host;x-amz-content-sha256;x-amz-date";
        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            method, canonical_uri, canonical_query, canonical_headers, signed_headers,
            payload_hash
        );
        let scope = format!("{}/{}/s3/aws4_request", date, self.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{}\n{}",
            stamp,
            scope,
            sha256_hex(canonical_request.as_bytes())
        );
        let signing_key = derive_signing_key(&self.secret_key, &date, &self.region, "s3");
        let signature = hex_lower(&hmac_sha256(&signing_key, string_to_sign.as_bytes()));
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
            self.access_key, scope, signed_headers, signature
        );

        let tcp = TcpStream::connect((self.host.as_str(), 443))
            .await
            .context("S3 エンドポイントへ接続できません")?;
        let connector = TlsConnector::from(self.tls.clone());
        let server_name = rustls::pki_types::ServerName::try_from(self.host.clone())
            .context("サーバ名の構築に失敗しました")?;
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .context("S3 エンドポイントとの TLS 接続に失敗しました")?;

        let mut path = canonical_uri.clone();
        if !canonical_query.is_empty() {
            path.push('?');
            path.push_str(&canonical_query);
        }
        let mut head = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nx-amz-content-sha256: {}\r\nx-amz-date: {}\r\nAuthorization: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            method, path, self.host, payload_hash, stamp, authorization, body.len()
        );
        for (name, value) in extra_headers {
            head.push_str(&format!("{}: {}\r\n", name, value));
        }
        head.push_str("\r\n");
        tls.write_all(head.as_bytes())
            .await
            .context("S3 リクエストの送信に失敗しました")?;
        if !body.is_empty() {
            tls.write_all(body)
                .await
                .context("S3 リクエストの送信に失敗しました")?;
        }
        tls.flush().await.context("S3 リクエストの送信に失敗しました")?;

        let mut raw = Vec::new();
        let mut chunk = [0u8; 16384];
        loop {
            match tls.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&chunk[..n]);
                    if raw.len() > MAX_RESPONSE_BYTES {
                        anyhow::bail!("S3 応答が大きすぎます");
                    }
                }
                Err(err) => return Err(err).context("S3 応答の読み取りに失敗しました"),
            }
        }
        let header_end = find_subsequence(&raw, b"\r\n\r\n")
            .map(|pos| pos + 4)
            .context("S3 応答ヘッダが見つかりません")?;
        let header_text = String::from_utf8_lossy(&raw[..header_end]).to_string();
        let status: u16 = header_text
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .context("S3 応答ステータスを解析できません")?;
        let mut headers = HashMap::new();
        for line in header_text.lines().skip(1) {
            if let Some((name, value)) = line.split_once(':') {
                headers.insert(
                    name.trim().to_ascii_lowercase(),
                    value.trim().to_string(),
                );
            }
        }
        let body_raw = &raw[header_end..];
        let decoded = if header_text
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            decode_chunked(body_raw).context("chunked 応答のデコードに失敗しました")?
        } else {
            body_raw.to_vec()
        };
        Ok((status, headers, decoded))
    }

    /// ステータスを確認し、エラーなら S3 のエラーコード付きで失敗にする。
    fn ensure_ok(&self, status: u16, body: &[u8], what: &str) -> Result<()> {
        if (200..300).contains(&status) {
            return Ok(());
        }
        let code = xml_tag(body, "Code").unwrap_or_else(|| "Unknown".to_string());
        let message = xml_tag(body, "Message").unwrap_or_default();
        Err(anyhow!(
            "S3 が {} にステータス {} を返しました（{}: {}）",
            what, status, code, message
        ))
    }

    /// オブジェクトを 1 回の PUT で置く（小さなコンポーネント用）。
    pub async fn put_object(&self, key: &str, body: &[u8]) -> Result<()> {
        let (status, _headers, resp) = self.request("PUT", key, &[], &[], body).await?;
        self.ensure_ok(status, &resp, "PUT")
    }

    /// オブジェクト全体を読む（小さなコンポーネント用）。
    pub async fn get_object(&self, key: &str) -> Result<Vec<u8>> {
        let (status, _headers, resp) = self.request("GET", key, &[], &[], &[]).await?;
        self.ensure_ok(status, &resp, "GET")?;
        Ok(resp)
    }

    /// オブジェクトの一部を読む（Range GET）。
    pub async fn get_range(&self, key: &str, start: u64, len: u64) -> Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let range = format!("bytes={}-{}", start, start + len - 1);
        let (status, _headers, resp) = self
            .request("GET", key, &[], &[("Range", range)], &[])
            .await?;
        if status != 206 && status != 200 {
            self.ensure_ok(status, &resp, "GET (range)")?;
        }
        Ok(resp)
    }

    /// オブジェクトを消す（無くても成功扱い）。
    pub async fn delete_object(&self, key: &str) -> Result<()> {
        let (status, _headers, resp) = self.request("DELETE", key, &[], &[], &[]).await?;
        self.ensure_ok(status, &resp, "DELETE")
    }

    /// 接頭辞でオブジェクトを列挙する（キーと大きさ）。ページングを吸収する。
    pub async fn list_objects(&self, prefix: &str) -> Result<Vec<(String, u64)>> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut query: Vec<(&str, String)> = vec![
                ("list-type", "2".to_string()),
                ("prefix", prefix.to_string()),
            ];
            if let Some(token) = &token {
                query.push(("continuation-token", token.clone()));
            }
            let (status, _headers, resp) = self.request("GET", "", &query, &[], &[]).await?;
            self.ensure_ok(status, &resp, "ListObjectsV2")?;
            let text = String::from_utf8_lossy(&resp);
            for block in text.split("<Contents>").skip(1) {
                let Some(end) = block.find("</Contents>") else {
                    continue;
                };
                let block = &block[..end];
                if let (Some(key), Some(size)) = (
                    xml_tag(block.as_bytes(), "Key"),
                    xml_tag(block.as_bytes(), "Size"),
                ) {
                    out.push((key, size.parse().unwrap_or(0)));
                }
            }
            let truncated = xml_tag(&resp, "IsTruncated")
                .map(|v| v == "true")
                .unwrap_or(false);
            if !truncated {
                break;
            }
            token = Some(
                xml_tag(&resp, "NextContinuationToken")
                    .context("一覧が途中で切れているのに継続トークンがありません")?,
            );
        }
        Ok(out)
    }

    /// マルチパートアップロードを開始し、アップロード ID を返す。
    pub async fn create_multipart_upload(&self, key: &str) -> Result<String> {
        let (status, _headers, resp) = self
            .request("POST", key, &[("uploads", String::new())], &[], &[])
            .await?;
        self.ensure_ok(status, &resp, "CreateMultipartUpload")?;
        xml_tag(&resp, "UploadId").context("応答に UploadId がありません")
    }

    /// パートを送信し、ETag を返す。
    pub async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        body: &[u8],
    ) -> Result<String> {
        let query: Vec<(&str, String)> = vec![
            ("partNumber", part_number.to_string()),
            ("uploadId", upload_id.to_string()),
        ];
        let (status, headers, resp) = self.request("PUT", key, &query, &[], body).await?;
        self.ensure_ok(status, &resp, "UploadPart")?;
        headers
            .get("etag")
            .cloned()
            .context("応答に ETag がありません")
    }

    /// マルチパートアップロードを確定する。
    pub async fn complete_multipart_upload(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[(u32, String)],
    ) -> Result<()> {
        let mut xml = String::from("<CompleteMultipartUpload>");
        for (number, etag) in parts {
            xml.push_str(&format!(
                "<Part><PartNumber>{}</PartNumber><ETag>{}</ETag></Part>",
                number, etag
            ));
        }
        xml.push_str("</CompleteMultipartUpload>");
        let query: Vec<(&str, String)> = vec![("uploadId", upload_id.to_string())];
        let (status, _headers, resp) = self
            .request("POST", key, &query, &[], xml.as_bytes())
            .await?;
        self.ensure_ok(status, &resp, "CompleteMultipartUpload")?;
        // 完了応答のボディにエラーが入ることがある（200 でも失敗する経路）。
        if let Some(code) = xml_tag(&resp, "Code") {
            let message = xml_tag(&resp, "Message").unwrap_or_default();
            anyhow::bail!(
                "S3 が CompleteMultipartUpload の完了応答でエラーを返しました（{}: {}）",
                code, message
            );
        }
        Ok(())
    }

    /// マルチパートアップロードを中止する（失敗時の後片付け）。
    pub async fn abort_multipart_upload(&self, key: &str, upload_id: &str) -> Result<()> {
        let query: Vec<(&str, String)> = vec![("uploadId", upload_id.to_string())];
        let (status, _headers, resp) = self.request("DELETE", key, &query, &[], &[]).await?;
        self.ensure_ok(status, &resp, "AbortMultipartUpload")
    }
}

/// バイト列を小文字 16 進文字列にする。
fn hex_lower(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

/// XML ボディから `<tag>...</tag>` の中身を取り出す（最小実装）。
///
/// S3 の応答は単純な構造しか返らないため、正規の XML パーサを持ち込まず
/// 文字列走査で足りる範囲に絞る。エンティティ参照（`&amp;` 等）は戻す。
fn xml_tag(xml: &[u8], tag: &str) -> Option<String> {
    let text = String::from_utf8_lossy(xml);
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let start = text.find(&open)? + open.len();
    let end = text[start..].find(&close)? + start;
    let raw = &text[start..end];
    Some(
        raw.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&"),
    )
}

/// バイト列から部分列の開始位置を探す。
fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// chunked 転送のボディをデコードする（cloudflare.rs と同じ実装）。
fn decode_chunked(raw: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = raw;
    loop {
        let line_end = find_subsequence(rest, b"\r\n").context("チャンク長が読めません")?;
        let size_text = String::from_utf8_lossy(&rest[..line_end]).to_string();
        let size = usize::from_str_radix(size_text.trim().split(';').next().unwrap_or(""), 16)
            .context("チャンク長が不正です")?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            break;
        }
        if rest.len() < size + 2 {
            anyhow::bail!("チャンクが途中で切れています");
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// HMAC-SHA256 が RFC 4231 のテストケース 1 と一致すること。
    #[test]
    fn hmac_matches_rfc4231() {
        let key = vec![0x0bu8; 20];
        let out = hmac_sha256(&key, b"Hi There");
        assert_eq!(
            hex_lower(&out),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    /// 署名鍵の導出が AWS 公式ドキュメントの例と一致すること。
    ///
    /// 例: secret = `wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY`、
    /// 日付 20150830、リージョン us-east-1、サービス iam の署名鍵。
    #[test]
    fn signing_key_matches_aws_example() {
        let key = derive_signing_key(
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "20150830",
            "us-east-1",
            "iam",
        );
        assert_eq!(
            hex_lower(&key),
            "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9"
        );
    }

    /// 空バイト列の SHA-256（署名で使うペイロードハッシュの基礎）。
    #[test]
    fn sha256_of_empty() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    /// URI エンコーディング: キーの `/` は残し、それ以外は符号化する。
    #[test]
    fn uri_encoding() {
        assert_eq!(uri_encode("backups/runs/a b/1.enc", true), "backups/runs/a%20b/1.enc");
        assert_eq!(uri_encode("a+b", false), "a%2Bb");
        assert_eq!(uri_encode("plain-1.2_x~", false), "plain-1.2_x~");
    }

    /// XML タグの取り出し（エンティティ復元を含む）。
    #[test]
    fn xml_tag_extraction() {
        let xml = b"<InitiateMultipartUploadResult><Bucket>b</Bucket><UploadId>a&amp;b</UploadId></InitiateMultipartUploadResult>";
        assert_eq!(xml_tag(xml, "UploadId").as_deref(), Some("a&b"));
        assert_eq!(xml_tag(xml, "Missing"), None);
    }
}
