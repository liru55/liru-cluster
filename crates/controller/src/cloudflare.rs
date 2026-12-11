//! Cloudflare API 連携（フェーズ3後半、DESIGN.md 第7節）。
//!
//! 配置定義の公開指定（`publish.hostname`）から、次をコントローラが管理する。
//! - トンネル：ノードごとに 1 本。名前は `liru-cluster-<ノード名>`。
//!   無ければ作り、あれば再利用する（get-or-create）。
//! - ingress：そのノードの公開指定つき配置の一覧から丸ごと組み直す。
//!   配置の増減に追随する冪等な同期とし、末尾は必ず 404 の受け皿。
//! - DNS：公開ホスト名の CNAME を `<トンネルID>.cfargotunnel.com` へ向ける
//!   （proxied）。配置の削除時にはレコードも消す。
//!
//! API トークンは設定が指すファイルから読むだけで、台帳にもログにも
//! 値そのものは出さない。トンネルのトークンは、取得したらエージェントへ
//! mTLS 越しに渡し、コントローラ側には保持しない。
//!
//! 通信は rustls（WebPKI ルート）で api.cloudflare.com へ直接行う。
//! 応答の解釈は Cloudflare の共通エンベロープ（success / errors / result）。

use anyhow::{anyhow, Context, Result};
use liru_cluster_common::config::CloudflareConfig;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Cloudflare API のホスト名とポート。
const API_HOST: &str = "api.cloudflare.com";
const API_PORT: u16 = 443;

/// ノード用トンネルの名前を決める（`liru-cluster-<ノード名>`）。
pub fn tunnel_name(node_name: &str) -> String {
    format!("liru-cluster-{}", node_name)
}

/// DNS の CNAME 向き先（トンネル ID から決まる）。
pub fn cname_target(tunnel_id: &str) -> String {
    format!("{}.cfargotunnel.com", tunnel_id)
}

/// ingress 設定を（ホスト名, サービス URL）の一覧から組み立てる。
///
/// 純粋関数として切り出し、単体テストで形を固定する。
/// ホスト名順に並べ替え、重複は先勝ち、末尾には必ず 404 の受け皿を置く
/// （Cloudflare の ingress は末尾の catch-all が必須）。
pub fn ingress_config(entries: &[(String, String)]) -> serde_json::Value {
    let mut sorted: Vec<&(String, String)> = entries.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut rules = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (hostname, service) in sorted {
        if !seen.insert(hostname.clone()) {
            continue;
        }
        rules.push(serde_json::json!({
            "hostname": hostname,
            "service": service,
            "originRequest": {},
        }));
    }
    rules.push(serde_json::json!({ "service": "http_status:404" }));
    serde_json::json!({ "ingress": rules })
}

/// Cloudflare API クライアント。
pub struct CloudflareClient {
    /// API トークン（値はログ・台帳へ出さない）。
    token: String,
    /// アカウント ID。
    account_id: String,
    /// ゾーン ID。
    zone_id: String,
    /// ゾーン名（公開ホスト名の検証用）。
    pub zone_name: String,
    /// TLS クライアント設定（WebPKI ルート）。
    tls: Arc<rustls::ClientConfig>,
}

impl CloudflareClient {
    /// 設定からクライアントを作る。トークンはファイルから読む。
    pub fn from_config(config: &CloudflareConfig) -> Result<Self> {
        let token = std::fs::read_to_string(&config.api_token_file)
            .with_context(|| {
                format!(
                    "Cloudflare API トークンを読めません: {}",
                    config.api_token_file.display()
                )
            })?
            .trim()
            .to_string();
        if token.is_empty() {
            anyhow::bail!("Cloudflare API トークンが空です");
        }
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            token,
            account_id: config.account_id.clone(),
            zone_id: config.zone_id.clone(),
            zone_name: config.zone_name.clone(),
            tls: Arc::new(tls),
        })
    }

    /// API を 1 回呼び、エンベロープの `result` を返す。
    ///
    /// HTTP エラーや `success != true` は、Cloudflare のエラー文言を含めて
    /// エラーにする（トークン値は含めない）。
    async fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value> {
        let (status, raw) = self.request(method, path, body).await?;
        let envelope: serde_json::Value = serde_json::from_slice(&raw)
            .with_context(|| format!("Cloudflare 応答の解析に失敗しました（HTTP {}）", status))?;
        if envelope
            .get("success")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            return Ok(envelope.get("result").cloned().unwrap_or(serde_json::Value::Null));
        }
        let messages: Vec<String> = envelope
            .get("errors")
            .and_then(|v| v.as_array())
            .map(|errors| {
                errors
                    .iter()
                    .filter_map(|e| {
                        let code = e.get("code").and_then(|c| c.as_u64()).unwrap_or(0);
                        let message = e.get("message").and_then(|m| m.as_str()).unwrap_or("");
                        Some(format!("{} {}", code, message))
                    })
                    .collect()
            })
            .unwrap_or_default();
        Err(anyhow!(
            "Cloudflare API がエラーを返しました（HTTP {}）: {}",
            status,
            messages.join("; ")
        ))
    }

    /// HTTP/1.1 over TLS の最小リクエスト実装。
    ///
    /// `Connection: close` で読み切り、chunked 応答はデコードする。
    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<(u16, Vec<u8>)> {
        let tcp = TcpStream::connect((API_HOST, API_PORT))
            .await
            .context("Cloudflare API へ接続できません")?;
        let connector = TlsConnector::from(self.tls.clone());
        let server_name = rustls::pki_types::ServerName::try_from(API_HOST)
            .context("サーバ名の構築に失敗しました")?;
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .context("Cloudflare API との TLS 接続に失敗しました")?;

        let body_bytes = match body {
            Some(value) => serde_json::to_vec(value).context("リクエスト JSON の生成に失敗しました")?,
            None => Vec::new(),
        };
        let mut head = format!(
            "{} /client/v4{} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nAccept: application/json\r\nConnection: close\r\n",
            method, path, API_HOST, self.token
        );
        if body.is_some() {
            head.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body_bytes.len()
            ));
        }
        head.push_str("\r\n");
        tls.write_all(head.as_bytes()).await.context("リクエスト送信に失敗しました")?;
        if !body_bytes.is_empty() {
            tls.write_all(&body_bytes).await.context("リクエスト送信に失敗しました")?;
        }
        tls.flush().await.context("リクエスト送信に失敗しました")?;

        let mut raw = Vec::new();
        let mut chunk = [0u8; 16384];
        loop {
            match tls.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&chunk[..n]);
                    if raw.len() > 16 * 1024 * 1024 {
                        anyhow::bail!("Cloudflare 応答が大きすぎます");
                    }
                }
                Err(err) => return Err(err).context("応答の読み取りに失敗しました"),
            }
        }
        let header_end = find_subsequence(&raw, b"\r\n\r\n")
            .map(|pos| pos + 4)
            .context("応答ヘッダが見つかりません")?;
        let header_text = String::from_utf8_lossy(&raw[..header_end]).to_string();
        let status: u16 = header_text
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .context("応答ステータスを解析できません")?;
        let body_raw = &raw[header_end..];
        let decoded = if header_text
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            decode_chunked(body_raw).context("chunked 応答のデコードに失敗しました")?
        } else {
            body_raw.to_vec()
        };
        Ok((status, decoded))
    }

    /// ノード用トンネルを取得し、無ければ作る。戻り値は（トンネル ID, トークン）。
    ///
    /// トークンは毎回 API から取り直す（値は保持しない）。
    pub async fn get_or_create_tunnel(&self, node_name: &str) -> Result<(String, String)> {
        let name = tunnel_name(node_name);
        let list_path = format!(
            "/accounts/{}/cfd_tunnel?name={}&is_deleted=false",
            self.account_id, name
        );
        let listed = self.call("GET", &list_path, None).await?;
        let existing = listed
            .as_array()
            .and_then(|tunnels| {
                tunnels.iter().find(|t| {
                    t.get("name").and_then(|n| n.as_str()) == Some(name.as_str())
                })
            })
            .and_then(|t| t.get("id").and_then(|i| i.as_str()).map(|s| s.to_string()));
        let tunnel_id = match existing {
            Some(id) => id,
            None => {
                let create_path = format!("/accounts/{}/cfd_tunnel", self.account_id);
                let body = serde_json::json!({
                    "name": name,
                    "config_src": "cloudflare",
                });
                let created = self.call("POST", &create_path, Some(&body)).await?;
                created
                    .get("id")
                    .and_then(|i| i.as_str())
                    .map(|s| s.to_string())
                    .context("作成したトンネルの ID が応答にありません")?
            }
        };
        let token_path = format!(
            "/accounts/{}/cfd_tunnel/{}/token",
            self.account_id, tunnel_id
        );
        let token_result = self.call("GET", &token_path, None).await?;
        let token = token_result
            .as_str()
            .map(|s| s.to_string())
            .context("トンネルのトークンが応答にありません")?;
        Ok((tunnel_id, token))
    }

    /// トンネルの ingress を、与えた一覧で丸ごと置き換える（冪等な同期）。
    pub async fn sync_ingress(
        &self,
        tunnel_id: &str,
        entries: &[(String, String)],
    ) -> Result<()> {
        let path = format!(
            "/accounts/{}/cfd_tunnel/{}/configurations",
            self.account_id, tunnel_id
        );
        let body = serde_json::json!({ "config": ingress_config(entries) });
        self.call("PUT", &path, Some(&body)).await?;
        Ok(())
    }

    /// 公開ホスト名の DNS レコード（CNAME）を引き当てる。
    async fn find_dns_record(&self, hostname: &str) -> Result<Option<String>> {
        let path = format!(
            "/zones/{}/dns_records?name={}",
            self.zone_id, hostname
        );
        let listed = self.call("GET", &path, None).await?;
        Ok(listed
            .as_array()
            .and_then(|records| records.first())
            .and_then(|r| r.get("id").and_then(|i| i.as_str()).map(|s| s.to_string())))
    }

    /// 公開ホスト名の CNAME をトンネルへ向ける（無ければ作成、あれば更新）。
    pub async fn ensure_cname(&self, hostname: &str, tunnel_id: &str) -> Result<()> {
        let body = serde_json::json!({
            "type": "CNAME",
            "name": hostname,
            "content": cname_target(tunnel_id),
            "proxied": true,
            "ttl": 1,
        });
        match self.find_dns_record(hostname).await? {
            Some(record_id) => {
                let path = format!("/zones/{}/dns_records/{}", self.zone_id, record_id);
                self.call("PUT", &path, Some(&body)).await?;
            }
            None => {
                let path = format!("/zones/{}/dns_records", self.zone_id);
                self.call("POST", &path, Some(&body)).await?;
            }
        }
        Ok(())
    }

    /// 公開ホスト名の DNS レコードを消す（無ければ何もしない）。
    pub async fn delete_cname(&self, hostname: &str) -> Result<()> {
        if let Some(record_id) = self.find_dns_record(hostname).await? {
            let path = format!("/zones/{}/dns_records/{}", self.zone_id, record_id);
            self.call("DELETE", &path, None).await?;
        }
        Ok(())
    }
}

/// バイト列から部分列の開始位置を探す。
fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// chunked 転送のボディをデコードする。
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

    /// トンネル名と CNAME 向き先の形を固定する。
    #[test]
    fn tunnel_name_and_target() {
        assert_eq!(tunnel_name("node-c"), "liru-cluster-node-c");
        assert_eq!(
            cname_target("11111111-2222-3333-4444-555555555555"),
            "11111111-2222-3333-4444-555555555555.cfargotunnel.com"
        );
    }

    /// ingress はホスト名順＋末尾 404 で組み立てる。重複は 1 件に丸める。
    #[test]
    fn ingress_is_sorted_with_catch_all() {
        let entries = vec![
            ("b.example.com".to_string(), "http://127.0.0.1:2".to_string()),
            ("a.example.com".to_string(), "http://127.0.0.1:1".to_string()),
            ("a.example.com".to_string(), "http://127.0.0.1:9".to_string()),
        ];
        let config = ingress_config(&entries);
        let rules = config["ingress"].as_array().expect("ingress 配列");
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0]["hostname"], "a.example.com");
        assert_eq!(rules[0]["service"], "http://127.0.0.1:1");
        assert_eq!(rules[1]["hostname"], "b.example.com");
        assert_eq!(rules[2]["service"], "http_status:404");
        assert!(rules[2].get("hostname").is_none());
    }

    /// 空の一覧でも catch-all だけの ingress になる。
    #[test]
    fn ingress_empty_is_catch_all_only() {
        let config = ingress_config(&[]);
        let rules = config["ingress"].as_array().expect("ingress 配列");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["service"], "http_status:404");
    }

    /// chunked デコードの往復確認。
    #[test]
    fn chunked_decoding() {
        let raw = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw).unwrap(), b"Wikipedia");
    }
}
