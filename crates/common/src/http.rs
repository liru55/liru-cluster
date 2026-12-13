//! mTLS 上の最小 HTTP/1.1 通信。
//!
//! クラスタ内部の API は、JSON を載せた単純なリクエスト／レスポンスだけを使う。
//! 汎用 Web フレームワークを持ち込まず、tokio-rustls の上に
//! Content-Length 決め打ちの最小実装を置く（依存を減らし、挙動を読み切れるようにするため）。
//!
//! - サーバ側: [`serve`] が TLS 接続を受け、[`Request`] をハンドラへ渡す。
//! - クライアント側: [`post_json`] / [`get`] が 1 リクエストだけ送って応答を返す。
//! - TLS 設定の組み立て: [`server_config`]（クライアント証明書必須）と
//!   [`client_config`]（自ノード証明書の提示）。

use anyhow::{anyhow, Context, Result};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use serde::Serialize;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// 読み取り上限（ヘッダ）。これを超えるリクエストは切断する。
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// 読み取り上限（ボディ）。ノード報告が収まる十分な大きさに取る。
///
/// 報告には開いている shard ボリュームのチャンク明細が全件入る
/// （1件あたり JSON で約200バイト）。約12.5万件のボリュームで
/// 16MiB を超えて報告が Broken pipe で落ちた実績があるため
/// （2026-12-11、emdash-host-archive）、上限は明細100万件級まで
/// 収まる大きさに取る。内部 mTLS 通信専用の上限なので、外部公開
/// サーバの防御線としては扱わない。
const MAX_BODY_BYTES: usize = 256 * 1024 * 1024;

/// HTTP リクエスト（サーバ側でハンドラへ渡す形）。
#[derive(Debug)]
pub struct Request {
    /// メソッド（`GET` / `POST` など）。
    pub method: String,
    /// パス（クエリ文字列を含まない）。
    pub path: String,
    /// クエリ文字列（`?` より後ろ。無ければ空）。
    pub query: String,
    /// ボディ全体。
    pub body: Vec<u8>,
    /// 接続元クライアント証明書の CN（mTLS のピア識別名）。
    ///
    /// ハンドラはこれと「相手が名乗った名前」の一致を確認してから
    /// 報告や操作を受け付ける（[`crate::identity`] 参照）。
    pub peer_name: Option<String>,
}

/// HTTP レスポンス。
#[derive(Debug)]
pub struct Response {
    /// ステータスコード。
    pub status: u16,
    /// ボディ全体。
    pub body: Vec<u8>,
}

impl Response {
    /// JSON ボディを持つレスポンスを作る。
    pub fn json<T: Serialize>(status: u16, value: &T) -> Response {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Response { status, body }
    }

    /// テキストボディを持つレスポンスを作る。
    pub fn text(status: u16, text: &str) -> Response {
        Response {
            status,
            body: text.as_bytes().to_vec(),
        }
    }
}

/// PEM ファイルから証明書チェーンを読む。
pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let data =
        std::fs::read(path).with_context(|| format!("証明書を読めません: {}", path.display()))?;
    let certs = CertificateDer::pem_slice_iter(&data)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("証明書 PEM の解析に失敗しました")?;
    if certs.is_empty() {
        return Err(anyhow!("証明書が空です: {}", path.display()));
    }
    Ok(certs)
}

/// PEM ファイルから秘密鍵を読む。
pub fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let data =
        std::fs::read(path).with_context(|| format!("鍵を読めません: {}", path.display()))?;
    PrivateKeyDer::from_pem_slice(&data).context("鍵 PEM の解析に失敗しました")
}

/// ring プロバイダを既定として組み込む（プロセス内で一度だけ呼ぶ）。
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// サーバ側 TLS 設定を作る。
///
/// クライアント証明書の検証に CA を使い、証明書を持たない接続は拒否する（mTLS）。
pub fn server_config(
    ca_cert_path: &Path,
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<ServerConfig>> {
    let mut roots = RootCertStore::empty();
    for cert in load_certs(ca_cert_path)? {
        roots
            .add(cert)
            .context("CA 証明書をストアへ追加できません")?;
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .context("クライアント証明書ベリファイアの構築に失敗しました")?;
    let config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(load_certs(cert_path)?, load_key(key_path)?)
        .context("サーバ TLS 設定の構築に失敗しました")?;
    Ok(Arc::new(config))
}

/// クライアント側 TLS 設定を作る。
///
/// サーバ証明書の検証に CA を使い、自ノードの証明書を提示する（mTLS）。
pub fn client_config(
    ca_cert_path: &Path,
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    for cert in load_certs(ca_cert_path)? {
        roots
            .add(cert)
            .context("CA 証明書をストアへ追加できません")?;
    }
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(load_certs(cert_path)?, load_key(key_path)?)
        .context("クライアント TLS 設定の構築に失敗しました")?;
    Ok(Arc::new(config))
}

/// TLS サーバを起動し、接続ごとにハンドラを呼ぶ。
///
/// ハンドラは `Fn(Request) -> Future<Output = Response>`。
/// この関数は通常戻らない（エラーで待ち受け自体が壊れた場合のみ Err）。
pub async fn serve<F, Fut>(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    handler: F,
) -> Result<()>
where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response> + Send + 'static,
{
    let acceptor = TlsAcceptor::from(config);
    let handler = Arc::new(handler);
    loop {
        let (stream, _peer) = listener
            .accept()
            .await
            .context("接続の受付に失敗しました")?;
        let acceptor = acceptor.clone();
        let handler = handler.clone();
        tokio::spawn(async move {
            // 1 接続の失敗はサーバ全体へ波及させない（ログも最小限に留める）。
            if let Ok(tls) = acceptor.accept(stream).await {
                let _ = handle_connection(tls, handler.as_ref()).await;
            }
        });
    }
}

/// 1 接続分の読み取り→ハンドラ呼び出し→書き戻し。
async fn handle_connection<F, Fut>(
    mut stream: tokio_rustls::server::TlsStream<TcpStream>,
    handler: &F,
) -> Result<()>
where
    F: Fn(Request) -> Fut,
    Fut: std::future::Future<Output = Response>,
{
    // ハンドシェイク済みの接続から、相手の証明書（リーフ）の CN を取り出す。
    // 検証（CA 署名の確認）は rustls 側で済んでいる。ここでは識別名だけを見る。
    let peer_name = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .and_then(|cert| crate::identity::peer_common_name(cert.as_ref()));
    let mut request = read_request(&mut stream).await?;
    request.peer_name = peer_name;
    let response = handler(request).await;
    write_response(&mut stream, &response).await?;
    stream.flush().await.ok();
    // TLS の close_notify を送ってから閉じる（送らないと相手が
    // 「応答の途中での切断」と誤認するため）。
    stream.shutdown().await.ok();
    Ok(())
}

/// ストリームから HTTP リクエストを 1 件読む。
async fn read_request<S>(stream: &mut S) -> Result<Request>
where
    S: tokio::io::AsyncRead + Unpin,
{
    // ヘッダ終端（CRLF CRLF）まで読む。
    let mut buf: Vec<u8> = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(anyhow!("リクエストヘッダが大きすぎます"));
        }
        let n = stream
            .read(&mut chunk)
            .await
            .context("リクエスト読み取りに失敗しました")?;
        if n == 0 {
            return Err(anyhow!("接続が閉じられました"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = header_text.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let raw_path = parts.next().unwrap_or("/").to_string();
    // パスとクエリを分ける（クエリはログ取得の tail 指定などで使う）。
    let (path, query) = match raw_path.split_once('?') {
        Some((path, query)) => (path.to_string(), query.to_string()),
        None => (raw_path, String::new()),
    };

    let mut content_length: usize = 0;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }
    if content_length > MAX_BODY_BYTES {
        return Err(anyhow!("リクエストボディが大きすぎます"));
    }

    // ヘッダと一緒に届いている分を先に取り、残りを読み切る。
    let mut body: Vec<u8> = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = stream
            .read(&mut chunk)
            .await
            .context("ボディ読み取りに失敗しました")?;
        if n == 0 {
            return Err(anyhow!("ボディの途中で接続が閉じられました"));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    Ok(Request {
        method,
        path,
        query,
        body,
        // ピア識別名は handle_connection がハンドシェイク結果から埋める。
        peer_name: None,
    })
}

/// レスポンスを書き出す。
async fn write_response<S>(stream: &mut S, response: &Response) -> Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let reason = match response.status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        _ => "Status",
    };
    let head = format!(
        "HTTP/1.1 {} {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        response.status,
        reason,
        response.body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&response.body).await?;
    Ok(())
}

/// 受信済みバイト列が、ヘッダ＋Content-Length 分のボディまで揃っているか。
fn response_complete(raw: &[u8]) -> bool {
    let Some(pos) = find_subsequence(raw, b"\r\n\r\n") else {
        return false;
    };
    let header_text = String::from_utf8_lossy(&raw[..pos]).to_string();
    let mut content_length: usize = 0;
    for line in header_text.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }
    raw.len() >= pos + 4 + content_length
}

/// バイト列から部分列の開始位置を探す。
fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// TLS クライアントとして 1 リクエストを送り、ステータスとボディを返す。
async fn request(
    config: Arc<ClientConfig>,
    ip: IpAddr,
    port: u16,
    server_name: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<(u16, Vec<u8>)> {
    let connector = TlsConnector::from(config);
    let stream = TcpStream::connect((ip, port))
        .await
        .with_context(|| format!("接続できません: {}:{}", ip, port))?;
    let name = ServerName::try_from(server_name.to_string()).context("サーバ名の形式が不正です")?;
    let mut tls = connector
        .connect(name, stream)
        .await
        .context("TLS ハンドシェイクに失敗しました")?;

    let head = format!(
        "{} {} HTTP/1.1\r\nhost: {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        method,
        path,
        server_name,
        body.len()
    );
    tls.write_all(head.as_bytes()).await?;
    tls.write_all(body).await?;
    tls.flush().await?;

    // connection: close 前提で、終端まで読んでから解析する。
    // 相手が close_notify 無しで閉じた場合でも、Content-Length 分が
    // 揃っていれば応答として受け取る（サーバ側の実装差異への耐性）。
    let mut raw: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match tls.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() > MAX_BODY_BYTES + MAX_HEADER_BYTES {
                    return Err(anyhow!("応答が大きすぎます"));
                }
            }
            Err(err) => {
                if response_complete(&raw) {
                    break;
                }
                return Err(err).context("応答の読み取りに失敗しました");
            }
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
    Ok((status, raw[header_end..].to_vec()))
}

/// JSON を POST して応答（ステータスとボディ）を返す。
pub async fn post_json<T: Serialize>(
    config: Arc<ClientConfig>,
    ip: IpAddr,
    port: u16,
    server_name: &str,
    path: &str,
    value: &T,
) -> Result<(u16, Vec<u8>)> {
    let body = serde_json::to_vec(value).context("リクエスト JSON の生成に失敗しました")?;
    request(config, ip, port, server_name, "POST", path, &body).await
}

/// バイト列をそのまま POST して応答（ステータスとボディ）を返す。
///
/// バックアップの実体チャンク転送用（フェーズ4）。JSON 化せず、
/// ボディは呼び出し側のバイト列そのものになる。
pub async fn post_bytes(
    config: Arc<ClientConfig>,
    ip: IpAddr,
    port: u16,
    server_name: &str,
    path: &str,
    body: &[u8],
) -> Result<(u16, Vec<u8>)> {
    request(config, ip, port, server_name, "POST", path, body).await
}

/// GET して応答（ステータスとボディ）を返す。
pub async fn get(
    config: Arc<ClientConfig>,
    ip: IpAddr,
    port: u16,
    server_name: &str,
    path: &str,
) -> Result<(u16, Vec<u8>)> {
    request(config, ip, port, server_name, "GET", path, &[]).await
}
