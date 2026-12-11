//! Liru Cluster クラスタビュー（管理画面）のバックエンド。
//!
//! 役割は「見るだけ」の最小画面の提供（フェーズ1残件・フェーズ2後半）：
//! - バックエンド API は Liru Runtime の `liru-api` Router で定義する
//!   （transport 非依存の形を保つ。本体コントローラの API とは別物）。
//! - データはコントローラの API（`GET /api/nodes` / `GET /api/containers` /
//!   `GET /api/volumes`）から mTLS で定期取得し、手元のキャッシュから返す。
//!   取得に失敗した場合は最後に成功した内容を「古い可能性あり」として出し続ける。
//! - フロントエンドは @liru/runtime で作った静的アセット（front/ のビルド成果物）。
//!   静的ファイルの配信だけは、ホスト側の薄い HTTP アダプタが担う
//!   （liru-transport の HTTP アダプタは本文を JSON に固定するため、
//!   HTML / JS / CSS の配信には使えない。エンドポイント定義は Router 側に残る）。
//! - 待ち受けは Tailscale インターフェースの IP のみ。外部には公開しない。
//!
//! サブコマンド:
//! - `init`  : ビュー自身の鍵と CSR を作る（証明書はコントローラの `issue` で発行）。
//! - `serve` : ビューを待ち受ける。
//!
//! 使い方: `liru-cluster-view <init|serve> --config <path>`

mod config;

use anyhow::{Context, Result};
use config::ViewConfig;
use liru_api::{ApiError, Method, Request, Response, Router};
use liru_cluster_common::http;
use liru_cluster_common::identity::CONTROLLER_NAME;
use liru_cluster_common::timeutil::now_rfc3339;
use serde_json::{json, Value};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// ビューの証明書の名前（CN）。コントローラの `issue` でこの名前で発行する。
const VIEW_NAME: &str = "cluster-view";
/// コントローラからのデータ再取得の間隔（秒）。
const REFRESH_INTERVAL_SECS: u64 = 15;
/// 読み取り上限（ヘッダ）。
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// 読み取り上限（ボディ）。
const MAX_BODY_BYTES: usize = 1024 * 1024;

fn main() -> Result<()> {
    http::install_crypto_provider();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().map(|s| s.as_str()).unwrap_or("");
    match command {
        "init" => init(&args[1..]),
        "serve" => {
            let runtime = tokio::runtime::Runtime::new().context("tokio ランタイムを作れません")?;
            runtime.block_on(serve(&args[1..]))
        }
        _ => {
            eprintln!("使い方: liru-cluster-view <init|serve> --config <path>");
            std::process::exit(2);
        }
    }
}

/// 引数から `--config <path>` を取り出す。
fn config_path(args: &[String]) -> Result<PathBuf> {
    let pos = args
        .iter()
        .position(|a| a == "--config")
        .context("--config <path> が必要です")?;
    args.get(pos + 1)
        .map(PathBuf::from)
        .context("--config の値がありません")
}

/// ファイルを 0600 で書く（鍵素材用）。
fn write_secret(path: &Path, contents: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, contents)
        .with_context(|| format!("ファイルへ書けません: {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("パーミッションを設定できません: {}", path.display()))?;
    Ok(())
}

/// `init`: ビュー自身の鍵と CSR を作る。
///
/// 鍵が既にある場合は何もしない（上書きで証明書と合わなくなるのを防ぐ）。
/// 証明書の発行はコントローラ側の `issue` で行い、発行された証明書と
/// CA 証明書を状態ディレクトリへ置いてから `serve` する。
fn init(args: &[String]) -> Result<()> {
    let config = ViewConfig::load(&config_path(args)?)?;
    std::fs::create_dir_all(&config.state_dir).context("状態ディレクトリを作れません")?;
    if config.key_path().exists() {
        println!("鍵は既にあります: {}", config.key_path().display());
        return Ok(());
    }
    let key = rcgen::KeyPair::generate().context("鍵の生成に失敗しました")?;
    let mut params = rcgen::CertificateParams::new(vec![VIEW_NAME.to_string()])
        .context("CSR パラメータの構築に失敗しました")?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, VIEW_NAME);
    let csr = params
        .serialize_request(&key)
        .context("CSR の生成に失敗しました")?;
    write_secret(&config.key_path(), &key.serialize_pem())?;
    std::fs::write(config.csr_path(), csr.pem().context("CSR の PEM 化に失敗しました")?)
        .with_context(|| format!("CSR を書けません: {}", config.csr_path().display()))?;
    println!("鍵と CSR を作りました: {}", config.csr_path().display());
    println!("コントローラで署名してください:");
    println!(
        "  liru-cluster-controller issue --config <controller.toml> --name {} --ip <このノードの Tailscale IP> --csr {} --out {}",
        VIEW_NAME,
        config.csr_path().display(),
        config.cert_path().display()
    );
    println!(
        "あわせて CA 証明書を {} へ配置してください。",
        config.ca_cert_path().display()
    );
    Ok(())
}

/// コントローラから取得したデータのキャッシュ。
struct ViewCache {
    /// ノード一覧（コントローラ API の JSON そのまま）。
    nodes: Option<Value>,
    /// コンテナ一覧（同上）。
    containers: Option<Value>,
    /// ボリューム一覧（同上、フェーズ3）。
    volumes: Option<Value>,
    /// 最後に取得に成功した時刻（RFC 3339、UTC）。
    fetched_at: Option<String>,
    /// 直近の取得が失敗しているか（表示は前回の内容のまま）。
    stale: bool,
}

/// コントローラ API から 1 件取得する。
async fn fetch_json(
    tls: &Arc<rustls::ClientConfig>,
    ip: IpAddr,
    port: u16,
    path: &str,
) -> Result<Value> {
    let (status, body) = http::get(tls.clone(), ip, port, CONTROLLER_NAME, path).await?;
    if !(200..300).contains(&status) {
        return Err(anyhow::anyhow!(
            "コントローラがステータス {} を返しました ({})",
            status,
            path
        ));
    }
    serde_json::from_slice(&body).context("コントローラ応答の解析に失敗しました")
}

/// 定期取得ループ。コントローラの内容をキャッシュへ写し続ける。
async fn refresh_loop(
    cache: Arc<RwLock<ViewCache>>,
    tls: Arc<rustls::ClientConfig>,
    controller_ip: IpAddr,
    controller_port: u16,
) {
    loop {
        let nodes = fetch_json(&tls, controller_ip, controller_port, "/api/nodes").await;
        let containers =
            fetch_json(&tls, controller_ip, controller_port, "/api/containers").await;
        let volumes = fetch_json(&tls, controller_ip, controller_port, "/api/volumes").await;
        // 取得できたものだけを個別に更新する。1 系統の失敗で他の表示まで
        // 止めない（フェーズ3でボリューム取得が 403 になり、ノード表示まで
        // 全て止まった事故の再発防止）。ノード一覧が取れた時点で取得時刻を
        // 進め、いずれかが失敗していれば stale を立てる。
        // ロックの保持範囲をこのブロック内に閉じる（await をまたがない）。
        {
            let mut cache = cache.write().expect("キャッシュロックが壊れています");
            let mut all_ok = true;
            match nodes {
                Ok(nodes) => {
                    cache.nodes = Some(nodes);
                    cache.fetched_at = Some(now_rfc3339());
                }
                Err(_) => all_ok = false,
            }
            match containers {
                Ok(containers) => cache.containers = Some(containers),
                Err(_) => all_ok = false,
            }
            match volumes {
                Ok(volumes) => cache.volumes = Some(volumes),
                Err(_) => all_ok = false,
            }
            cache.stale = !all_ok;
        }
        tokio::time::sleep(std::time::Duration::from_secs(REFRESH_INTERVAL_SECS)).await;
    }
}

/// ビューの API（Liru Runtime の Router）を組み立てる。
fn build_router(cache: Arc<RwLock<ViewCache>>) -> Router {
    let nodes_cache = cache.clone();
    let containers_cache = cache.clone();
    let volumes_cache = cache.clone();
    let status_cache = cache;
    Router::new()
        .get("/api/nodes", move |_req: &Request| {
            let cache = nodes_cache.read().expect("キャッシュロックが壊れています");
            match &cache.nodes {
                Some(nodes) => Ok(Response::json(nodes.clone())),
                None => Err(ApiError::internal("まだコントローラから取得できていません")
                    .with_status(503)),
            }
        })
        .get("/api/containers", move |_req: &Request| {
            let cache = containers_cache
                .read()
                .expect("キャッシュロックが壊れています");
            match &cache.containers {
                Some(containers) => Ok(Response::json(containers.clone())),
                None => Err(ApiError::internal("まだコントローラから取得できていません")
                    .with_status(503)),
            }
        })
        .get("/api/volumes", move |_req: &Request| {
            let cache = volumes_cache
                .read()
                .expect("キャッシュロックが壊れています");
            match &cache.volumes {
                Some(volumes) => Ok(Response::json(volumes.clone())),
                None => Err(ApiError::internal("まだコントローラから取得できていません")
                    .with_status(503)),
            }
        })
        .get("/api/status", move |_req: &Request| {
            let cache = status_cache.read().expect("キャッシュロックが壊れています");
            Ok(Response::json(json!({
                "fetched_at": cache.fetched_at,
                "stale": cache.stale,
            })))
        })
}

/// `serve`: コントローラからの定期取得を回しながら、ビューを待ち受ける。
async fn serve(args: &[String]) -> Result<()> {
    let config = ViewConfig::load(&config_path(args)?)?;
    for path in [
        config.ca_cert_path(),
        config.cert_path(),
        config.key_path(),
    ] {
        if !path.exists() {
            anyhow::bail!(
                "証明書類が揃っていません: {} がありません（先に init とコントローラでの署名を済ませてください）",
                path.display()
            );
        }
    }
    let tls = http::client_config(
        &config.ca_cert_path(),
        &config.cert_path(),
        &config.key_path(),
    )?;
    let controller_ip: IpAddr = config
        .controller_ip
        .parse()
        .context("controller_ip の形式が不正です")?;

    let cache = Arc::new(RwLock::new(ViewCache {
        nodes: None,
        containers: None,
        volumes: None,
        fetched_at: None,
        stale: true,
    }));
    tokio::spawn(refresh_loop(
        cache.clone(),
        tls,
        controller_ip,
        config.controller_port,
    ));

    let router = Arc::new(build_router(cache));
    let listener = TcpListener::bind((config.bind_ip.as_str(), config.port))
        .await
        .with_context(|| format!("待ち受けできません: {}:{}", config.bind_ip, config.port))?;
    eprintln!(
        "liru-cluster-view: {}:{} で待ち受け中",
        config.bind_ip, config.port
    );
    loop {
        let (stream, _peer) = listener.accept().await.context("接続の受付に失敗しました")?;
        let router = router.clone();
        let assets_dir = config.assets_dir.clone();
        tokio::spawn(async move {
            // 1 接続の失敗は全体へ波及させない。
            let _ = handle_connection(stream, router, assets_dir).await;
        });
    }
}

/// パスから配信する静的ファイル名を決める（許可した3ファイルだけ）。
fn asset_file_name(path: &str) -> Option<&'static str> {
    match path {
        "/" | "/index.html" => Some("index.html"),
        "/main.js" => Some("main.js"),
        "/theme.css" => Some("theme.css"),
        _ => None,
    }
}

/// ファイル名から Content-Type を決める。
fn content_type(file_name: &str) -> &'static str {
    if file_name.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if file_name.ends_with(".js") {
        "text/javascript; charset=utf-8"
    } else if file_name.ends_with(".css") {
        "text/css; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

/// 1 接続分の処理：リクエストを読み、API は Router へ、それ以外は静的配信する。
async fn handle_connection(
    mut stream: TcpStream,
    router: Arc<Router>,
    assets_dir: PathBuf,
) -> Result<()> {
    let (method, path, query, body) = read_request(&mut stream).await?;
    let (status, content_type, response_body) = if path.starts_with("/api/") {
        // Liru Runtime の Request へ正規化して dispatch する
        // （liru-transport の HTTP アダプタと同じ写像）。
        let raw_path = if query.is_empty() {
            path.clone()
        } else {
            format!("{}?{}", path, query)
        };
        let mut request = Request::new(Method::parse(&method), &raw_path);
        if !body.is_empty() {
            let text = String::from_utf8_lossy(&body);
            request.body = serde_json::from_str(&text)
                .unwrap_or_else(|_| Value::String(text.into_owned()));
        }
        let response = router.dispatch(&request);
        let body_text =
            serde_json::to_string(&response.body).unwrap_or_else(|_| "null".to_string());
        (response.status, "application/json", body_text.into_bytes())
    } else if let Some(file_name) = asset_file_name(&path) {
        match tokio::fs::read(assets_dir.join(file_name)).await {
            Ok(bytes) => (200, content_type(file_name), bytes),
            Err(_) => (404, "text/plain; charset=utf-8", b"not found".to_vec()),
        }
    } else {
        (404, "text/plain; charset=utf-8", b"not found".to_vec())
    };
    write_response(&mut stream, status, content_type, &response_body).await
}

/// 平文 HTTP リクエストを 1 件読む（本体 common の最小 HTTP と同じ流儀）。
async fn read_request(
    stream: &mut TcpStream,
) -> Result<(String, String, String, Vec<u8>)> {
    let mut buf: Vec<u8> = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(anyhow::anyhow!("リクエストヘッダが大きすぎます"));
        }
        let n = stream.read(&mut chunk).await.context("リクエスト読み取りに失敗しました")?;
        if n == 0 {
            return Err(anyhow::anyhow!("接続が閉じられました"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = header_text.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let raw_path = parts.next().unwrap_or("/").to_string();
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
        return Err(anyhow::anyhow!("リクエストボディが大きすぎます"));
    }
    let mut body: Vec<u8> = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut chunk).await.context("ボディ読み取りに失敗しました")?;
        if n == 0 {
            return Err(anyhow::anyhow!("ボディの途中で接続が閉じられました"));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    Ok((method, path, query, body))
}

/// レスポンスを書き出す。
async fn write_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> Result<()> {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        503 => "Service Unavailable",
        _ => "Status",
    };
    let head = format!(
        "HTTP/1.1 {} {}\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        status,
        reason,
        content_type,
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

/// バイト列から部分列の開始位置を探す。
fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 静的配信の許可リストが、想定した3ファイルだけに絞られていることを確かめる。
    #[test]
    fn asset_whitelist() {
        assert_eq!(asset_file_name("/"), Some("index.html"));
        assert_eq!(asset_file_name("/index.html"), Some("index.html"));
        assert_eq!(asset_file_name("/main.js"), Some("main.js"));
        assert_eq!(asset_file_name("/theme.css"), Some("theme.css"));
        // パストラバーサルや未許可ファイルは配信しない。
        assert_eq!(asset_file_name("/../view.toml"), None);
        assert_eq!(asset_file_name("/ledger.db"), None);
        assert_eq!(asset_file_name("/api/nodes"), None);
    }

    /// Router が、未取得時は 503、取得後はキャッシュ内容を返すことを確かめる。
    #[test]
    fn router_serves_cache() {
        let cache = Arc::new(RwLock::new(ViewCache {
            nodes: None,
            containers: None,
            volumes: None,
            fetched_at: None,
            stale: true,
        }));
        let router = build_router(cache.clone());
        let response = router.dispatch(&Request::get("/api/nodes"));
        assert_eq!(response.status, 503);
        let response = router.dispatch(&Request::get("/api/volumes"));
        assert_eq!(response.status, 503);

        {
            let mut cache = cache.write().unwrap();
            cache.nodes = Some(json!([{"name": "node-a"}]));
            cache.containers = Some(json!([]));
            cache.volumes = Some(json!([{"name": "vol-a"}]));
            cache.fetched_at = Some("2026-12-11T00:00:00Z".to_string());
            cache.stale = false;
        }
        let response = router.dispatch(&Request::get("/api/volumes"));
        assert_eq!(response.status, 200);
        assert_eq!(response.body, json!([{"name": "vol-a"}]));
        let response = router.dispatch(&Request::get("/api/nodes"));
        assert_eq!(response.status, 200);
        assert_eq!(response.body, json!([{"name": "node-a"}]));
        let response = router.dispatch(&Request::get("/api/status"));
        assert_eq!(response.body["stale"], json!(false));
    }
}
