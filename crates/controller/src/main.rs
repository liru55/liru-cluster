//! Liru Cluster コントローラのエントリポイント。
//!
//! サブコマンド:
//! - `serve`  : 台帳と CA を用意し、ノード報告を受ける API を待ち受ける。
//! - `issue`  : エージェントから受け取った CSR に署名し、ノード証明書を発行する（TOFU 登録）。
//! - `nodes`  : 台帳のノード一覧を表示する。
//!
//! 使い方: `liru-cluster-controller <serve|issue|nodes> --config <path> [追加引数]`

mod ca;
mod ledger;

use anyhow::{Context, Result};
use liru_cluster_common::config::ControllerConfig;
use liru_cluster_common::http::{self, Request, Response};
use liru_cluster_common::types::NodeReport;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

use ledger::Ledger;

/// 引数から `--config <path>` を取り出す共通処理。
fn config_path(args: &[String]) -> Result<PathBuf> {
    let pos = args
        .iter()
        .position(|a| a == "--config")
        .context("--config <path> が必要です")?;
    args.get(pos + 1)
        .map(PathBuf::from)
        .context("--config の値がありません")
}

/// 引数から `--<name> <value>` の値を取り出す。
fn flag_value(args: &[String], name: &str) -> Result<String> {
    let pos = args
        .iter()
        .position(|a| a == name)
        .with_context(|| format!("{} <value> が必要です", name))?;
    args.get(pos + 1)
        .cloned()
        .with_context(|| format!("{} の値がありません", name))
}

#[tokio::main]
async fn main() -> Result<()> {
    http::install_crypto_provider();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().map(|s| s.as_str()).unwrap_or("");
    match command {
        "serve" => serve(&args[1..]).await,
        "issue" => issue(&args[1..]),
        "nodes" => nodes(&args[1..]),
        _ => {
            eprintln!("使い方: liru-cluster-controller <serve|issue|nodes> --config <path> [引数]");
            std::process::exit(2);
        }
    }
}

/// `serve`: CA と台帳を用意し、mTLS の API サーバを起動する。
async fn serve(args: &[String]) -> Result<()> {
    let config = ControllerConfig::load(&config_path(args)?)?;
    std::fs::create_dir_all(&config.state_dir).context("状態ディレクトリを作れません")?;
    ca::ensure_ca(&config)?;
    ca::ensure_server_cert(&config)?;

    let ledger = Arc::new(Mutex::new(Ledger::open(&config.ledger_path())?));
    let tls = http::server_config(
        &config.ca_cert_path(),
        &config.server_cert_path(),
        &config.server_key_path(),
    )?;
    let listener = TcpListener::bind((config.bind_ip.as_str(), config.port))
        .await
        .with_context(|| format!("待ち受けできません: {}:{}", config.bind_ip, config.port))?;
    eprintln!(
        "liru-cluster-controller: {}:{} で待ち受け中",
        config.bind_ip, config.port
    );

    http::serve(listener, tls, move |request: Request| {
        let ledger = ledger.clone();
        async move { handle_request(&ledger, request) }
    })
    .await
}

/// API のルーティング。台帳は Mutex 越しに同期的に触る（SQLite は同期 API のため）。
fn handle_request(ledger: &Arc<Mutex<Ledger>>, request: Request) -> Response {
    match (request.method.as_str(), request.path.as_str()) {
        ("POST", "/api/nodes/report") => {
            let report: NodeReport = match serde_json::from_slice(&request.body) {
                Ok(report) => report,
                Err(err) => {
                    return Response::json(400, &serde_json::json!({"error": err.to_string()}));
                }
            };
            let mut ledger = ledger.lock().expect("台帳ロックが壊れています");
            match ledger.upsert_node_report(&report) {
                Ok(()) => Response::json(200, &serde_json::json!({"ok": true})),
                Err(err) => Response::json(500, &serde_json::json!({"error": err.to_string()})),
            }
        }
        ("GET", "/api/nodes") => {
            let ledger = ledger.lock().expect("台帳ロックが壊れています");
            match ledger.list_nodes() {
                Ok(nodes) => Response::json(200, &nodes),
                Err(err) => {
                    Response::json(500, &serde_json::json!({"error": err.to_string()}))
                }
            }
        }
        ("GET", "/healthz") => Response::json(200, &serde_json::json!({"status": "ok"})),
        _ => Response::json(404, &serde_json::json!({"error": "not found"})),
    }
}

/// `issue`: CSR に署名し、証明書を指定ファイルへ書き、台帳へ記録する。
///
/// 使い方: `issue --config <path> --name <ノード名> --ip <Tailscale IP>
///            --csr <CSRファイル> --out <証明書の出力先>`
fn issue(args: &[String]) -> Result<()> {
    let config = ControllerConfig::load(&config_path(args)?)?;
    std::fs::create_dir_all(&config.state_dir).context("状態ディレクトリを作れません")?;
    let name = flag_value(args, "--name")?;
    let ip = flag_value(args, "--ip")?;
    let csr_path = flag_value(args, "--csr")?;
    let out_path = flag_value(args, "--out")?;

    let csr_pem = std::fs::read_to_string(&csr_path)
        .with_context(|| format!("CSR を読めません: {}", csr_path))?;
    let (cert_pem, serial) = ca::sign_csr(&config, &csr_pem, &name, &ip)?;
    std::fs::write(&out_path, &cert_pem)
        .with_context(|| format!("証明書を書けません: {}", out_path))?;

    let mut ledger = Ledger::open(&config.ledger_path())?;
    ledger.record_cert(&name, &ip, &serial)?;
    println!("発行しました: node={} serial={} -> {}", name, serial, out_path);
    Ok(())
}

/// `nodes`: 台帳のノード一覧を整形して表示する。
fn nodes(args: &[String]) -> Result<()> {
    let config = ControllerConfig::load(&config_path(args)?)?;
    let ledger = Ledger::open(&config.ledger_path())?;
    let nodes = ledger.list_nodes()?;
    if nodes.is_empty() {
        println!("登録ノードはありません");
        return Ok(());
    }
    for node in nodes {
        println!(
            "{} ip={} role={} status={} docker={} cpu={} mem={} disk_free={} last_seen={}",
            node.name,
            node.tailscale_ip,
            node.role,
            node.status,
            node.docker_version.as_deref().unwrap_or("-"),
            node.cpu_cores
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            node.mem_bytes
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            node.disk_free_bytes
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            node.last_seen_at.as_deref().unwrap_or("-"),
        );
    }
    Ok(())
}
