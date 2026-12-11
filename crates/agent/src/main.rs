//! Liru Cluster ノードエージェントのエントリポイント。
//!
//! サブコマンド:
//! - `init` : ノード鍵と CSR を生成する（登録＝TOFU の最初の段）。
//!   生成した CSR をコントローラへ渡し、発行された証明書と CA 証明書を
//!   状態ディレクトリへ置いてから `run` する。
//! - `run`  : ノード情報を集めてコントローラへ定期報告し、
//!   自身のヘルスエンドポイントを mTLS で待ち受ける。
//!
//! 使い方: `liru-cluster-agent <init|run> --config <path>`

mod collect;

use anyhow::{Context, Result};
use liru_cluster_common::config::AgentConfig;
use liru_cluster_common::http::{self, Request, Response};
use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;
use tokio::net::TcpListener;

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

#[tokio::main]
async fn main() -> Result<()> {
    http::install_crypto_provider();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().map(|s| s.as_str()).unwrap_or("");
    match command {
        "init" => init(&args[1..]),
        "run" => run(&args[1..]).await,
        _ => {
            eprintln!("使い方: liru-cluster-agent <init|run> --config <path>");
            std::process::exit(2);
        }
    }
}

/// ファイルを 0600 で書く（鍵素材用）。
fn write_secret(path: &std::path::Path, contents: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, contents)
        .with_context(|| format!("ファイルへ書けません: {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("パーミッションを設定できません: {}", path.display()))?;
    Ok(())
}

/// `init`: 鍵ペアと CSR を生成する（既にあれば何もしない）。
fn init(args: &[String]) -> Result<()> {
    let config = AgentConfig::load(&config_path(args)?)?;
    std::fs::create_dir_all(&config.state_dir).context("状態ディレクトリを作れません")?;

    if config.key_path().exists() && config.csr_path().exists() {
        println!(
            "既に生成済みです: csr={}",
            config.csr_path().display()
        );
        return Ok(());
    }

    let key = KeyPair::generate().context("ノード鍵の生成に失敗しました")?;
    let mut params = CertificateParams::new(vec![config.name.clone()])
        .context("証明書パラメータの構築に失敗しました")?;
    params
        .distinguished_name
        .push(DnType::CommonName, config.name.clone());
    let mut sans: Vec<SanType> = vec![SanType::DnsName(
        config
            .name
            .clone()
            .try_into()
            .context("ノード名を SAN にできません")?,
    )];
    if let Ok(ip) = config.bind_ip.parse::<IpAddr>() {
        sans.push(SanType::IpAddress(ip));
    }
    params.subject_alt_names = sans;

    let csr = params
        .serialize_request(&key)
        .context("CSR の生成に失敗しました")?;
    write_secret(&config.key_path(), &key.serialize_pem())?;
    std::fs::write(config.csr_path(), csr.pem().context("CSR の PEM 化に失敗しました")?)
        .with_context(|| format!("CSR を書けません: {}", config.csr_path().display()))?;
    println!(
        "生成しました: key={} csr={}",
        config.key_path().display(),
        config.csr_path().display()
    );
    println!("CSR をコントローラへ渡し、証明書の発行を受けてください（TOFU 登録）。");
    Ok(())
}

/// `run`: 定期報告ループとヘルス待ち受けを並行して動かす。
async fn run(args: &[String]) -> Result<()> {
    let config = AgentConfig::load(&config_path(args)?)?;
    if !config.cert_path().exists() {
        return Err(anyhow::anyhow!(
            "ノード証明書がありません: {}（先に init と証明書発行を行ってください）",
            config.cert_path().display()
        ));
    }
    let client_tls = http::client_config(
        &config.ca_cert_path(),
        &config.cert_path(),
        &config.key_path(),
    )?;
    let server_tls = http::server_config(
        &config.ca_cert_path(),
        &config.cert_path(),
        &config.key_path(),
    )?;

    // ヘルスエンドポイント（mTLS 必須）。フェーズ1では生存確認のみ。
    let listener = TcpListener::bind((config.bind_ip.as_str(), config.port))
        .await
        .with_context(|| format!("待ち受けできません: {}:{}", config.bind_ip, config.port))?;
    eprintln!(
        "liru-cluster-agent: {} として起動（待ち受け {}:{}）",
        config.name, config.bind_ip, config.port
    );
    let mut serve_task = tokio::spawn(http::serve(listener, server_tls, |request: Request| async move {
        match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/healthz") => Response::json(200, &serde_json::json!({"status": "ok"})),
            _ => Response::json(404, &serde_json::json!({"error": "not found"})),
        }
    }));

    // 定期報告ループ。失敗しても落ちず、次の周期で再試行する。
    let controller_ip: IpAddr = config
        .controller_ip
        .parse()
        .context("controller_ip の形式が不正です")?;
    let interval = Duration::from_secs(config.report_interval_secs.max(5));
    loop {
        match report_once(&config, client_tls.clone(), controller_ip).await {
            Ok(()) => eprintln!("報告しました: {}", config.name),
            Err(err) => eprintln!("報告に失敗しました（再試行します）: {:#}", err),
        }
        tokio::select! {
            _ = tokio::time::sleep(interval) => {},
            result = &mut serve_task => {
                // 待ち受けが終わるのは異常時のみ。その場合は一緒に終了する。
                return result
                    .context("ヘルス待ち受けタスクが異常終了しました")?
                    .context("ヘルス待ち受けが終了しました");
            }
        }
    }
}

/// ノード情報を 1 回分、コントローラへ報告する。
async fn report_once(
    config: &AgentConfig,
    tls: std::sync::Arc<rustls::ClientConfig>,
    controller_ip: IpAddr,
) -> Result<()> {
    let report = collect::collect_report(&config.name, &config.bind_ip).await?;
    let (status, body) = http::post_json(
        tls,
        controller_ip,
        config.controller_port,
        "liru-controller",
        "/api/nodes/report",
        &report,
    )
    .await?;
    if status != 200 {
        return Err(anyhow::anyhow!(
            "コントローラがステータス {} を返しました: {}",
            status,
            String::from_utf8_lossy(&body)
        ));
    }
    Ok(())
}
