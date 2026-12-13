//! Liru Cluster ノードエージェントのエントリポイント。
//!
//! サブコマンド:
//! - `init` : ノード鍵と CSR を生成する（登録＝TOFU の最初の段）。
//!   生成した CSR をコントローラへ渡し、発行された証明書と CA 証明書を
//!   状態ディレクトリへ置いてから `run` する。
//! - `run`  : ノード情報を集めてコントローラへ定期報告し、
//!   ヘルス確認とコンテナ操作（作成・起動・停止・削除・ログ）と
//!   ボリューム操作（作成・開閉・削除・一時マウント）の
//!   エンドポイントを mTLS で待ち受ける。操作はコントローラの
//!   証明書を持つ接続からだけ受け付ける。
//!
//! 使い方: `liru-cluster-agent <init|run> --config <path>`

mod chunkdb;
mod collect;
mod docker;
mod shard;
mod shardfs;
mod shardplace;
mod shardjournal;
mod shardstore;
mod tunnel;
mod volume;

use anyhow::{Context, Result};
use liru_cluster_common::config::AgentConfig;
use liru_cluster_common::http::{self, Request, Response};
use liru_cluster_common::identity::{identity_matches, CONTROLLER_NAME};
use liru_cluster_common::types::{
    valid_container_name, valid_volume_name, BackupCommitRequest, ContainerSpec, TunnelConfigOp,
    VolumeCreateOp, VolumeMountRequest, VolumeOpenOp,
};
use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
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
        println!("既に生成済みです: csr={}", config.csr_path().display());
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
    std::fs::write(
        config.csr_path(),
        csr.pem().context("CSR の PEM 化に失敗しました")?,
    )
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

    // 待ち受け（mTLS 必須）。ヘルス確認と、コントローラからのコンテナ操作を受ける。
    let listener = TcpListener::bind((config.bind_ip.as_str(), config.port))
        .await
        .with_context(|| format!("待ち受けできません: {}:{}", config.bind_ip, config.port))?;
    eprintln!(
        "liru-cluster-agent: {} として起動（待ち受け {}:{}）",
        config.name, config.bind_ip, config.port
    );
    let controller_ip: IpAddr = config
        .controller_ip
        .parse()
        .context("controller_ip の形式が不正です")?;
    // シャードボリュームの管理者（登録簿の読込。鍵は保持しない）。
    let shard_manager = shard::ShardManager::new(config.clone(), client_tls.clone())?;
    // 修復同期タスク（ミラーありボリュームの差分を複製へ流し続ける）。
    tokio::spawn(shard_manager.clone().sync_loop());

    let serve_config = Arc::new(config.clone());
    let serve_tls = client_tls.clone();
    let serve_shards = shard_manager.clone();
    let mut serve_task = tokio::spawn(http::serve(
        listener,
        server_tls,
        move |request: Request| {
            let config = serve_config.clone();
            let client_tls = serve_tls.clone();
            let shards = serve_shards.clone();
            async move { handle_request(config, client_tls, controller_ip, shards, request).await }
        },
    ));

    // 定期報告ループ。失敗しても落ちず、次の周期で再試行する。
    let interval = Duration::from_secs(config.report_interval_secs.max(5));
    loop {
        match report_once(&config, client_tls.clone(), controller_ip, &shard_manager).await {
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
    shards: &shard::ShardManager,
) -> Result<()> {
    let report = collect::collect_report(config, &config.bind_ip, shards).await?;
    let (status, body) = http::post_json(
        tls,
        controller_ip,
        config.controller_port,
        CONTROLLER_NAME,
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
    // 報告が成功したので、シャード報告の差分基準を進める。
    // 応答に再送要求（resync_shard_volumes）があれば、その
    // ボリュームは次回を全件にする。旧版コントローラの応答
    // （要求なし）でも、基準の進行自体は同じに行う。
    let resync: Vec<String> = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|value| {
            value
                .get("resync_shard_volumes")
                .and_then(|list| list.as_array().cloned())
        })
        .map(|list| {
            list.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    shards.note_report_outcome(&resync);
    // 分散ボリュームのゲートウェイ向けノード状態（配置計算の
    // 材料の更新）が応答にあれば取り込む（分散配置ステージ2）。
    // 旧版コントローラの応答には含まれないため、その場合は何も
    // しない（作成時に渡された初期材料のまま縮退継続する）。
    let node_states: Vec<liru_cluster_common::types::ShardVolumeNodeStates> =
        serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|value| {
                value
                    .get("shard_node_states")
                    .and_then(|list| {
                        serde_json::from_value::<
                            Vec<liru_cluster_common::types::ShardVolumeNodeStates>,
                        >(list.clone())
                        .ok()
                    })
            })
            .unwrap_or_default();
    shards.update_distributed_node_states(&node_states);
    Ok(())
}

/// エージェント API のルーティング。
///
/// コンテナ操作は、接続元の証明書がコントローラのものである場合だけ受け付ける
/// （ピア証明書の CN と [`CONTROLLER_NAME`] の突合）。
/// 操作が成功したら、その場で 1 回報告を送り直し、台帳のコンテナ状態を
/// 次の定期報告を待たずに実状態へ寄せる。
async fn handle_request(
    config: Arc<AgentConfig>,
    client_tls: Arc<rustls::ClientConfig>,
    controller_ip: IpAddr,
    shards: Arc<shard::ShardManager>,
    request: Request,
) -> Response {
    if request.method == "GET" && request.path == "/healthz" {
        return Response::json(200, &serde_json::json!({"status": "ok"}));
    }

    // シャードのピア間経路はコントローラとは別系統の認証（登録簿の相手名と
    // 証明書 CN の突合）なので、コントローラ確認より先に振り分ける。
    if request.path.starts_with("/shards/") {
        return shards.route_peer(&request).await;
    }

    // ここから先はコンテナ／ボリューム操作。コントローラ以外は拒否する。
    if !identity_matches(request.peer_name.as_deref(), CONTROLLER_NAME) {
        return Response::json(
            403,
            &serde_json::json!({"error": "コントローラ以外からの操作は受け付けません"}),
        );
    }

    let response = if request.path.starts_with("/shard-volumes") {
        shards.route_controller(&request).await
    } else if request.path.starts_with("/tunnel") {
        route_tunnel_op(&config, &request).await
    } else if request.path.starts_with("/volumes") {
        route_volume_op(&config, &request).await
    } else {
        route_container_op(&request).await
    };
    // 状態を変える操作が成功したら、台帳同期のために即時報告する
    // （失敗しても定期報告が追いつくため、ここでの失敗は無視する）。
    // 応答を返す前に待たない: 報告の組み立てが重いとき（大きい
    // shard ボリュームの使用量走査など）に操作応答ごと遅れるため、
    // 別タスクで送る（2026-12-11 の取り込み再開時に判明）。
    if request.method == "POST" && (200..300).contains(&response.status) {
        let config = config.clone();
        let shards = shards.clone();
        tokio::spawn(async move {
            if let Err(err) = report_once(&config, client_tls, controller_ip, &shards).await {
                eprintln!(
                    "操作後の即時報告に失敗しました（定期報告で追いつきます）: {:#}",
                    err
                );
            }
        });
    }
    response
}

/// トンネル操作の振り分け。本体は `tunnel` モジュール。
///
/// 経路は `POST /tunnel/config`（トークンを受けて cloudflared を常駐）と
/// `GET /tunnel/status` の2つ。トークンの値は応答にもログにも出さない。
async fn route_tunnel_op(config: &AgentConfig, request: &Request) -> Response {
    match (request.method.as_str(), request.path.as_str()) {
        ("POST", "/tunnel/config") => {
            let op: TunnelConfigOp = match serde_json::from_slice(&request.body) {
                Ok(op) => op,
                Err(err) => {
                    return Response::json(400, &serde_json::json!({"error": err.to_string()}));
                }
            };
            if op.token.trim().is_empty() {
                return Response::json(400, &serde_json::json!({"error": "トークンが空です"}));
            }
            match tunnel::configure_tunnel(config, &op.token).await {
                Ok(status) => Response::json(200, &status),
                Err(err) => {
                    Response::json(500, &serde_json::json!({"error": format!("{:#}", err)}))
                }
            }
        }
        ("GET", "/tunnel/status") => match tunnel::tunnel_status(config).await {
            Ok(status) => Response::json(200, &status),
            Err(err) => Response::json(500, &serde_json::json!({"error": format!("{:#}", err)})),
        },
        _ => Response::json(404, &serde_json::json!({"error": "not found"})),
    }
}

/// コンテナ操作の振り分け。本体は `docker` モジュール。
async fn route_container_op(request: &Request) -> Response {
    // 作成だけは形が違う（ボディに配置定義が入る）。
    if request.method == "POST" && request.path == "/containers/create" {
        let spec: ContainerSpec = match serde_json::from_slice(&request.body) {
            Ok(spec) => spec,
            Err(err) => {
                return Response::json(400, &serde_json::json!({"error": err.to_string()}));
            }
        };
        return match docker::create_container(&spec).await {
            Ok(info) => Response::json(201, &info),
            Err(err) => Response::json(500, &serde_json::json!({"error": format!("{:#}", err)})),
        };
    }

    // /containers/<名前>/<操作> の形を分解する。
    let Some(rest) = request.path.strip_prefix("/containers/") else {
        return Response::json(404, &serde_json::json!({"error": "not found"}));
    };
    let Some((name, action)) = rest.split_once('/') else {
        return Response::json(404, &serde_json::json!({"error": "not found"}));
    };
    if !valid_container_name(name) {
        return Response::json(
            400,
            &serde_json::json!({"error": "コンテナ名が規則に合いません"}),
        );
    }

    match (request.method.as_str(), action) {
        ("POST", "start") => match docker::start_container(name).await {
            Ok(info) => Response::json(200, &info),
            Err(err) => Response::json(500, &serde_json::json!({"error": format!("{:#}", err)})),
        },
        ("POST", "stop") => match docker::stop_container(name).await {
            Ok(info) => Response::json(200, &info),
            Err(err) => Response::json(500, &serde_json::json!({"error": format!("{:#}", err)})),
        },
        ("POST", "remove") => {
            // force は任意指定（既定は false：動いているコンテナは止めてから消す）。
            let force = serde_json::from_slice::<serde_json::Value>(&request.body)
                .ok()
                .and_then(|v| v.get("force").and_then(|f| f.as_bool()))
                .unwrap_or(false);
            match docker::remove_container(name, force).await {
                Ok(()) => Response::json(200, &serde_json::json!({"ok": true, "removed": name})),
                Err(err) => {
                    Response::json(500, &serde_json::json!({"error": format!("{:#}", err)}))
                }
            }
        }
        ("GET", "logs") => {
            let tail = query_value(&request.query, "tail")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(100);
            match docker::container_logs(name, tail).await {
                Ok(text) => Response::text(200, &text),
                Err(err) => {
                    Response::json(500, &serde_json::json!({"error": format!("{:#}", err)}))
                }
            }
        }
        _ => Response::json(404, &serde_json::json!({"error": "not found"})),
    }
}

/// ボリューム操作の振り分け。本体は `volume` モジュール。
///
/// 経路は `/volumes/create` と `/volumes/<名前>/<操作>` の2形。
/// データ鍵はボディで受け取り、ディスクへは保存しない。
async fn route_volume_op(config: &AgentConfig, request: &Request) -> Response {
    if request.method == "POST" && request.path == "/volumes/create" {
        let op: VolumeCreateOp = match serde_json::from_slice(&request.body) {
            Ok(op) => op,
            Err(err) => {
                return Response::json(400, &serde_json::json!({"error": err.to_string()}));
            }
        };
        return match volume::create_volume(config, &op).await {
            Ok(info) => Response::json(201, &info),
            Err(err) => Response::json(500, &serde_json::json!({"error": format!("{:#}", err)})),
        };
    }

    let Some(rest) = request.path.strip_prefix("/volumes/") else {
        return Response::json(404, &serde_json::json!({"error": "not found"}));
    };
    let Some((name, action)) = rest.split_once('/') else {
        return Response::json(404, &serde_json::json!({"error": "not found"}));
    };
    if !valid_volume_name(name) {
        return Response::json(
            400,
            &serde_json::json!({"error": "ボリューム名が規則に合いません"}),
        );
    }
    // バックアップの読み取り系は GET（フェーズ4）。
    if request.method == "GET" {
        return match action {
            "backup-info" => match volume::backup_info(config, name) {
                Ok(info) => Response::json(200, &info),
                Err(err) => {
                    Response::json(500, &serde_json::json!({"error": format!("{:#}", err)}))
                }
            },
            "backup-read" => {
                let offset = query_value(&request.query, "offset")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                let len = query_value(&request.query, "len")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                match volume::backup_read(config, name, offset, len) {
                    Ok(bytes) => Response {
                        status: 200,
                        body: bytes,
                    },
                    Err(err) => {
                        Response::json(500, &serde_json::json!({"error": format!("{:#}", err)}))
                    }
                }
            }
            _ => Response::json(404, &serde_json::json!({"error": "not found"})),
        };
    }
    if request.method != "POST" {
        return Response::json(404, &serde_json::json!({"error": "not found"}));
    }

    match action {
        "open" => {
            let op: VolumeOpenOp = match serde_json::from_slice(&request.body) {
                Ok(op) => op,
                Err(err) => {
                    return Response::json(400, &serde_json::json!({"error": err.to_string()}));
                }
            };
            match volume::open_volume(config, name, &op.key_b64).await {
                Ok(info) => Response::json(200, &info),
                Err(err) => {
                    Response::json(500, &serde_json::json!({"error": format!("{:#}", err)}))
                }
            }
        }
        "close" => match volume::close_volume(config, name).await {
            Ok(info) => Response::json(200, &info),
            Err(err) => Response::json(500, &serde_json::json!({"error": format!("{:#}", err)})),
        },
        "remove" => match volume::remove_volume(config, name).await {
            Ok(()) => Response::json(200, &serde_json::json!({"ok": true, "removed": name})),
            Err(err) => Response::json(500, &serde_json::json!({"error": format!("{:#}", err)})),
        },
        "mount" => {
            let req: VolumeMountRequest = match serde_json::from_slice(&request.body) {
                Ok(req) => req,
                Err(err) => {
                    return Response::json(400, &serde_json::json!({"error": err.to_string()}));
                }
            };
            match volume::mount_temp(config, name, req.read_only).await {
                Ok(info) => Response::json(200, &info),
                Err(err) => {
                    Response::json(500, &serde_json::json!({"error": format!("{:#}", err)}))
                }
            }
        }
        "unmount" => match volume::unmount_temp(config, name).await {
            Ok(()) => Response::json(200, &serde_json::json!({"ok": true, "unmounted": name})),
            Err(err) => Response::json(500, &serde_json::json!({"error": format!("{:#}", err)})),
        },
        "backup-write" => {
            let offset = query_value(&request.query, "offset")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            match volume::backup_write(config, name, offset, &request.body) {
                Ok(()) => Response::json(200, &serde_json::json!({"ok": true})),
                Err(err) => {
                    Response::json(500, &serde_json::json!({"error": format!("{:#}", err)}))
                }
            }
        }
        "backup-commit" => {
            let req: BackupCommitRequest = match serde_json::from_slice(&request.body) {
                Ok(req) => req,
                Err(err) => {
                    return Response::json(400, &serde_json::json!({"error": err.to_string()}));
                }
            };
            match volume::backup_commit(config, name, &req) {
                Ok(info) => Response::json(200, &info),
                Err(err) => {
                    Response::json(500, &serde_json::json!({"error": format!("{:#}", err)}))
                }
            }
        }
        "backup-abort" => match volume::backup_abort(config, name) {
            Ok(()) => Response::json(200, &serde_json::json!({"ok": true})),
            Err(err) => Response::json(500, &serde_json::json!({"error": format!("{:#}", err)})),
        },
        _ => Response::json(404, &serde_json::json!({"error": "not found"})),
    }
}

/// クエリ文字列（`a=1&b=2` 形式）から 1 項目を取り出す。
fn query_value(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k == key {
            Some(v.to_string())
        } else {
            None
        }
    })
}
