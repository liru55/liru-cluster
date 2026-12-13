//! Liru Cluster コントローラのエントリポイント。
//!
//! サブコマンド:
//! - `serve`      : 台帳と CA を用意し、ノード報告と配置操作を受ける API を待ち受ける。
//!   設定の `mode = "slave"` の場合は、台帳複製を受けるスレーブとして待ち受ける。
//! - `issue`      : エージェントから受け取った CSR に署名し、ノード証明書を発行する（TOFU 登録）。
//! - `nodes`      : 台帳のノード一覧を表示する。
//! - `deploy`     : 配置定義を台帳へ登録し、対象ノードへ作成・起動を指示する。
//! - `placements` : 台帳の配置一覧を表示する。
//! - `start` / `stop` / `remove` : 配置済みコンテナの起動・停止・削除を指示する。
//! - `logs`       : 配置済みコンテナのログを表示する。
//! - `promote`    : スレーブをマスターへ昇格させる準備をする（手動切替。サービス停止中に実行）。
//! - `volume-create` / `volumes` / `volume-open` / `volume-close` /
//!   `volume-remove` / `volume-mount` / `volume-unmount` :
//!   ボリュームの作成・一覧・開閉・削除と、一時マウント（フェーズ3）。
//! - `backup-run` / `backups` / `backup-restore` / `backup-fetch` :
//!   バックアップの実行・状態表示・リストア・コントローラ状態の取り出し（フェーズ4）。
//!
//! 使い方: `liru-cluster-controller <コマンド> --config <path> [追加引数]`
//!
//! 認証の要点（フェーズ2）:
//! - ノード報告は、接続元証明書の CN と報告されたノード名の一致を確認してから受け付ける。
//! - 配置まわりの API は、コントローラ自身のクライアント証明書（CN = `liru-controller`）
//!   を持つ接続からだけ受け付ける。CLI はこの証明書で稼働中コントローラへ接続する。

mod backup;
mod ca;
mod cloudflare;
mod keys;
mod ledger;
mod replication;
mod s3;
mod volumes;

use anyhow::{Context, Result};
use base64::Engine as _;
use liru_cluster_common::config::ControllerConfig;
use liru_cluster_common::http::{self, Request, Response};
use liru_cluster_common::identity::{identity_matches, CONTROLLER_NAME, VIEW_NAME};
use liru_cluster_common::types::{
    cluster_volume_name, publish_service_url, valid_container_name, valid_publish_hostname,
    valid_volume_name, ContainerSpec, CreatePlacementRequest, CreateVolumeRequest, KeyBundle,
    KeyStoreBundle, NodeRecord, NodeReport, PlacementRecord, PublishSpec, ShardAuthorizeReaderOp,
    ShardCreateOp, ShardDistributedCreateOp, ShardGatewayOpenOp, ShardHolderCreateOp, ShardPeer,
    ShardReplicaCreateOp, SnapshotData,
    TunnelConfigOp, VolumeCreateOp, VolumeInfo, VolumeMountRequest, VolumeOpenOp, VolumeRecord,
    WalChunk, VOLUME_KIND_LOCAL, VOLUME_KIND_SHARD,
};
use std::net::IpAddr;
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
        "nodes" => nodes(&args[1..]).await,
        "deploy" => deploy(&args[1..]).await,
        "placements" => placements(&args[1..]).await,
        "start" | "stop" | "remove" => placement_action(command, &args[1..]).await,
        "logs" => logs(&args[1..]).await,
        "promote" => promote(&args[1..]),
        "volume-create" => volume_create(&args[1..]).await,
        "volumes" => volumes_list(&args[1..]).await,
        "volume-shards" => volume_shards(&args[1..]).await,
        "volume-open"
        | "volume-close"
        | "volume-remove"
        | "volume-unmount"
        | "volume-repair-index"
        | "volume-flush"
        | "volume-migrate-plaintext"
        | "volume-migrate-status" => volume_action(command, &args[1..]).await,
        "volume-gateway-open" | "volume-gateway-close" => {
            volume_gateway_action(command, &args[1..]).await
        }
        "volume-distribute" => volume_distribute_cli(&args[1..]).await,
        "volume-mount" => volume_mount(&args[1..]).await,
        "backup-run" => backup_run(&args[1..]).await,
        "backups" => backups_list(&args[1..]).await,
        "backup-restore" => backup_restore(&args[1..]).await,
        "backup-fetch" => backup_fetch(&args[1..]).await,
        _ => {
            eprintln!("使い方: liru-cluster-controller <serve|issue|nodes|deploy|placements|start|stop|remove|logs|promote|volume-create|volumes|volume-shards|volume-open|volume-close|volume-remove|volume-mount|volume-unmount|volume-gateway-open|volume-gateway-close|volume-distribute|volume-repair-index|volume-flush|volume-migrate-plaintext|volume-migrate-status|backup-run|backups|backup-restore|backup-fetch> --config <path> [引数]");
            std::process::exit(2);
        }
    }
}

/// コントローラの稼働状態（serve のハンドラが共有するもの）。
struct ControllerState {
    /// 台帳。SQLite は同期 API のため Mutex 越しに触る。
    ledger: Arc<Mutex<Ledger>>,
    /// ボリューム鍵の保管庫（鍵ストア）。鍵そのものはここだけが持つ。
    keys: Arc<Mutex<keys::KeyStore>>,
    /// エージェントへ接続するときのクライアント TLS 設定。
    client_tls: Arc<rustls::ClientConfig>,
    /// Cloudflare 連携の設定（未設定なら公開同期は警告のみで素通りする）。
    cloudflare: Option<liru_cluster_common::config::CloudflareConfig>,
    /// バックアップエンジン（フェーズ4）。設定が無い／資格情報を読めない
    /// 場合は `None` で、バックアップ API は 503 を返す。
    backup: Option<Arc<backup::BackupEngine>>,
}

/// `serve`: 設定のモードに応じて、マスターまたはスレーブとして起動する。
async fn serve(args: &[String]) -> Result<()> {
    let config = ControllerConfig::load(&config_path(args)?)?;
    std::fs::create_dir_all(&config.state_dir).context("状態ディレクトリを作れません")?;
    if config.is_slave() {
        serve_slave(config).await
    } else {
        serve_master(config).await
    }
}

/// マスターの `serve`: CA と台帳を用意し、mTLS の API サーバを起動する。
///
/// あわせて、台帳へ自ノードとスレーブの role を付け、
/// スレーブが設定されていればレプリケーション配送タスクを起動する。
async fn serve_master(config: ControllerConfig) -> Result<()> {
    ca::ensure_ca(&config)?;
    ca::ensure_server_cert(&config)?;
    ca::ensure_client_cert(&config)?;

    let mut ledger = Ledger::open(&config.ledger_path())?;
    if let Some(name) = &config.self_name {
        ledger.set_node_role(name, "controller-master")?;
    }
    if let Some(name) = &config.slave_name {
        ledger.set_node_role(name, "controller-slave")?;
    }

    let key_store = keys::KeyStore::open(&config)?;
    let ledger = Arc::new(Mutex::new(ledger));
    let keys = Arc::new(Mutex::new(key_store));
    let client_tls = http::client_config(
        &config.ca_cert_path(),
        &config.client_cert_path(),
        &config.client_key_path(),
    )?;
    // バックアップエンジン（フェーズ4）。用意に失敗してもコントローラ
    // 本体は起動する（バックアップだけが無効になる。理由はログへ出す）。
    let backup_engine = if config.backup.is_some() {
        match backup::BackupEngine::new(
            config.clone(),
            ledger.clone(),
            keys.clone(),
            client_tls.clone(),
        ) {
            Ok(engine) => Some(engine),
            Err(err) => {
                eprintln!(
                    "liru-cluster-controller: バックアップを無効化しました: {:#}",
                    err
                );
                None
            }
        }
    } else {
        None
    };
    let state = Arc::new(ControllerState {
        ledger,
        keys,
        cloudflare: config.cloudflare.clone(),
        client_tls,
        backup: backup_engine,
    });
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

    // レプリケーション配送は、本来の処理とは独立したタスクで回す
    // （スレーブ停止中でも報告や操作は受け続けるため）。
    if config.slave_ip.is_some() {
        let shipper_ledger = state.ledger.clone();
        let shipper_keys = state.keys.clone();
        let shipper_tls = state.client_tls.clone();
        let shipper_config = config.clone();
        tokio::spawn(async move {
            replication::run_shipper(shipper_ledger, shipper_keys, shipper_tls, shipper_config)
                .await;
        });
    }

    http::serve(listener, tls, move |request: Request| {
        let state = state.clone();
        async move { handle_request(&state, request).await }
    })
    .await
}

/// スレーブの `serve`: 台帳複製の受け取りと、複製の読み取りだけを待ち受ける。
///
/// CA はマスターから複製されたものを使う。CA がまだ無い状態では
/// 起動を拒否する（勝手に別の CA を作ると、複製も昇格もできなくなるため。
/// 初期配置はマスターから CA を写すブートストラップが前提。手順は PHASE2.md）。
/// 自前のサーバ／クライアント証明書は、複製された CA からその場で発行する。
async fn serve_slave(config: ControllerConfig) -> Result<()> {
    if !config.ca_cert_path().exists() || !config.ca_key_path().exists() {
        anyhow::bail!(
            "CA がまだ配置されていません。先にマスターから CA 証明書と鍵を {} へ配置してください",
            config.state_dir.display()
        );
    }
    ca::ensure_server_cert(&config)?;
    ca::ensure_client_cert(&config)?;

    let store = Arc::new(replication::ReplicaStore::open(&config)?);
    let tls = http::server_config(
        &config.ca_cert_path(),
        &config.server_cert_path(),
        &config.server_key_path(),
    )?;
    let listener = TcpListener::bind((config.bind_ip.as_str(), config.port))
        .await
        .with_context(|| format!("待ち受けできません: {}:{}", config.bind_ip, config.port))?;
    eprintln!(
        "liru-cluster-controller (slave): {}:{} で待ち受け中",
        config.bind_ip, config.port
    );

    http::serve(listener, tls, move |request: Request| {
        let store = store.clone();
        async move { handle_slave_request(&store, request) }
    })
    .await
}

/// スレーブ側 API のルーティング。
///
/// 受け取り（replication）はコントローラ証明書を持つ接続だけに限る。
/// 読み取り（nodes / containers）は複製の一時コピーから返す。
/// 報告と配置操作は受け付けない（マスターの役目）。
fn handle_slave_request(store: &Arc<replication::ReplicaStore>, request: Request) -> Response {
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/healthz") => Response::json(
            200,
            &serde_json::json!({"status": "ok", "mode": "slave", "generation": store.generation()}),
        ),
        ("GET", "/api/nodes") => {
            if !store.has_replica() {
                return error_response(503, "まだ複製が届いていません");
            }
            match store.with_read_ledger(|ledger| ledger.list_nodes()) {
                Ok(nodes) => Response::json(200, &nodes),
                Err(err) => error_response(500, &err.to_string()),
            }
        }
        ("GET", "/api/containers") => {
            if !store.has_replica() {
                return error_response(503, "まだ複製が届いていません");
            }
            match store.with_read_ledger(|ledger| ledger.list_containers()) {
                Ok(containers) => Response::json(200, &containers),
                Err(err) => error_response(500, &err.to_string()),
            }
        }
        ("GET", "/api/volumes") => {
            if !store.has_replica() {
                return error_response(503, "まだ複製が届いていません");
            }
            match store.with_read_ledger(|ledger| ledger.list_volumes()) {
                Ok(volumes) => Response::json(200, &volumes),
                Err(err) => error_response(500, &err.to_string()),
            }
        }
        ("POST", "/api/replication/snapshot")
        | ("POST", "/api/replication/wal")
        | ("POST", "/api/replication/keys")
        | ("POST", "/api/replication/keystore") => handle_replication(store, &request),
        ("POST", "/api/nodes/report") => {
            error_response(403, "スレーブはノード報告を受け付けません")
        }
        _ if request.path.starts_with("/api/placements")
            || request.path.starts_with("/api/volumes") =>
        {
            error_response(403, "スレーブは配置／ボリューム操作を受け付けません")
        }
        _ => error_response(404, "not found"),
    }
}

/// レプリケーション受け取りの共通処理（スレーブ側）。
fn handle_replication(store: &Arc<replication::ReplicaStore>, request: &Request) -> Response {
    if !identity_matches(request.peer_name.as_deref(), CONTROLLER_NAME) {
        return error_response(403, "レプリケーションはコントローラからだけ受け付けます");
    }
    use base64::Engine as _;
    match request.path.as_str() {
        "/api/replication/snapshot" => {
            let data: SnapshotData = match serde_json::from_slice(&request.body) {
                Ok(data) => data,
                Err(err) => return error_response(400, &err.to_string()),
            };
            let bytes = match base64::engine::general_purpose::STANDARD.decode(&data.data_b64) {
                Ok(bytes) => bytes,
                Err(err) => return error_response(400, &err.to_string()),
            };
            match store.apply_snapshot(data.generation, &bytes) {
                Ok(()) => Response::json(200, &serde_json::json!({"ok": true})),
                Err(err) => error_response(500, &err.to_string()),
            }
        }
        "/api/replication/wal" => {
            let chunk: WalChunk = match serde_json::from_slice(&request.body) {
                Ok(chunk) => chunk,
                Err(err) => return error_response(400, &err.to_string()),
            };
            let bytes = match base64::engine::general_purpose::STANDARD.decode(&chunk.data_b64) {
                Ok(bytes) => bytes,
                Err(err) => return error_response(400, &err.to_string()),
            };
            match store.apply_wal(chunk.generation, chunk.offset, &bytes) {
                Ok(()) => Response::json(200, &serde_json::json!({"ok": true})),
                Err(replication::ApplyError::Conflict(message)) => error_response(409, &message),
                Err(replication::ApplyError::Other(err)) => error_response(500, &err.to_string()),
            }
        }
        "/api/replication/keys" => {
            let keys: KeyBundle = match serde_json::from_slice(&request.body) {
                Ok(keys) => keys,
                Err(err) => return error_response(400, &err.to_string()),
            };
            match store.apply_keys(&keys) {
                Ok(()) => Response::json(200, &serde_json::json!({"ok": true})),
                Err(err) => error_response(500, &err.to_string()),
            }
        }
        "/api/replication/keystore" => {
            let bundle: KeyStoreBundle = match serde_json::from_slice(&request.body) {
                Ok(bundle) => bundle,
                Err(err) => return error_response(400, &err.to_string()),
            };
            match store.apply_keystore(&bundle) {
                Ok(()) => Response::json(200, &serde_json::json!({"ok": true})),
                Err(err) => error_response(500, &err.to_string()),
            }
        }
        _ => error_response(404, "not found"),
    }
}

/// `promote`: スレーブをマスターへ昇格させる準備をする（手動切替）。
///
/// サービス停止中に実行する前提で、待ち受けが生きていたら中止する。
/// 複製台帳の健全性を確認し、自ノードの role を controller-master へ付け替え、
/// 設定ファイルの mode を master へ書き換える。実際の切替は、
/// この後にサービスを起動した時点で起きる。手順全体は PHASE2.md に残す。
fn promote(args: &[String]) -> Result<()> {
    let path = config_path(args)?;
    let config = ControllerConfig::load(&path)?;
    if !config.is_slave() {
        anyhow::bail!("この設定はスレーブではありません (mode = {})", config.mode);
    }
    let addr = format!("{}:{}", config.bind_ip, config.port);
    if std::net::TcpStream::connect(addr.as_str()).is_ok() {
        anyhow::bail!(
            "コントローラが {} で待ち受けています。先にサービスを停止してください",
            addr
        );
    }
    let store = replication::ReplicaStore::open(&config)?;
    if !store.has_replica() {
        anyhow::bail!("複製台帳がまだ届いていません。昇格できません");
    }
    let node_count = store.with_read_ledger(|ledger| Ok(ledger.list_nodes()?.len()))?;
    {
        // 昇格後の台帳としてそのまま使うため、本体へ直接 role を付け替える
        // （サービス停止中なので、複製の適用との競合は無い）。
        let mut ledger = Ledger::open(&config.ledger_path())?;
        if let Some(name) = &config.self_name {
            ledger.set_node_role(name, "controller-master")?;
        }
    }
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("設定ファイルを読めません: {}", path.display()))?;
    let rewritten = replication::rewrite_config_for_promotion(&text);
    std::fs::write(&path, rewritten)
        .with_context(|| format!("設定ファイルを書けません: {}", path.display()))?;
    println!(
        "昇格の準備ができました（台帳のノード {} 件を確認）",
        node_count
    );
    println!(
        "設定ファイルの mode を master へ書き換えました: {}",
        path.display()
    );
    println!("この後にサービスを起動すると、このノードがマスターとして動き出します。");
    println!("旧マスターの扱いは PHASE2.md の手動切替手順を見てください。");
    Ok(())
}

/// JSON のエラーレスポンスを作る。
fn error_response(status: u16, message: &str) -> Response {
    Response::json(status, &serde_json::json!({"error": message}))
}

/// API のルーティング。
async fn handle_request(state: &ControllerState, request: Request) -> Response {
    match (request.method.as_str(), request.path.as_str()) {
        ("POST", "/api/nodes/report") => handle_node_report(state, &request),
        ("GET", "/api/nodes") => {
            let ledger = state.ledger.lock().expect("台帳ロックが壊れています");
            match ledger.list_nodes() {
                Ok(nodes) => Response::json(200, &nodes),
                Err(err) => error_response(500, &err.to_string()),
            }
        }
        ("GET", "/api/containers") => {
            let ledger = state.ledger.lock().expect("台帳ロックが壊れています");
            match ledger.list_containers() {
                Ok(containers) => Response::json(200, &containers),
                Err(err) => error_response(500, &err.to_string()),
            }
        }
        ("GET", "/healthz") => Response::json(200, &serde_json::json!({"status": "ok"})),
        _ if request.path.starts_with("/api/placements") => handle_placements(state, request).await,
        _ if request.path.starts_with("/api/volumes") => handle_volumes(state, request).await,
        _ if request.path.starts_with("/api/backups") => handle_backups(state, request).await,
        _ => error_response(404, "not found"),
    }
}

/// バックアップまわりの API（フェーズ4）。コントローラ自身の証明書を
/// 持つ接続だけを受け付ける（鍵ストアの退避を含むため）。
async fn handle_backups(state: &ControllerState, request: Request) -> Response {
    if !identity_matches(request.peer_name.as_deref(), CONTROLLER_NAME) {
        return error_response(403, "バックアップ操作はコントローラからだけ受け付けます");
    }
    let Some(engine) = &state.backup else {
        return error_response(503, "バックアップが設定されていません");
    };
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/api/backups") => Response::json(200, &engine.status_json()),
        ("POST", "/api/backups/run") => match engine.trigger_run() {
            Ok(run_id) => Response::json(202, &serde_json::json!({"run_id": run_id})),
            Err(err) => error_response(409, &format!("{:#}", err)),
        },
        ("POST", "/api/backups/restore") => {
            let body: serde_json::Value = match serde_json::from_slice(&request.body) {
                Ok(body) => body,
                Err(err) => return error_response(400, &err.to_string()),
            };
            let run_id = body.get("run_id").and_then(|v| v.as_str()).unwrap_or("");
            let volume = body.get("volume").and_then(|v| v.as_str()).unwrap_or("");
            if run_id.is_empty() || volume.is_empty() {
                return error_response(400, "run_id と volume が必要です");
            }
            match engine.trigger_restore(run_id, volume) {
                Ok(job_id) => Response::json(202, &serde_json::json!({"job_id": job_id})),
                Err(err) => error_response(409, &format!("{:#}", err)),
            }
        }
        _ => error_response(404, "not found"),
    }
}

/// ノード報告の受け付け。
///
/// 接続元証明書の CN と、報告されたノード名が一致する場合だけ台帳へ反映する。
/// 一致しない報告は、他ノードの証明書で成り済ました報告として拒否する。
fn handle_node_report(state: &ControllerState, request: &Request) -> Response {
    let report: NodeReport = match serde_json::from_slice(&request.body) {
        Ok(report) => report,
        Err(err) => return error_response(400, &err.to_string()),
    };
    if !identity_matches(request.peer_name.as_deref(), &report.name) {
        return error_response(403, "証明書の名前と報告されたノード名が一致しません");
    }
    let mut ledger = state.ledger.lock().expect("台帳ロックが壊れています");
    match ledger.upsert_node_report(&report) {
        // シャード所在の全件再送要求は応答でエージェントへ返す
        // （旧版エージェントは応答ボディを読まないため影響しない）。
        Ok(resync) => {
            // 分散ボリュームのゲートウェイ向けに、対象ノード群の
            // 最新状態を応答へ付ける（分散配置ステージ2）。
            // ゲートウェイはこれで配置計算の材料を更新する。
            let node_states = distributed_node_states_for_report(&ledger, &report);
            Response::json(
                200,
                &serde_json::json!({
                    "ok": true,
                    "resync_shard_volumes": resync,
                    "shard_node_states": node_states,
                }),
            )
        }
        Err(err) => error_response(500, &err.to_string()),
    }
}

/// 報告してきたノードがゲートウェイを務める分散ボリュームについて、
/// 対象ノード群の最新状態を組む（分散配置ステージ2）。
///
/// 実効空きは「ディスク空き − そのノードの予約合計」で、
/// コントローラが台帳から計算して埋める。対象群はボリュームの
/// `node_group` 指定があればその集合、無ければ全ノード。
/// ゲートウェイでない報告（保持ノード等）には何も付けない。
fn distributed_node_states_for_report(
    ledger: &ledger::Ledger,
    report: &NodeReport,
) -> Vec<liru_cluster_common::types::ShardVolumeNodeStates> {
    use liru_cluster_common::types::{ShardNodeState, ShardVolumeNodeStates};
    let mut out = Vec::new();
    let reported_primary: Vec<&str> = report
        .shard_volumes
        .iter()
        .filter(|v| v.role == "primary")
        .map(|v| v.volume.as_str())
        .collect();
    if reported_primary.is_empty() {
        return out;
    }
    let Ok(nodes) = ledger.list_nodes() else {
        return out;
    };
    // プール使用率の分子（ノードごとの shard 保持バイト合計）。
    // 取れない場合は空にし、ゲートウェイ側は「判定できない」
    // としてリバランスを止める（物差しが無いまま動かさない）。
    let held_by_node = ledger.shard_held_bytes_by_node().unwrap_or_default();
    for name in reported_primary {
        let Ok(Some(volume)) = ledger.get_volume_by_name(name) else {
            continue;
        };
        if !volume.distributed || volume.node_name.as_deref() != Some(report.name.as_str()) {
            continue;
        }
        let group: Option<Vec<String>> = volume
            .node_group
            .as_deref()
            .map(volumes::parse_node_group);
        let states: Vec<ShardNodeState> = nodes
            .iter()
            .filter(|node| match &group {
                Some(names) => names.iter().any(|n| n == &node.name),
                None => true,
            })
            .map(|node| {
                let reserved = ledger.reserved_bytes_on_node(&node.name).unwrap_or(0);
                let free = node.disk_free_bytes.unwrap_or(0);
                ShardNodeState {
                    name: node.name.clone(),
                    disk_total_bytes: node.disk_total_bytes.unwrap_or(0),
                    disk_free_bytes: free,
                    effective_free_bytes: Some(free.saturating_sub(reserved)),
                    shard_held_bytes: Some(*held_by_node.get(&node.name).unwrap_or(&0)),
                }
            })
            .collect();
        out.push(ShardVolumeNodeStates {
            volume: name.to_string(),
            nodes: states,
        });
    }
    out
}

/// 配置まわりの API。コントローラ自身の証明書を持つ接続だけを受け付ける。
async fn handle_placements(state: &ControllerState, request: Request) -> Response {
    if !identity_matches(request.peer_name.as_deref(), CONTROLLER_NAME) {
        return error_response(403, "配置操作はコントローラからだけ受け付けます");
    }
    let path = request.path.clone();
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", ["api", "placements"]) => {
            let ledger = state.ledger.lock().expect("台帳ロックが壊れています");
            match ledger.list_placements() {
                Ok(placements) => Response::json(200, &placements),
                Err(err) => error_response(500, &err.to_string()),
            }
        }
        ("POST", ["api", "placements"]) => deploy_placement(state, &request).await,
        ("POST", ["api", "placements", id, action]) => {
            let Ok(id) = id.parse::<i64>() else {
                return error_response(400, "配置 ID の形式が不正です");
            };
            placement_op(state, id, action).await
        }
        ("GET", ["api", "placements", id, "logs"]) => {
            let Ok(id) = id.parse::<i64>() else {
                return error_response(400, "配置 ID の形式が不正です");
            };
            let tail = query_value(&request.query, "tail")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(100);
            placement_logs(state, id, tail).await
        }
        _ => error_response(404, "not found"),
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

/// 配置先ノードを台帳から引き、エージェントへの接続情報を返す。
fn resolve_node(state: &ControllerState, node_name: &str) -> Result<NodeRecord, Response> {
    let ledger = state.ledger.lock().expect("台帳ロックが壊れています");
    match ledger.get_node(node_name) {
        Ok(Some(node)) => Ok(node),
        Ok(None) => Err(error_response(404, "ノードが台帳にありません")),
        Err(err) => Err(error_response(500, &err.to_string())),
    }
}

/// 配置 ID から配置とノードを引く。
fn resolve_placement(
    state: &ControllerState,
    id: i64,
) -> Result<(PlacementRecord, NodeRecord), Response> {
    let placement = {
        let ledger = state.ledger.lock().expect("台帳ロックが壊れています");
        match ledger.get_placement(id) {
            Ok(Some(placement)) => placement,
            Ok(None) => return Err(error_response(404, "配置が台帳にありません")),
            Err(err) => return Err(error_response(500, &err.to_string())),
        }
    };
    let node = resolve_node(state, &placement.node_name)?;
    Ok((placement, node))
}

/// エージェントへ POST し、応答をそのまま（ステータスとボディで）返す。
async fn agent_post<T: serde::Serialize>(
    state: &ControllerState,
    node: &NodeRecord,
    path: &str,
    body: &T,
) -> Result<(u16, Vec<u8>), Response> {
    let ip: IpAddr = node
        .tailscale_ip
        .parse()
        .map_err(|_| error_response(500, "ノードの IP が不正です"))?;
    http::post_json(
        state.client_tls.clone(),
        ip,
        node.agent_port,
        &node.name,
        path,
        body,
    )
    .await
    .map_err(|err| error_response(502, &format!("エージェントへ届きません: {:#}", err)))
}

/// エージェントへ GET する。
async fn agent_get(
    state: &ControllerState,
    node: &NodeRecord,
    path: &str,
) -> Result<(u16, Vec<u8>), Response> {
    let ip: IpAddr = node
        .tailscale_ip
        .parse()
        .map_err(|_| error_response(500, "ノードの IP が不正です"))?;
    http::get(
        state.client_tls.clone(),
        ip,
        node.agent_port,
        &node.name,
        path,
    )
    .await
    .map_err(|err| error_response(502, &format!("エージェントへ届きません: {:#}", err)))
}

/// エージェント応答を検証し、成功ならボディを JSON として読む。
///
/// エージェント側のエラー（500 + `{"error": ...}`）は 502 に包んで返す。
fn agent_json(status: u16, body: &[u8]) -> Result<serde_json::Value, Response> {
    if (200..300).contains(&status) {
        serde_json::from_slice(body).map_err(|err| {
            error_response(
                502,
                &format!("エージェント応答の解析に失敗しました: {}", err),
            )
        })
    } else {
        let message = serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|v| {
                v.get("error")
                    .and_then(|e| e.as_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| String::from_utf8_lossy(body).into_owned());
        Err(error_response(
            502,
            &format!("エージェントがエラーを返しました: {}", message),
        ))
    }
}

/// 配置の作成（台帳登録→エージェントで作成→起動）。
///
/// エージェント側の実行に失敗した場合も、配置（＝意図）は台帳に残し、
/// エラーとして呼び出し元へ返す。再実行は同じ配置の作り直しとして冪等に扱う。
async fn deploy_placement(state: &ControllerState, request: &Request) -> Response {
    let req: CreatePlacementRequest = match serde_json::from_slice(&request.body) {
        Ok(req) => req,
        Err(err) => return error_response(400, &err.to_string()),
    };
    if !valid_container_name(&req.spec.name) {
        return error_response(400, "コンテナ名が規則に合いません");
    }
    let node = match resolve_node(state, &req.node) {
        Ok(node) => node,
        Err(response) => return response,
    };
    let placement = {
        let mut ledger = state.ledger.lock().expect("台帳ロックが壊れています");
        match ledger.create_placement(&req.node, &req.spec) {
            Ok(placement) => placement,
            Err(err) => return error_response(500, &err.to_string()),
        }
    };

    // クラスタボリューム参照（`cluster:<名前>`）を実マウントパスへ解決し、
    // ボリュームが閉じていれば開いてから、実体化用の定義を作る。
    // 台帳に残す配置定義は元の（参照の）形のままにする。
    let effective_spec = match resolve_volume_mounts(state, &node, &req).await {
        Ok(spec) => spec,
        Err(response) => return response,
    };

    // 作成→起動の順で指示する。エージェント側の作成は冪等（同名は既存を返す）。
    match agent_post(state, &node, "/containers/create", &effective_spec).await {
        Ok((status, body)) => {
            if let Err(response) = agent_json(status, &body) {
                return response;
            }
        }
        Err(response) => return response,
    }
    let start_path = format!("/containers/{}/start", req.spec.name);
    match agent_post(state, &node, &start_path, &serde_json::json!({})).await {
        Ok((status, body)) => match agent_json(status, &body) {
            Ok(started) => {
                // 起動できたら、公開指定があればトンネル・ingress・DNS を同期する。
                // 公開同期の失敗は配置自体の失敗にしない（警告として返す）。
                let publish_warning = if req.spec.publish.is_some() {
                    sync_node_publications(state, &node, None).await
                } else {
                    None
                };
                let mut result = serde_json::json!({"placement": placement, "container": started});
                if let Some(warning) = publish_warning {
                    result["publish_warning"] = serde_json::json!(warning);
                }
                Response::json(201, &result)
            }
            Err(response) => response,
        },
        Err(response) => response,
    }
}

/// 配置定義のクラスタボリューム参照を、実マウントパスへ解決した定義を返す。
///
/// 参照先ボリュームが台帳に無い、または別ノードにある場合はエラー。
/// ボリュームが閉じていれば、鍵を渡してエージェントに開かせる
/// （ノード再起動後や close 後でも、配置の実行で自動的に開き直る）。
async fn resolve_volume_mounts(
    state: &ControllerState,
    node: &NodeRecord,
    req: &CreatePlacementRequest,
) -> Result<ContainerSpec, Response> {
    let mut spec = req.spec.clone();
    for mount in &mut spec.volumes {
        let Some(volume_name) = cluster_volume_name(&mount.source).map(|s| s.to_string()) else {
            continue;
        };
        let info = ensure_cluster_volume_open(state, node, &volume_name).await?;
        mount.source = info.path;
    }
    Ok(spec)
}

/// 名前で指定されたクラスタボリュームを、そのノードで開いた状態にする。
///
/// 台帳に無い・別ノードのボリュームはエラー。開いた実パスを台帳にも反映する。
async fn ensure_cluster_volume_open(
    state: &ControllerState,
    node: &NodeRecord,
    volume_name: &str,
) -> Result<VolumeInfo, Response> {
    let volume = {
        let ledger = state.ledger.lock().expect("台帳ロックが壊れています");
        match ledger.get_volume_by_name(volume_name) {
            Ok(Some(volume)) => volume,
            Ok(None) => {
                return Err(error_response(
                    400,
                    &format!("ボリュームが台帳にありません: {}", volume_name),
                ))
            }
            Err(err) => return Err(error_response(500, &err.to_string())),
        }
    };
    if volume.node_name.as_deref() != Some(node.name.as_str()) {
        return Err(error_response(
            400,
            &format!(
                "ボリューム {} は別ノード（{}）にあります",
                volume_name,
                volume.node_name.as_deref().unwrap_or("-")
            ),
        ));
    }
    let info = ensure_volume_open(state, node, &volume).await?;
    {
        let mut ledger = state.ledger.lock().expect("台帳ロックが壊れています");
        let _ = ledger.set_volume_path(volume.id, &info.path);
    }
    Ok(info)
}

/// 配置定義が参照するクラスタボリュームを、すべて開いた状態にする。
///
/// ノード再起動後はボリュームが閉じたままになるため、配置の start の前に
/// これを通す（フェーズ3後半の残件対応）。deploy 時は
/// [`resolve_volume_mounts`] が同じ役目を果たす。
async fn ensure_placement_volumes_open(
    state: &ControllerState,
    node: &NodeRecord,
    spec: &ContainerSpec,
) -> Result<(), Response> {
    for mount in &spec.volumes {
        let Some(volume_name) = cluster_volume_name(&mount.source) else {
            continue;
        };
        ensure_cluster_volume_open(state, node, volume_name).await?;
    }
    Ok(())
}

/// 配置済みコンテナへの操作（start / stop / remove）。
async fn placement_op(state: &ControllerState, id: i64, action: &str) -> Response {
    let (placement, node) = match resolve_placement(state, id) {
        Ok(pair) => pair,
        Err(response) => return response,
    };
    let name = placement.spec.name.clone();
    // start の前に、参照ボリュームを開き直す（ノード再起動後は閉じたままの
    // ため、そのまま起動すると空のマウントで立ち上がってしまう）。
    if action == "start" {
        if let Err(response) = ensure_placement_volumes_open(state, &node, &placement.spec).await {
            return response;
        }
    }
    match action {
        "start" | "stop" => {
            let path = format!("/containers/{}/{}", name, action);
            match agent_post(state, &node, &path, &serde_json::json!({})).await {
                Ok((status, body)) => match agent_json(status, &body) {
                    Ok(container) => {
                        let desired = if action == "start" {
                            "running"
                        } else {
                            "stopped"
                        };
                        let mut ledger = state.ledger.lock().expect("台帳ロックが壊れています");
                        if let Err(err) = ledger.set_placement_desired_state(id, desired) {
                            return error_response(500, &err.to_string());
                        }
                        Response::json(
                            200,
                            &serde_json::json!({"placement_id": id, "container": container}),
                        )
                    }
                    Err(response) => response,
                },
                Err(response) => response,
            }
        }
        "remove" => {
            // 動いていても消せるよう、先に停止を試みてから削除する
            // （停止の失敗＝既に止まっている等は、削除の結果で判断する）。
            let stop_path = format!("/containers/{}/stop", name);
            let _ = agent_post(state, &node, &stop_path, &serde_json::json!({})).await;
            let remove_path = format!("/containers/{}/remove", name);
            match agent_post(
                state,
                &node,
                &remove_path,
                &serde_json::json!({"force": false}),
            )
            .await
            {
                Ok((status, body)) => match agent_json(status, &body) {
                    Ok(_) => {
                        // 公開していた配置なら、台帳から消す前にホスト名を控える
                        // （消したあとは ingress の組み直しと DNS の後片付けに使う）。
                        let removed_publish = placement.spec.publish.clone();
                        // 台帳ロックは await を跨がないよう、この中で手放す。
                        let deleted = {
                            let mut ledger = state.ledger.lock().expect("台帳ロックが壊れています");
                            ledger.delete_placement(id)
                        };
                        match deleted {
                            Ok(()) => {
                                let publish_warning = if removed_publish.is_some() {
                                    sync_node_publications(state, &node, removed_publish.as_ref())
                                        .await
                                } else {
                                    None
                                };
                                let mut result = serde_json::json!({"ok": true, "removed": name});
                                if let Some(warning) = publish_warning {
                                    result["publish_warning"] = serde_json::json!(warning);
                                }
                                Response::json(200, &result)
                            }
                            Err(err) => error_response(500, &err.to_string()),
                        }
                    }
                    Err(response) => response,
                },
                Err(response) => response,
            }
        }
        _ => error_response(404, "not found"),
    }
}

/// 配置済みコンテナのログ取得（エージェント経由）。
async fn placement_logs(state: &ControllerState, id: i64, tail: u32) -> Response {
    let (placement, node) = match resolve_placement(state, id) {
        Ok(pair) => pair,
        Err(response) => return response,
    };
    let path = format!("/containers/{}/logs?tail={}", placement.spec.name, tail);
    match agent_get(state, &node, &path).await {
        Ok((status, body)) => {
            if (200..300).contains(&status) {
                Response { status: 200, body }
            } else {
                match agent_json(status, &body) {
                    Ok(_) => error_response(502, "エージェントがエラーを返しました"),
                    Err(response) => response,
                }
            }
        }
        Err(response) => response,
    }
}

/// ノードの公開状態を Cloudflare 側へ同期する（DESIGN.md 第7節）。
///
/// そのノードの公開指定つき配置を台帳から集め、トンネルの取得（無ければ
/// 作成）→トークンのエージェント配送→ingress の組み直し→DNS の付け外しを
/// 行う。`removed` には、直前に削除された配置の公開指定を渡す
/// （同じホスト名を使う配置が残っていなければ DNS レコードも消す）。
///
/// 戻り値は警告文（あれば）。公開同期の失敗は配置操作自体の失敗に
/// しないため、呼び出し側は警告として応答へ載せる。
async fn sync_node_publications(
    state: &ControllerState,
    node: &NodeRecord,
    removed: Option<&PublishSpec>,
) -> Option<String> {
    let Some(config) = &state.cloudflare else {
        return Some(
            "Cloudflare 連携が未設定のため、公開同期（トンネル・ingress・DNS）を省略しました"
                .to_string(),
        );
    };
    let client = match cloudflare::CloudflareClient::from_config(config) {
        Ok(client) => client,
        Err(err) => return Some(format!("Cloudflare 連携を使えません: {:#}", err)),
    };

    // そのノードの公開指定つき配置を（ホスト名, 向き先）へ変換する。
    // 形が不正なものは警告に積んで除く。
    let mut warnings: Vec<String> = Vec::new();
    let placements = {
        let ledger = state.ledger.lock().expect("台帳ロックが壊れています");
        match ledger.list_placements() {
            Ok(placements) => placements,
            Err(err) => return Some(format!("台帳の配置一覧が読めません: {}", err)),
        }
    };
    let mut entries: Vec<(String, String)> = Vec::new();
    for placement in placements.iter().filter(|p| p.node_name == node.name) {
        let Some(publish) = &placement.spec.publish else {
            continue;
        };
        if !valid_publish_hostname(&publish.hostname, &client.zone_name) {
            warnings.push(format!(
                "公開ホスト名がゾーン外か形式不正のため除外しました: {}",
                publish.hostname
            ));
            continue;
        }
        match publish_service_url(&placement.spec) {
            Some(service) => entries.push((publish.hostname.clone(), service)),
            None => warnings.push(format!(
                "公開指定に host_port つきのポート公開が無いため除外しました: {}",
                publish.hostname
            )),
        }
    }

    // トンネルを用意し、トークンをエージェントへ渡して cloudflared を常駐させる。
    let (tunnel_id, token) = match client.get_or_create_tunnel(&node.name).await {
        Ok(pair) => pair,
        Err(err) => {
            warnings.push(format!("トンネルを用意できませんでした: {:#}", err));
            return Some(warnings.join(" / "));
        }
    };
    let tunnel_op = TunnelConfigOp { token };
    match agent_post(state, node, "/tunnel/config", &tunnel_op).await {
        Ok((status, body)) => {
            if let Err(response) = agent_json(status, &body) {
                let _ = response;
                warnings.push("エージェントへトンネルトークンを渡せませんでした".to_string());
            }
        }
        Err(_) => {
            warnings.push("エージェントへトンネルトークンを渡せませんでした".to_string());
        }
    }

    if let Err(err) = client.sync_ingress(&tunnel_id, &entries).await {
        warnings.push(format!("ingress の同期に失敗しました: {:#}", err));
    }
    for (hostname, _) in &entries {
        if let Err(err) = client.ensure_cname(hostname, &tunnel_id).await {
            warnings.push(format!(
                "DNS レコードの同期に失敗しました（{}）: {:#}",
                hostname, err
            ));
        }
    }
    // 削除された配置のホスト名は、使う配置が残っていなければ DNS も消す。
    if let Some(removed) = removed {
        let still_used = entries.iter().any(|(h, _)| h == &removed.hostname);
        if !still_used {
            if let Err(err) = client.delete_cname(&removed.hostname).await {
                warnings.push(format!(
                    "DNS レコードの削除に失敗しました（{}）: {:#}",
                    removed.hostname, err
                ));
            }
        }
    }

    if warnings.is_empty() {
        None
    } else {
        Some(warnings.join(" / "))
    }
}

/// ボリュームまわりの API。操作系はコントローラ自身の証明書を持つ接続だけに
/// 限る（鍵の受け渡しを含むため）。例外は一覧取得（GET）だけで、クラスタ
/// ビューにも開く：返すのは台帳の記録（鍵識別子までで、鍵そのものは含まない）
/// であり、ビューの表示に必要なため。
async fn handle_volumes(state: &ControllerState, request: Request) -> Response {
    let is_list_read =
        request.method == "GET" && request.path.trim_end_matches('/') == "/api/volumes";
    let allowed = identity_matches(request.peer_name.as_deref(), CONTROLLER_NAME)
        || (is_list_read && identity_matches(request.peer_name.as_deref(), VIEW_NAME));
    if !allowed {
        return error_response(403, "ボリューム操作はコントローラからだけ受け付けます");
    }
    let path = request.path.clone();
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", ["api", "volumes"]) => {
            let ledger = state.ledger.lock().expect("台帳ロックが壊れています");
            match ledger.list_volumes() {
                Ok(volumes) => Response::json(200, &volumes),
                Err(err) => error_response(500, &err.to_string()),
            }
        }
        ("POST", ["api", "volumes"]) => create_volume_handler(state, &request).await,
        ("GET", ["api", "volumes", id, "shards"]) => {
            let Ok(id) = id.parse::<i64>() else {
                return error_response(400, "ボリューム ID の形式が不正です");
            };
            let ledger = state.ledger.lock().expect("台帳ロックが壊れています");
            match ledger.list_shards(id) {
                Ok(shards) => Response::json(200, &shards),
                Err(err) => error_response(500, &err.to_string()),
            }
        }
        ("POST", ["api", "volumes", id, action]) => {
            let Ok(id) = id.parse::<i64>() else {
                return error_response(400, "ボリューム ID の形式が不正です");
            };
            volume_op(state, id, action, &request).await
        }
        _ => error_response(404, "not found"),
    }
}

/// ボリューム ID からボリュームと配置先ノードを引く。
fn resolve_volume(
    state: &ControllerState,
    id: i64,
) -> Result<(VolumeRecord, NodeRecord), Response> {
    let volume = {
        let ledger = state.ledger.lock().expect("台帳ロックが壊れています");
        match ledger.get_volume(id) {
            Ok(Some(volume)) => volume,
            Ok(None) => return Err(error_response(404, "ボリュームが台帳にありません")),
            Err(err) => return Err(error_response(500, &err.to_string())),
        }
    };
    let node_name = volume
        .node_name
        .clone()
        .ok_or_else(|| error_response(500, "ボリュームに配置先ノードがありません"))?;
    let node = resolve_node(state, &node_name)?;
    Ok((volume, node))
}

/// ボリュームのデータ鍵を鍵ストアから取り出す（Base64 で返す）。
///
/// 鍵そのものは台帳に無いため、鍵識別子を経由して鍵ストアから引く。
/// 平文の鍵は、この関数の戻り値と mTLS のボディの中にしか現れない。
fn volume_data_key_b64(state: &ControllerState, volume: &VolumeRecord) -> Result<String, Response> {
    let key_id = volume
        .encryption_key_id
        .clone()
        .ok_or_else(|| error_response(500, "ボリュームに鍵識別子がありません"))?;
    let keys = state.keys.lock().expect("鍵ストアロックが壊れています");
    match keys.volume_key(&key_id) {
        Ok(Some(data_key)) => Ok(base64::engine::general_purpose::STANDARD.encode(data_key)),
        Ok(None) => Err(error_response(500, "鍵ストアにボリューム鍵がありません")),
        Err(err) => Err(error_response(500, &err.to_string())),
    }
}

/// ボリュームを開く（鍵をエージェントへ渡し、LUKS open＋マウントさせる）。
///
/// 既に開いていても成功する（エージェント側で冪等）。
/// 戻り値はエージェントが返した実体情報（マウントパスを含む）。
async fn ensure_volume_open(
    state: &ControllerState,
    node: &NodeRecord,
    volume: &VolumeRecord,
) -> Result<VolumeInfo, Response> {
    // shard 方式は平文化（2026-12-12）以降、鍵なしで開ける。
    // 鍵がある既存ボリュームは移行用鍵として渡し、無ければ空で送る。
    // local 方式（LUKS）は従来どおり鍵が必須。
    let key_b64 = match volume_data_key_b64(state, volume) {
        Ok(key) => key,
        Err(response) => {
            if volume.kind == VOLUME_KIND_SHARD {
                String::new()
            } else {
                return Err(response);
            }
        }
    };
    // 方式でエージェント側の経路が違う（LUKS は /volumes、シャードは /shard-volumes）。
    let path = if volume.kind == VOLUME_KIND_SHARD {
        format!("/shard-volumes/{}/open", volume.name)
    } else {
        format!("/volumes/{}/open", volume.name)
    };
    let (status, body) = agent_post(state, node, &path, &VolumeOpenOp { key_b64 }).await?;
    let value = agent_json(status, &body)?;
    serde_json::from_value(value).map_err(|err| {
        error_response(
            502,
            &format!("エージェント応答の解析に失敗しました: {}", err),
        )
    })
}

/// ボリュームの作成（配置決定→鍵生成→台帳登録→エージェントで実体化）。
///
/// エージェントでの実体化に失敗した場合は、台帳と鍵ストアを巻き戻して
/// エラーを返す（半端な定義を残さない。エージェント側も作りかけを片付ける）。
async fn create_volume_handler(state: &ControllerState, request: &Request) -> Response {
    let req: CreateVolumeRequest = match serde_json::from_slice(&request.body) {
        Ok(req) => req,
        Err(err) => return error_response(400, &err.to_string()),
    };
    if !valid_volume_name(&req.name) {
        return error_response(400, "ボリューム名が規則に合いません");
    }
    if req.kind != VOLUME_KIND_LOCAL && req.kind != VOLUME_KIND_SHARD {
        return error_response(400, "ボリュームの方式が不正です（local / shard）");
    }
    // 分散形は shard 方式でのみ作成できる（分散配置ステージ2）。
    if req.distributed && req.kind != VOLUME_KIND_SHARD {
        return error_response(400, "分散形は shard 方式でのみ作成できます");
    }
    // 目標コピー数は 1 か 2 のみ許可する（分散配置、設計 §13.1 決定3）。
    if let Some(copy_count) = req.copy_count {
        if copy_count != 1 && copy_count != 2 {
            return error_response(400, "コピー数は 1 か 2 のみ指定できます");
        }
    }
    if let Err(err) = volumes::validate_volume_size(req.size_bytes) {
        return error_response(400, &err.to_string());
    }

    // 配置決定：ノード一覧と、各ノードの予約済み容量から決める。
    // シャード方式でミラーありの場合は、複製先も同時に決める
    // （決まらなければ、ミラーなしへ勝手に落とさずエラーにする）。
    // 分散作成の場合は、あわせて保持ノード群と配置計算の初期材料
    // （ノード状態）も決める。
    let (node_name, nodes, replica_name, dist_plan) = {
        let ledger = state.ledger.lock().expect("台帳ロックが壊れています");
        if ledger
            .get_volume_by_name(&req.name)
            .map(|found| found.is_some())
            .unwrap_or(false)
        {
            return error_response(409, "同名のボリュームが既にあります");
        }
        let nodes = match ledger.list_nodes() {
            Ok(nodes) => nodes,
            Err(err) => return error_response(500, &err.to_string()),
        };
        let mut reserved = Vec::new();
        for node in &nodes {
            match ledger.reserved_bytes_on_node(&node.name) {
                Ok(bytes) => reserved.push((node.name.clone(), bytes)),
                Err(err) => return error_response(500, &err.to_string()),
            }
        }
        if req.distributed {
            // 対象ノード群の検証：指定がある場合は、実在する
            // ノード名だけからなることを要求する（ステージ2 §10）。
            let group: Option<Vec<String>> = match req.node_group.as_deref() {
                Some(text) => {
                    let names = volumes::parse_node_group(text);
                    if names.is_empty() {
                        return error_response(400, "対象ノード群が空です");
                    }
                    for name in &names {
                        if !nodes.iter().any(|node| &node.name == name) {
                            return error_response(
                                400,
                                &format!("対象ノード群に実在しないノードがあります: {name}"),
                            );
                        }
                    }
                    Some(names)
                }
                None => None,
            };
            // 容量検証：単一ノードではなく、対象群の実効空き合計で
            // 判定する（設計 §3.2）。
            if !volumes::group_fits(&nodes, &reserved, group.as_deref(), req.size_bytes) {
                return error_response(
                    400,
                    "対象ノード群の空き合計が不足しています（分散ボリューム容量）",
                );
            }
            // ゲートウェイ：リクエストの node があればそれ、
            // 無ければ対象群で実効空き最大のノード。
            let gateway_name = match req.node.as_deref() {
                Some(name) => {
                    if nodes.iter().any(|node| node.name == name) {
                        name.to_string()
                    } else {
                        return error_response(400, "ゲートウェイに指定されたノードがありません");
                    }
                }
                None => match volumes::choose_gateway_node(&nodes, &reserved, group.as_deref()) {
                    Some(name) => name,
                    None => {
                        return error_response(400, "ゲートウェイにできるノードがありません")
                    }
                },
            };
            // 保持ノード群と、配置計算の初期材料（ノード状態）。
            let holders: Vec<NodeRecord> = nodes
                .iter()
                .filter(|node| node.status == "online")
                .filter(|node| match &group {
                    Some(names) => names.iter().any(|name| name == &node.name),
                    None => true,
                })
                .cloned()
                .collect();
            if holders.is_empty() {
                return error_response(400, "保持ノードの候補がありません");
            }
            let held_by_node = ledger.shard_held_bytes_by_node().unwrap_or_default();
            let node_states: Vec<liru_cluster_common::types::ShardNodeState> = holders
                .iter()
                .map(|node| {
                    let free = node.disk_free_bytes.unwrap_or(0);
                    let reserved_here = reserved
                        .iter()
                        .find(|(name, _)| name == &node.name)
                        .map(|(_, bytes)| *bytes)
                        .unwrap_or(0);
                    liru_cluster_common::types::ShardNodeState {
                        name: node.name.clone(),
                        disk_total_bytes: node.disk_total_bytes.unwrap_or(0),
                        disk_free_bytes: free,
                        effective_free_bytes: Some(free.saturating_sub(reserved_here)),
                        shard_held_bytes: Some(*held_by_node.get(&node.name).unwrap_or(&0)),
                    }
                })
                .collect();
            (gateway_name, nodes, None, Some((holders, node_states)))
        } else {
            let node_name = match volumes::choose_volume_node(
                &nodes,
                &reserved,
                req.size_bytes,
                req.node.as_deref(),
            ) {
                Some(name) => name,
                None => return error_response(400, "収まるノードがありません（空き容量不足）"),
            };
            let replica_name = if req.kind == VOLUME_KIND_SHARD && req.mirror {
                match volumes::choose_replica_node(
                    &nodes,
                    &reserved,
                    req.size_bytes,
                    &node_name,
                    req.replica_node.as_deref(),
                ) {
                    Some(name) => Some(name),
                    None => return error_response(
                        400,
                        "複製先にできるノードがありません（主と別の online ノードに空きが必要です）",
                    ),
                }
            } else {
                None
            };
            (node_name, nodes, replica_name, None)
        }
    };
    let node = match nodes.iter().find(|n| n.name == node_name) {
        Some(node) => node.clone(),
        None => return error_response(500, "配置先ノードが引けません"),
    };
    let replica_node = match &replica_name {
        Some(name) => match nodes.iter().find(|n| &n.name == name) {
            Some(node) => Some(node.clone()),
            None => return error_response(500, "複製先ノードが引けません"),
        },
        None => None,
    };

    // 鍵生成→台帳登録→エージェント実体化の順。失敗したら巻き戻す。
    // shard 方式は平文化（2026-12-12）以降、データ鍵を持たない
    // （台帳の鍵 ID も無し）。local 方式（LUKS）だけが鍵を生成する。
    // 既存 shard ボリュームの鍵エントリは、移行前のバックアップ
    // 世代のリストア用に残してある（新規作成では作らないだけ）。
    let (key_id, data_key) = if req.kind == VOLUME_KIND_SHARD {
        (None, None)
    } else {
        let mut keys = state.keys.lock().expect("鍵ストアロックが壊れています");
        match keys.create_volume_key(&req.name) {
            Ok((id, key)) => (Some(id), Some(key)),
            Err(err) => return error_response(500, &err.to_string()),
        }
    };
    // 目標コピー数（分散配置ステージ0、§13.1 決定3・8）：
    // 指定があればその値、無ければ shard はミラーの有無から
    // （あり=2、なし=1）、local は未指定（NULL）のまま。
    let copy_count = match req.copy_count {
        Some(copy_count) => Some(copy_count),
        None => {
            if req.distributed {
                // 分散形の未指定は 2（設計 §13.1 決定3の範囲内）。
                Some(2)
            } else if req.kind == VOLUME_KIND_SHARD {
                Some(if replica_name.is_some() { 2 } else { 1 })
            } else {
                None
            }
        }
    };
    let volume = {
        let mut ledger = state.ledger.lock().expect("台帳ロックが壊れています");
        match ledger.create_volume_record(
            &req.name,
            req.size_bytes,
            &node_name,
            key_id.as_deref(),
            None,
            &req.kind,
            replica_name.as_deref(),
        ) {
            Ok(volume) => {
                // リクエストの copy_count／node_group を台帳へ保存する。
                if let Err(err) = ledger.set_volume_copy_settings(
                    volume.id,
                    copy_count,
                    req.node_group.as_deref(),
                ) {
                    return error_response(500, &err.to_string());
                }
                // 分散形は distributed = 1 で保存する
                // （primary_node_id = ゲートウェイ、replica_node_id
                // は NULL のまま。作成経路でそう作ってある）。
                if req.distributed {
                    if let Err(err) = ledger.set_volume_distributed(volume.id, true) {
                        return error_response(500, &err.to_string());
                    }
                }
                volume
            }
            Err(err) => {
                if let Some(key_id) = &key_id {
                    let mut keys = state.keys.lock().expect("鍵ストアロックが壊れています");
                    let _ = keys.remove_volume_key(key_id);
                }
                return error_response(500, &err.to_string());
            }
        }
    };
    let key_b64 = data_key
        .as_ref()
        .map(|key| base64::engine::general_purpose::STANDARD.encode(key))
        .unwrap_or_default();
    let created = if req.distributed {
        let (holders, node_states) = dist_plan.expect("分散作成では配置計画があるはずです");
        create_distributed_on_agents(state, &node, &holders, &req, &node_states).await
    } else if req.kind == VOLUME_KIND_SHARD {
        create_shard_on_agents(state, &node, replica_node.as_ref(), &req, &key_b64).await
    } else {
        let op = VolumeCreateOp {
            name: req.name.clone(),
            size_bytes: req.size_bytes,
            key_b64: Some(key_b64.clone()),
        };
        match agent_post(state, &node, "/volumes/create", &op).await {
            Ok((status, body)) => match agent_json(status, &body) {
                Ok(value) => serde_json::from_value::<VolumeInfo>(value).map_err(|err| {
                    error_response(
                        502,
                        &format!("エージェント応答の解析に失敗しました: {}", err),
                    )
                }),
                Err(response) => Err(response),
            },
            Err(response) => Err(response),
        }
    };
    match created {
        Ok(info) => {
            let mut ledger = state.ledger.lock().expect("台帳ロックが壊れています");
            let _ = ledger.set_volume_path(volume.id, &info.path);
            match ledger.set_volume_state(volume.id, "active") {
                Ok(()) => match ledger.get_volume(volume.id) {
                    Ok(Some(record)) => Response::json(201, &record),
                    Ok(None) => error_response(500, "作成したボリュームが読み戻せません"),
                    Err(err) => error_response(500, &err.to_string()),
                },
                Err(err) => error_response(500, &err.to_string()),
            }
        }
        Err(response) => {
            // 巻き戻し：台帳の行と鍵ストアのエントリを消す。
            let mut ledger = state.ledger.lock().expect("台帳ロックが壊れています");
            let _ = ledger.delete_volume(volume.id);
            if let Some(key_id) = &key_id {
                let mut keys = state.keys.lock().expect("鍵ストアロックが壊れています");
                let _ = keys.remove_volume_key(key_id);
            }
            response
        }
    }
}

/// シャードボリュームをエージェント側で実体化する。
///
/// 順序は「複製の受け入れ先を先に用意→主を作成」。
/// 主の作成に失敗したら、複製側の登録もベストエフォートで巻き戻す
/// （台帳と鍵ストアの巻き戻しは呼び出し側が行う）。
async fn create_shard_on_agents(
    state: &ControllerState,
    node: &NodeRecord,
    replica_node: Option<&NodeRecord>,
    req: &CreateVolumeRequest,
    key_b64: &str,
) -> Result<VolumeInfo, Response> {
    let primary_peer = ShardPeer {
        name: node.name.clone(),
        tailscale_ip: node.tailscale_ip.clone(),
        agent_port: node.agent_port,
    };
    if let Some(replica) = replica_node {
        let replica_op = ShardReplicaCreateOp {
            name: req.name.clone(),
            size_bytes: req.size_bytes,
            primary: primary_peer.clone(),
        };
        let (status, body) =
            agent_post(state, replica, "/shard-volumes/create-replica", &replica_op).await?;
        agent_json(status, &body)?;
    }
    let op = ShardCreateOp {
        name: req.name.clone(),
        size_bytes: req.size_bytes,
        key_b64: Some(key_b64.to_string()),
        replica: replica_node.map(|replica| ShardPeer {
            name: replica.name.clone(),
            tailscale_ip: replica.tailscale_ip.clone(),
            agent_port: replica.agent_port,
        }),
    };
    let created = match agent_post(state, node, "/shard-volumes/create", &op).await {
        Ok((status, body)) => match agent_json(status, &body) {
            Ok(value) => serde_json::from_value::<VolumeInfo>(value).map_err(|err| {
                error_response(
                    502,
                    &format!("エージェント応答の解析に失敗しました: {}", err),
                )
            }),
            Err(response) => Err(response),
        },
        Err(response) => Err(response),
    };
    if created.is_err() {
        if let Some(replica) = replica_node {
            let path = format!("/shard-volumes/{}/remove", req.name);
            let _ = agent_post(state, replica, &path, &serde_json::json!({})).await;
        }
    }
    created
}

/// 分散シャードボリュームをエージェント側で実体化する
/// （分散配置ステージ2）。
///
/// 順序は「保持側の受け入れ先を先に用意→ゲートウェイを作成」。
/// ゲートウェイ自身は保持を兼ねる場合もローカル経路で完結する
/// ため、保持側の作成指示はゲートウェイ以外の保持ノードへだけ
/// 送る。ゲートウェイの作成に失敗したら、保持側の登録も
/// ベストエフォートで巻き戻す（台帳の巻き戻しは呼び出し側）。
async fn create_distributed_on_agents(
    state: &ControllerState,
    gateway: &NodeRecord,
    holders: &[NodeRecord],
    req: &CreateVolumeRequest,
    node_states: &[liru_cluster_common::types::ShardNodeState],
) -> Result<VolumeInfo, Response> {
    let peer_of = |node: &NodeRecord| ShardPeer {
        name: node.name.clone(),
        tailscale_ip: node.tailscale_ip.clone(),
        agent_port: node.agent_port,
    };
    let gateway_peer = peer_of(gateway);
    for holder in holders.iter().filter(|h| h.name != gateway.name) {
        let holder_op = ShardHolderCreateOp {
            name: req.name.clone(),
            size_bytes: req.size_bytes,
            gateway: gateway_peer.clone(),
        };
        let (status, body) =
            agent_post(state, holder, "/shard-volumes/create-holder", &holder_op).await?;
        agent_json(status, &body)?;
    }
    let op = ShardDistributedCreateOp {
        name: req.name.clone(),
        size_bytes: req.size_bytes,
        copy_count: req.copy_count.unwrap_or(2),
        holders: holders.iter().map(peer_of).collect(),
        node_states: node_states.to_vec(),
    };
    let created = match agent_post(state, gateway, "/shard-volumes/create-distributed", &op).await
    {
        Ok((status, body)) => match agent_json(status, &body) {
            Ok(value) => serde_json::from_value::<VolumeInfo>(value).map_err(|err| {
                error_response(
                    502,
                    &format!("エージェント応答の解析に失敗しました: {}", err),
                )
            }),
            Err(response) => Err(response),
        },
        Err(response) => Err(response),
    };
    if created.is_err() {
        for holder in holders.iter().filter(|h| h.name != gateway.name) {
            let path = format!("/shard-volumes/{}/remove", req.name);
            let _ = agent_post(state, holder, &path, &serde_json::json!({})).await;
        }
    }
    created
}

/// 既存の shard ボリュームを分散形へ変換する（分散配置ステージ3、
/// 設計 §9.1 のモード切替）。保持側の登録を各ノードへ用意し、
/// ゲートウェイ（現在の主ノード）の登録を distributed へ切り替え、
/// 台帳へ distributed とコピー設定を保存する。実体の移動はしない
/// （既存チャンクの登録とコピー充足は open 後の修復が担う）。
///
/// リクエストボディ（任意）: `{ "copy_count": 1|2, "node_group": "a,b" }`。
/// コピー数の未指定はミラーの有無から導出する（あり=2、なし=1。
/// 作成時の導出と同じ）。対象ノード群の未指定は全ノード。
/// 容量検証は行わない：実体は既に存在し、追加コピーの可否は
/// 配置計算の除外ラインが配送時に判断する。
async fn volume_distribute(
    state: &ControllerState,
    volume: &VolumeRecord,
    gateway: &NodeRecord,
    request: &Request,
) -> Response {
    if volume.kind != VOLUME_KIND_SHARD {
        return error_response(400, "shard 方式のボリュームだけ変換できます");
    }
    if volume.distributed {
        return error_response(409, "既に分散形のボリュームです");
    }
    let Some(size_bytes) = volume.size_bytes else {
        return error_response(500, "ボリュームのサイズが台帳にありません");
    };
    let body: serde_json::Value =
        serde_json::from_slice(&request.body).unwrap_or(serde_json::json!({}));
    let copy_count = match body.get("copy_count").and_then(|v| v.as_u64()) {
        Some(value) => {
            if value != 1 && value != 2 {
                return error_response(400, "コピー数は 1 か 2 のみ指定できます");
            }
            value as u32
        }
        None => {
            if volume.replica_node_name.is_some() {
                2
            } else {
                1
            }
        }
    };
    let node_group_text = body
        .get("node_group")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    // 対象ノード群と配置計算の初期材料（作成ハンドラと同じ導出）。
    let (holders, node_states) = {
        let ledger = state.ledger.lock().expect("台帳ロックが壊れています");
        let nodes = match ledger.list_nodes() {
            Ok(nodes) => nodes,
            Err(err) => return error_response(500, &err.to_string()),
        };
        let group: Option<Vec<String>> = match node_group_text.as_deref() {
            Some(text) => {
                let names = volumes::parse_node_group(text);
                if names.is_empty() {
                    return error_response(400, "対象ノード群が空です");
                }
                for name in &names {
                    if !nodes.iter().any(|node| &node.name == name) {
                        return error_response(
                            400,
                            &format!("対象ノード群に実在しないノードがあります: {name}"),
                        );
                    }
                }
                Some(names)
            }
            None => None,
        };
        let mut reserved = Vec::new();
        for node in &nodes {
            match ledger.reserved_bytes_on_node(&node.name) {
                Ok(bytes) => reserved.push((node.name.clone(), bytes)),
                Err(err) => return error_response(500, &err.to_string()),
            }
        }
        let holders: Vec<NodeRecord> = nodes
            .iter()
            .filter(|node| node.status == "online")
            .filter(|node| match &group {
                Some(names) => names.iter().any(|name| name == &node.name),
                None => true,
            })
            .cloned()
            .collect();
        if !holders.iter().any(|node| node.name == gateway.name) {
            return error_response(
                400,
                "ゲートウェイ（現在の主ノード）が対象ノード群に含まれていません",
            );
        }
        let held_by_node = ledger.shard_held_bytes_by_node().unwrap_or_default();
        let node_states: Vec<liru_cluster_common::types::ShardNodeState> = holders
            .iter()
            .map(|node| {
                let free = node.disk_free_bytes.unwrap_or(0);
                let reserved_here = reserved
                    .iter()
                    .find(|(name, _)| name == &node.name)
                    .map(|(_, bytes)| *bytes)
                    .unwrap_or(0);
                liru_cluster_common::types::ShardNodeState {
                    name: node.name.clone(),
                    disk_total_bytes: node.disk_total_bytes.unwrap_or(0),
                    disk_free_bytes: free,
                    effective_free_bytes: Some(free.saturating_sub(reserved_here)),
                    shard_held_bytes: Some(*held_by_node.get(&node.name).unwrap_or(&0)),
                }
            })
            .collect();
        (holders, node_states)
    };
    // 保持側の登録（ゲートウェイ以外）。既に複製として登録されて
    // いるノードは、エージェント側で保持側を兼ねるものとして
    // そのまま受ける。ここで失敗しても巻き戻しはしない：保持側の
    // 登録だけが残っても実害は無く（置き場は空のまま）、再試行で
    // 冪等に揃え直せる。複製の登録を消す巻き戻しは、実データを
    // 危険に晒すため行わない。
    let gateway_peer = ShardPeer {
        name: gateway.name.clone(),
        tailscale_ip: gateway.tailscale_ip.clone(),
        agent_port: gateway.agent_port,
    };
    for holder in holders.iter().filter(|h| h.name != gateway.name) {
        let holder_op = ShardHolderCreateOp {
            name: volume.name.clone(),
            size_bytes,
            gateway: gateway_peer.clone(),
        };
        match agent_post(state, holder, "/shard-volumes/create-holder", &holder_op).await {
            Ok((status, body)) => {
                if let Err(response) = agent_json(status, &body) {
                    return response;
                }
            }
            Err(response) => return response,
        }
    }
    let op = ShardDistributedCreateOp {
        name: volume.name.clone(),
        size_bytes,
        copy_count,
        holders: holders
            .iter()
            .map(|node| ShardPeer {
                name: node.name.clone(),
                tailscale_ip: node.tailscale_ip.clone(),
                agent_port: node.agent_port,
            })
            .collect(),
        node_states,
    };
    match agent_post(state, gateway, "/shard-volumes/convert-distributed", &op).await {
        Ok((status, body)) => {
            if let Err(response) = agent_json(status, &body) {
                return response;
            }
        }
        Err(response) => return response,
    }
    // 台帳へ保存する（replica_node_id は移行期間中そのまま残す。
    // 旧経路の撤去はステージ4で扱う）。
    {
        let mut ledger = state.ledger.lock().expect("台帳ロックが壊れています");
        if let Err(err) = ledger.set_volume_copy_settings(
            volume.id,
            Some(copy_count),
            node_group_text.as_deref(),
        ) {
            return error_response(500, &err.to_string());
        }
        if let Err(err) = ledger.set_volume_distributed(volume.id, true) {
            return error_response(500, &err.to_string());
        }
        match ledger.get_volume(volume.id) {
            Ok(Some(updated)) => Response::json(200, &serde_json::json!({ "volume": updated })),
            Ok(None) => error_response(500, "変換後のボリュームが台帳にありません"),
            Err(err) => error_response(500, &err.to_string()),
        }
    }
}

/// ボリュームへの操作（open / close / remove / mount / unmount）。
async fn volume_op(state: &ControllerState, id: i64, action: &str, request: &Request) -> Response {
    let (volume, node) = match resolve_volume(state, id) {
        Ok(pair) => pair,
        Err(response) => return response,
    };
    match action {
        "open" => match ensure_volume_open(state, &node, &volume).await {
            Ok(info) => {
                let mut ledger = state.ledger.lock().expect("台帳ロックが壊れています");
                let _ = ledger.set_volume_path(id, &info.path);
                Response::json(200, &serde_json::json!({"volume": volume, "entity": info}))
            }
            Err(response) => response,
        },
        "close" => {
            let path = if volume.kind == VOLUME_KIND_SHARD {
                format!("/shard-volumes/{}/close", volume.name)
            } else {
                format!("/volumes/{}/close", volume.name)
            };
            match agent_post(state, &node, &path, &serde_json::json!({})).await {
                Ok((status, body)) => match agent_json(status, &body) {
                    Ok(info) => {
                        Response::json(200, &serde_json::json!({"volume_id": id, "entity": info}))
                    }
                    Err(response) => response,
                },
                Err(response) => response,
            }
        }
        "remove" => {
            if !volume.used_by.is_empty() {
                return error_response(
                    409,
                    &format!(
                        "配置が使っているボリュームは削除できません: {}",
                        volume.used_by.join(", ")
                    ),
                );
            }
            // シャード方式は、複製側の実体から先に消す（主の削除が失敗しても
            // 再試行で揃え直せるよう、冪等な順序にする）。
            if volume.kind == VOLUME_KIND_SHARD {
                if let Some(replica_name) = &volume.replica_node_name {
                    let replica = match resolve_node(state, replica_name) {
                        Ok(node) => node,
                        Err(response) => return response,
                    };
                    let path = format!("/shard-volumes/{}/remove", volume.name);
                    match agent_post(state, &replica, &path, &serde_json::json!({})).await {
                        Ok((status, body)) => {
                            if let Err(response) = agent_json(status, &body) {
                                return response;
                            }
                        }
                        Err(response) => return response,
                    }
                }
            }
            let path = if volume.kind == VOLUME_KIND_SHARD {
                format!("/shard-volumes/{}/remove", volume.name)
            } else {
                format!("/volumes/{}/remove", volume.name)
            };
            match agent_post(state, &node, &path, &serde_json::json!({})).await {
                Ok((status, body)) => match agent_json(status, &body) {
                    Ok(_) => {
                        let mut ledger = state.ledger.lock().expect("台帳ロックが壊れています");
                        if let Err(err) = ledger.delete_volume(id) {
                            return error_response(500, &err.to_string());
                        }
                        if let Some(key_id) = &volume.encryption_key_id {
                            let mut keys = state.keys.lock().expect("鍵ストアロックが壊れています");
                            let _ = keys.remove_volume_key(key_id);
                        }
                        Response::json(
                            200,
                            &serde_json::json!({"ok": true, "removed": volume.name}),
                        )
                    }
                    Err(response) => response,
                },
                Err(response) => response,
            }
        }
        "distribute" => volume_distribute(state, &volume, &node, request).await,
        "gateway-open" => volume_gateway_open(state, &volume, request).await,
        "gateway-close" => volume_gateway_close(state, &volume, request).await,
        "mount" => {
            let req: VolumeMountRequest = match serde_json::from_slice(&request.body) {
                Ok(req) => req,
                Err(err) => return error_response(400, &err.to_string()),
            };
            // 書き込みマウントの排他はエージェントが実状態（稼働中コンテナ）で
            // 判定する。ここでは台帳の意図（desired_state）でも先に弾く。
            if !req.read_only {
                let ledger = state.ledger.lock().expect("台帳ロックが壊れています");
                let running_use = match ledger.list_placements() {
                    Ok(placements) => placements.iter().any(|placement| {
                        placement.desired_state == "running"
                            && placement.spec.volumes.iter().any(|mount| {
                                cluster_volume_name(&mount.source) == Some(volume.name.as_str())
                            })
                    }),
                    Err(err) => return error_response(500, &err.to_string()),
                };
                if running_use {
                    return error_response(
                        409,
                        "稼働予定の配置が使っているため、書き込みの一時マウントはできません",
                    );
                }
            }
            let path = format!("/volumes/{}/mount", volume.name);
            match agent_post(state, &node, &path, &req).await {
                Ok((status, body)) => match agent_json(status, &body) {
                    Ok(info) => Response::json(
                        200,
                        &serde_json::json!({
                            "volume": volume.name,
                            "node": node.name,
                            "temp_mount": info,
                        }),
                    ),
                    Err(response) => response,
                },
                Err(response) => response,
            }
        }
        "unmount" => {
            let path = format!("/volumes/{}/unmount", volume.name);
            match agent_post(state, &node, &path, &serde_json::json!({})).await {
                Ok((status, body)) => match agent_json(status, &body) {
                    Ok(_) => Response::json(
                        200,
                        &serde_json::json!({"ok": true, "unmounted": volume.name}),
                    ),
                    Err(response) => response,
                },
                Err(response) => response,
            }
        }
        "flush" => {
            // 削除ゲートの受け口（SHARD-WRITEBACK.md §6）：
            // 主ノードへジャーナルの全フラッシュを依頼し、
            // 保存済み世代と未反映分を返す。元データの削除は
            // 呼び出し側が「dirty 0 ＋世代の確認＋読み戻し照合」を
            // 満たしてから行う。
            if volume.kind != VOLUME_KIND_SHARD {
                return error_response(400, "シャード方式のボリュームだけが対象です");
            }
            let path = format!("/shard-volumes/{}/flush", volume.name);
            match agent_post(state, &node, &path, &serde_json::json!({})).await {
                Ok((status, body)) => match agent_json(status, &body) {
                    Ok(value) => Response::json(200, &value),
                    Err(response) => response,
                },
                Err(response) => response,
            }
        }
        "migrate-plaintext" => {
            // 平文移行の開始（ENCRYPTION-REMOVAL.md §1）。
            // 主ノードへ開始を依頼し、その応答をそのまま返す
            // （移行は背景で走り、進捗は migrate-status で見る）。
            if volume.kind != VOLUME_KIND_SHARD {
                return error_response(400, "シャード方式のボリュームだけが対象です");
            }
            let path = format!("/shard-volumes/{}/migrate-plaintext", volume.name);
            match agent_post(state, &node, &path, &serde_json::json!({})).await {
                Ok((status, body)) => match agent_json(status, &body) {
                    Ok(value) => Response::json(200, &value),
                    Err(response) => response,
                },
                Err(response) => response,
            }
        }
        "migrate-status" => {
            // 平文移行の進捗・結果（主ノードの保持分をそのまま返す）。
            if volume.kind != VOLUME_KIND_SHARD {
                return error_response(400, "シャード方式のボリュームだけが対象です");
            }
            let path = format!("/shard-volumes/{}/migrate-status", volume.name);
            match agent_post(state, &node, &path, &serde_json::json!({})).await {
                Ok((status, body)) => match agent_json(status, &body) {
                    Ok(value) => Response::json(200, &value),
                    Err(response) => response,
                },
                Err(response) => response,
            }
        }
        "repair-index" => {
            // チャンク索引 DB の明示的な修復（完全走査での作り直し）。
            // 主・複製の両ノードへ依頼し、結果をまとめて返す。
            if volume.kind != VOLUME_KIND_SHARD {
                return error_response(400, "シャード方式のボリュームだけが対象です");
            }
            let path = format!("/shard-volumes/{}/repair-index", volume.name);
            let mut results = serde_json::Map::new();
            match agent_post(state, &node, &path, &serde_json::json!({})).await {
                Ok((status, body)) => match agent_json(status, &body) {
                    Ok(value) => {
                        results.insert(node.name.clone(), value);
                    }
                    Err(response) => return response,
                },
                Err(response) => return response,
            }
            if let Some(replica_name) = &volume.replica_node_name {
                let replica = match resolve_node(state, replica_name) {
                    Ok(node) => node,
                    Err(response) => return response,
                };
                match agent_post(state, &replica, &path, &serde_json::json!({})).await {
                    Ok((status, body)) => match agent_json(status, &body) {
                        Ok(value) => {
                            results.insert(replica.name.clone(), value);
                        }
                        Err(response) => return response,
                    },
                    Err(response) => return response,
                }
            }
            Response::json(
                200,
                &serde_json::json!({"volume": volume.name, "repair": results}),
            )
        }
        _ => error_response(404, "not found"),
    }
}

/// ノード記録からピア接続情報（[`ShardPeer`]）を組む。
fn shard_peer_of(node: &NodeRecord) -> ShardPeer {
    ShardPeer {
        name: node.name.clone(),
        tailscale_ip: node.tailscale_ip.clone(),
        agent_port: node.agent_port,
    }
}

/// ゲートウェイ open のリクエストボディ（`{"node": "<ゲートウェイノード名>"}`）
/// からノード名を取り出す。
fn gateway_node_name(request: &Request) -> Result<String, Response> {
    let value: serde_json::Value = serde_json::from_slice(&request.body)
        .map_err(|err| error_response(400, &format!("リクエストボディが不正です: {err}")))?;
    value
        .get("node")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| error_response(400, "node（ゲートウェイのノード名）が必要です"))
}

/// ボリュームを第三のノードで読み取り専用に開く
/// （分散配置ステージ1、DISTRIBUTED-SHARD-DESIGN.md §5.1〜5.2）。
///
/// 流れ：台帳のコピー行から配置表を組む→保持ノード全員（正本・
/// 複製・その他の保持ノード）へ読み手認可を送る→ゲートウェイの
/// エージェントへ配置表つきの open を送る。ゲートウェイに指定
/// できるのは、そのボリュームの正本でも複製でもないノードだけ。
async fn volume_gateway_open(
    state: &ControllerState,
    volume: &VolumeRecord,
    request: &Request,
) -> Response {
    if volume.kind != VOLUME_KIND_SHARD {
        return error_response(400, "シャード方式のボリュームだけが対象です");
    }
    let gateway_name = match gateway_node_name(request) {
        Ok(name) => name,
        Err(response) => return response,
    };
    if volume.node_name.as_deref() == Some(gateway_name.as_str())
        || volume.replica_node_name.as_deref() == Some(gateway_name.as_str())
    {
        return error_response(
            400,
            "ゲートウェイには、そのボリュームの正本でも複製でもないノードを指定してください",
        );
    }
    let gateway_node = match resolve_node(state, &gateway_name) {
        Ok(node) => node,
        Err(response) => return response,
    };
    let primary_name = match &volume.node_name {
        Some(name) => name.clone(),
        None => return error_response(500, "ボリュームに配置先ノードがありません"),
    };
    let primary_node = match resolve_node(state, &primary_name) {
        Ok(node) => node,
        Err(response) => return response,
    };
    // a. 台帳から配置表を組む。
    let placement = {
        let ledger = state.ledger.lock().expect("台帳ロックが壊れています");
        match ledger.shard_placement(volume.id) {
            Ok(placement) => placement,
            Err(err) => return error_response(500, &err.to_string()),
        }
    };
    // b. 保持ノード全員へ読み手認可を送る（正本は配置表に現れない
    // チャンクのフォールバック先でもあるため、常に対象に含める）。
    let reader = shard_peer_of(&gateway_node);
    let mut holder_names: Vec<String> = vec![primary_name.clone()];
    for holder in &placement {
        for peer in &holder.nodes {
            if !holder_names.contains(&peer.name) {
                holder_names.push(peer.name.clone());
            }
        }
    }
    let authorize = ShardAuthorizeReaderOp {
        name: volume.name.clone(),
        reader: reader.clone(),
    };
    for holder_name in &holder_names {
        let holder_node = match resolve_node(state, holder_name) {
            Ok(node) => node,
            Err(response) => return response,
        };
        match agent_post(
            state,
            &holder_node,
            "/shard-volumes/authorize-reader",
            &authorize,
        )
        .await
        {
            Ok((status, body)) => {
                if let Err(response) = agent_json(status, &body) {
                    return response;
                }
            }
            Err(response) => return response,
        }
    }
    // c. ゲートウェイへ配置表つきの open を送る。
    let op = ShardGatewayOpenOp {
        name: volume.name.clone(),
        size_bytes: volume.size_bytes.unwrap_or(0),
        primary: shard_peer_of(&primary_node),
        holders: placement,
    };
    match agent_post(state, &gateway_node, "/shard-volumes/gateway-open", &op).await {
        Ok((status, body)) => match agent_json(status, &body) {
            Ok(info) => Response::json(
                200,
                &serde_json::json!({
                    "volume": volume.name,
                    "node": gateway_node.name,
                    "entity": info,
                }),
            ),
            Err(response) => response,
        },
        Err(response) => response,
    }
}

/// ゲートウェイを閉じる（分散配置ステージ1）。
///
/// ゲートウェイのエージェントへ close を送るだけ。保持ノード側の
/// 読み手認可（`readers`）の取り消しはステージ1では行わない
/// （認可は残り、次回 open 時に再利用される）。
async fn volume_gateway_close(
    state: &ControllerState,
    volume: &VolumeRecord,
    request: &Request,
) -> Response {
    if volume.kind != VOLUME_KIND_SHARD {
        return error_response(400, "シャード方式のボリュームだけが対象です");
    }
    let gateway_name = match gateway_node_name(request) {
        Ok(name) => name,
        Err(response) => return response,
    };
    let gateway_node = match resolve_node(state, &gateway_name) {
        Ok(node) => node,
        Err(response) => return response,
    };
    let path = format!("/shard-volumes/{}/gateway-close", volume.name);
    match agent_post(state, &gateway_node, &path, &serde_json::json!({})).await {
        Ok((status, body)) => match agent_json(status, &body) {
            Ok(info) => Response::json(
                200,
                &serde_json::json!({
                    "volume": volume.name,
                    "node": gateway_node.name,
                    "entity": info,
                }),
            ),
            Err(response) => response,
        },
        Err(response) => response,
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
    println!(
        "発行しました: node={} serial={} -> {}",
        name, serial, out_path
    );
    Ok(())
}

/// `nodes`: ノード一覧を整形して表示する。
///
/// 台帳ファイルは直接開かず、稼働中コントローラの API から取得する。
/// 稼働中のコントローラが開いている台帳（WAL）へ別プロセスが接続すると、
/// WAL ファイルが切り離されて稼働側から見えなくなる事故が実機で確認された
/// ため、読み取り系 CLI はすべて API 経由に統一する（PHASE3.md 参照）。
/// 直接台帳を開くのは、サービス停止中に使う `issue` / `promote` だけ。
async fn nodes(args: &[String]) -> Result<()> {
    let config = ControllerConfig::load(&config_path(args)?)?;
    let (status, value) = cli_get(&config, "/api/nodes").await?;
    cli_check(status, &value)?;
    let nodes: Vec<NodeRecord> =
        serde_json::from_value(value).context("ノード一覧の形式が不正です")?;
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

/// CLI から稼働中コントローラへ接続するためのクライアントを用意する。
///
/// クライアント証明書が無ければ、CA からその場で発行する
/// （`serve` の起動時発行と同じ経路。冪等）。
/// 戻り値は（TLS 設定, 接続先 IP, ポート）。
fn cli_client(config: &ControllerConfig) -> Result<(Arc<rustls::ClientConfig>, IpAddr, u16)> {
    std::fs::create_dir_all(&config.state_dir).context("状態ディレクトリを作れません")?;
    ca::ensure_ca(config)?;
    ca::ensure_client_cert(config)?;
    let tls = http::client_config(
        &config.ca_cert_path(),
        &config.client_cert_path(),
        &config.client_key_path(),
    )?;
    let ip: IpAddr = config.bind_ip.parse().context("bind_ip の形式が不正です")?;
    Ok((tls, ip, config.port))
}

/// CLI 用：コントローラ API へ POST し、JSON 応答を返す。
async fn cli_post<T: serde::Serialize>(
    config: &ControllerConfig,
    path: &str,
    body: &T,
) -> Result<(u16, serde_json::Value)> {
    let (tls, ip, port) = cli_client(config)?;
    let (status, raw) = http::post_json(tls, ip, port, CONTROLLER_NAME, path, body).await?;
    let value: serde_json::Value =
        serde_json::from_slice(&raw).context("コントローラ応答の解析に失敗しました")?;
    Ok((status, value))
}

/// CLI 用：コントローラ API へ GET し、JSON 応答を返す。
async fn cli_get(config: &ControllerConfig, path: &str) -> Result<(u16, serde_json::Value)> {
    let (tls, ip, port) = cli_client(config)?;
    let (status, raw) = http::get(tls, ip, port, CONTROLLER_NAME, path).await?;
    let value: serde_json::Value =
        serde_json::from_slice(&raw).context("コントローラ応答の解析に失敗しました")?;
    Ok((status, value))
}

/// API のエラー応答を CLI のエラーへ変換する。
fn cli_check(status: u16, value: &serde_json::Value) -> Result<()> {
    if (200..300).contains(&status) {
        Ok(())
    } else {
        let message = value
            .get("error")
            .and_then(|e| e.as_str())
            .unwrap_or("不明なエラー");
        Err(anyhow::anyhow!(
            "コントローラがステータス {} を返しました: {}",
            status,
            message
        ))
    }
}

/// `deploy`: 配置定義ファイル（JSON）を読み、コントローラへ登録と実体化を依頼する。
///
/// 使い方: `deploy --config <path> --node <ノード名> --spec <定義ファイル.json>`
async fn deploy(args: &[String]) -> Result<()> {
    let config = ControllerConfig::load(&config_path(args)?)?;
    let node = flag_value(args, "--node")?;
    let spec_path = flag_value(args, "--spec")?;
    let spec_text = std::fs::read_to_string(&spec_path)
        .with_context(|| format!("配置定義を読めません: {}", spec_path))?;
    let spec: liru_cluster_common::types::ContainerSpec =
        serde_json::from_str(&spec_text).context("配置定義の形式が不正です")?;
    let request = CreatePlacementRequest { node, spec };
    let (status, value) = cli_post(&config, "/api/placements", &request).await?;
    cli_check(status, &value)?;
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

/// `placements`: 台帳の配置一覧を表示する。
async fn placements(args: &[String]) -> Result<()> {
    let config = ControllerConfig::load(&config_path(args)?)?;
    let (status, value) = cli_get(&config, "/api/placements").await?;
    cli_check(status, &value)?;
    let list: Vec<PlacementRecord> =
        serde_json::from_value(value).context("配置一覧の形式が不正です")?;
    if list.is_empty() {
        println!("配置はありません");
        return Ok(());
    }
    for placement in list {
        println!(
            "id={} node={} name={} image={} desired={}",
            placement.id,
            placement.node_name,
            placement.spec.name,
            placement.spec.image,
            placement.desired_state
        );
    }
    Ok(())
}

/// `start` / `stop` / `remove`: 配置済みコンテナへの操作をコントローラへ依頼する。
///
/// 使い方: `<start|stop|remove> --config <path> --id <配置ID>`
async fn placement_action(command: &str, args: &[String]) -> Result<()> {
    let config = ControllerConfig::load(&config_path(args)?)?;
    let id = flag_value(args, "--id")?;
    let path = format!("/api/placements/{}/{}", id, command);
    let (status, value) = cli_post(&config, &path, &serde_json::json!({})).await?;
    cli_check(status, &value)?;
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

/// 容量表記（バイト数、または `M`/`G` 接尾辞＝MiB/GiB）をバイト数へ変換する。
fn parse_size(text: &str) -> Result<u64> {
    let (digits, multiplier) = if let Some(prefix) = text.strip_suffix(['G', 'g']) {
        (prefix, 1024u64 * 1024 * 1024)
    } else if let Some(prefix) = text.strip_suffix(['M', 'm']) {
        (prefix, 1024u64 * 1024)
    } else if let Some(prefix) = text.strip_suffix(['K', 'k']) {
        (prefix, 1024u64)
    } else {
        (text, 1)
    };
    let value: u64 = digits
        .trim()
        .parse()
        .with_context(|| format!("容量の形式が不正です: {}", text))?;
    value.checked_mul(multiplier).context("容量が大きすぎます")
}

/// `volume-create`: ボリュームの作成をコントローラへ依頼する。
///
/// 使い方: `volume-create --config <path> --name <名前> --size <容量>
///            [--node <ノード名>] [--kind local|shard]
///            [--replica <ノード名>] [--no-mirror]`
/// 容量はバイト数、または `512M` / `2G`（MiB / GiB）の表記。
/// `--kind shard` の冗長度はボリュームごとに選べる（DESIGN.md 第5.2節）：
/// 既定はミラーあり（正本2つ）、`--no-mirror` で正本1つになる。
async fn volume_create(args: &[String]) -> Result<()> {
    let config = ControllerConfig::load(&config_path(args)?)?;
    let name = flag_value(args, "--name")?;
    let size_bytes = parse_size(&flag_value(args, "--size")?)?;
    let node = flag_value(args, "--node").ok();
    let kind = flag_value(args, "--kind").unwrap_or_else(|_| VOLUME_KIND_LOCAL.to_string());
    let mirror = !args.iter().any(|a| a == "--no-mirror");
    let replica_node = flag_value(args, "--replica").ok();
    let request = CreateVolumeRequest {
        name,
        size_bytes,
        node,
        kind,
        mirror,
        replica_node,
        // CLI では未指定（コントローラ側の導出に任せる）。
        copy_count: None,
        node_group: None,
        distributed: args.iter().any(|a| a == "--distributed"),
    };
    let (status, value) = cli_post(&config, "/api/volumes", &request).await?;
    cli_check(status, &value)?;
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

/// `volume-shards`: シャードボリュームのシャード所在を表示する。
///
/// 使い方: `volume-shards --config <path> --id <ボリュームID>`
/// 複製状態（synced / pending / none）で、縮退と修復の進み具合が分かる。
/// `none` はミラーなしボリューム（修復対象が無い）を示す。
async fn volume_shards(args: &[String]) -> Result<()> {
    let config = ControllerConfig::load(&config_path(args)?)?;
    let id = flag_value(args, "--id")?;
    let path = format!("/api/volumes/{}/shards", id);
    let (status, value) = cli_get(&config, &path).await?;
    cli_check(status, &value)?;
    let list: Vec<liru_cluster_common::types::ShardRecord> =
        serde_json::from_value(value).context("シャード一覧の形式が不正です")?;
    if list.is_empty() {
        println!("シャードはありません");
        return Ok(());
    }
    for shard in list {
        println!(
            "path={} idx={} ver={} primary={} replica={} state={}",
            shard.file_path,
            shard.index,
            shard.version,
            shard.primary_node_name.as_deref().unwrap_or("-"),
            shard.replica_node_name.as_deref().unwrap_or("-"),
            shard.replica_state,
        );
    }
    Ok(())
}

/// `volumes`: 台帳のボリューム一覧を表示する。
async fn volumes_list(args: &[String]) -> Result<()> {
    let config = ControllerConfig::load(&config_path(args)?)?;
    let (status, value) = cli_get(&config, "/api/volumes").await?;
    cli_check(status, &value)?;
    let list: Vec<VolumeRecord> =
        serde_json::from_value(value).context("ボリューム一覧の形式が不正です")?;
    if list.is_empty() {
        println!("ボリュームはありません");
        return Ok(());
    }
    for volume in list {
        println!(
            "id={} name={} kind={} node={} replica={} size={} usage={} state={} entity={} used_by={}",
            volume.id,
            volume.name,
            volume.kind,
            volume.node_name.as_deref().unwrap_or("-"),
            volume.replica_node_name.as_deref().unwrap_or("-"),
            volume
                .size_bytes
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            volume
                .usage_bytes
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            volume.state,
            volume.entity_state,
            if volume.used_by.is_empty() {
                "-".to_string()
            } else {
                volume.used_by.join(",")
            },
        );
    }
    Ok(())
}

/// 任意フラグ `--<name> <value>` の値を取り出す（無ければ `None`）。
fn optional_flag_value(args: &[String], name: &str) -> Option<String> {
    let pos = args.iter().position(|a| a == name)?;
    args.get(pos + 1).cloned()
}

/// `backup-run`: バックアップの実行を稼働中コントローラへ依頼する（フェーズ4）。
async fn backup_run(args: &[String]) -> Result<()> {
    let config = ControllerConfig::load(&config_path(args)?)?;
    let (status, value) = cli_post(&config, "/api/backups/run", &serde_json::json!({})).await?;
    cli_check(status, &value)?;
    println!(
        "バックアップを開始しました: run_id={}",
        value
            .get("run_id")
            .and_then(|v| v.as_str())
            .unwrap_or("(不明)")
    );
    Ok(())
}

/// `backups`: バックアップの状態と実行記録を表示する。
async fn backups_list(args: &[String]) -> Result<()> {
    let config = ControllerConfig::load(&config_path(args)?)?;
    let (status, value) = cli_get(&config, "/api/backups").await?;
    cli_check(status, &value)?;
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

/// `backup-restore`: 世代からのボリュームリストアを依頼する。
///
/// 使い方: `backup-restore --config <path> --run <世代ID> --volume <名前>`
async fn backup_restore(args: &[String]) -> Result<()> {
    let config = ControllerConfig::load(&config_path(args)?)?;
    let run_id = flag_value(args, "--run")?;
    let volume = flag_value(args, "--volume")?;
    let body = serde_json::json!({"run_id": run_id, "volume": volume});
    let (status, value) = cli_post(&config, "/api/backups/restore", &body).await?;
    cli_check(status, &value)?;
    println!(
        "リストアを開始しました: job_id={}",
        value
            .get("job_id")
            .and_then(|v| v.as_str())
            .unwrap_or("(不明)")
    );
    Ok(())
}

/// `backup-fetch`: コントローラ状態（台帳・鍵ストア・CA）を 1 世代から
/// 取り出す（フェーズ4、立て直し用）。稼働中コントローラは介さない。
///
/// 使い方: `backup-fetch --config <path> --run <世代ID> --out <出力先>
///            [--passphrase-file <path> | --state-dir <借り元の状態ディレクトリ>]`
/// 鍵の入手経路は、復旧エンベロープ（パスフレーズ）か、既存の状態
/// ディレクトリ（スレーブ等）のどちらかが要る。手順は PHASE4.md。
async fn backup_fetch(args: &[String]) -> Result<()> {
    let config = ControllerConfig::load(&config_path(args)?)?;
    let run_id = flag_value(args, "--run")?;
    let out_dir = PathBuf::from(flag_value(args, "--out")?);
    let passphrase_file = optional_flag_value(args, "--passphrase-file").map(PathBuf::from);
    let source_state_dir = optional_flag_value(args, "--state-dir").map(PathBuf::from);
    let written = backup::fetch_controller_state(
        &config,
        &run_id,
        &out_dir,
        passphrase_file.as_deref(),
        source_state_dir.as_deref(),
    )
    .await?;
    println!(
        "世代 {} からコントローラ状態を取り出しました: {}",
        run_id,
        written.join(", ")
    );
    Ok(())
}

/// `volume-open` / `volume-close` / `volume-remove` / `volume-unmount`:
/// ボリュームへの操作をコントローラへ依頼する。
///
/// 使い方: `<コマンド> --config <path> --id <ボリュームID>`
async fn volume_action(command: &str, args: &[String]) -> Result<()> {
    let config = ControllerConfig::load(&config_path(args)?)?;
    let id = flag_value(args, "--id")?;
    let action = command.strip_prefix("volume-").unwrap_or(command);
    let path = format!("/api/volumes/{}/{}", id, action);
    let (status, value) = cli_post(&config, &path, &serde_json::json!({})).await?;
    cli_check(status, &value)?;
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

/// `volume-distribute`: 既存の shard ボリュームを分散形へ変換する
/// （分散配置ステージ3）。
///
/// 使い方: `volume-distribute --config <path> --id <ボリュームID>
///          [--copy-count 1|2] [--node-group <名前,名前,...>]`
/// 未指定のコピー数はミラーの有無から、対象ノード群は全ノードが
/// 導出される（コントローラ側）。
async fn volume_distribute_cli(args: &[String]) -> Result<()> {
    let config = ControllerConfig::load(&config_path(args)?)?;
    let id = flag_value(args, "--id")?;
    let mut body = serde_json::json!({});
    if let Ok(value) = flag_value(args, "--copy-count") {
        let parsed: u32 = value.parse().context("コピー数の形式が不正です")?;
        body["copy_count"] = serde_json::json!(parsed);
    }
    if let Ok(value) = flag_value(args, "--node-group") {
        body["node_group"] = serde_json::json!(value);
    }
    let path = format!("/api/volumes/{}/distribute", id);
    let (status, value) = cli_post(&config, &path, &body).await?;
    cli_check(status, &value)?;
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

/// `volume-gateway-open` / `volume-gateway-close`:
/// シャードボリュームを第三のノードで読み取り専用に開く／閉じる
/// （分散配置ステージ1）。
///
/// 使い方: `<コマンド> --config <path> --id <ボリュームID> --node <ゲートウェイのノード名>`
async fn volume_gateway_action(command: &str, args: &[String]) -> Result<()> {
    let config = ControllerConfig::load(&config_path(args)?)?;
    let id = flag_value(args, "--id")?;
    let node = flag_value(args, "--node")?;
    let action = command.strip_prefix("volume-").unwrap_or(command);
    let path = format!("/api/volumes/{}/{}", id, action);
    let body = serde_json::json!({ "node": node });
    let (status, value) = cli_post(&config, &path, &body).await?;
    cli_check(status, &value)?;
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

/// `volume-mount`: 一時マウントをコントローラへ依頼し、マウント先を表示する。
///
/// 使い方: `volume-mount --config <path> --id <ボリュームID> [--read-only]`
/// 書き込みマウントは、使用中（稼働予定／稼働中のコンテナが掴んでいる）
/// ボリュームでは拒否される。読み取り専用は `--read-only` で並行に付けられる。
async fn volume_mount(args: &[String]) -> Result<()> {
    let config = ControllerConfig::load(&config_path(args)?)?;
    let id = flag_value(args, "--id")?;
    let read_only = args.iter().any(|a| a == "--read-only");
    let path = format!("/api/volumes/{}/mount", id);
    let request = VolumeMountRequest { read_only };
    let (status, value) = cli_post(&config, &path, &request).await?;
    cli_check(status, &value)?;
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

/// `logs`: 配置済みコンテナのログを表示する。
///
/// 使い方: `logs --config <path> --id <配置ID> [--tail <行数>]`
async fn logs(args: &[String]) -> Result<()> {
    let config = ControllerConfig::load(&config_path(args)?)?;
    let id = flag_value(args, "--id")?;
    let tail = flag_value(args, "--tail").unwrap_or_else(|_| "100".to_string());
    let (tls, ip, port) = cli_client(&config)?;
    let path = format!("/api/placements/{}/logs?tail={}", id, tail);
    let (status, raw) = http::get(tls, ip, port, CONTROLLER_NAME, &path).await?;
    if !(200..300).contains(&status) {
        let value: serde_json::Value =
            serde_json::from_slice(&raw).unwrap_or(serde_json::Value::Null);
        cli_check(status, &value)?;
    }
    print!("{}", String::from_utf8_lossy(&raw));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 容量表記の変換（バイト数と接尾辞）が想定どおりであることを確かめる。
    #[test]
    fn parse_size_forms() {
        assert_eq!(parse_size("1024").unwrap(), 1024);
        assert_eq!(parse_size("512M").unwrap(), 512 * 1024 * 1024);
        assert_eq!(parse_size("2G").unwrap(), 2 * 1024 * 1024 * 1024);
        assert_eq!(parse_size("64K").unwrap(), 64 * 1024);
        assert!(parse_size("abc").is_err());
        assert!(parse_size("").is_err());
        assert!(parse_size("-1").is_err());
    }
}
