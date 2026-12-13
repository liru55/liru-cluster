//! ノード情報の収集。
//!
//! CPU・メモリ・ディスクは `/proc` と statvfs から、
//! Docker 情報は unix ソケット経由の Docker Engine API から集める。
//! Docker に届かない場合でも報告自体は失敗させず、版数は `None`、
//! コンテナ一覧は空で返す（ノード自体の生存報告を優先する）。

use anyhow::{Context, Result};
use liru_cluster_common::types::{ContainerInfo, NodeReport};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// Docker Engine API のソケットパス。
const DOCKER_SOCKET: &str = "/var/run/docker.sock";

/// このノードの報告を組み立てる。
///
/// `name` と `tailscale_ip`、`agent_port` は設定から受け取る（コードに固有情報を持たない）。
/// ボリューム実体の一覧は `volume` モジュールから取る（フェーズ3）。
/// 実体の走査に失敗しても報告自体は失敗させない（生存報告を優先する）。
pub async fn collect_report(
    config: &liru_cluster_common::config::AgentConfig,
    tailscale_ip: &str,
    shards: &crate::shard::ShardManager,
) -> Result<NodeReport> {
    let (docker_version, containers) = docker_info().await;
    // ボリューム一覧は LUKS 方式とシャード方式を合体させる（台帳側は
    // 名前で突き合わせるため、方式の違いはここで吸収する）。
    let mut volumes = crate::volume::list_volumes(config);
    volumes.extend(shards.volume_infos());
    Ok(NodeReport {
        name: config.name.clone(),
        tailscale_ip: tailscale_ip.to_string(),
        docker_version,
        cpu_cores: cpu_cores(),
        mem_bytes: mem_total_bytes(),
        disk_total_bytes: disk_stat().0,
        disk_free_bytes: disk_stat().1,
        containers,
        agent_port: config.port,
        volumes,
        shard_volumes: shards.shard_reports(),
        boot_id: shards.boot_id().to_string(),
    })
}

/// CPU コア数（論理 CPU 数）。
fn cpu_cores() -> u32 {
    std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(0)
}

/// メモリ総量（バイト）。`/proc/meminfo` の MemTotal を読む。
fn mem_total_bytes() -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            // 形式: "MemTotal:       16384000 kB"
            let kb: u64 = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            return kb * 1024;
        }
    }
    0
}

/// ルートファイルシステムの（総容量, 空き容量）を statvfs で取る。
fn disk_stat() -> (u64, u64) {
    use std::ffi::CString;
    let path = CString::new("/").expect("固定文字列の変換に失敗しません");
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(path.as_ptr(), &mut stat) };
    if rc != 0 {
        return (0, 0);
    }
    let total = stat.f_blocks.saturating_mul(stat.f_frsize);
    let free = stat.f_bavail.saturating_mul(stat.f_frsize);
    (total, free)
}

/// Docker の `/version` 応答（必要な項目だけ）。
#[derive(Debug, Deserialize)]
struct DockerVersion {
    #[serde(rename = "Version")]
    version: Option<String>,
}

/// Docker の `/containers/json` 応答 1 件分（必要な項目だけ）。
#[derive(Debug, Deserialize)]
struct DockerContainer {
    #[serde(rename = "Id")]
    id: String,
    #[serde(rename = "Names")]
    names: Vec<String>,
    #[serde(rename = "Image")]
    image: String,
    #[serde(rename = "State")]
    state: String,
}

/// Docker Engine API へ unix ソケットで GET し、ボディを返す。
///
/// バージョン付きパス（`/v1.45/...`）ではなく無版パスを使う。
/// Docker は無版パスを現行 API 版として扱うため、ノード間の版差に引きずられない。
async fn docker_get(path: &str) -> Result<String> {
    let mut stream = UnixStream::connect(DOCKER_SOCKET)
        .await
        .context("Docker ソケットへ接続できません")?;
    let request = format!(
        "GET {} HTTP/1.1\r\nhost: docker\r\nconnection: close\r\n\r\n",
        path
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let header_end = find_bytes(&raw, b"\r\n\r\n")
        .map(|pos| pos + 4)
        .context("Docker 応答の形式が不正です")?;
    let headers = String::from_utf8_lossy(&raw[..header_end]).to_lowercase();
    let body = &raw[header_end..];
    // `/containers/json` 等は Transfer-Encoding: chunked で返るため、
    // chunked の場合はデコードしてから返す（実測：Docker 26.1.5）。
    if headers.contains("transfer-encoding: chunked") {
        let decoded = decode_chunked(body).context("chunked 応答のデコードに失敗しました")?;
        return Ok(String::from_utf8_lossy(&decoded).into_owned());
    }
    Ok(String::from_utf8_lossy(body).into_owned())
}

/// バイト列の中から部分列の開始位置を探す。
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// HTTP chunked 転送符号をデコードする。
///
/// 各チャンクは「16進サイズ（;以降の拡張は無視）CRLF データ CRLF」の並びで、
/// サイズ 0 のチャンクで終わる。
fn decode_chunked(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = data;
    loop {
        let line_end = find_bytes(rest, b"\r\n").context("チャンクサイズ行がありません")?;
        let size_text = String::from_utf8_lossy(&rest[..line_end]);
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .with_context(|| format!("チャンクサイズが不正です: {size_text}"))?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            break;
        }
        if rest.len() < size + 2 {
            anyhow::bail!("チャンクデータが不足しています");
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..]; // データ本体＋末尾の CRLF を読み飛ばす
    }
    Ok(out)
}

/// Docker の版数とコンテナ一覧を集める。失敗時は（None, 空）で返す。
async fn docker_info() -> (Option<String>, Vec<ContainerInfo>) {
    let version = match docker_get("/version").await {
        Ok(body) => serde_json::from_str::<DockerVersion>(&body)
            .ok()
            .and_then(|v| v.version),
        Err(_) => None,
    };
    let containers = match docker_get("/containers/json?all=1").await {
        Ok(body) => serde_json::from_str::<Vec<DockerContainer>>(&body)
            .map(|list| {
                list.into_iter()
                    .map(|c| ContainerInfo {
                        docker_id: c.id,
                        // Docker の名前は先頭に `/` が付くので取り除く。
                        name: c
                            .names
                            .first()
                            .map(|n| n.trim_start_matches('/').to_string())
                            .unwrap_or_default(),
                        image: c.image,
                        state: c.state,
                    })
                    .collect()
            })
            .unwrap_or_default(),
        Err(_) => Vec::new(),
    };
    (version, containers)
}
