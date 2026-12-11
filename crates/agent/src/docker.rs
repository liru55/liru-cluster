//! Docker Engine API（unix ソケット）経由のコンテナ操作。
//!
//! フェーズ2の操作系の実体。コントローラからの指示を受けて、
//! 作成・起動・停止・削除とログ取得を Docker へ中継する。
//! 情報収集（版数とコンテナ一覧）は `collect` 側が担い、ここは操作に絞る。
//!
//! 使い方の前提:
//! - 版付きパスではなく無版パスを使う（ノード間の Docker 版差に引きずられないため。
//!   `collect` 側と同じ方針）。
//! - 作成は冪等に寄せる：同名コンテナが既にあれば作り直さず既存を返す。
//!   停止・削除も「既にその状態」なら成功として扱う。
//!   コントローラ側のリトライで二重に作られる事故を防ぐため。

use anyhow::{anyhow, Context, Result};
use base64::Engine as _;
use liru_cluster_common::types::{valid_container_name, ContainerInfo, ContainerSpec};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// Docker Engine API のソケットパス。
const DOCKER_SOCKET: &str = "/var/run/docker.sock";

/// 配置定義から Docker のコンテナ作成ボディ（JSON）を組み立てる。
///
/// 純粋関数として切り出し、単体テストで写像を固定する。
/// 空の設定はキー自体を出さない（Docker の既定に任せる）。
pub fn create_body(spec: &ContainerSpec) -> serde_json::Value {
    let mut body = serde_json::Map::new();
    body.insert("Image".to_string(), serde_json::json!(spec.image));
    if let Some(command) = &spec.command {
        body.insert("Cmd".to_string(), serde_json::json!(command));
    }
    if !spec.env.is_empty() {
        body.insert("Env".to_string(), serde_json::json!(spec.env));
    }

    let mut host_config = serde_json::Map::new();
    if !spec.ports.is_empty() {
        let mut exposed = serde_json::Map::new();
        let mut bindings = serde_json::Map::new();
        for port in &spec.ports {
            let key = format!("{}/{}", port.container_port, port.protocol);
            exposed.insert(key.clone(), serde_json::json!({}));
            let mut binding = serde_json::Map::new();
            if let Some(host_ip) = &port.host_ip {
                binding.insert("HostIp".to_string(), serde_json::json!(host_ip));
            }
            if let Some(host_port) = port.host_port {
                binding.insert(
                    "HostPort".to_string(),
                    serde_json::json!(host_port.to_string()),
                );
            }
            bindings
                .entry(key)
                .or_insert_with(|| serde_json::json!([]))
                .as_array_mut()
                .expect("配列として作った値です")
                .push(serde_json::Value::Object(binding));
        }
        body.insert("ExposedPorts".to_string(), serde_json::Value::Object(exposed));
        host_config.insert(
            "PortBindings".to_string(),
            serde_json::Value::Object(bindings),
        );
    }
    if !spec.volumes.is_empty() {
        let binds: Vec<String> = spec
            .volumes
            .iter()
            .map(|v| {
                if v.read_only {
                    format!("{}:{}:ro", v.source, v.target)
                } else {
                    format!("{}:{}", v.source, v.target)
                }
            })
            .collect();
        host_config.insert("Binds".to_string(), serde_json::json!(binds));
    }
    if let Some(policy) = &spec.restart_policy {
        host_config.insert(
            "RestartPolicy".to_string(),
            serde_json::json!({ "Name": policy }),
        );
    }
    if let Some(mode) = &spec.network_mode {
        host_config.insert("NetworkMode".to_string(), serde_json::json!(mode));
    }
    if let Some(memory) = spec.memory_bytes {
        host_config.insert("Memory".to_string(), serde_json::json!(memory));
    }
    if let Some(nano_cpus) = spec.nano_cpus {
        host_config.insert("NanoCpus".to_string(), serde_json::json!(nano_cpus));
    }
    if !host_config.is_empty() {
        body.insert("HostConfig".to_string(), serde_json::Value::Object(host_config));
    }
    serde_json::Value::Object(body)
}

/// docker CLI の config（`docker login` の結果）を読む場所。
///
/// エージェントは root で動くため、既定は root の config。
/// 別の場所を使う場合は環境変数 `LIRU_DOCKER_CONFIG` で差し替える。
fn docker_config_path() -> String {
    std::env::var("LIRU_DOCKER_CONFIG")
        .unwrap_or_else(|_| "/root/.docker/config.json".to_string())
}

/// イメージのレジストリ向け `X-Registry-Auth` ヘッダ値を組み立てる。
///
/// docker config を読み、イメージ名のレジストリ部に合う `auths` エントリが
/// あれば、その資格情報を Engine API の形式（JSON を base64 化したもの）で
/// 返す。config が無い・該当が無ければ `None`（公開レジストリ向け）。
fn registry_auth_header(image_name: &str) -> Option<String> {
    let text = std::fs::read_to_string(docker_config_path()).ok()?;
    registry_auth_from_config(&text, image_name)
}

/// `registry_auth_header` の純粋部（テスト対象）。
///
/// 資格情報の値そのものは戻り値（ヘッダ）の中にだけ現れ、ログには出ない。
fn registry_auth_from_config(config_json: &str, image_name: &str) -> Option<String> {
    // イメージ名の先頭要素がレジストリホストなのは、それが `.` か `:`
    // を含むか `localhost` のときだけ（Docker の規則）。
    let first = image_name.split('/').next()?;
    if !(first.contains('.') || first.contains(':') || first == "localhost") {
        return None;
    }
    #[derive(Deserialize)]
    struct DockerConfig {
        auths: std::collections::HashMap<String, AuthEntry>,
    }
    #[derive(Deserialize)]
    struct AuthEntry {
        auth: Option<String>,
    }
    let config: DockerConfig = serde_json::from_str(config_json).ok()?;
    // config 側のキーは `https://` 付きや末尾スラッシュ付きのことがある。
    let entry = config.auths.iter().find(|(key, _)| {
        let normalized = key
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/');
        normalized == first
    })?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(entry.1.auth.as_ref()?)
        .ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (username, password) = decoded.split_once(':')?;
    let payload = serde_json::json!({
        "username": username,
        "password": password,
        "serveraddress": first,
    });
    Some(
        base64::engine::general_purpose::URL_SAFE
            .encode(payload.to_string().as_bytes()),
    )
}

/// イメージ文字列を（名前, タグ）に分ける。タグが無ければ `latest`。
fn split_image(image: &str) -> (String, String) {
    match image.rsplit_once(':') {
        // `:` の後ろに `/` がある場合はポート付きレジストリ名なのでタグとみなさない。
        Some((name, tag)) if !tag.contains('/') => (name.to_string(), tag.to_string()),
        _ => (image.to_string(), "latest".to_string()),
    }
}

/// クエリパラメータ値の最小限の URL エンコード。
///
/// イメージ名で現れる `/` や `.` はそのまま通し、それ以外を `%XX` にする。
fn query_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'/' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{:02X}", byte)),
        }
    }
    out
}

/// Docker Engine API へ任意メソッドのリクエストを送り、（ステータス, ボディ）を返す。
async fn docker_request(
    method: &str,
    path: &str,
    body: Option<&serde_json::Value>,
) -> Result<(u16, Vec<u8>)> {
    docker_request_with_headers(method, path, body, &[]).await
}

/// 追加ヘッダ付きで Docker Engine API へリクエストを送る。
///
/// レジストリ認証（`X-Registry-Auth`）のように、呼び出しごとに
/// ヘッダを足す必要がある経路のために分けてある。
async fn docker_request_with_headers(
    method: &str,
    path: &str,
    body: Option<&serde_json::Value>,
    extra_headers: &[(String, String)],
) -> Result<(u16, Vec<u8>)> {
    let mut stream = UnixStream::connect(DOCKER_SOCKET)
        .await
        .context("Docker ソケットへ接続できません")?;
    let body_bytes = match body {
        Some(value) => serde_json::to_vec(value).context("リクエスト JSON の生成に失敗しました")?,
        None => Vec::new(),
    };
    let mut extra = String::new();
    for (name, value) in extra_headers {
        extra.push_str(&format!("{}: {}\r\n", name, value));
    }
    let request = format!(
        "{} {} HTTP/1.1\r\nhost: docker\r\ncontent-type: application/json\r\ncontent-length: {}\r\n{}connection: close\r\n\r\n",
        method,
        path,
        body_bytes.len(),
        extra
    );
    stream.write_all(request.as_bytes()).await?;
    stream.write_all(&body_bytes).await?;
    stream.flush().await?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let header_end = find_bytes(&raw, b"\r\n\r\n")
        .map(|pos| pos + 4)
        .context("Docker 応答の形式が不正です")?;
    let header_text = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let status: u16 = header_text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .context("Docker 応答のステータスを解析できません")?;
    let headers_lower = header_text.to_lowercase();
    let body_raw = &raw[header_end..];
    // 応答が chunked の場合はデコードする（collect 側と同じ事情）。
    let body = if headers_lower.contains("transfer-encoding: chunked") {
        decode_chunked(body_raw).context("chunked 応答のデコードに失敗しました")?
    } else {
        body_raw.to_vec()
    };
    Ok((status, body))
}

/// バイト列の中から部分列の開始位置を探す。
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// HTTP chunked 転送符号をデコードする（collect 側と同方式）。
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
        rest = &rest[size + 2..];
    }
    Ok(out)
}

/// Docker のエラーボディ（`{"message": "..."}`）から文面を取り出す。
fn docker_error(status: u16, body: &[u8]) -> anyhow::Error {
    #[derive(Deserialize)]
    struct ErrorBody {
        message: Option<String>,
    }
    let message = serde_json::from_slice::<ErrorBody>(body)
        .ok()
        .and_then(|b| b.message)
        .unwrap_or_else(|| String::from_utf8_lossy(body).into_owned());
    anyhow!("Docker がステータス {} を返しました: {}", status, message)
}

/// `/containers/{name}/json` の応答（必要な項目だけ）。
#[derive(Debug, Deserialize)]
struct InspectResponse {
    #[serde(rename = "Id")]
    id: String,
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Config")]
    config: InspectConfig,
    #[serde(rename = "State")]
    state: InspectState,
}

/// inspect 応答の Config 部分。
#[derive(Debug, Deserialize)]
struct InspectConfig {
    #[serde(rename = "Image")]
    image: String,
}

/// inspect 応答の State 部分。
#[derive(Debug, Deserialize)]
struct InspectState {
    #[serde(rename = "Status")]
    status: String,
}

/// コンテナの現在状態を inspect して返す。無ければエラー。
pub async fn inspect(name: &str) -> Result<ContainerInfo> {
    let (status, body) = docker_request("GET", &format!("/containers/{}/json", name), None).await?;
    if status != 200 {
        return Err(docker_error(status, &body));
    }
    let parsed: InspectResponse =
        serde_json::from_slice(&body).context("inspect 応答の解析に失敗しました")?;
    Ok(ContainerInfo {
        docker_id: parsed.id,
        name: parsed.name.trim_start_matches('/').to_string(),
        image: parsed.config.image,
        state: parsed.state.status,
    })
}

/// イメージが無ければ pull する。既にあれば何もしない。
pub async fn ensure_image(image: &str) -> Result<()> {
    let (name, tag) = split_image(image);
    let (status, _) = docker_request(
        "GET",
        &format!("/images/{}/json", query_encode(&format!("{}:{}", name, tag))),
        None,
    )
    .await?;
    if status == 200 {
        return Ok(());
    }
    // pull の応答は進捗 JSON のストリームで、失敗は行内の "error" に現れる。
    let path = format!(
        "/images/create?fromImage={}&tag={}",
        query_encode(&name),
        query_encode(&tag)
    );
    // 認証付きレジストリからは、資格情報を X-Registry-Auth で渡さないと
    // pull できない（Engine API は CLI の config を自動では読まない）。
    // 資格情報は docker login が残した config.json から読み、値自体は
    // ログにもエラーにも出さない。
    let mut headers: Vec<(String, String)> = Vec::new();
    if let Some(auth) = registry_auth_header(&name) {
        headers.push(("X-Registry-Auth".to_string(), auth));
    }
    let (status, body) = docker_request_with_headers("POST", &path, None, &headers).await?;
    if status != 200 {
        return Err(docker_error(status, &body));
    }
    for line in String::from_utf8_lossy(&body).lines() {
        #[derive(Deserialize)]
        struct PullLine {
            error: Option<String>,
        }
        if let Ok(parsed) = serde_json::from_str::<PullLine>(line) {
            if let Some(error) = parsed.error {
                return Err(anyhow!("イメージの pull に失敗しました: {}", error));
            }
        }
    }
    Ok(())
}

/// コンテナを作成する（同名が既にあれば既存を返す）。起動はしない。
pub async fn create_container(spec: &ContainerSpec) -> Result<ContainerInfo> {
    if !valid_container_name(&spec.name) {
        return Err(anyhow!("コンテナ名が規則に合いません: {}", spec.name));
    }
    ensure_image(&spec.image).await?;
    let body = create_body(spec);
    let (status, response) = docker_request(
        "POST",
        &format!("/containers/create?name={}", spec.name),
        Some(&body),
    )
    .await?;
    match status {
        201 => inspect(&spec.name).await,
        // 名前が既に使われている場合は、既存コンテナをそのまま正とする（冪等化）。
        409 => inspect(&spec.name).await,
        _ => Err(docker_error(status, &response)),
    }
}

/// コンテナを起動する（起動済みでも成功として扱う）。
pub async fn start_container(name: &str) -> Result<ContainerInfo> {
    let (status, body) = docker_request("POST", &format!("/containers/{}/start", name), None).await?;
    match status {
        // 204 = 起動した、304 = 既に起動していた。
        204 | 304 => inspect(name).await,
        _ => Err(docker_error(status, &body)),
    }
}

/// コンテナを停止する（停止済みでも成功として扱う）。
pub async fn stop_container(name: &str) -> Result<ContainerInfo> {
    let (status, body) = docker_request("POST", &format!("/containers/{}/stop", name), None).await?;
    match status {
        204 | 304 => inspect(name).await,
        _ => Err(docker_error(status, &body)),
    }
}

/// コンテナを削除する（無くても成功として扱う）。
pub async fn remove_container(name: &str, force: bool) -> Result<()> {
    let path = format!(
        "/containers/{}?force={}",
        name,
        if force { "1" } else { "0" }
    );
    let (status, body) = docker_request("DELETE", &path, None).await?;
    match status {
        204 | 404 => Ok(()),
        _ => Err(docker_error(status, &body)),
    }
}

/// `/containers/json` の応答 1 件分（必要な項目だけ）。
#[derive(Debug, Deserialize)]
struct ListEntry {
    #[serde(rename = "Id")]
    id: String,
}

/// inspect 応答の Mounts 部分（1 件分）。
#[derive(Debug, Deserialize)]
struct InspectMount {
    #[serde(rename = "Source")]
    source: String,
}

/// inspect 応答のうち Mounts だけを読む形。
#[derive(Debug, Deserialize)]
struct InspectMounts {
    #[serde(rename = "Mounts")]
    mounts: Vec<InspectMount>,
}

/// 稼働中コンテナのいずれかが、指定パスをマウント元に使っているか。
///
/// ボリュームの一時マウントで「単一書き手」の前提を守るための確認に使う
/// （`volume::mount_temp`）。一覧は稼働中のみ（`all=0` が Docker の既定）。
pub async fn any_running_container_uses_path(path: &str) -> Result<bool> {
    let (status, body) = docker_request("GET", "/containers/json", None).await?;
    if status != 200 {
        return Err(docker_error(status, &body));
    }
    let entries: Vec<ListEntry> =
        serde_json::from_slice(&body).context("コンテナ一覧の解析に失敗しました")?;
    for entry in entries {
        let (status, body) =
            docker_request("GET", &format!("/containers/{}/json", entry.id), None).await?;
        if status != 200 {
            return Err(docker_error(status, &body));
        }
        let parsed: InspectMounts =
            serde_json::from_slice(&body).context("inspect 応答の解析に失敗しました")?;
        if parsed.mounts.iter().any(|mount| mount.source == path) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// コンテナのログ（標準出力＋標準エラー、末尾 `tail` 行）をテキストで返す。
pub async fn container_logs(name: &str, tail: u32) -> Result<String> {
    let path = format!(
        "/containers/{}/logs?stdout=1&stderr=1&tail={}",
        name, tail
    );
    let (status, body) = docker_request("GET", &path, None).await?;
    if status != 200 {
        return Err(docker_error(status, &body));
    }
    Ok(String::from_utf8_lossy(&strip_log_frames(&body)).into_owned())
}

/// Docker の多重化ログ（8 バイトヘッダ付きフレーム列）から本文だけを取り出す。
///
/// TTY なしコンテナのログはこの形式で返る。形式に合わない入力
/// （TTY 付きコンテナの生ログ等）は、そのまま返す。
fn strip_log_frames(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        if rest.len() < 8 {
            return data.to_vec();
        }
        let stream_type = rest[0];
        if stream_type > 2 || rest[1] != 0 || rest[2] != 0 || rest[3] != 0 {
            return data.to_vec();
        }
        let size = u32::from_be_bytes([rest[4], rest[5], rest[6], rest[7]]) as usize;
        if rest.len() < 8 + size {
            return data.to_vec();
        }
        out.extend_from_slice(&rest[8..8 + size]);
        rest = &rest[8 + size..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use liru_cluster_common::types::{PortBinding, VolumeMount};

    /// テスト用の配置定義を組み立てる。
    fn sample_spec() -> ContainerSpec {
        ContainerSpec {
            name: "web".to_string(),
            image: "nginx:1.27".to_string(),
            command: Some(vec!["sleep".to_string(), "60".to_string()]),
            env: vec!["MODE=test".to_string()],
            ports: vec![PortBinding {
                host_ip: None,
                host_port: Some(8080),
                container_port: 80,
                protocol: "tcp".to_string(),
            }],
            volumes: vec![VolumeMount {
                source: "data-vol".to_string(),
                target: "/data".to_string(),
                read_only: true,
            }],
            restart_policy: Some("unless-stopped".to_string()),
            memory_bytes: Some(64 * 1024 * 1024),
            nano_cpus: Some(500_000_000),
            network_mode: None,
            publish: None,
        }
    }

    /// 配置定義→Docker 作成ボディの写像が想定どおりであることを確かめる。
    #[test]
    fn create_body_maps_spec() {
        let body = create_body(&sample_spec());
        assert_eq!(body["Image"], "nginx:1.27");
        assert_eq!(body["Cmd"], serde_json::json!(["sleep", "60"]));
        assert_eq!(body["Env"], serde_json::json!(["MODE=test"]));
        assert_eq!(body["ExposedPorts"]["80/tcp"], serde_json::json!({}));
        assert_eq!(
            body["HostConfig"]["PortBindings"]["80/tcp"][0]["HostPort"],
            "8080"
        );
        assert_eq!(
            body["HostConfig"]["Binds"],
            serde_json::json!(["data-vol:/data:ro"])
        );
        assert_eq!(body["HostConfig"]["RestartPolicy"]["Name"], "unless-stopped");
        assert_eq!(body["HostConfig"]["Memory"], 64 * 1024 * 1024);
        assert_eq!(body["HostConfig"]["NanoCpus"], 500_000_000);
    }

    /// 最小の定義では、任意項目のキーが出ないことを確かめる。
    #[test]
    fn create_body_omits_empty() {
        let spec = ContainerSpec {
            name: "mini".to_string(),
            image: "busybox:latest".to_string(),
            command: None,
            env: vec![],
            ports: vec![],
            volumes: vec![],
            restart_policy: None,
            network_mode: None,
            memory_bytes: None,
            nano_cpus: None,
            publish: None,
        };
        let body = create_body(&spec);
        assert_eq!(body["Image"], "busybox:latest");
        assert!(body.get("Cmd").is_none());
        assert!(body.get("Env").is_none());
        assert!(body.get("ExposedPorts").is_none());
        assert!(body.get("HostConfig").is_none());
    }

    /// コンテナ名の規則チェック（パス注入になる文字を弾く）。
    #[test]
    fn container_name_validation() {
        assert!(valid_container_name("web"));
        assert!(valid_container_name("web-1.app_x"));
        assert!(!valid_container_name(""));
        assert!(!valid_container_name("-web"));
        assert!(!valid_container_name("a/b"));
        assert!(!valid_container_name("../etc"));
        assert!(!valid_container_name("a b"));
    }

    /// ネットワークモード指定が HostConfig へ写ることを確かめる。
    #[test]
    fn create_body_includes_network_mode() {
        let mut spec = sample_spec();
        assert!(create_body(&spec)["HostConfig"].get("NetworkMode").is_none());
        spec.network_mode = Some("host".to_string());
        assert_eq!(create_body(&spec)["HostConfig"]["NetworkMode"], "host");
    }

    /// レジストリ認証ヘッダ: docker config の auths から組み立てる。
    #[test]
    fn registry_auth_from_config_builds_header() {
        // "user:pass" の base64 は dXNlcjpwYXNz。
        let config = r#"{"auths":{"100.0.0.1:47640":{"auth":"dXNlcjpwYXNz"}}}"#;
        let header = registry_auth_from_config(config, "100.0.0.1:47640/liru/app")
            .expect("該当エントリがあるのでヘッダが組み立つはず");
        let decoded = base64::engine::general_purpose::URL_SAFE
            .decode(header.as_bytes())
            .expect("base64 として読めるはず");
        let payload: serde_json::Value =
            serde_json::from_slice(&decoded).expect("JSON として読めるはず");
        assert_eq!(payload["username"], "user");
        assert_eq!(payload["password"], "pass");
        assert_eq!(payload["serveraddress"], "100.0.0.1:47640");
        // https 付きキーでも一致する。
        let config2 = r#"{"auths":{"https://100.0.0.1:47640":{"auth":"dXNlcjpwYXNz"}}}"#;
        assert!(registry_auth_from_config(config2, "100.0.0.1:47640/liru/app").is_some());
        // レジストリ部の無いイメージ（Docker Hub 短縮形）には付けない。
        assert!(registry_auth_from_config(config, "liru/app").is_none());
        // 該当エントリが無ければ付けない。
        assert!(registry_auth_from_config(config, "example.com/app").is_none());
        // 壊れた config は無視する。
        assert!(registry_auth_from_config("not json", "100.0.0.1:47640/app").is_none());
    }

    /// ログフレームの除去（正常系）と、形式外入力の素通しを確かめる。
    #[test]
    fn log_frames_stripped() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 5]);
        raw.extend_from_slice(b"hello");
        raw.extend_from_slice(&[2, 0, 0, 0, 0, 0, 0, 3]);
        raw.extend_from_slice(b"err");
        assert_eq!(strip_log_frames(&raw), b"helloerr".to_vec());
        // フレーム形式でない入力はそのまま返る。
        assert_eq!(strip_log_frames(b"plain log"), b"plain log".to_vec());
    }
}
