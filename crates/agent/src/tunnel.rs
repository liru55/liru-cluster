//! ノードトンネル（cloudflared）の常駐管理（フェーズ3後半、DESIGN.md 第7節）。
//!
//! コントローラが Cloudflare API から取得したトンネルトークンを受け取り、
//! - トークンを状態ディレクトリ配下へ 0600 で書く
//! - systemd ユニット `liru-cluster-cloudflared` を配置する
//! - daemon-reload → enable → restart して常駐させる
//!
//! トークンの値はログにも台帳にも出さない。ユニットの実体はこのモジュールが
//! 一元管理し、手作業で置かれた同名ユニットがあっても内容を揃え直す。

use anyhow::{Context, Result};
use liru_cluster_common::config::AgentConfig;
use liru_cluster_common::types::TunnelStatus;
use std::path::{Path, PathBuf};
use tokio::process::Command;

/// cloudflared 用 systemd ユニットの名前（拡張子なし）。
pub const UNIT_NAME: &str = "liru-cluster-cloudflared";

/// ユニットファイルの置き場所。
fn unit_path() -> PathBuf {
    PathBuf::from(format!("/etc/systemd/system/{}.service", UNIT_NAME))
}

/// systemd ユニットの内容を組み立てる（純粋関数、テストで形を固定する）。
///
/// トークンはファイル経由（`--token-file`）で渡し、ユニット本文や
/// プロセスの引数に値を残さない。
pub fn unit_file(cloudflared: &Path, token_file: &Path) -> String {
    format!(
        "# Liru Cluster が管理する cloudflared ユニット（tunnel.rs が生成）。\n\
         # 手で編集しても、トークンの再設定時に書き直される。\n\
         [Unit]\n\
         Description=Liru Cluster node tunnel (cloudflared)\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={} tunnel --no-autoupdate run --token-file {}\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        cloudflared.display(),
        token_file.display()
    )
}

/// ファイルを 0600 で書く（トークン用）。
fn write_secret(path: &Path, contents: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("ディレクトリを作れません: {}", parent.display()))?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("パーミッションを設定できません: {}", parent.display()))?;
    }
    std::fs::write(path, contents)
        .with_context(|| format!("ファイルへ書けません: {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("パーミッションを設定できません: {}", path.display()))?;
    Ok(())
}

/// systemctl を実行し、失敗したら標準エラー出力を含めてエラーにする。
async fn systemctl(args: &[&str]) -> Result<String> {
    let output = Command::new("systemctl")
        .args(args)
        .output()
        .await
        .context("systemctl を実行できません")?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        anyhow::bail!(
            "systemctl {} が失敗しました: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
}

/// トンネルを設定する：トークンを置き、ユニットを揃えて常駐させる。
///
/// 既に同じトークンで動いていても、ユニット内容の確認と restart を
/// 行うため冪等に呼べる（restart で接続は張り直しになる）。
pub async fn configure_tunnel(config: &AgentConfig, token: &str) -> Result<TunnelStatus> {
    let cloudflared = config.cloudflared_path();
    if !cloudflared.exists() {
        anyhow::bail!(
            "cloudflared が見つかりません: {}",
            cloudflared.display()
        );
    }
    let token_path = config.tunnel_token_path();
    write_secret(&token_path, token.trim())?;

    let unit = unit_file(&cloudflared, &token_path);
    let path = unit_path();
    let current = std::fs::read_to_string(&path).unwrap_or_default();
    if current != unit {
        std::fs::write(&path, &unit)
            .with_context(|| format!("ユニットを書けません: {}", path.display()))?;
        systemctl(&["daemon-reload"]).await?;
    }
    systemctl(&["enable", UNIT_NAME]).await?;
    systemctl(&["restart", UNIT_NAME]).await?;
    tunnel_status(config).await
}

/// トンネルの状態を返す（トークン配置の有無とユニットの active）。
pub async fn tunnel_status(config: &AgentConfig) -> Result<TunnelStatus> {
    let configured = config.tunnel_token_path().exists();
    let active = systemctl(&["is-active", UNIT_NAME])
        .await
        .map(|out| out.trim() == "active")
        .unwrap_or(false);
    Ok(TunnelStatus { configured, active })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ユニットは token-file 方式で、値そのものを含まないことを固定する。
    #[test]
    fn unit_uses_token_file() {
        let unit = unit_file(
            Path::new("/usr/local/bin/cloudflared"),
            Path::new("/var/lib/liru-cluster-agent/cloudflared/token"),
        );
        assert!(unit.contains(
            "ExecStart=/usr/local/bin/cloudflared tunnel --no-autoupdate run --token-file /var/lib/liru-cluster-agent/cloudflared/token"
        ));
        assert!(unit.contains("Restart=on-failure"));
        assert!(unit.contains("WantedBy=multi-user.target"));
    }
}
