//! クラスタビューの設定ファイル（TOML）の読み込み。
//!
//! IP・ポート・置き場所といった固有情報は、すべて設定ファイル側に置く
//! （本体と同じ作り方）。実値は `/etc/liru-cluster/view.toml` へ置く。

use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// クラスタビューの設定。
#[derive(Debug, Clone, Deserialize)]
pub struct ViewConfig {
    /// 鍵・証明書を置く状態ディレクトリ。
    pub state_dir: PathBuf,
    /// フロントエンドの静的アセット（index.html / main.js / theme.css）を置くディレクトリ。
    pub assets_dir: PathBuf,
    /// 待ち受ける IP（Tailscale インターフェースの IP を指定する。公開しない）。
    pub bind_ip: String,
    /// 待ち受けポート。省略時は 47630。
    #[serde(default = "default_view_port")]
    pub port: u16,
    /// データ取得先コントローラの IP。
    pub controller_ip: String,
    /// データ取得先コントローラのポート。省略時は 47620。
    #[serde(default = "default_controller_port")]
    pub controller_port: u16,
}

/// ビューの既定ポート。
fn default_view_port() -> u16 {
    47630
}

/// コントローラの既定ポート。
fn default_controller_port() -> u16 {
    47620
}

impl ViewConfig {
    /// 指定パスの TOML から設定を読む。
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("設定ファイルを読めません: {}", path.display()))?;
        toml::from_str(&text)
            .with_context(|| format!("設定ファイルの形式が不正です: {}", path.display()))
    }

    /// CA 証明書（PEM）のパス。コントローラから受け取って置く。
    pub fn ca_cert_path(&self) -> PathBuf {
        self.state_dir.join("ca.crt")
    }

    /// ビュー自身のクライアント証明書（PEM）のパス。
    pub fn cert_path(&self) -> PathBuf {
        self.state_dir.join("view.crt")
    }

    /// ビュー自身の鍵（PEM）のパス。0600 で置く前提。
    pub fn key_path(&self) -> PathBuf {
        self.state_dir.join("view.key")
    }

    /// CSR（PEM）のパス。証明書の発行依頼に使う。
    pub fn csr_path(&self) -> PathBuf {
        self.state_dir.join("view.csr")
    }
}
