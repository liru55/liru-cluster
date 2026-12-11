//! 設定ファイル（TOML）の読み込み。
//!
//! ノード名・IP・ポート・状態ディレクトリといった固有情報は、
//! すべて設定ファイル側に置き、コードには直書きしない（公開前提の作り方）。

use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// コントローラの設定。
#[derive(Debug, Clone, Deserialize)]
pub struct ControllerConfig {
    /// 台帳 DB・CA・サーバ証明書を置く状態ディレクトリ。
    pub state_dir: PathBuf,
    /// 待ち受ける IP（Tailscale インターフェースの IP を指定する）。
    pub bind_ip: String,
    /// 待ち受けポート。省略時は 47620。
    #[serde(default = "default_controller_port")]
    pub port: u16,
}

/// コントローラの既定ポート。
fn default_controller_port() -> u16 {
    47620
}

/// エージェントの設定。
#[derive(Debug, Clone, Deserialize)]
pub struct AgentConfig {
    /// クラスタ内でのノード名。
    pub name: String,
    /// 鍵・CSR・証明書を置く状態ディレクトリ。
    pub state_dir: PathBuf,
    /// 待ち受ける IP（Tailscale インターフェースの IP を指定する）。
    pub bind_ip: String,
    /// 待ち受けポート。省略時は 47610。
    #[serde(default = "default_agent_port")]
    pub port: u16,
    /// コントローラの IP。
    pub controller_ip: String,
    /// コントローラのポート。省略時は 47620。
    #[serde(default = "default_controller_port")]
    pub controller_port: u16,
    /// 定期報告の間隔（秒）。省略時は 60。
    #[serde(default = "default_report_interval")]
    pub report_interval_secs: u64,
}

/// エージェントの既定ポート。
fn default_agent_port() -> u16 {
    47610
}

/// 定期報告間隔の既定値（秒）。
fn default_report_interval() -> u64 {
    60
}

/// TOML ファイルを読み、指定した型へ変換する共通処理。
fn load_toml<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("設定ファイルを読めません: {}", path.display()))?;
    toml::from_str(&text)
        .with_context(|| format!("設定ファイルの形式が不正です: {}", path.display()))
}

impl ControllerConfig {
    /// 指定パスの TOML からコントローラ設定を読む。
    pub fn load(path: &Path) -> Result<Self> {
        load_toml(path)
    }

    /// 台帳 DB のパス。
    pub fn ledger_path(&self) -> PathBuf {
        self.state_dir.join("ledger.db")
    }

    /// CA 証明書（PEM）のパス。
    pub fn ca_cert_path(&self) -> PathBuf {
        self.state_dir.join("ca.crt")
    }

    /// CA 鍵（PEM）のパス。0600 で置く前提。
    pub fn ca_key_path(&self) -> PathBuf {
        self.state_dir.join("ca.key")
    }

    /// コントローラ自身のサーバ証明書（PEM）のパス。
    pub fn server_cert_path(&self) -> PathBuf {
        self.state_dir.join("server.crt")
    }

    /// コントローラ自身のサーバ鍵（PEM）のパス。
    pub fn server_key_path(&self) -> PathBuf {
        self.state_dir.join("server.key")
    }

    /// コントローラがエージェントへ接続するときに使うクライアント証明書（PEM）のパス。
    ///
    /// サーバ証明書とは用途（EKU）が違うため分けて持つ。
    /// CN は `liru-controller` で、エージェント側はこの名前で接続元を識別する。
    pub fn client_cert_path(&self) -> PathBuf {
        self.state_dir.join("client.crt")
    }

    /// コントローラのクライアント鍵（PEM）のパス。0600 で置く前提。
    pub fn client_key_path(&self) -> PathBuf {
        self.state_dir.join("client.key")
    }
}

impl AgentConfig {
    /// 指定パスの TOML からエージェント設定を読む。
    pub fn load(path: &Path) -> Result<Self> {
        load_toml(path)
    }

    /// ノード鍵（PEM）のパス。0600 で置く前提。
    pub fn key_path(&self) -> PathBuf {
        self.state_dir.join("node.key")
    }

    /// CSR（PEM）のパス。登録（TOFU）時にコントローラへ渡す。
    pub fn csr_path(&self) -> PathBuf {
        self.state_dir.join("node.csr")
    }

    /// 発行されたノード証明書（PEM）のパス。
    pub fn cert_path(&self) -> PathBuf {
        self.state_dir.join("node.crt")
    }

    /// CA 証明書（PEM）のパス。コントローラから受け取って置く。
    pub fn ca_cert_path(&self) -> PathBuf {
        self.state_dir.join("ca.crt")
    }
}
