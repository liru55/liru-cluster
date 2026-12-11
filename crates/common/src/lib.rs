//! Liru Cluster 共通ライブラリ。
//!
//! コントローラとエージェントの両方が使う、次を提供する。
//! - ノード報告などのデータ型（[`types`]）
//! - TOML 設定ファイルの読み込み（[`config`]）
//! - mTLS 上の最小 HTTP/1.1 通信（[`http`]）
//! - 時刻ユーティリティ（[`timeutil`]）

pub mod config;
pub mod http;
pub mod identity;
pub mod timeutil;
pub mod types;
