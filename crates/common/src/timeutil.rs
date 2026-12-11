//! 時刻まわりの小さなユーティリティ。
//!
//! 台帳のタイムスタンプは UTC の RFC 3339 文字列で統一する。

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// 現在時刻を RFC 3339 文字列（UTC）で返す。
pub fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}
