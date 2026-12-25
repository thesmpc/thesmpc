//! Log lines and time. REQ-OPS-002

use crate::ApiError;
use serde_json::{Map, Value, json};
use smpc_crypto::{SessionId, encoding::to_hex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Returns the local clock in Unix seconds.
#[must_use]
pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())
}

/// Formats Unix seconds as RFC 3339 text in UTC.
#[must_use]
pub fn utc(seconds: u64) -> String {
    let (days, rest) = (seconds / 86400, seconds % 86400);
    // The civil calendar repeats every 400 years, which have 146097 days. Years start in March here.
    let shifted = days + 719_468;
    let (era, day) = (shifted / 146_097, shifted % 146_097);
    let year = (day - day / 1460 + day / 36524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let shifted_month = (5 * day + 2) / 153;
    let month = if shifted_month < 10 { shifted_month + 3 } else { shifted_month - 9 };
    let year = era * 400 + year + u64::from(month <= 2);
    let day = day - (153 * shifted_month + 2) / 5 + 1;
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", rest / 3600, rest / 60 % 60, rest % 60)
}

/// Writes one JSON line to standard error.
pub fn event(name: &str, key_id: Option<&str>, session: Option<&SessionId>, error: Option<&ApiError>) {
    let mut line = Map::new();
    line.insert("time".into(), utc(now()).into());
    line.insert("event".into(), name.into());
    line.insert("key_id".into(), json!(key_id));
    let session =
        session.copied().or_else(|| error.and_then(|error| error.session_id).map(|session| session.0));
    line.insert("session_id".into(), json!(session.map(|session| to_hex(&session))));
    line.insert("error_code".into(), json!(error.map(|error| error.code.name())));
    if let Some(participant) = error.and_then(|error| error.offending_participant) {
        line.insert("offending_participant".into(), participant.into());
    }
    eprintln!("{}", Value::Object(line));
}

/// Writes one JSON line with a text for the operator. The text must not contain a secret.
pub fn message(name: &str, text: &str) {
    eprintln!("{}", json!({"time": utc(now()), "event": name, "message": text}));
}

#[cfg(test)]
mod tests {
    #[test]
    fn utc_text() {
        for (seconds, text) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_399, "2000-02-28T23:59:59Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (1_709_210_096, "2024-02-29T12:34:56Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
            (1_798_761_599, "2026-12-31T23:59:59Z"),
        ] {
            assert_eq!(super::utc(seconds), text);
        }
    }
}
