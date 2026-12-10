//! Small helpers shared by the ACME handlers and the CA client.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

use crate::error::RaError;

/// Unix time in seconds. Returns `None` if the clock is at or before the epoch.
pub(crate) fn try_unix_now() -> Option<u64> {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    if secs == 0 { None } else { Some(secs) }
}

/// Unix time in seconds as `i64`. Returns `None` if the clock is unavailable or out of range.
pub(crate) fn try_unix_now_i64() -> Option<i64> {
    i64::try_from(try_unix_now()?).ok()
}

/// Validates that `raw` is a clean `https://` base URL without whitespace,
/// embedded credentials, query string, or fragment.
///
/// Returns the URL without a trailing slash.
pub(crate) fn validate_https_base_url(raw: &str, label: &str) -> Result<String, RaError> {
    if raw.is_empty() || raw != raw.trim() {
        return Err(RaError::Config(format!("{label} must be a valid https URL")));
    }
    let parsed = reqwest::Url::parse(raw)
        .map_err(|_| RaError::Config(format!("{label} must be a valid https URL")))?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() {
        return Err(RaError::Config(format!("{label} must use https://")));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(RaError::Config(format!(
            "{label} must not contain credentials"
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(RaError::Config(format!(
            "{label} must not contain query or fragment"
        )));
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

/// UTC timestamp with second precision.
pub(crate) fn rfc3339(unix: i64) -> String {
    let Ok(t) = time::OffsetDateTime::from_unix_timestamp(unix) else {
        return "1970-01-01T00:00:00Z".to_string();
    };
    let year = t.year();
    let month = u8::from(t.month());
    let day = t.day();
    let hour = t.hour();
    let minute = t.minute();
    let second = t.second();
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Lower-case hex SHA-256.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Base64url without padding.
pub(crate) fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes base64url without padding.
pub(crate) fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text).ok()
}

#[cfg(test)]
mod tests {
    use super::validate_https_base_url;

    #[test]
    fn validates_https_base_urls() {
        assert_eq!(
            validate_https_base_url("https://127.0.0.1:8444/", "external_base").ok().as_deref(),
            Some("https://127.0.0.1:8444")
        );
        assert_eq!(
            validate_https_base_url("https://ra.example.test", "external_base").ok().as_deref(),
            Some("https://ra.example.test")
        );
        for bad in [
            "",
            " https://127.0.0.1:8444",
            "https://127.0.0.1:8444 ",
            "http://127.0.0.1:8444",
            "https://user:pass@127.0.0.1:8444",
            "https://user@127.0.0.1:8444",
            "https://127.0.0.1:8444?foo=bar",
            "https://127.0.0.1:8444#frag",
            "not-a-url",
            "https://",
        ] {
            assert!(
                validate_https_base_url(bad, "test").is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }
}
