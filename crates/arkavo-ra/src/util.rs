//! Small helpers shared by the ACME handlers and the CA client.

use std::time::{SystemTime, UNIX_EPOCH};

use arkavo_ca_api::keys::hex_lower;
use aws_lc_rs::digest::{SHA256, digest};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::Uri;
use rustls_pki_types::ServerName;

use crate::error::RaError;

/// Validated `https://` base URL without credentials, query string, or fragment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ValidatedHttpsUrl {
    pub(crate) connect_host: String,
    pub(crate) port: u16,
    pub(crate) host_header: String,
    pub(crate) base_path: String,
    pub(crate) normalized: String,
}

/// Unix time in seconds. Returns `None` if the clock is at or before the epoch.
pub(crate) fn try_unix_now() -> Option<u64> {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    if secs == 0 { None } else { Some(secs) }
}

/// Unix time in seconds as `i64`. Returns `None` if the clock is unavailable or out of range.
pub(crate) fn try_unix_now_i64() -> Option<i64> {
    i64::try_from(try_unix_now()?).ok()
}

/// Parses and validates that `raw` is a clean `https://` base URL without
/// whitespace, embedded credentials, query string, or fragment.
pub(crate) fn parse_https_base_url(raw: &str, label: &str) -> Result<ValidatedHttpsUrl, RaError> {
    if raw.is_empty() || raw != raw.trim() || raw.bytes().any(|byte| byte <= 0x20 || byte == 0x7f) {
        return Err(RaError::Config(format!(
            "{label} must be a valid https URL"
        )));
    }
    if raw.contains('?') || raw.contains('#') {
        return Err(RaError::Config(format!(
            "{label} must not contain query or fragment"
        )));
    }
    let uri: Uri = raw
        .parse()
        .map_err(|_| RaError::Config(format!("{label} must be a valid https URL")))?;
    if uri.query().is_some() {
        return Err(RaError::Config(format!(
            "{label} must not contain query or fragment"
        )));
    }
    if uri.scheme_str() != Some("https") {
        return Err(RaError::Config(format!("{label} must use https://")));
    }
    let authority = uri
        .authority()
        .ok_or_else(|| RaError::Config(format!("{label} must use https://")))?;
    if authority.as_str().contains('@') {
        return Err(RaError::Config(format!(
            "{label} must not contain credentials"
        )));
    }
    let auth_str = authority.as_str();
    let (connect_host, port_suffix) = if let Some(rest) = auth_str.strip_prefix('[') {
        let Some((inner, after)) = rest.split_once(']') else {
            return Err(RaError::Config(format!(
                "{label} must be a valid https URL"
            )));
        };
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(RaError::Config(format!(
                "{label} must be a valid https URL"
            )));
        }
        (inner.to_owned(), after)
    } else {
        if auth_str.contains('[') || auth_str.contains(']') {
            return Err(RaError::Config(format!(
                "{label} must be a valid https URL"
            )));
        }
        match auth_str.split_once(':') {
            Some((host, _)) => {
                if host.is_empty() {
                    return Err(RaError::Config(format!("{label} must use https://")));
                }
                (host.to_owned(), &auth_str[host.len()..])
            }
            None => (auth_str.to_owned(), ""),
        }
    };
    ServerName::try_from(connect_host.as_str())
        .map_err(|_| RaError::Config(format!("{label} must be a valid https URL")))?;
    let port = if port_suffix.is_empty() {
        443
    } else if let Some(digits) = port_suffix.strip_prefix(':') {
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(RaError::Config(format!(
                "{label} must be a valid https URL"
            )));
        }
        let parsed = digits
            .parse::<u16>()
            .map_err(|_| RaError::Config(format!("{label} must be a valid https URL")))?;
        if parsed == 0 {
            return Err(RaError::Config(format!(
                "{label} must be a valid https URL"
            )));
        }
        parsed
    } else {
        return Err(RaError::Config(format!(
            "{label} must be a valid https URL"
        )));
    };
    let host_header = auth_str.to_owned();
    let base_path = uri.path().trim_end_matches('/').to_owned();
    let normalized = format!("https://{host_header}{base_path}");
    Ok(ValidatedHttpsUrl {
        connect_host,
        port,
        host_header,
        base_path,
        normalized,
    })
}

/// Validates that `raw` is a clean `https://` base URL without whitespace,
/// embedded credentials, query string, or fragment.
///
/// Returns the URL without a trailing slash.
pub(crate) fn validate_https_base_url(raw: &str, label: &str) -> Result<String, RaError> {
    Ok(parse_https_base_url(raw, label)?.normalized)
}

/// UTC timestamp with second precision (`YYYY-MM-DDTHH:MM:SSZ`, RFC 3339).
///
/// Uses total proleptic Gregorian integer arithmetic (Howard Hinnant's
/// `civil_from_days`) with no runtime `time` dependency. Out-of-range values
/// outside `0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z` fall back to the epoch.
pub(crate) fn rfc3339(unix: i64) -> String {
    const MIN_UNIX: i64 = -62_167_219_200; // 0000-01-01T00:00:00Z
    const MAX_UNIX: i64 = 253_402_300_799; // 9999-12-31T23:59:59Z
    if !(MIN_UNIX..=MAX_UNIX).contains(&unix) {
        return "1970-01-01T00:00:00Z".to_string();
    }
    let days = unix.div_euclid(86_400);
    let secs_of_day = unix.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Lower-case hex SHA-256.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(digest(&SHA256, bytes).as_ref())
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
    use super::{rfc3339, validate_https_base_url};

    #[test]
    fn validates_https_base_urls() {
        assert_eq!(
            validate_https_base_url("https://127.0.0.1:8444/", "external_base")
                .ok()
                .as_deref(),
            Some("https://127.0.0.1:8444")
        );
        assert_eq!(
            validate_https_base_url("https://ra.example.test", "external_base")
                .ok()
                .as_deref(),
            Some("https://ra.example.test")
        );
        assert_eq!(
            validate_https_base_url("https://[::1]:8444/", "external_base")
                .ok()
                .as_deref(),
            Some("https://[::1]:8444")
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
            "https://127.0.0.1:",
            "https://127.0.0.1:0",
            "https://127.0.0.1:70000",
            "not-a-url",
            "https://",
        ] {
            assert!(
                validate_https_base_url(bad, "test").is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn rfc3339_matches_time_crate_across_boundaries() {
        let samples = [
            -62_167_219_200i64, // 0000-01-01T00:00:00Z
            -2_208_988_800,     // 1900-01-01T00:00:00Z (non-leap century)
            -2_203_891_200,     // 1900-03-01T00:00:00Z
            -1,                 // 1969-12-31T23:59:59Z
            0,                  // 1970-01-01T00:00:00Z
            951_782_400,        // 2000-02-29T00:00:00Z (400-year leap)
            951_868_799,        // 2000-02-29T23:59:59Z
            1_709_164_800,      // 2024-02-29T00:00:00Z
            1_796_870_400,      // 2026-12-10T00:00:00Z
            2_147_483_647,      // 2038-01-19T03:14:07Z
            4_107_542_400,      // 2100-03-01T00:00:00Z (non-leap century)
            253_402_300_799,    // 9999-12-31T23:59:59Z
        ];
        for ts in samples {
            let expected = time::OffsetDateTime::from_unix_timestamp(ts).map(|t| {
                format!(
                    "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                    t.year(),
                    u8::from(t.month()),
                    t.day(),
                    t.hour(),
                    t.minute(),
                    t.second()
                )
            });
            assert_eq!(Ok(rfc3339(ts)), expected, "timestamp {ts}");
        }
        assert_eq!(rfc3339(i64::MIN), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(i64::MAX), "1970-01-01T00:00:00Z");
    }
}
