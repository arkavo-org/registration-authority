//! DNS names and certificate names from the command line.

use std::collections::BTreeSet;
use std::net::IpAddr;

use crate::error::{Error, Result};

const MAX_CERT_NAME_LEN: usize = 253;

/// Lowercases, checks and de-duplicates the requested DNS names. The order
/// of first appearance is kept, because the first name is the default
/// certificate name.
///
/// # Errors
/// Fails if there is no name, or a name is not a plain LDH host name with at
/// least two labels (no wildcard, underscore, trailing dot or IP literal).
/// These are the names `arkavo-ra` accepts and `http-01` can validate.
pub fn normalize_names(raw: &[String]) -> Result<Vec<String>> {
    let mut seen = BTreeSet::new();
    let mut names = Vec::new();
    for name in raw {
        let normalized = normalize_dns(name).ok_or_else(|| {
            Error::Usage(format!(
                "`{}` is not a DNS name certark can request (plain host names only, no wildcards)",
                crate::secret::printable(name)
            ))
        })?;
        if seen.insert(normalized.clone()) {
            names.push(normalized);
        }
    }
    if names.is_empty() {
        return Err(Error::Usage("at least one --domain is required".into()));
    }
    Ok(names)
}

fn normalize_dns(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 253 || raw.ends_with('.') || raw.starts_with('.') {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    if !lower.is_ascii() || lower.parse::<IpAddr>().is_ok() {
        return None;
    }
    let mut labels = 0usize;
    let mut last = "";
    for label in lower.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        labels += 1;
        last = label;
    }
    if labels < 2 || last.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(lower)
}

/// Checks a certificate name. It becomes one path component under `live/`
/// and `archive/`, so it is limited to `[A-Za-z0-9._-]`, 1 to 253
/// characters, not starting with `.` or `-`.
///
/// # Errors
/// Fails for any other value, including `.`, `..`, absolute paths and names
/// with a path separator.
pub fn validate_cert_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= MAX_CERT_NAME_LEN
        && !name.starts_with('.')
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(Error::Usage(
            "--cert-name must be 1 to 253 characters of [A-Za-z0-9._-] and must not start with `.` or `-`"
                .into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::{normalize_names, validate_cert_name};

    fn owned(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    #[test]
    fn names_are_lowercased_and_deduplicated_in_order() -> Result<(), String> {
        let names = normalize_names(&owned(&[
            "B.Example.Test",
            "a.example.test",
            "b.example.test",
        ]))
        .map_err(|e| e.to_string())?;
        assert_eq!(names, owned(&["b.example.test", "a.example.test"]));
        Ok(())
    }

    #[test]
    fn unusable_names_are_refused() {
        for bad in [
            "",
            "localhost",
            "*.example.test",
            "under_score.example.test",
            "example.test.",
            "127.0.0.1",
            "a..example.test",
            "-a.example.test",
            "example.123",
            "exämple.test",
            "a/b.example.test",
        ] {
            assert!(normalize_names(&owned(&[bad])).is_err(), "accepted `{bad}`");
        }
        assert!(normalize_names(&[]).is_err());
    }

    #[test]
    fn cert_name_is_one_safe_path_component() {
        for good in ["svc.example.net", "a", "A_b-c.9"] {
            assert!(validate_cert_name(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "-flag",
            "../outside",
            "/etc/passwd",
            "a/b",
            "a\\b",
            "a b",
            "a\0b",
            "a\nb",
            &"x".repeat(254),
        ] {
            assert!(validate_cert_name(bad).is_err(), "accepted {bad:?}");
        }
    }
}
