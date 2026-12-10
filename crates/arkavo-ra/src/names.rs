//! DNS identifier checks applied before an order row is inserted.

use std::net::IpAddr;

/// Lower-cases a DNS name or rejects it.
///
/// Rejects wildcards, underscores, a trailing dot, single-label names, IP
/// address literals, all-numeric top-level labels, empty labels, and any
/// non-LDH label. The CA still applies its own `.test` policy later.
pub(crate) fn normalize_dns(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 253 || raw.ends_with('.') || raw.starts_with('.') {
        return None;
    }
    if raw.contains('*') || raw.contains('_') {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    if !lower.is_ascii() || lower.parse::<IpAddr>().is_ok() {
        return None;
    }
    let mut label_count = 0usize;
    let mut last_label = "";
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
        label_count += 1;
        last_label = label;
    }
    if label_count < 2 {
        return None;
    }
    // Reject all-numeric top-level labels (RFC 1123 / ICANN TLD rules and IPv4-like strings).
    if last_label.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(lower)
}

#[cfg(test)]
mod tests {
    use super::normalize_dns;

    #[test]
    fn accepts_and_lowercases() {
        assert_eq!(
            normalize_dns("MTC.Example.Test").as_deref(),
            Some("mtc.example.test")
        );
        assert_eq!(
            normalize_dns("a.test").as_deref(),
            Some("a.test")
        );
    }

    #[test]
    fn rejects_bad_names() {
        for name in [
            "*.example.test",
            "a_b.test",
            "example.test.",
            "ex..test",
            ".test",
            "",
            "-a.test",
            "a-.test",
            "bad!.test",
            "test",
            "localhost",
            "93.184.216.34",
            "127.0.0.1",
            "foo.123",
            "example.0",
        ] {
            assert_eq!(normalize_dns(name), None, "{name}");
        }
    }
}
