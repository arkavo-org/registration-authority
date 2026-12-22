//! URL policy for the ACME server. Every URL certark sends a request to is
//! `https`, has no userinfo or fragment, and has the same origin as
//! `--server`. The string the server sent is kept byte for byte, because
//! RFC 8555 §6.4 puts it in the signed header and the server compares it.

use std::fmt;

use crate::error::{Error, Result};

/// A checked `https` URL.
#[derive(Clone, PartialEq, Eq)]
pub struct AcmeUrl {
    raw: String,
    host: String,
    port: u16,
    target: String,
}

impl AcmeUrl {
    /// Parses and checks a URL.
    ///
    /// # Errors
    /// Fails unless the URL is absolute `https` with a host, and has no
    /// userinfo, fragment, whitespace or control character.
    pub fn parse(raw: &str) -> Result<Self> {
        let bad = |why: &str| Error::Protocol(format!("refusing URL: {why}"));
        if raw.is_empty() || raw.len() > 2048 {
            return Err(bad("empty or too long"));
        }
        if raw
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || !c.is_ascii())
        {
            return Err(bad("whitespace, control or non-ASCII character"));
        }
        if raw.contains('#') {
            return Err(bad("fragment"));
        }
        let uri: http::Uri = raw.parse().map_err(|_| bad("not a URL"))?;
        if uri.scheme_str() != Some("https") {
            return Err(bad("only https is accepted"));
        }
        let authority = uri.authority().ok_or_else(|| bad("no host"))?;
        if authority.as_str().contains('@') {
            return Err(bad("userinfo"));
        }
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if host.is_empty() {
            return Err(bad("no host"));
        }
        // `port_u16` is also `None` for a port that is not a number below
        // 65536, and that must not turn into another service on 443.
        let port = match authority.as_str().strip_prefix(authority.host()) {
            Some("" | ":") => 443,
            _ => authority.port_u16().ok_or_else(|| bad("bad port"))?,
        };
        if port == 0 {
            return Err(bad("port 0"));
        }
        let target = uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str)
            .to_owned();
        let target = if target.is_empty() {
            "/".to_owned()
        } else {
            target
        };
        Ok(Self {
            raw: raw.to_owned(),
            host,
            port,
            target,
        })
    }

    /// The URL exactly as it was given.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Lowercase host, without brackets for an IPv6 literal.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Port, 443 if the URL has none.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Path and query for the request line.
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Value of the `Host` header.
    #[must_use]
    pub fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 443 {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// Whether both URLs have the same host and port.
    #[must_use]
    pub fn same_origin(&self, other: &Self) -> bool {
        self.host == other.host && self.port == other.port
    }

    /// Scheme, lowercase host, port (unless 443) and path: the form that
    /// names an issuer on disk, so equivalent spellings share an account.
    #[must_use]
    pub fn canonical(&self) -> String {
        format!("https://{}{}", self.host_header(), self.target)
    }
}

impl fmt::Debug for AcmeUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AcmeUrl({})", self.raw)
    }
}

impl fmt::Display for AcmeUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::AcmeUrl;

    #[test]
    fn accepts_https_and_keeps_the_exact_string() {
        let url = AcmeUrl::parse("https://RA.Example.net:8444/acme/new-order?x=1").unwrap();
        assert_eq!(
            url.as_str(),
            "https://RA.Example.net:8444/acme/new-order?x=1"
        );
        assert_eq!(url.host(), "ra.example.net");
        assert_eq!(url.port(), 8444);
        assert_eq!(url.target(), "/acme/new-order?x=1");
        assert_eq!(url.host_header(), "ra.example.net:8444");
        let v6 = AcmeUrl::parse("https://[::1]:8444/d").unwrap();
        assert_eq!(v6.host(), "::1");
        assert_eq!(v6.host_header(), "[::1]:8444");
        assert_eq!(AcmeUrl::parse("https://a.example").unwrap().target(), "/");
        assert_eq!(AcmeUrl::parse("https://[::1]/d").unwrap().port(), 443);
    }

    #[test]
    fn refuses_everything_else() {
        for bad in [
            "",
            "http://ra.example.net/acme/directory",
            "ftp://ra.example.net/",
            "/acme/directory",
            "https://user:pass@ra.example.net/acme",
            "https://user@ra.example.net/acme",
            "https://ra.example.net/acme#frag",
            "https://ra.example.net/a b",
            "https://ra.example.net/a\r\nHost: evil",
            "https://ra.example.net:0/",
            "https://ra.example.net:99999/d",
            "https://[::1]:99999/d",
            "https:///nohost",
            "data:text/plain,hello",
            "https://ra.exämple.net/",
        ] {
            assert!(AcmeUrl::parse(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn origin_and_canonical_form() {
        let a = AcmeUrl::parse("https://RA.example.net/acme/directory").unwrap();
        let b = AcmeUrl::parse("https://ra.example.net:443/acme/directory").unwrap();
        let c = AcmeUrl::parse("https://ra.example.net:8443/acme/directory").unwrap();
        let d = AcmeUrl::parse("https://other.example.net/acme/directory").unwrap();
        assert!(a.same_origin(&b));
        assert!(!a.same_origin(&c));
        assert!(!a.same_origin(&d));
        assert_eq!(a.canonical(), b.canonical());
        assert_eq!(a.canonical(), "https://ra.example.net/acme/directory");
        assert_ne!(a.canonical(), c.canonical());
    }
}
