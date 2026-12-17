//! Challenge tokens and key authorizations. Their `Debug` output is fixed
//! text, and [`Redactor`] removes them from anything the server sends back.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use zeroize::Zeroizing;

use crate::error::{Error, Result};

const MAX_TOKEN_LEN: usize = 256;
const MAX_DISPLAY_CHARS: usize = 400;
const REDACTED: &str = "[redacted]";

/// An `http-01` token, checked against the grammar `arkavo-ra` enforces:
/// 1 to 256 characters of `[A-Za-z0-9_-]` (RFC 8555 §8.1).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Token(String);

impl Token {
    /// Accepts a token from the server.
    ///
    /// # Errors
    /// Fails for an empty, over-long or non-base64url token. The error does
    /// not quote the token.
    pub fn parse(raw: &str) -> Result<Self> {
        if is_token(raw) {
            Ok(Self(raw.to_owned()))
        } else {
            Err(Error::Protocol(
                "the server sent a challenge token that is not base64url".into(),
            ))
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token([redacted])")
    }
}

pub(crate) fn is_token(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_TOKEN_LEN
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `token "." thumbprint` (RFC 8555 §8.1), wiped on drop.
#[derive(Clone)]
pub struct KeyAuthorization(Zeroizing<String>);

impl KeyAuthorization {
    /// Joins a token and the account key thumbprint.
    #[must_use]
    pub fn new(token: &Token, thumbprint: &str) -> Self {
        Self(Zeroizing::new(format!("{}.{thumbprint}", token.as_str())))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for KeyAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyAuthorization([redacted])")
    }
}

/// The most secrets one run registers. A real order has a handful; past
/// this the server is not behaving like one and its text is not shown.
const MAX_SECRETS: usize = 256;
const WITHHELD: &str = "[the server's text is withheld]";

#[derive(Default)]
struct Secrets {
    /// Longest first, without control characters.
    known: Vec<Zeroizing<String>>,
    overflow: bool,
}

/// Removes known secrets and control characters from server-supplied text.
#[derive(Clone, Default)]
pub struct Redactor {
    secrets: Arc<Mutex<Secrets>>,
}

impl Redactor {
    /// Registers a value that must never be displayed. The value may be
    /// any text a server sent: it is only ever compared, never used as a
    /// pattern.
    pub fn add(&self, secret: &str) {
        let secret = Zeroizing::new(
            secret
                .chars()
                .filter(|c| !c.is_control())
                .collect::<String>(),
        );
        if secret.is_empty() {
            return;
        }
        let mut secrets = self.secrets.lock().unwrap_or_else(PoisonError::into_inner);
        if secrets.known.iter().any(|known| **known == *secret) {
            return;
        }
        if secrets.known.len() >= MAX_SECRETS {
            secrets.overflow = true;
            return;
        }
        secrets.known.push(secret);
        // Longest first, so a key authorization goes before the token inside it.
        secrets
            .known
            .sort_by_key(|known| std::cmp::Reverse(known.len()));
    }

    /// Returns `text` with registered secrets replaced, control characters
    /// dropped and the length bounded.
    ///
    /// One pass: control characters go first, so they cannot split a secret
    /// in two; then at each position the longest secret that starts there
    /// is replaced. A marker is never scanned again, so the output is never
    /// longer than the bound whatever the secrets are.
    #[must_use]
    pub fn scrub(&self, text: &str) -> String {
        let secrets = self.secrets.lock().unwrap_or_else(PoisonError::into_inner);
        if secrets.overflow {
            return WITHHELD.to_owned();
        }
        let clean = Zeroizing::new(text.chars().filter(|c| !c.is_control()).collect::<String>());
        let mut rest = clean.as_str();
        let mut out = String::new();
        let mut shown = 0;
        while let Some(next) = rest.chars().next() {
            let secret = secrets
                .known
                .iter()
                .find(|secret| rest.starts_with(secret.as_str()));
            let width = if secret.is_some() { REDACTED.len() } else { 1 };
            if shown + width > MAX_DISPLAY_CHARS {
                out.push('…');
                break;
            }
            if let Some(secret) = secret {
                out.push_str(REDACTED);
                shown += REDACTED.len();
                rest = &rest[secret.len()..];
            } else {
                out.push(next);
                shown += 1;
                rest = &rest[next.len_utf8()..];
            }
        }
        out
    }
}

impl fmt::Debug for Redactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Redactor")
    }
}

/// The words RFC 8555 §7.1.6 uses for the status of an account, an order,
/// an authorization or a challenge.
const STATUS_WORDS: [&str; 8] = [
    "pending",
    "ready",
    "processing",
    "valid",
    "invalid",
    "deactivated",
    "expired",
    "revoked",
];

/// A status from the server, for a message: the word itself if it is one
/// RFC 8555 defines, and nothing of it otherwise. A server can put any
/// text in a status, including a challenge token.
#[must_use]
pub fn status_word(status: &str) -> &'static str {
    STATUS_WORDS
        .into_iter()
        .find(|word| *word == status)
        .unwrap_or("in a status certark does not know")
}

/// Drops control characters and bounds the length of untrusted text.
#[must_use]
pub fn printable(text: &str) -> String {
    let mut out: String = text
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_DISPLAY_CHARS)
        .collect();
    if text.chars().filter(|c| !c.is_control()).count() > MAX_DISPLAY_CHARS {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{KeyAuthorization, Redactor, Token, printable};

    #[test]
    fn token_grammar_is_an_allowlist() {
        for good in ["a", "AZaz09-_", &"x".repeat(256)] {
            assert!(Token::parse(good).is_ok());
        }
        for bad in [
            "",
            "..",
            "a/b",
            "/etc/passwd",
            "a\\b",
            "a b",
            "a\n",
            "a\0",
            "a.b",
            "a=",
            "é",
            &"x".repeat(257),
        ] {
            let err = Token::parse(bad).err().map(|e| e.to_string());
            assert!(err.is_some(), "accepted a bad token");
            if !bad.is_empty() && bad.len() > 3 {
                assert!(!err.unwrap_or_default().contains(bad));
            }
        }
    }

    #[test]
    fn debug_output_is_fixed_text() -> Result<(), String> {
        let token = Token::parse("tok-SECRET_123").map_err(|e| e.to_string())?;
        let auth = KeyAuthorization::new(&token, "thumbSECRET");
        let shown = format!("{token:?} {auth:?} {:?}", Some(&auth));
        assert!(!shown.contains("SECRET"), "{shown}");
        Ok(())
    }

    #[test]
    fn redactor_scrubs_longest_first_and_strips_controls() -> Result<(), String> {
        let token = Token::parse("tokABC").map_err(|e| e.to_string())?;
        let auth = KeyAuthorization::new(&token, "thumb");
        let redactor = Redactor::default();
        redactor.add(token.as_str());
        redactor.add(auth.as_str());
        let scrubbed = redactor.scrub("expected \"tokABC.thumb\" at /x/tokABC\u{1b}[31m\r\n");
        assert_eq!(scrubbed, "expected \"[redacted]\" at /x/[redacted][31m");
        assert!(printable(&"y".repeat(1000)).chars().count() <= 401);
        Ok(())
    }

    /// A server chooses its tokens. Short ones, ones made of the marker's
    /// own letters and ones with control characters do not make the output
    /// grow, and none is shown.
    #[test]
    fn hostile_secrets_cannot_grow_or_escape_the_output() {
        let redactor = Redactor::default();
        for secret in ["a", "e", "d", "r", "c", "t", "[", "]", "tok\u{1b}en"] {
            redactor.add(secret);
        }
        let scrubbed = redactor.scrub(&"a".repeat(100_000));
        assert_eq!(
            scrubbed.chars().count(),
            400 + 1,
            "400 characters and the ellipsis"
        );
        let exact = redactor.scrub(&format!("{}a", "x".repeat(399)));
        assert_eq!(
            exact.chars().count(),
            399 + 1,
            "a marker that does not fit is left out"
        );
        assert_eq!(redactor.scrub("xyz"), "xyz");
        assert_eq!(redactor.scrub("x-a-z"), "x-[redacted]-z");
        // A control character inside the text does not hide a secret.
        assert_eq!(redactor.scrub("> to\u{7}ken"), "> [redacted]");
        assert_eq!(redactor.scrub("> token"), "> [redacted]");
    }

    #[test]
    fn too_many_secrets_withhold_the_text() {
        let redactor = Redactor::default();
        for n in 0..300 {
            redactor.add(&format!("secret-{n}"));
        }
        let scrubbed = redactor.scrub("plain text and secret-299");
        assert!(!scrubbed.contains("secret-299"), "{scrubbed}");
        assert!(scrubbed.contains("withheld"), "{scrubbed}");
    }
}
