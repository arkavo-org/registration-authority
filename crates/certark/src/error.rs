//! Errors. No variant carries a private key, a key authorization or a
//! challenge token: text from the server is scrubbed before it gets here.

use std::io;

/// Why a certark command failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The command line or the configuration directory is not usable.
    #[error("{0}")]
    Usage(String),
    /// A file or socket operation failed.
    #[error("{context}: {source}")]
    Io {
        /// What certark was doing. Never contains a challenge token.
        context: String,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    /// TLS configuration or handshake failed.
    #[error("TLS: {0}")]
    Tls(String),
    /// The HTTP exchange failed before an ACME answer was read.
    #[error("HTTP: {0}")]
    Http(String),
    /// The server answered with an ACME problem document.
    #[error("the ACME server answered {status} {kind}: {detail}")]
    Acme {
        /// HTTP status.
        status: u16,
        /// Problem `type`, scrubbed.
        kind: String,
        /// Problem `detail`, scrubbed.
        detail: String,
    },
    /// The server's answer does not follow RFC 8555 or certark's URL policy.
    #[error("ACME protocol: {0}")]
    Protocol(String),
    /// A key could not be created, read or used.
    #[error("key: {0}")]
    Key(String),
    /// The downloaded certificate chain was refused.
    #[error("certificate: {0}")]
    Certificate(String),
    /// The configuration directory or the webroot is in a state certark
    /// will not touch.
    #[error("storage: {0}")]
    Store(String),
    /// A deadline passed.
    #[error("timed out {0}")]
    Timeout(String),
    /// `SIGINT` or `SIGTERM` arrived.
    #[error("interrupted")]
    Interrupted,
}

impl Error {
    pub(crate) fn io(context: impl Into<String>, source: impl Into<io::Error>) -> Self {
        Self::Io {
            context: context.into(),
            source: source.into(),
        }
    }

    /// The ACME problem type, if the server sent one.
    #[must_use]
    pub fn acme_kind(&self) -> Option<&str> {
        match self {
            Self::Acme { kind, .. } => Some(kind),
            _ => None,
        }
    }
}

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, Error>;
