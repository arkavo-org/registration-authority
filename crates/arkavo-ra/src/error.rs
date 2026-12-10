//! Errors that stop the process, distinct from per-request ACME problems.

use crate::store::StoreError;

/// Startup or listener failure.
#[derive(Debug, thiserror::Error)]
pub enum RaError {
    /// A flag or key role was rejected.
    #[error("configuration: {0}")]
    Config(String),
    /// The COSE or TLS key could not be loaded.
    #[error(transparent)]
    Key(#[from] arkavo_ca_api::KeyError),
    /// A TLS configuration could not be built.
    #[error(transparent)]
    Tls(#[from] arkavo_ca_api::pqtls::TlsError),
    /// The database could not be opened.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The HTTP client for the CA could not be built.
    #[error("CA HTTP client: {0}")]
    Http(String),
    /// The ACME listener failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
