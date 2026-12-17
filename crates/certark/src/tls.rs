//! The two TLS client configurations. `--ca-root` selects the PQ-only one;
//! without it certark uses the operating system's roots. Nothing falls back
//! from one to the other, and the two root sets are never mixed.
//!
//! Both are built with an explicit provider. certark never installs a
//! process-wide default.

use std::path::Path;
use std::sync::Arc;

use arkavo_ca_api::pqtls;
use rustls::{ClientConfig, RootCertStore};

use crate::error::{Error, Result};

/// PQ-only configuration for `arkavo-ra`: TLS 1.3, `X25519MLKEM768` or
/// `MLKEM1024` key exchange, ML-DSA signatures, and only the roots in
/// `ca_root`.
///
/// # Errors
/// Fails if the file has no certificate or rustls refuses the configuration.
pub fn pq_config(ca_root: &Path) -> Result<Arc<ClientConfig>> {
    let certs = pqtls::load_certs(ca_root)
        .map_err(|err| Error::Tls(format!("cannot read --ca-root: {err}")))?;
    let roots = pqtls::root_store(&certs)
        .map_err(|err| Error::Tls(format!("--ca-root is not usable: {err}")))?;
    let config = pqtls::client_config(roots, None)
        .map_err(|err| Error::Tls(format!("cannot build the PQ configuration: {err}")))?;
    Ok(Arc::new(config))
}

/// Public-roots configuration: TLS 1.3 with the aws-lc-rs provider's default
/// algorithms and the operating system's trust store. `rustls-native-certs`
/// honours `SSL_CERT_FILE` and `SSL_CERT_DIR`.
///
/// # Errors
/// Fails if the trust store yields no usable root.
pub fn public_config() -> Result<Arc<ClientConfig>> {
    let loaded = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    let (added, ignored) = roots.add_parsable_certificates(loaded.certs);
    tracing::debug!(
        roots = added,
        ignored,
        load_errors = loaded.errors.len(),
        "loaded the operating system trust store"
    );
    if added == 0 {
        return Err(Error::Tls(
            "the operating system trust store has no usable root; pass --ca-root for a private issuer"
                .into(),
        ));
    }
    public_config_with_roots(roots)
}

/// The public configuration over a given root set. [`public_config`] is this
/// with the operating system's roots.
///
/// # Errors
/// Fails if rustls refuses the configuration.
pub fn public_config_with_roots(roots: RootCertStore) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| Error::Tls(format!("cannot build the public configuration: {err}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}
