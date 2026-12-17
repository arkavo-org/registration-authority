//! TLS client configuration for the connection to the ACME server.
//!
//! TLS 1.3 only, aws-lc-rs. The provider's default key exchange groups put
//! `X25519MLKEM768` first and its verification algorithms include ML-DSA-44,
//! 65 and 87, which is what `arkavo-ra` (ML-DSA leaf, post-quantum key exchange
//! only) needs; ECDSA and RSA chains, as Pebble or a public CA serve, verify too.

use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use rustls::{ClientConfig, RootCertStore};

use crate::error::Error;

const MAX_ROOT_FILE_BYTES: u64 = 1024 * 1024;

/// Builds the client configuration.
///
/// With `server_root`, only the certificates in that PEM file are trusted.
/// Without it, the roots of the platform's trust store are.
pub(crate) fn client_config(server_root: Option<&Path>) -> Result<ClientConfig, Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| Error::Tls(err.to_string()))?;
    let roots = match server_root {
        Some(path) => read_roots(path)?,
        None => platform_roots()?,
    };
    let mut config = builder.with_root_certificates(roots).with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

fn platform_roots() -> Result<RootCertStore, Error> {
    let loaded = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    // A trust store may hold entries this verifier cannot use; they are skipped.
    let (added, _skipped) = roots.add_parsable_certificates(loaded.certs);
    if added == 0 {
        let reason = loaded
            .errors
            .first()
            .map_or_else(|| "it holds no usable root".to_owned(), ToString::to_string);
        return Err(Error::Tls(format!(
            "platform trust store: {reason}; pass --server-root"
        )));
    }
    Ok(roots)
}

fn read_roots(path: &Path) -> Result<RootCertStore, Error> {
    use std::io::Read as _;
    let file = std::fs::File::open(path).map_err(|err| Error::io(path, err))?;
    let mut pem = Vec::new();
    file.take(MAX_ROOT_FILE_BYTES + 1)
        .read_to_end(&mut pem)
        .map_err(|err| Error::io(path, err))?;
    if pem.len() as u64 > MAX_ROOT_FILE_BYTES {
        return Err(Error::Tls(format!("{}: file is too large", path.display())));
    }
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&pem) {
        let cert = cert.map_err(|err| Error::Tls(format!("{}: {err}", path.display())))?;
        roots
            .add(cert)
            .map_err(|err| Error::Tls(format!("{}: {err}", path.display())))?;
    }
    if roots.is_empty() {
        return Err(Error::Tls(format!(
            "{}: no PEM certificate found",
            path.display()
        )));
    }
    Ok(roots)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_87};

    use super::client_config;
    use crate::error::Error;

    fn root_pem(alg: &'static rcgen::SignatureAlgorithm) -> String {
        let key = KeyPair::generate_for(alg).expect("key");
        let mut params = CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.self_signed(&key).expect("root").pem()
    }

    #[test]
    fn private_root_may_be_ml_dsa_or_classical() {
        let dir = tempfile::tempdir().expect("tempdir");
        for alg in [&PKCS_ML_DSA_87, &PKCS_ECDSA_P256_SHA256] {
            let path = dir.path().join("root.pem");
            std::fs::write(&path, root_pem(alg)).expect("write");
            let config = client_config(Some(&path)).expect("config");
            assert_eq!(config.alpn_protocols, [b"http/1.1".to_vec()]);
        }
    }

    #[test]
    fn offers_hybrid_key_exchange_and_verifies_ml_dsa() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        assert_eq!(
            provider.kx_groups.first().map(|group| group.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        let schemes = provider
            .signature_verification_algorithms
            .supported_schemes();
        for scheme in [
            rustls::SignatureScheme::ML_DSA_44,
            rustls::SignatureScheme::ML_DSA_65,
            rustls::SignatureScheme::ML_DSA_87,
        ] {
            assert!(schemes.contains(&scheme), "{scheme:?}");
        }
    }

    #[test]
    fn missing_empty_or_garbled_root_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing.pem");
        assert!(matches!(
            client_config(Some(&missing)),
            Err(Error::Io { .. })
        ));
        let empty = dir.path().join("empty.pem");
        std::fs::write(&empty, "not a certificate\n").expect("write");
        match client_config(Some(&empty)) {
            Err(Error::Tls(text)) => assert!(text.ends_with("no PEM certificate found")),
            other => panic!("unexpected {:?}", other.map(|_| ())),
        }
        let garbled = dir.path().join("garbled.pem");
        std::fs::write(
            &garbled,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .expect("write");
        assert!(matches!(client_config(Some(&garbled)), Err(Error::Tls(_))));
    }

    #[test]
    fn platform_trust_store_is_the_default() {
        assert!(client_config(None).is_ok());
    }
}
