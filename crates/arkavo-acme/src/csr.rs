//! Subscriber key and PKCS#10 certification request.
//!
//! A fresh ML-DSA key is made for every certificate. It is never the account
//! key: that one signs ACME requests and stays in the account file.

use rcgen::{CertificateParams, DistinguishedName, KeyPair, SignatureAlgorithm};

use crate::cli::KeyType;
use crate::error::Error;

/// A new subscriber key and the request that proves possession of it.
pub(crate) struct Subscriber {
    /// Private key, PKCS#8 PEM.
    pub(crate) key_pem: String,
    /// PKCS#10 request, DER.
    pub(crate) csr_der: Vec<u8>,
}

fn algorithm(key_type: KeyType) -> &'static SignatureAlgorithm {
    match key_type {
        KeyType::MlDsa44 => &rcgen::PKCS_ML_DSA_44,
        KeyType::MlDsa65 => &rcgen::PKCS_ML_DSA_65,
        KeyType::MlDsa87 => &rcgen::PKCS_ML_DSA_87,
    }
}

/// Generates a key of `key_type` and a request for `names` as dNSName
/// subjectAltNames, with an empty subject.
pub(crate) fn generate(names: &[String], key_type: KeyType) -> Result<Subscriber, Error> {
    let key = KeyPair::generate_for(algorithm(key_type))
        .map_err(|err| Error::Key(format!("generating the key: {err}")))?;
    let mut params = CertificateParams::new(names.to_vec())
        .map_err(|err| Error::Key(format!("request names: {err}")))?;
    params.distinguished_name = DistinguishedName::new();
    let csr = params
        .serialize_request(&key)
        .map_err(|err| Error::Key(format!("signing the request: {err}")))?;
    Ok(Subscriber {
        key_pem: key.serialize_pem(),
        csr_der: csr.der().as_ref().to_vec(),
    })
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use rustls::SignatureScheme;
    use rustls::pki_types::PrivateKeyDer;
    use rustls::pki_types::pem::PemObject as _;

    use super::generate;
    use crate::cli::KeyType;

    /// DER of the `id-ml-dsa-*` object identifiers (RFC 9881).
    fn oid(key_type: KeyType) -> [u8; 11] {
        let last = match key_type {
            KeyType::MlDsa44 => 0x11,
            KeyType::MlDsa65 => 0x12,
            KeyType::MlDsa87 => 0x13,
        };
        [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, last,
        ]
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn each_parameter_set_gives_a_loadable_key_and_a_matching_request() {
        let names = ["a.example.test".to_owned(), "b.example.test".to_owned()];
        for (key_type, scheme) in [
            (KeyType::MlDsa44, SignatureScheme::ML_DSA_44),
            (KeyType::MlDsa65, SignatureScheme::ML_DSA_65),
            (KeyType::MlDsa87, SignatureScheme::ML_DSA_87),
        ] {
            let subscriber = generate(&names, key_type).expect("generate");
            assert!(
                subscriber
                    .key_pem
                    .starts_with("-----BEGIN PRIVATE KEY-----")
            );
            // A TLS server must be able to load what is written to privkey.pem.
            let der = PrivateKeyDer::from_pem_slice(subscriber.key_pem.as_bytes()).expect("pem");
            let signer = rustls::crypto::aws_lc_rs::default_provider()
                .key_provider
                .load_private_key(der)
                .expect("load");
            assert!(signer.choose_scheme(&[scheme]).is_some(), "{key_type:?}");
            assert!(contains(&subscriber.csr_der, &oid(key_type)));
            for name in &names {
                assert!(contains(&subscriber.csr_der, name.as_bytes()));
            }
        }
    }

    #[test]
    fn every_call_makes_a_new_key() {
        let names = ["a.example.test".to_owned()];
        let first = generate(&names, KeyType::MlDsa44).expect("first");
        let second = generate(&names, KeyType::MlDsa44).expect("second");
        assert_ne!(first.key_pem, second.key_pem);
    }
}
