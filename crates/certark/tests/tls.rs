//! TLS to the ACME server: the post-quantum-only configuration that
//! `--ca-root` selects, and the public configuration used otherwise.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use certark::Error;
use certark::http::HttpClient;
use certark::url::AcmeUrl;
use common::{HttpsServer, Pki};
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;

const BODY: &str = "{\"ok\":true}";

fn roots(pki: &Pki) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(pki.root_der.clone()))
        .unwrap();
    roots
}

async fn get(client: &HttpClient, server: &HttpsServer) -> Result<(u16, Vec<u8>), Error> {
    let url = AcmeUrl::parse(&format!("{}/directory", server.base)).unwrap();
    client.get(&url, 1024).await
}

#[tokio::test]
async fn ca_root_selects_post_quantum_only_tls() {
    let scratch = tempfile::tempdir().unwrap();

    // An ML-DSA chain behind arkavo-ra's server policy: accepted.
    let pki = Pki::post_quantum();
    let server = HttpsServer::start(pki.pq_server_config(), BODY.into()).await;
    let client = HttpClient::new(certark::tls::pq_config(&pki.write_root(scratch.path())).unwrap());
    assert_eq!(
        get(&client, &server).await.unwrap(),
        (200, BODY.as_bytes().to_vec())
    );

    // Another root: refused.
    let other = Pki::post_quantum();
    let other_dir = tempfile::tempdir().unwrap();
    let stranger =
        HttpClient::new(certark::tls::pq_config(&other.write_root(other_dir.path())).unwrap());
    let err = get(&stranger, &server).await.unwrap_err();
    assert!(matches!(err, Error::Tls(_)), "{err}");

    // A classical server key under the trusted root: refused, because the
    // configuration accepts ML-DSA signatures only.
    let mixed = Pki::post_quantum_root_classical_leaf();
    let server = HttpsServer::start(mixed.default_server_config(), BODY.into()).await;
    let mixed_dir = tempfile::tempdir().unwrap();
    let client =
        HttpClient::new(certark::tls::pq_config(&mixed.write_root(mixed_dir.path())).unwrap());
    let err = get(&client, &server).await.unwrap_err();
    assert!(matches!(err, Error::Tls(_)), "{err}");

    // A file with no certificate is an error, not an empty trust store.
    let empty = scratch.path().join("empty.pem");
    std::fs::write(&empty, "").unwrap();
    assert!(certark::tls::pq_config(&empty).is_err());
    assert!(certark::tls::pq_config(&scratch.path().join("missing.pem")).is_err());
}

#[tokio::test]
async fn the_public_configuration_talks_to_classical_and_post_quantum_servers() {
    // A classical chain, as Let's Encrypt serves today.
    let classical = Pki::classical();
    let server = HttpsServer::start(classical.default_server_config(), BODY.into()).await;
    let client =
        HttpClient::new(certark::tls::public_config_with_roots(roots(&classical)).unwrap());
    assert_eq!(
        get(&client, &server).await.unwrap(),
        (200, BODY.as_bytes().to_vec())
    );

    // An untrusted chain: refused.
    let stranger =
        HttpClient::new(certark::tls::public_config_with_roots(roots(&Pki::classical())).unwrap());
    let err = get(&stranger, &server).await.unwrap_err();
    assert!(matches!(err, Error::Tls(_)), "{err}");

    // The same configuration also completes a handshake with a server
    // that allows only hybrid key exchange and ML-DSA signatures.
    let post_quantum = Pki::post_quantum();
    let server = HttpsServer::start(post_quantum.pq_server_config(), BODY.into()).await;
    let client =
        HttpClient::new(certark::tls::public_config_with_roots(roots(&post_quantum)).unwrap());
    assert_eq!(get(&client, &server).await.unwrap().0, 200);
}

#[tokio::test]
async fn only_https_urls_are_requested() {
    for url in [
        "http://127.0.0.1/directory",
        "https://user:pass@127.0.0.1/directory",
        "https://127.0.0.1/directory#fragment",
        "ftp://127.0.0.1/directory",
        "https:///directory",
        "",
    ] {
        assert!(AcmeUrl::parse(url).is_err(), "accepted {url:?}");
    }
}

/// Reads the Let's Encrypt staging directory with the operating system's
/// roots. It sends one GET and nothing else. Run it by hand:
/// `cargo test -p certark --test tls -- --ignored`.
#[tokio::test]
#[ignore = "talks to Let's Encrypt staging"]
async fn lets_encrypt_staging_advertises_an_mtc_profile() {
    let client = HttpClient::new(certark::tls::public_config().unwrap());
    let url = AcmeUrl::parse("https://acme-staging-v02.api.letsencrypt.org/directory").unwrap();
    let (status, body) = client.get(&url, 64 * 1024).await.unwrap();
    assert_eq!(status, 200);
    let directory: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let profiles = directory["meta"]["profiles"].as_object().unwrap();
    assert!(profiles.contains_key("mtcshortlived"), "{profiles:?}");
}
