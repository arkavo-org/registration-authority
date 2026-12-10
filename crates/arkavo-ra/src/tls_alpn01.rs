//! `tls-alpn-01` validation (`RFC 8737`) over TCP port 443 with SNI `<domain>`
//! and ALPN `acme-tls/1`.
//!
//! Reuses `http01::ResolveName` (including `SystemResolver` SSRF non-global IP
//! blocking and `OverrideResolver` for local testbeds), `spawn_blocking` DNS
//! with timeout, and an overall 15 s deadline. Never logs tokens, key
//! authorizations, or challenge digests.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arkavo_ca_api::pqtls;
use der::asn1::OctetString;
use der::oid::{AssociatedOid, ObjectIdentifier};
use der::{AnyRef, Decode, Encode};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs as rustls_aws};
use rustls::pki_types::{
    CertificateDer, ServerName, SignatureVerificationAlgorithm, SubjectPublicKeyInfoDer, UnixTime,
};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use x509_cert::Certificate;
use x509_cert::certificate::Version;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, SubjectAltName};

use crate::http01::{Http01Error, ResolveName};

/// Boxed send future used by [`TlsAlpn01Client`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

const TLS_ALPN01_PORT: u16 = 443;
const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";
const OVERALL_TIMEOUT: Duration = Duration::from_secs(15);
const DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// `id-pe-acmeIdentifier` (`1.3.6.1.5.5.7.1.31`, `RFC 8737` §3).
pub(crate) const OID_PE_ACME_IDENTIFIER: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.31");

/// Failure performing `tls-alpn-01` validation. Display text never includes challenge secrets.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TlsAlpn01Error {
    /// The domain did not resolve to an allowed address (or was blocked by SSRF rules).
    #[error("name resolution failed")]
    Resolve,
    /// TCP connection failed.
    #[error("connection failed")]
    Connect,
    /// DNS, TCP, or TLS handshake timed out.
    #[error("timed out")]
    Timeout,
    /// TLS handshake failed.
    #[error("tls handshake failed")]
    Tls,
    /// Peer did not negotiate ALPN `acme-tls/1`.
    #[error("acme-tls/1 ALPN not negotiated")]
    AlpnMismatch,
    /// Peer certificate failed `RFC 8737` §3 structural, SAN, validity, or criticality checks.
    #[error("invalid tls-alpn-01 certificate")]
    InvalidCert,
    /// Peer certificate's `id-pe-acmeIdentifier` digest did not match `SHA-256(keyAuthorization)`.
    #[error("acmeIdentifier digest mismatch")]
    DigestMismatch,
}

/// Performs `RFC 8737` `tls-alpn-01` challenge verification.
pub trait TlsAlpn01Client: Send + Sync {
    /// Connects to `domain` on TCP port 443 with SNI `domain` and ALPN `acme-tls/1`,
    /// verifying that the peer presents a self-signed certificate matching `domain`
    /// and critical `id-pe-acmeIdentifier` equal to `expected_digest`.
    fn verify<'a>(
        &'a self,
        domain: &'a str,
        expected_digest: [u8; 32],
    ) -> BoxFuture<'a, Result<(), TlsAlpn01Error>>;
}

/// Production Tokio + rustls implementation of [`TlsAlpn01Client`].
pub struct TcpTlsAlpn01<R> {
    resolver: Arc<R>,
    port: u16,
    overall_timeout: Duration,
}

impl<R: ResolveName> TcpTlsAlpn01<R> {
    /// Creates a `tls-alpn-01` validator that resolves names via `resolver` and connects on TCP port 443.
    pub fn new(resolver: R) -> Self {
        Self {
            resolver: Arc::new(resolver),
            port: TLS_ALPN01_PORT,
            overall_timeout: OVERALL_TIMEOUT,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_timeout(mut self, overall_timeout: Duration) -> Self {
        self.overall_timeout = overall_timeout;
        self
    }
}

impl<R: ResolveName + 'static> TlsAlpn01Client for TcpTlsAlpn01<R> {
    fn verify<'a>(
        &'a self,
        domain: &'a str,
        expected_digest: [u8; 32],
    ) -> BoxFuture<'a, Result<(), TlsAlpn01Error>> {
        Box::pin(async move { self.verify_inner(domain, expected_digest).await })
    }
}

impl<R: ResolveName + 'static> TcpTlsAlpn01<R> {
    async fn verify_inner(
        &self,
        domain: &str,
        expected_digest: [u8; 32],
    ) -> Result<(), TlsAlpn01Error> {
        if domain.is_empty()
            || domain.len() > 253
            || !domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return Err(TlsAlpn01Error::InvalidCert);
        }
        let server_name =
            ServerName::try_from(domain.to_owned()).map_err(|_| TlsAlpn01Error::InvalidCert)?;
        let overall = self.overall_timeout;
        let dns_limit = DNS_TIMEOUT.min(overall);
        let port = self.port;
        timeout(overall, async {
            let resolver = Arc::clone(&self.resolver);
            let host = domain.to_owned();
            let resolve_fut = tokio::task::spawn_blocking(move || resolver.resolve(&host));
            let ip = match timeout(dns_limit, resolve_fut).await {
                Ok(Ok(Ok(ip))) => ip,
                Ok(Ok(Err(Http01Error::Timeout))) => return Err(TlsAlpn01Error::Timeout),
                Ok(Ok(Err(_))) | Ok(Err(_)) => return Err(TlsAlpn01Error::Resolve),
                Err(_) => return Err(TlsAlpn01Error::Timeout),
            };
            let tcp = TcpStream::connect(SocketAddr::new(ip, port))
                .await
                .map_err(|_| TlsAlpn01Error::Connect)?;

            let failure = Arc::new(Mutex::new(None::<TlsAlpn01Error>));
            let verifier = Arc::new(Alpn01CertVerifier::new(
                domain.to_owned(),
                expected_digest,
                Arc::clone(&failure),
            ));
            let mut config =
                ClientConfig::builder_with_provider(Arc::new(alpn01_crypto_provider()))
                    .with_safe_default_protocol_versions()
                    .map_err(|_| TlsAlpn01Error::Tls)?
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_no_client_auth();
            config.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];

            let connector = TlsConnector::from(Arc::new(config));
            let tls_stream = match connector.connect(server_name, tcp).await {
                Ok(stream) => stream,
                Err(_) => {
                    if let Ok(guard) = failure.lock()
                        && let Some(err) = guard.clone()
                    {
                        return Err(err);
                    }
                    return Err(TlsAlpn01Error::Tls);
                }
            };
            if tls_stream.get_ref().1.alpn_protocol() != Some(ACME_TLS_ALPN) {
                return Err(TlsAlpn01Error::AlpnMismatch);
            }
            Ok(())
        })
        .await
        .map_err(|_| TlsAlpn01Error::Timeout)?
    }
}

fn alpn01_crypto_provider() -> CryptoProvider {
    let mut base = rustls_aws::default_provider();
    // Include hybrid PQ groups alongside standard groups so both PQ and classical
    // tls-alpn-01 validation responders can complete the handshake.
    let mut groups = vec![
        rustls_aws::kx_group::X25519MLKEM768,
        rustls_aws::kx_group::MLKEM1024,
    ];
    for g in base.kx_groups {
        if !groups.iter().any(|existing| existing.name() == g.name()) {
            groups.push(g);
        }
    }
    base.kx_groups = groups;
    base
}

struct Alpn01CertVerifier {
    domain: String,
    expected_digest: [u8; 32],
    failure: Arc<Mutex<Option<TlsAlpn01Error>>>,
    pq_algs: WebPkiSupportedAlgorithms,
    classical_algs: WebPkiSupportedAlgorithms,
    schemes: Vec<SignatureScheme>,
}

impl std::fmt::Debug for Alpn01CertVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Alpn01CertVerifier")
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

impl Alpn01CertVerifier {
    fn new(
        domain: String,
        expected_digest: [u8; 32],
        failure: Arc<Mutex<Option<TlsAlpn01Error>>>,
    ) -> Self {
        let pq_algs = pqtls::signature_algorithms();
        let classical_algs = rustls_aws::default_provider().signature_verification_algorithms;
        let mut schemes = pq_algs.supported_schemes();
        for s in classical_algs.supported_schemes() {
            if !schemes.contains(&s) {
                schemes.push(s);
            }
        }
        Self {
            domain,
            expected_digest,
            failure,
            pq_algs,
            classical_algs,
            schemes,
        }
    }

    fn record_failure(&self, err: TlsAlpn01Error) {
        if let Ok(mut guard) = self.failure.lock() {
            *guard = Some(err);
        }
    }
}

impl ServerCertVerifier for Alpn01CertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if !intermediates.is_empty() {
            self.record_failure(TlsAlpn01Error::InvalidCert);
            return Err(RustlsError::General(
                "tls-alpn-01 certificate must be self-signed without intermediates".into(),
            ));
        }
        match verify_acme_tls_cert(
            end_entity.as_ref(),
            &self.domain,
            self.expected_digest,
            now.as_secs(),
        ) {
            Ok(()) => Ok(ServerCertVerified::assertion()),
            Err(err) => {
                self.record_failure(err);
                Err(RustlsError::General(
                    "tls-alpn-01 certificate validation failed".into(),
                ))
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature_from_cert(message, cert, dss, &self.classical_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        let spki_der = extract_spki_der(cert.as_ref())
            .map_err(|_| RustlsError::General("invalid certificate SPKI".into()))?;
        let spki = SubjectPublicKeyInfoDer::from(spki_der);
        let algs = if matches!(
            dss.scheme,
            SignatureScheme::ML_DSA_44 | SignatureScheme::ML_DSA_65 | SignatureScheme::ML_DSA_87
        ) {
            &self.pq_algs
        } else {
            &self.classical_algs
        };
        rustls::crypto::verify_tls13_signature_with_raw_key(message, &spki, dss, algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

fn extract_spki_der(cert_der: &[u8]) -> Result<Vec<u8>, TlsAlpn01Error> {
    let cert = Certificate::from_der(cert_der).map_err(|_| TlsAlpn01Error::InvalidCert)?;
    cert.tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|_| TlsAlpn01Error::InvalidCert)
}

fn alg_id_inner_bytes<T: Encode>(alg: &T) -> Result<Vec<u8>, TlsAlpn01Error> {
    let der = alg.to_der().map_err(|_| TlsAlpn01Error::InvalidCert)?;
    let any = AnyRef::from_der(&der).map_err(|_| TlsAlpn01Error::InvalidCert)?;
    Ok(any.value().to_vec())
}

fn verify_tls12_signature_from_cert(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
    supported: &WebPkiSupportedAlgorithms,
) -> Result<HandshakeSignatureValid, RustlsError> {
    let parsed = Certificate::from_der(cert.as_ref())
        .map_err(|_| RustlsError::General("invalid certificate DER".into()))?;
    let spki = parsed.tbs_certificate().subject_public_key_info();
    let pk_alg = alg_id_inner_bytes(&spki.algorithm)
        .map_err(|_| RustlsError::General("invalid SPKI algorithm".into()))?;
    let Some(pub_key) = spki.subject_public_key.as_bytes() else {
        return Err(RustlsError::General("non-byte-aligned SPKI key".into()));
    };
    let candidates = supported
        .mapping
        .iter()
        .find_map(|(scheme, algs)| (*scheme == dss.scheme).then_some(*algs))
        .ok_or_else(|| RustlsError::General("unsupported TLS 1.2 signature scheme".into()))?;
    for alg in candidates {
        if alg.public_key_alg_id().as_ref() != pk_alg.as_slice() {
            continue;
        }
        return alg
            .verify_signature(pub_key, message, dss.signature())
            .map(|()| HandshakeSignatureValid::assertion())
            .map_err(|_| RustlsError::General("invalid TLS 1.2 handshake signature".into()));
    }
    Err(RustlsError::General(
        "no matching TLS 1.2 verification algorithm for certificate key".into(),
    ))
}

fn verify_self_signature(cert: &Certificate) -> Result<(), TlsAlpn01Error> {
    let tbs = cert.tbs_certificate();
    if tbs.signature() != cert.signature_algorithm() {
        return Err(TlsAlpn01Error::InvalidCert);
    }
    let spki = tbs.subject_public_key_info();
    let pk_alg = alg_id_inner_bytes(&spki.algorithm)?;
    let sig_alg = alg_id_inner_bytes(cert.signature_algorithm())?;
    let pub_key = spki
        .subject_public_key
        .as_bytes()
        .ok_or(TlsAlpn01Error::InvalidCert)?;
    let sig = cert
        .signature()
        .as_bytes()
        .ok_or(TlsAlpn01Error::InvalidCert)?;
    let tbs_der = tbs.to_der().map_err(|_| TlsAlpn01Error::InvalidCert)?;

    let pq = pqtls::signature_algorithms();
    let classical = rustls_aws::default_provider().signature_verification_algorithms;
    let all_algs = pq.all.iter().chain(classical.all.iter());
    for alg in all_algs {
        if alg.public_key_alg_id().as_ref() == pk_alg.as_slice()
            && alg.signature_alg_id().as_ref() == sig_alg.as_slice()
        {
            return verify_with_alg(*alg, pub_key, &tbs_der, sig);
        }
    }
    Err(TlsAlpn01Error::InvalidCert)
}

fn verify_with_alg(
    alg: &dyn SignatureVerificationAlgorithm,
    pub_key: &[u8],
    message: &[u8],
    sig: &[u8],
) -> Result<(), TlsAlpn01Error> {
    alg.verify_signature(pub_key, message, sig)
        .map_err(|_| TlsAlpn01Error::InvalidCert)
}

/// Validates a DER X.509 certificate per `RFC 8737` §3:
/// - v3 self-signed certificate (`issuer == subject`, valid self-signature) within its validity window
/// - single `SubjectAltName` extension with exactly one `dNSName` matching `domain`
/// - single **critical** `id-pe-acmeIdentifier` (`1.3.6.1.5.5.7.1.31`) extension
///   whose value is a DER `OCTET STRING` of 32 bytes matching `expected_digest`
/// - no unrecognized critical extensions.
pub(crate) fn verify_acme_tls_cert(
    der: &[u8],
    domain: &str,
    expected_digest: [u8; 32],
    now_unix: u64,
) -> Result<(), TlsAlpn01Error> {
    let cert = Certificate::from_der(der).map_err(|_| TlsAlpn01Error::InvalidCert)?;
    let tbs = cert.tbs_certificate();
    if tbs.version() != Version::V3 {
        return Err(TlsAlpn01Error::InvalidCert);
    }
    if tbs.issuer() != tbs.subject() {
        return Err(TlsAlpn01Error::InvalidCert);
    }
    verify_self_signature(&cert)?;
    let nb = tbs.validity().not_before.to_unix_duration().as_secs();
    let na = tbs.validity().not_after.to_unix_duration().as_secs();
    if now_unix < nb || now_unix > na {
        return Err(TlsAlpn01Error::InvalidCert);
    }
    let exts = tbs.extensions().ok_or(TlsAlpn01Error::InvalidCert)?;
    let mut saw_san = false;
    let mut acme_digest: Option<[u8; 32]> = None;

    for ext in exts {
        if ext.extn_id == SubjectAltName::OID {
            if saw_san {
                return Err(TlsAlpn01Error::InvalidCert);
            }
            saw_san = true;
            let san = SubjectAltName::from_der(ext.extn_value.as_bytes())
                .map_err(|_| TlsAlpn01Error::InvalidCert)?;
            if san.0.len() != 1 {
                return Err(TlsAlpn01Error::InvalidCert);
            }
            let GeneralName::DnsName(dns) = &san.0[0] else {
                return Err(TlsAlpn01Error::InvalidCert);
            };
            if !dns.as_str().eq_ignore_ascii_case(domain) {
                return Err(TlsAlpn01Error::InvalidCert);
            }
        } else if ext.extn_id == OID_PE_ACME_IDENTIFIER {
            if acme_digest.is_some() || !ext.critical {
                return Err(TlsAlpn01Error::InvalidCert);
            }
            let octets = OctetString::from_der(ext.extn_value.as_bytes())
                .map_err(|_| TlsAlpn01Error::InvalidCert)?;
            let slice = octets.as_bytes();
            let digest: [u8; 32] = slice.try_into().map_err(|_| TlsAlpn01Error::InvalidCert)?;
            acme_digest = Some(digest);
        } else if ext.critical
            && ext.extn_id != KeyUsage::OID
            && ext.extn_id != BasicConstraints::OID
        {
            return Err(TlsAlpn01Error::InvalidCert);
        }
    }

    if !saw_san {
        return Err(TlsAlpn01Error::InvalidCert);
    }
    let got = acme_digest.ok_or(TlsAlpn01Error::InvalidCert)?;
    if !ct_eq_32(&got, &expected_digest) {
        return Err(TlsAlpn01Error::DigestMismatch);
    }
    Ok(())
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::time::Duration;

    use aws_lc_rs::digest::{SHA256, digest};
    use der::Encode;
    use der::asn1::OctetString;
    use rcgen::{CertificateParams, CustomExtension, KeyPair, PKCS_ML_DSA_65};
    use rustls::ServerConfig;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::sign::{CertifiedKey, SingleCertAndKey};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::{
        ACME_TLS_ALPN, TcpTlsAlpn01, TlsAlpn01Client, TlsAlpn01Error, verify_acme_tls_cert,
    };
    use crate::http01::{MapResolver, SystemResolver};

    fn make_alpn01_cert(
        domains: Vec<String>,
        digest_bytes: Option<Vec<u8>>,
        critical: bool,
    ) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), String> {
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65).map_err(|e| e.to_string())?;
        let mut params = CertificateParams::new(domains).map_err(|e| e.to_string())?;
        if let Some(raw) = digest_bytes {
            let octets = OctetString::new(raw)
                .map_err(|e| e.to_string())?
                .to_der()
                .map_err(|e| e.to_string())?;
            let mut ext = CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 31], octets);
            ext.set_criticality(critical);
            params.custom_extensions.push(ext);
        }
        let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
        let cert_der = CertificateDer::from(cert.der().as_ref().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        Ok((cert_der, key_der))
    }

    async fn spawn_alpn_responder(
        provider: rustls::crypto::CryptoProvider,
        versions: &[&'static rustls::SupportedProtocolVersion],
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
        alpn: Vec<Vec<u8>>,
    ) -> Result<(u16, tokio::task::JoinHandle<()>), String> {
        let signing_key = provider
            .key_provider
            .load_private_key(key)
            .map_err(|e| e.to_string())?;
        let certified = CertifiedKey::new(vec![cert], signing_key);
        let mut server_cfg = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
        server_cfg.alpn_protocols = alpn;
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(stream).await;
                });
            }
        });
        Ok((port, task))
    }

    #[tokio::test]
    async fn tls_alpn01_validates_positive_and_rejects_negative_cases() -> Result<(), String> {
        let key_auth = b"token-secret.account-thumb";
        let expected: [u8; 32] = digest(&SHA256, key_auth)
            .as_ref()
            .try_into()
            .map_err(|_| "sha256 len")?;

        // 1. Positive case (ML-DSA-65 TLS 1.3): matching SAN, critical id-pe-acmeIdentifier, ALPN acme-tls/1.
        let (cert, key) = make_alpn01_cert(
            vec!["alpn.example.test".into()],
            Some(expected.to_vec()),
            true,
        )?;
        let (port, task) = spawn_alpn_responder(
            arkavo_ca_api::pqtls::provider(),
            &[&rustls::version::TLS13],
            cert,
            key,
            vec![ACME_TLS_ALPN.to_vec()],
        )
        .await?;
        let client = TcpTlsAlpn01::new(MapResolver::new(
            "alpn.example.test",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ))
        .with_port(port)
        .with_timeout(Duration::from_secs(5));
        client
            .verify("alpn.example.test", expected)
            .await
            .map_err(|e| e.to_string())?;
        task.abort();

        // 2. Non-critical id-pe-acmeIdentifier MUST be rejected.
        let (non_crit_cert, non_crit_key) = make_alpn01_cert(
            vec!["alpn.example.test".into()],
            Some(expected.to_vec()),
            false,
        )?;
        let (port, task) = spawn_alpn_responder(
            arkavo_ca_api::pqtls::provider(),
            &[&rustls::version::TLS13],
            non_crit_cert,
            non_crit_key,
            vec![ACME_TLS_ALPN.to_vec()],
        )
        .await?;
        let client = TcpTlsAlpn01::new(MapResolver::new(
            "alpn.example.test",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ))
        .with_port(port);
        assert_eq!(
            client.verify("alpn.example.test", expected).await,
            Err(TlsAlpn01Error::InvalidCert)
        );
        task.abort();

        // 3. Wrong digest MUST be rejected with DigestMismatch.
        let wrong = [0x42u8; 32];
        let (wrong_cert, wrong_key) =
            make_alpn01_cert(vec!["alpn.example.test".into()], Some(wrong.to_vec()), true)?;
        let (port, task) = spawn_alpn_responder(
            arkavo_ca_api::pqtls::provider(),
            &[&rustls::version::TLS13],
            wrong_cert,
            wrong_key,
            vec![ACME_TLS_ALPN.to_vec()],
        )
        .await?;
        let client = TcpTlsAlpn01::new(MapResolver::new(
            "alpn.example.test",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ))
        .with_port(port);
        assert_eq!(
            client.verify("alpn.example.test", expected).await,
            Err(TlsAlpn01Error::DigestMismatch)
        );
        task.abort();

        // 4. Wrong ALPN (http/1.1 instead of acme-tls/1) MUST be rejected.
        let (alpn_cert, alpn_key) = make_alpn01_cert(
            vec!["alpn.example.test".into()],
            Some(expected.to_vec()),
            true,
        )?;
        let (port, task) = spawn_alpn_responder(
            arkavo_ca_api::pqtls::provider(),
            &[&rustls::version::TLS13],
            alpn_cert,
            alpn_key,
            vec![b"http/1.1".to_vec()],
        )
        .await?;
        let client = TcpTlsAlpn01::new(MapResolver::new(
            "alpn.example.test",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ))
        .with_port(port);
        let err = client
            .verify("alpn.example.test", expected)
            .await
            .err()
            .ok_or("expected ALPN failure")?;
        assert!(matches!(
            err,
            TlsAlpn01Error::AlpnMismatch | TlsAlpn01Error::Tls
        ));
        task.abort();

        // 5. Multiple SANs, wrong SAN, or tampered self-signature MUST be rejected.
        let (multi_san, _) = make_alpn01_cert(
            vec!["alpn.example.test".into(), "extra.example.test".into()],
            Some(expected.to_vec()),
            true,
        )?;
        let now = crate::util::try_unix_now().unwrap_or(1_797_000_000);
        assert_eq!(
            verify_acme_tls_cert(multi_san.as_ref(), "alpn.example.test", expected, now),
            Err(TlsAlpn01Error::InvalidCert)
        );
        let (wrong_san, _) = make_alpn01_cert(
            vec!["other.example.test".into()],
            Some(expected.to_vec()),
            true,
        )?;
        assert_eq!(
            verify_acme_tls_cert(wrong_san.as_ref(), "alpn.example.test", expected, now),
            Err(TlsAlpn01Error::InvalidCert)
        );
        let (good_cert, _) = make_alpn01_cert(
            vec!["alpn.example.test".into()],
            Some(expected.to_vec()),
            true,
        )?;
        let mut tampered = good_cert.as_ref().to_vec();
        if let Some(last) = tampered.last_mut() {
            *last ^= 0xFF;
        }
        assert_eq!(
            verify_acme_tls_cert(&tampered, "alpn.example.test", expected, now),
            Err(TlsAlpn01Error::InvalidCert)
        );

        // 6. SystemResolver SSRF blocks loopback/private/link-local targets on tls-alpn-01.
        let ssrf_client = TcpTlsAlpn01::new(SystemResolver);
        assert_eq!(
            ssrf_client.verify("localhost", expected).await,
            Err(TlsAlpn01Error::Resolve)
        );

        // 7. Classical ECDSA P-256 tls-alpn-01 cert works over TLS 1.3.
        let ec_key =
            KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
        let mut ec_params =
            CertificateParams::new(vec!["ec.example.test".into()]).map_err(|e| e.to_string())?;
        let octets = OctetString::new(expected.to_vec())
            .map_err(|e| e.to_string())?
            .to_der()
            .map_err(|e| e.to_string())?;
        let mut ext = CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 31], octets);
        ext.set_criticality(true);
        ec_params.custom_extensions.push(ext);
        let ec_cert = ec_params.self_signed(&ec_key).map_err(|e| e.to_string())?;
        let ec_cert_der = CertificateDer::from(ec_cert.der().as_ref().to_vec());
        let ec_key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ec_key.serialize_der()));

        let (ec_port, ec_task) = spawn_alpn_responder(
            rustls::crypto::aws_lc_rs::default_provider(),
            &[&rustls::version::TLS13],
            ec_cert_der,
            ec_key_der,
            vec![ACME_TLS_ALPN.to_vec()],
        )
        .await?;
        let ec_client = TcpTlsAlpn01::new(MapResolver::new(
            "ec.example.test",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ))
        .with_port(ec_port);
        ec_client
            .verify("ec.example.test", expected)
            .await
            .map_err(|e| e.to_string())?;
        ec_task.abort();
        Ok(())
    }
}
