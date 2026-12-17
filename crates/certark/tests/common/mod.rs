//! Shared test support: a test PKI, synthetic Merkle Tree Certificates, a
//! stub CA, and `arkavo-ra` running in this process over post-quantum TLS.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::missing_panics_doc
)]

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkavo_ca_api::{
    IssuanceState, IssueRequest, IssueResponse, MlDsaLevel, StatusRequest, StatusResponse, pqtls,
};
use arkavo_ra::{
    App, CaClient, CaError, Http01Client, Http01Error, Http01Outcome, OverrideResolver, Store,
    TcpHttp01, serve_with_shutdown,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use certark::{CertonlyOptions, Http01Method, Timing};
use der::asn1::{BitString, Ia5String, OctetString, Uint};
use der::oid::{AssociatedOid, ObjectIdentifier};
use der::{Decode, Encode};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_65, PKCS_ML_DSA_87,
    SignatureAlgorithm,
};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::name::Name;
use x509_cert::request::CertReq;
use x509_cert::time::{Time, Validity};

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// `arkavo-ra` always connects to port 80, so tests that answer `http-01`
/// take turns.
pub static PORT_80: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A root and a server certificate for `127.0.0.1`.
pub struct Pki {
    pub root_der: Vec<u8>,
    pub root_pem: String,
    pub server_chain: Vec<CertificateDer<'static>>,
    pub server_key_der: Vec<u8>,
}

impl Pki {
    /// ML-DSA-87 root, ML-DSA-65 server key: what `arkavo-ra` uses.
    pub fn post_quantum() -> Self {
        Self::build(&PKCS_ML_DSA_87, &PKCS_ML_DSA_65)
    }

    /// ECDSA P-256 root and server key: what a public CA uses today.
    pub fn classical() -> Self {
        Self::build(&PKCS_ECDSA_P256_SHA256, &PKCS_ECDSA_P256_SHA256)
    }

    /// ML-DSA-87 root that signed an ECDSA P-256 server key.
    pub fn post_quantum_root_classical_leaf() -> Self {
        Self::build(&PKCS_ML_DSA_87, &PKCS_ECDSA_P256_SHA256)
    }

    fn build(root_alg: &'static SignatureAlgorithm, leaf_alg: &'static SignatureAlgorithm) -> Self {
        let root_key = KeyPair::generate_for(root_alg).expect("root key");
        let mut root_params = CertificateParams::default();
        root_params.not_before = rcgen::date_time_ymd(2026, 1, 1);
        root_params.not_after = rcgen::date_time_ymd(2046, 1, 1);
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        root_params.distinguished_name = DistinguishedName::new();
        root_params
            .distinguished_name
            .push(DnType::CommonName, "certark-test-root");
        let root_cert = root_params.self_signed(&root_key).expect("root");

        let server_key = KeyPair::generate_for(leaf_alg).expect("leaf key");
        let mut server_params =
            CertificateParams::new(vec!["127.0.0.1".into()]).expect("leaf params");
        server_params.not_before = root_params.not_before;
        server_params.not_after = root_params.not_after;
        server_params.is_ca = IsCa::NoCa;
        server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        server_params.distinguished_name = DistinguishedName::new();
        server_params
            .distinguished_name
            .push(DnType::CommonName, "127.0.0.1");
        let issuer = Issuer::from_params(&root_params, &root_key);
        let server_cert = server_params.signed_by(&server_key, &issuer).expect("leaf");
        Self {
            root_der: root_cert.der().as_ref().to_vec(),
            root_pem: root_cert.pem(),
            server_chain: vec![CertificateDer::from(server_cert.der().as_ref().to_vec())],
            server_key_der: server_key.serialize_der(),
        }
    }

    pub fn server_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.server_key_der.clone()))
    }

    /// The server side of `arkavo-ra`'s TLS policy.
    pub fn pq_server_config(&self) -> Arc<ServerConfig> {
        Arc::new(
            pqtls::server_config(self.server_chain.clone(), self.server_key(), None)
                .expect("server tls"),
        )
    }

    pub fn write_root(&self, dir: &Path) -> PathBuf {
        let path = dir.join("root.pem");
        std::fs::write(&path, &self.root_pem).expect("write root");
        path
    }
}

pub fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(u8::try_from(len).expect("short"));
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(bytes.len() - 1);
        out.push(0x80 | u8::try_from(bytes.len() - first).expect("length of length"));
        out.extend_from_slice(&bytes[first..]);
    }
    out.extend_from_slice(content);
    out
}

/// The signature algorithm of a synthetic certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertAlgorithm {
    /// `id-alg-mtcProof`, parameters absent.
    MtcProof,
    /// `id-alg-mtcProof` with NULL parameters.
    MtcProofWithNull,
    /// ML-DSA-65: a classical-style X.509 signature, not an MTC.
    MlDsa65,
}

/// A synthetic certificate.
#[derive(Clone, Debug)]
pub struct CertSpec {
    pub spki_der: Vec<u8>,
    pub names: Vec<String>,
    pub not_before: u64,
    pub not_after: u64,
    pub algorithm: CertAlgorithm,
    pub serial: u64,
}

impl CertSpec {
    /// A week-long MTC for `names`, valid now.
    pub fn mtc(spki_der: &[u8], names: &[String]) -> Self {
        let now = unix_now();
        Self {
            spki_der: spki_der.to_vec(),
            names: names.to_vec(),
            not_before: now - 60,
            not_after: now + 7 * 24 * 60 * 60,
            algorithm: CertAlgorithm::MtcProof,
            serial: 0x1000_0000_0001,
        }
    }

    /// DER for an X.509 v3 certificate shaped like a standalone MTC: empty
    /// subject, critical `subjectAltName`, and an opaque value where the
    /// proof goes. The proof is not a real one.
    pub fn der(&self) -> Vec<u8> {
        let algorithm = match self.algorithm {
            CertAlgorithm::MtcProof => der_tlv(
                0x30,
                &certark::chain::ID_ALG_MTC_PROOF.to_der().expect("oid"),
            ),
            CertAlgorithm::MtcProofWithNull => {
                let mut body = certark::chain::ID_ALG_MTC_PROOF.to_der().expect("oid");
                body.extend_from_slice(&[0x05, 0x00]);
                der_tlv(0x30, &body)
            }
            CertAlgorithm::MlDsa65 => MlDsaLevel::L65.algorithm_identifier_der().to_vec(),
        };
        let serial_bytes = self.serial.to_be_bytes();
        let first = serial_bytes.iter().position(|b| *b != 0).unwrap_or(7);
        let serial = Uint::new(&serial_bytes[first..])
            .expect("serial")
            .to_der()
            .expect("serial der");
        let issuer: Name = "CN=certark test MTC CA".parse().expect("issuer");
        let san = SubjectAltName(
            self.names
                .iter()
                .map(|name| GeneralName::DnsName(Ia5String::new(name).expect("ia5")))
                .collect(),
        );
        let extension = Extension {
            extn_id: SubjectAltName::OID,
            critical: true,
            extn_value: OctetString::new(san.to_der().expect("san")).expect("san octets"),
        };
        let extensions = der_tlv(0x30, &extension.to_der().expect("extension"));
        let not_before =
            der::DateTime::from_unix_duration(Duration::from_secs(self.not_before)).expect("nb");
        let not_after =
            der::DateTime::from_unix_duration(Duration::from_secs(self.not_after)).expect("na");
        let validity = Validity::<x509_cert::certificate::Rfc5280>::new(
            Time::from(not_before),
            Time::from(not_after),
        )
        .to_der()
        .expect("validity");

        let mut tbs = Vec::new();
        tbs.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]);
        tbs.extend_from_slice(&serial);
        tbs.extend_from_slice(&algorithm);
        tbs.extend_from_slice(&issuer.to_der().expect("issuer der"));
        tbs.extend_from_slice(&validity);
        tbs.extend_from_slice(&Name::default().to_der().expect("subject"));
        tbs.extend_from_slice(&self.spki_der);
        tbs.extend_from_slice(&der_tlv(0xa3, &extensions));
        let tbs = der_tlv(0x30, &tbs);

        let proof = BitString::from_bytes(&[0x5a; 96])
            .expect("proof")
            .to_der()
            .expect("proof der");
        let mut certificate = tbs;
        certificate.extend_from_slice(&algorithm);
        certificate.extend_from_slice(&proof);
        der_tlv(0x30, &certificate)
    }

    pub fn pem(&self) -> String {
        arkavo_ca_api::keys::pem_encode("CERTIFICATE", &self.der())
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// The `SubjectPublicKeyInfo` of a DER certificate request.
pub fn csr_spki(csr_der: &[u8]) -> Vec<u8> {
    CertReq::from_der(csr_der)
        .expect("csr")
        .info
        .public_key
        .to_der()
        .expect("spki")
}

/// The public key algorithm OID of a DER certificate request.
pub fn csr_key_algorithm(csr_der: &[u8]) -> ObjectIdentifier {
    CertReq::from_der(csr_der)
        .expect("csr")
        .info
        .public_key
        .algorithm
        .oid
}

/// What the stub CA returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaMode {
    /// An MTC for the request's key and names.
    Good,
    /// The same, followed by a PEM private key block.
    AppendPrivateKey,
    /// A certificate for another name.
    WrongName,
    /// A certificate that expired yesterday.
    Expired,
    /// A certificate signed like classical X.509.
    NotMtc,
    /// A good certificate whose validity starts two seconds from now.
    StartsSoon,
    /// The CA refuses the request.
    Reject,
}

/// Stands in for `arkavo-ca`: answers `logged` to the issue request and to
/// the first `logged_polls` status requests, then `issued`.
pub struct StubCa {
    mode: CaMode,
    logged_polls: u32,
    state: Mutex<StubCaState>,
}

#[derive(Default)]
struct StubCaState {
    issues: Vec<IssueRequest>,
    by_id: HashMap<String, IssueRequest>,
    polls: HashMap<String, u32>,
}

impl StubCa {
    pub fn new(mode: CaMode, logged_polls: u32) -> Self {
        Self {
            mode,
            logged_polls,
            state: Mutex::default(),
        }
    }

    /// Every issue request received.
    pub fn issues(&self) -> Vec<IssueRequest> {
        self.state.lock().expect("lock").issues.clone()
    }

    /// Status requests received for the most recent issuance.
    pub fn status_polls(&self) -> u32 {
        let state = self.state.lock().expect("lock");
        state.polls.values().copied().max().unwrap_or(0)
    }

    fn certificate(&self, request: &IssueRequest) -> String {
        let csr = URL_SAFE_NO_PAD.decode(&request.csr).expect("csr base64url");
        let names: Vec<String> = request
            .identifiers
            .iter()
            .map(|identifier| identifier.value.clone())
            .collect();
        let mut spec = CertSpec::mtc(&csr_spki(&csr), &names);
        match self.mode {
            CaMode::WrongName => spec.names = vec!["other.example.test".into()],
            CaMode::Expired => {
                spec.not_before = unix_now() - 2 * 86_400;
                spec.not_after = unix_now() - 86_400;
            }
            CaMode::NotMtc => spec.algorithm = CertAlgorithm::MlDsa65,
            CaMode::StartsSoon => spec.not_before = unix_now() + 2,
            CaMode::Good | CaMode::AppendPrivateKey | CaMode::Reject => {}
        }
        let mut pem = spec.pem();
        if self.mode == CaMode::AppendPrivateKey {
            pem.push_str(&arkavo_ca_api::keys::pem_encode(
                "PRIVATE KEY",
                &[0x30, 0x03, 0x02, 0x01, 0x00],
            ));
        }
        pem
    }
}

impl CaClient for StubCa {
    fn issue<'a>(&'a self, request: IssueRequest) -> BoxFuture<'a, Result<IssueResponse, CaError>> {
        Box::pin(async move {
            let issuance_id = format!("iss-{}", request.request_id);
            let mut state = self.state.lock().map_err(|_| CaError::transport("lock"))?;
            state.issues.push(request.clone());
            state.by_id.insert(issuance_id.clone(), request);
            Ok(IssueResponse {
                issuance_id,
                state: if self.mode == CaMode::Reject {
                    IssuanceState::Rejected
                } else {
                    IssuanceState::Logged
                },
                serial: "0x100000000001".into(),
                log_number: Some(1),
                index: Some(0),
                retry_after: 0,
            })
        })
    }

    fn status<'a>(
        &'a self,
        request: StatusRequest,
    ) -> BoxFuture<'a, Result<StatusResponse, CaError>> {
        Box::pin(async move {
            let (issue, polls) = {
                let mut state = self.state.lock().map_err(|_| CaError::transport("lock"))?;
                let issue = state
                    .by_id
                    .get(&request.issuance_id)
                    .cloned()
                    .ok_or_else(|| CaError::transport("unknown issuance"))?;
                let polls = state.polls.entry(request.issuance_id.clone()).or_insert(0);
                *polls += 1;
                (issue, *polls)
            };
            let issued = polls > self.logged_polls;
            Ok(StatusResponse {
                state: if issued {
                    IssuanceState::Issued
                } else {
                    IssuanceState::Logged
                },
                serial: "0x100000000001".into(),
                certificate_pem: issued.then(|| self.certificate(&issue)),
                landmark_certificate_pem: None,
                not_before: None,
                not_after: None,
                detail: None,
            })
        })
    }
}

/// `arkavo-ra`'s own `http-01` client, recording the tokens it asks for.
pub struct RecordingHttp01 {
    inner: TcpHttp01<OverrideResolver>,
    tokens: Mutex<Vec<String>>,
}

impl RecordingHttp01 {
    pub fn tokens(&self) -> Vec<String> {
        self.tokens.lock().expect("lock").clone()
    }
}

impl Http01Client for RecordingHttp01 {
    fn fetch<'a>(
        &'a self,
        name: &'a str,
        token: &'a str,
    ) -> BoxFuture<'a, Result<Http01Outcome, Http01Error>> {
        self.tokens.lock().expect("lock").push(token.to_owned());
        self.inner.fetch(name, token)
    }
}

/// How the in-process `arkavo-ra` is set up.
pub struct RaSetup {
    /// `.test` names that resolve to this host.
    pub names: Vec<String>,
    pub require_pq_account_jws: bool,
    pub ca_mode: CaMode,
    pub logged_polls: u32,
}

impl RaSetup {
    pub fn new(names: &[&str]) -> Self {
        Self {
            names: names.iter().map(|name| (*name).to_owned()).collect(),
            require_pq_account_jws: false,
            ca_mode: CaMode::Good,
            logged_polls: 0,
        }
    }
}

/// `arkavo-ra` serving ACME in this process over post-quantum TLS, with its
/// real `http-01` client and a stub CA.
pub struct Ra {
    pub directory_url: String,
    pub root_path: PathBuf,
    pub ca: Arc<StubCa>,
    pub http01: Arc<RecordingHttp01>,
    shutdown: watch::Sender<bool>,
    server: tokio::task::JoinHandle<()>,
    dir: tempfile::TempDir,
}

impl Drop for Ra {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        self.server.abort();
    }
}

/// A temporary directory closed to group and others, whatever the umask.
/// certark refuses a configuration directory or a webroot below a
/// directory that group or others can write to, and with a umask of 002
/// `tempfile::tempdir()` makes exactly that.
pub fn private_tempdir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .expect("tempdir")
}

impl Ra {
    pub async fn start(setup: RaSetup) -> Self {
        let dir = private_tempdir();
        let pki = Pki::post_quantum();
        let root_path = pki.write_root(dir.path());
        let ca = Arc::new(StubCa::new(setup.ca_mode, setup.logged_polls));
        let overrides: HashMap<String, IpAddr> = setup
            .names
            .iter()
            .map(|name| (name.clone(), IpAddr::V4(Ipv4Addr::LOCALHOST)))
            .collect();
        let http01 = Arc::new(RecordingHttp01 {
            inner: TcpHttp01::new(OverrideResolver::new(overrides)),
            tokens: Mutex::default(),
        });
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("addr").port();
        let base = format!("https://127.0.0.1:{port}");
        let app = App::new(
            base.clone(),
            store,
            Arc::clone(&ca) as Arc<dyn CaClient>,
            Arc::clone(&http01) as Arc<dyn Http01Client>,
        )
        .with_require_pq_account_jws(setup.require_pq_account_jws);
        let (shutdown, shutdown_rx) = watch::channel(false);
        let tls = pki.pq_server_config();
        let server = tokio::spawn(async move {
            let _ =
                serve_with_shutdown(listener, tls, app, shutdown_rx, Duration::from_secs(1)).await;
        });
        Self {
            directory_url: format!("{base}/acme/directory"),
            root_path,
            ca,
            http01,
            shutdown,
            server,
            dir,
        }
    }

    /// Options for a standalone run against this server.
    pub fn options(&self, config_dir: &Path, names: &[&str]) -> CertonlyOptions {
        options(&self.directory_url, &self.root_path, config_dir, names)
    }
}

/// Options for a standalone run on port 80 with short polling intervals.
pub fn options(server: &str, root: &Path, config_dir: &Path, names: &[&str]) -> CertonlyOptions {
    CertonlyOptions {
        config_dir: config_dir.to_owned(),
        server: server.to_owned(),
        ca_root: Some(root.to_owned()),
        domains: names.iter().map(|name| (*name).to_owned()).collect(),
        // The wildcard addresses: macOS lets an unprivileged process bind
        // port 80 only that way.
        method: Http01Method::Standalone {
            address: None,
            port: 80,
        },
        profile: None,
        key_type: None,
        account_key_type: None,
        agree_tos: true,
        email: None,
        cert_name: None,
        timing: Timing {
            deadline: Duration::from_secs(60),
            default_poll: Duration::from_millis(200),
            min_poll: Duration::from_millis(20),
            max_poll: Duration::from_secs(2),
        },
    }
}

/// A web server on port 80 that serves files under `root`, standing in for
/// the web server a webroot run relies on.
pub struct StaticServer {
    task: tokio::task::JoinHandle<()>,
}

impl Drop for StaticServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl StaticServer {
    pub async fn start(root: &Path) -> Self {
        let listener = TcpListener::bind("0.0.0.0:80").await.expect("bind port 80");
        let root = root.to_owned();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let root = root.clone();
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut chunk = [0u8; 512];
                    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                        match stream.read(&mut chunk).await {
                            Ok(read) if read > 0 => head.extend_from_slice(&chunk[..read]),
                            _ => return,
                        }
                    }
                    let text = String::from_utf8_lossy(&head);
                    let path = text.split(' ').nth(1).unwrap_or("/");
                    let file = root.join(path.trim_start_matches('/'));
                    let response = match std::fs::read(&file) {
                        Ok(body) if !path.contains("..") => {
                            let mut response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            )
                            .into_bytes();
                            response.extend_from_slice(&body);
                            response
                        }
                        _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec(),
                    };
                    let _ = stream.write_all(&response).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self { task }
    }
}

/// The path of the temporary directory a harness owns, for tests that need
/// scratch space beside it.
impl Ra {
    pub fn scratch(&self) -> &Path {
        self.dir.path()
    }
}

/// Reads one DER element: tag, content and what follows it.
pub fn read_tlv(input: &[u8]) -> (u8, &[u8], &[u8]) {
    let tag = input[0];
    let (len, header) = if input[1] < 0x80 {
        (usize::from(input[1]), 2)
    } else {
        let count = usize::from(input[1] & 0x7f);
        let mut len = 0usize;
        for byte in &input[2..2 + count] {
            len = (len << 8) | usize::from(*byte);
        }
        (len, 2 + count)
    };
    (tag, &input[header..header + len], &input[header + len..])
}

/// The DER of the one `PRIVATE KEY` block in `pem`.
pub fn private_key_der(pem: &str) -> Vec<u8> {
    assert_eq!(pem.matches("-----BEGIN ").count(), 1, "one PEM block");
    let blocks = arkavo_ca_api::keys::pem_decode_all(pem, "PRIVATE KEY").expect("pem");
    assert_eq!(blocks.len(), 1, "one PRIVATE KEY block");
    blocks[0].clone()
}

/// Decodes PKCS#8 by hand and returns the tag and length of the RFC 9881
/// private key CHOICE: `0x80` is `seed`, `0x04` is `expandedKey`, `0x30` is
/// `both`. Also returns the public key algorithm OID.
pub fn pkcs8_private_key_form(pem: &str) -> (u8, usize, ObjectIdentifier) {
    let der = private_key_der(pem);
    let (tag, body, rest) = read_tlv(&der);
    assert_eq!(tag, 0x30, "PrivateKeyInfo is a SEQUENCE");
    assert!(rest.is_empty(), "nothing after PrivateKeyInfo");
    let (tag, version, body) = read_tlv(body);
    assert_eq!((tag, version), (0x02, &[0u8][..]), "version 0");
    let (tag, algorithm, body) = read_tlv(body);
    assert_eq!(tag, 0x30, "AlgorithmIdentifier");
    let (tag, oid, parameters) = read_tlv(algorithm);
    assert_eq!(tag, 0x06, "algorithm OID");
    assert!(parameters.is_empty(), "ML-DSA has no parameters");
    let (tag, private_key, _) = read_tlv(body);
    assert_eq!(tag, 0x04, "privateKey is an OCTET STRING");
    let (choice, content, rest) = read_tlv(private_key);
    assert!(rest.is_empty(), "nothing after the private key CHOICE");
    (
        choice,
        content.len(),
        ObjectIdentifier::from_bytes(oid).expect("oid"),
    )
}

/// Every file named `name` under `root`, without following symlinks.
pub fn find_files(root: &Path, name: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let kind = entry.file_type().expect("file type");
            if kind.is_dir() {
                pending.push(path);
            } else if kind.is_file() && entry.file_name().to_string_lossy() == name {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// Permission bits of a path, not following a symlink.
pub fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    path.symlink_metadata()
        .expect("metadata")
        .permissions()
        .mode()
        & 0o7777
}

impl Pki {
    /// A TLS 1.3 server with the library's default algorithms, as a public
    /// ACME server has today.
    pub fn default_server_config(&self) -> Arc<ServerConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("versions")
                .with_no_client_auth()
                .with_single_cert(self.server_chain.clone(), self.server_key())
                .expect("server certificate"),
        )
    }
}

/// An HTTPS server on `127.0.0.1` that answers every request with one JSON
/// body.
pub struct HttpsServer {
    pub base: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for HttpsServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl HttpsServer {
    pub async fn start(tls: Arc<ServerConfig>, body: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let acceptor = tokio_rustls::TlsAcceptor::from(tls);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let (acceptor, body) = (acceptor.clone(), body.clone());
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let mut head = Vec::new();
                    let mut chunk = [0u8; 512];
                    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                        match stream.read(&mut chunk).await {
                            Ok(read) if read > 0 => head.extend_from_slice(&chunk[..read]),
                            _ => return,
                        }
                    }
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self {
            base: format!("https://127.0.0.1:{port}"),
            task,
        }
    }
}
