//! End-to-end: `arkavo-acme issue`, driven through the parsed command line,
//! against an in-process `arkavo-ra` with an ML-DSA TLS leaf under a private
//! root and post-quantum-only key exchange.
//!
//! The RA's CA is a stub that records the issue request and returns a fixed
//! PEM. The RA's http-01 fetch is pointed at the client's listener or webroot;
//! one test uses the RA's real fetcher, which always dials TCP port 80.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arkavo_acme::{CHAIN_FILE, Cli, Error, Issued, KEY_FILE};
use arkavo_ca_api::{
    IssuanceState, IssueRequest, IssueResponse, Profile, StatusRequest, StatusResponse, pqtls,
};
use arkavo_ra::{
    App, CaClient, CaError, Http01Client, Http01Error, Http01Outcome, MapResolver, Store,
    TcpHttp01, serve,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::Parser as _;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ML_DSA_65, PKCS_ML_DSA_87, PublicKeyData as _,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

const NAME: &str = "mtc.example.test";

type Boxed<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What the CA stub answers to status calls.
#[derive(Clone, Copy)]
enum Ca {
    /// The certificate is there at the first call.
    Issues,
    /// The issuance stays `logged`.
    NeverIssues,
    /// `logged` until this status call (counted from 1), `rejected` from then on.
    RejectsAtStatusCall(usize),
}

/// CA stub: records issue requests and answers status calls as [`Ca`] says.
struct StubCa {
    issues: Mutex<Vec<IssueRequest>>,
    status_calls: AtomicUsize,
    pem: String,
    behaviour: Ca,
}

impl StubCa {
    fn new(behaviour: Ca) -> Self {
        Self {
            issues: Mutex::new(Vec::new()),
            status_calls: AtomicUsize::new(0),
            pem: arkavo_ca_api::keys::pem_encode("CERTIFICATE", &[0x30, 0x03, 0x02, 0x01, 0x01]),
            behaviour,
        }
    }

    fn issues(&self) -> Vec<IssueRequest> {
        self.issues.lock().expect("lock").clone()
    }
}

impl CaClient for StubCa {
    fn issue<'a>(&'a self, request: IssueRequest) -> Boxed<'a, Result<IssueResponse, CaError>> {
        Box::pin(async move {
            let issuance_id = format!("iss-{}", request.request_id);
            self.issues.lock().expect("lock").push(request);
            Ok(IssueResponse {
                issuance_id,
                state: IssuanceState::Logged,
                serial: "0x1000000000000".into(),
                log_number: Some(1),
                index: Some(0),
                retry_after: 0,
            })
        })
    }

    fn status<'a>(&'a self, _request: StatusRequest) -> Boxed<'a, Result<StatusResponse, CaError>> {
        Box::pin(async move {
            let call = self.status_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let state = match self.behaviour {
                Ca::Issues => IssuanceState::Issued,
                Ca::NeverIssues => IssuanceState::Logged,
                Ca::RejectsAtStatusCall(at) if call >= at => IssuanceState::Rejected,
                Ca::RejectsAtStatusCall(_) => IssuanceState::Logged,
            };
            let issued = state == IssuanceState::Issued;
            Ok(StatusResponse {
                state,
                serial: "0x1000000000000".into(),
                certificate_pem: issued.then(|| self.pem.clone()),
                landmark_certificate_pem: None,
                not_before: issued.then_some(1_700_000_000),
                not_after: issued.then_some(1_700_000_000 + 604_799),
                detail: (state == IssuanceState::Rejected).then(|| "policy".to_owned()),
            })
        })
    }
}

/// How the RA fetches the http-01 response in a test.
enum Fetch {
    /// GET from the client's standalone listener at this address.
    Listener(SocketAddr),
    /// Read the file the client wrote below this web root.
    Webroot(PathBuf),
    /// Answer with something that is not the key authorization.
    WrongBody,
    /// Never answer.
    Hang,
}

struct TestHttp01 {
    fetch: Fetch,
    fetched: Mutex<Vec<(String, String)>>,
}

impl TestHttp01 {
    fn new(fetch: Fetch) -> Arc<Self> {
        Arc::new(Self {
            fetch,
            fetched: Mutex::new(Vec::new()),
        })
    }

    fn fetched_names(&self) -> Vec<String> {
        let fetched = self.fetched.lock().expect("lock");
        fetched.iter().map(|(name, _)| name.clone()).collect()
    }
}

async fn get_from_listener(
    addr: SocketAddr,
    name: &str,
    token: &str,
) -> Result<Http01Outcome, Http01Error> {
    let mut stream = TcpStream::connect(addr)
        .await
        .map_err(|_| Http01Error::Connect)?;
    let request = format!(
        "GET /.well-known/acme-challenge/{token} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|_| Http01Error::Protocol)?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .await
        .map_err(|_| Http01Error::Protocol)?;
    let text = String::from_utf8(raw).map_err(|_| Http01Error::Protocol)?;
    let (head, body) = text.split_once("\r\n\r\n").ok_or(Http01Error::Protocol)?;
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or(Http01Error::Protocol)?;
    Ok(Http01Outcome::Body {
        status,
        body: body.as_bytes().to_vec(),
    })
}

impl Http01Client for TestHttp01 {
    fn fetch<'a>(
        &'a self,
        name: &'a str,
        token: &'a str,
    ) -> Boxed<'a, Result<Http01Outcome, Http01Error>> {
        self.fetched
            .lock()
            .expect("lock")
            .push((name.to_owned(), token.to_owned()));
        Box::pin(async move {
            match &self.fetch {
                Fetch::Listener(addr) => get_from_listener(*addr, name, token).await,
                Fetch::Webroot(root) => {
                    let path = root.join(".well-known/acme-challenge").join(token);
                    Ok(match std::fs::read(path) {
                        Ok(body) => Http01Outcome::Body { status: 200, body },
                        Err(_) => Http01Outcome::Body {
                            status: 404,
                            body: Vec::new(),
                        },
                    })
                }
                Fetch::WrongBody => Ok(Http01Outcome::Body {
                    status: 200,
                    body: b"not-the-key-authorization".to_vec(),
                }),
                Fetch::Hang => {
                    tokio::time::sleep(Duration::from_secs(120)).await;
                    Err(Http01Error::Timeout)
                }
            }
        })
    }
}

/// An in-process `arkavo-ra` and what a client needs to reach it.
struct Ra {
    directory: String,
    root: PathBuf,
    ca: Arc<StubCa>,
    server: tokio::task::JoinHandle<()>,
    dir: tempfile::TempDir,
}

impl Drop for Ra {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Ra {
    fn start(http01: Arc<dyn Http01Client>, ca: StubCa) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let (tls, root_pem) = ra_tls();
        let root = dir.path().join("ra-root.pem");
        std::fs::write(&root, root_pem).expect("root pem");
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let base = format!("https://{}", listener.local_addr().expect("addr"));
        let ca = Arc::new(ca);
        let ca_client: Arc<dyn CaClient> = ca.clone();
        let app = App::new(base.clone(), store, ca_client, http01);
        let server = tokio::spawn(async move {
            let _ = serve(listener, tls, app).await;
        });
        Self {
            directory: format!("{base}/acme/directory"),
            root,
            ca,
            server,
            dir,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// The flags every run needs, with the account file and output directory in the test's directory.
    fn args(&self) -> Vec<String> {
        [
            "arkavo-acme",
            "issue",
            "--server",
            &self.directory,
            "--server-root",
            &self.root.to_string_lossy(),
            "--account-file",
            &self.path("account.json").to_string_lossy(),
            "--out-dir",
            &self.path("out").to_string_lossy(),
            "--contact",
            "mailto:ops@example.test",
            "--agree-tos",
        ]
        .map(str::to_owned)
        .to_vec()
    }
}

/// ML-DSA-87 root and ML-DSA-65 leaf for 127.0.0.1, served the way `arkavo-ra` serves TLS.
fn ra_tls() -> (Arc<rustls::ServerConfig>, String) {
    let root_key = KeyPair::generate_for(&PKCS_ML_DSA_87).expect("root key");
    let mut root_params = CertificateParams::default();
    let now = time::OffsetDateTime::now_utc();
    root_params.not_before = now - time::Duration::hours(1);
    root_params.not_after = now + time::Duration::days(1);
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    root_params.distinguished_name = DistinguishedName::new();
    root_params
        .distinguished_name
        .push(DnType::CommonName, "arkavo-acme-test-root");
    let root_cert = root_params.self_signed(&root_key).expect("root");
    let leaf_key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("leaf key");
    let mut leaf_params = CertificateParams::new(vec!["127.0.0.1".into()]).expect("leaf params");
    leaf_params.not_before = root_params.not_before;
    leaf_params.not_after = root_params.not_after;
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params.distinguished_name = DistinguishedName::new();
    let issuer = Issuer::from_params(&root_params, &root_key);
    let leaf = leaf_params.signed_by(&leaf_key, &issuer).expect("leaf");
    let chain = vec![CertificateDer::from(leaf.der().as_ref().to_vec())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let config = pqtls::server_config(chain, key, None).expect("server tls");
    (Arc::new(config), root_cert.pem())
}

async fn free_listen_addr() -> SocketAddr {
    let probe = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    probe.local_addr().expect("addr")
}

async fn run(args: &[String], extra: &[&str]) -> Result<Issued, Error> {
    let all = args.iter().map(String::as_str).chain(extra.iter().copied());
    let cli = Cli::try_parse_from(all).expect("command line");
    arkavo_acme::run(cli).await
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o7777
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// The written key is an ML-DSA key of `algorithm`, and the request the CA got is for that key.
fn assert_key_matches_request(
    key_path: &Path,
    request: &IssueRequest,
    algorithm: &'static rcgen::SignatureAlgorithm,
) {
    let pem = std::fs::read_to_string(key_path).expect("key");
    let key = KeyPair::from_pem(&pem).expect("subscriber key");
    assert_eq!(key.algorithm(), algorithm);
    let csr = URL_SAFE_NO_PAD.decode(&request.csr).expect("csr");
    assert!(contains(&csr, &key.subject_public_key_info()));
}

fn account_json(path: &Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(path).expect("account file")).expect("json")
}

fn dir_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("read_dir")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

#[tokio::test(flavor = "multi_thread")]
async fn standalone_issues_then_reuses_the_account() {
    let listen = free_listen_addr().await;
    let http01 = TestHttp01::new(Fetch::Listener(listen));
    let ra = Ra::start(http01.clone(), StubCa::new(Ca::Issues));
    let listen_arg = listen.to_string();
    let extra = ["-d", NAME, "--http01-listen", &listen_arg];

    let first = run(&ra.args(), &extra).await.expect("first run");
    assert!(first.account_created);
    assert_eq!(first.profile.as_deref(), Some("mtc"));
    assert_eq!(first.key_path, ra.path("out").join(KEY_FILE));
    assert_eq!(first.chain_path, ra.path("out").join(CHAIN_FILE));
    assert_eq!(
        std::fs::read_to_string(&first.chain_path).expect("chain"),
        ra.ca.pem
    );
    assert_eq!(dir_names(&ra.path("out")), [CHAIN_FILE, KEY_FILE]);
    #[cfg(unix)]
    {
        assert_eq!(mode(&first.key_path), 0o600);
        assert_eq!(mode(&first.chain_path), 0o644);
        assert_eq!(mode(&ra.path("account.json")), 0o600);
    }
    let issues = ra.ca.issues();
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].profile, Profile::MtcTlsServer);
    assert_eq!(issues[0].identifiers.len(), 1);
    assert_eq!(issues[0].identifiers[0].value, NAME);
    assert_eq!(issues[0].identifiers[0].validation.method, "http-01");
    // Default parameter set.
    assert_key_matches_request(&first.key_path, &issues[0], &PKCS_ML_DSA_65);

    // The account key is an ES256 key in its own file, not the subscriber key.
    let account = account_json(&ra.path("account.json"));
    assert_eq!(account["directory"], ra.directory.as_str());
    assert_eq!(account["account_url"], first.account_url.as_str());
    assert_eq!(account["key_algorithm"], "ES256");
    let account_key = URL_SAFE_NO_PAD
        .decode(account["key_pkcs8"].as_str().expect("key"))
        .expect("base64url");
    let first_key = std::fs::read_to_string(&first.key_path).expect("key");
    assert_ne!(
        KeyPair::from_pem(&first_key).expect("key").serialize_der(),
        account_key
    );

    // The listener is gone once the run is over.
    assert!(TcpStream::connect(listen).await.is_err());

    // Second run: same account, named profile, another parameter set, new key.
    let account_before = std::fs::read(ra.path("account.json")).expect("account");
    let mut second_extra = extra.to_vec();
    second_extra.extend(["--profile", "mtc", "--key-type", "ml-dsa-44"]);
    let second = run(&ra.args(), &second_extra).await.expect("second run");
    assert!(!second.account_created);
    assert_eq!(second.account_url, first.account_url);
    assert_ne!(second.order_url, first.order_url);
    assert_eq!(
        std::fs::read(ra.path("account.json")).expect("account"),
        account_before
    );
    let issues = ra.ca.issues();
    assert_eq!(issues.len(), 2);
    assert_key_matches_request(&second.key_path, &issues[1], &rcgen::PKCS_ML_DSA_44);
    assert_ne!(
        std::fs::read_to_string(&second.key_path).expect("key"),
        first_key
    );
    assert_eq!(dir_names(&ra.path("out")), [CHAIN_FILE, KEY_FILE]);
    #[cfg(unix)]
    assert_eq!(mode(&second.key_path), 0o600);
    assert_eq!(http01.fetched_names(), [NAME, NAME]);
}

#[tokio::test(flavor = "multi_thread")]
async fn webroot_issues_two_names_with_ml_dsa_87_and_removes_the_challenge_files() {
    let webroot = tempfile::tempdir().expect("webroot");
    let http01 = TestHttp01::new(Fetch::Webroot(webroot.path().to_path_buf()));
    let ra = Ra::start(http01.clone(), StubCa::new(Ca::Issues));
    let webroot_arg = webroot.path().to_string_lossy().into_owned();
    let issued = run(
        &ra.args(),
        &[
            "-d",
            "MTC.example.test",
            "-d",
            "www.example.test",
            "--webroot",
            &webroot_arg,
            "--key-type",
            "ml-dsa-87",
        ],
    )
    .await
    .expect("issue");
    let issues = ra.ca.issues();
    assert_eq!(issues.len(), 1);
    let mut names: Vec<&str> = issues[0]
        .identifiers
        .iter()
        .map(|identifier| identifier.value.as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(names, [NAME, "www.example.test"]);
    assert_key_matches_request(&issued.key_path, &issues[0], &PKCS_ML_DSA_87);
    assert_eq!(http01.fetched_names().len(), 2);
    let challenge_dir = webroot.path().join(".well-known/acme-challenge");
    assert!(dir_names(&challenge_dir).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_profile_is_refused_before_any_order() {
    let listen = free_listen_addr().await.to_string();
    let http01 = TestHttp01::new(Fetch::WrongBody);
    let ra = Ra::start(http01.clone(), StubCa::new(Ca::Issues));
    let err = run(
        &ra.args(),
        &["-d", NAME, "--http01-listen", &listen, "--profile", "x509"],
    )
    .await
    .expect_err("refused");
    match err {
        Error::Usage(text) => assert_eq!(
            text,
            "--profile x509: not offered by the server (offered: mtc)"
        ),
        other => panic!("unexpected {other}"),
    }
    assert!(http01.fetched_names().is_empty());
    assert!(ra.ca.issues().is_empty());
    assert!(dir_names(&ra.path("out")).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_problem_document_is_reported_with_type_and_detail() {
    let listen = free_listen_addr().await.to_string();
    let ra = Ra::start(TestHttp01::new(Fetch::WrongBody), StubCa::new(Ca::Issues));
    let err = run(
        &ra.args(),
        &["-d", "*.example.test", "--http01-listen", &listen],
    )
    .await
    .expect_err("refused");
    let text = err.to_string();
    match err {
        Error::Problem { context, problem } => {
            assert_eq!(context, "creating the order");
            assert_eq!(
                problem.problem_type.as_deref(),
                Some("urn:ietf:params:acme:error:rejectedIdentifier")
            );
            let detail = problem.detail.expect("detail");
            assert!(!detail.is_empty());
            assert!(text.starts_with(
                "creating the order: ACME problem urn:ietf:params:acme:error:rejectedIdentifier: "
            ));
            assert!(text.contains(&detail));
        }
        other => panic!("unexpected {other}"),
    }
    assert!(ra.ca.issues().is_empty());
    assert!(dir_names(&ra.path("out")).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_validation_names_the_identifier_and_writes_nothing() {
    let listen = free_listen_addr().await;
    let ra = Ra::start(TestHttp01::new(Fetch::WrongBody), StubCa::new(Ca::Issues));
    let listen_arg = listen.to_string();
    let err = run(&ra.args(), &["-d", NAME, "--http01-listen", &listen_arg])
        .await
        .expect_err("refused");
    match &err {
        Error::Authorization {
            identifier,
            problem,
        } => {
            assert_eq!(identifier, NAME);
            let problem = problem.as_ref().expect("problem");
            let problem_type = problem.problem_type.as_deref().expect("type");
            assert!(
                problem_type.starts_with("urn:ietf:params:acme:error:"),
                "{problem_type}"
            );
            assert!(err.to_string().contains(problem_type));
        }
        other => panic!("unexpected {other}"),
    }
    assert!(ra.ca.issues().is_empty());
    assert!(dir_names(&ra.path("out")).is_empty());
    assert!(TcpStream::connect(listen).await.is_err());
    // The account was created and kept; the next run reuses it.
    assert!(ra.path("account.json").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn without_server_root_the_private_root_is_not_trusted() {
    let listen = free_listen_addr().await.to_string();
    let ra = Ra::start(TestHttp01::new(Fetch::WrongBody), StubCa::new(Ca::Issues));
    let mut args = ra.args();
    let at = args
        .iter()
        .position(|arg| arg == "--server-root")
        .expect("flag");
    args.drain(at..at + 2);
    let err = run(&args, &["-d", NAME, "--http01-listen", &listen])
        .await
        .expect_err("untrusted");
    match err {
        Error::Protocol { context, message } => {
            assert_eq!(context, "creating the account");
            assert!(message.contains("TLS handshake"), "{message}");
        }
        other => panic!("unexpected {other}"),
    }
    assert!(!ra.path("account.json").exists());
    assert!(dir_names(&ra.path("out")).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_file_of_another_server_is_refused() {
    let listen = free_listen_addr().await.to_string();
    let ra = Ra::start(TestHttp01::new(Fetch::WrongBody), StubCa::new(Ca::Issues));
    let other = Ra::start(TestHttp01::new(Fetch::WrongBody), StubCa::new(Ca::Issues));
    let extra = ["-d", "*.example.test", "--http01-listen", &listen];
    // Creates the account at `ra`; the order itself is refused.
    assert!(run(&ra.args(), &extra).await.is_err());
    let account_before = std::fs::read(ra.path("account.json")).expect("account");

    let mut args = other.args();
    let at = args
        .iter()
        .position(|arg| arg == "--account-file")
        .expect("flag");
    args[at + 1] = ra.path("account.json").to_string_lossy().into_owned();
    match run(&args, &extra).await.expect_err("refused") {
        Error::Account { reason, .. } => {
            assert!(reason.starts_with(&format!("belongs to {}", ra.directory)));
        }
        other => panic!("unexpected {other}"),
    }
    assert_eq!(
        std::fs::read(ra.path("account.json")).expect("account"),
        account_before
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_symlinked_account_file_is_refused_before_an_account_is_created() {
    let listen = free_listen_addr().await.to_string();
    let ra = Ra::start(TestHttp01::new(Fetch::WrongBody), StubCa::new(Ca::Issues));
    std::os::unix::fs::symlink(ra.path("elsewhere.json"), ra.path("account.json"))
        .expect("symlink");
    let err = run(&ra.args(), &["-d", NAME, "--http01-listen", &listen])
        .await
        .expect_err("refused");
    assert!(matches!(
        err,
        Error::UnsafeFile { reason, .. } if reason == "is a symbolic link"
    ));
    assert!(!ra.path("elsewhere.json").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_deadline_ends_a_validation_that_never_answers() {
    let listen = free_listen_addr().await;
    let ra = Ra::start(TestHttp01::new(Fetch::Hang), StubCa::new(Ca::Issues));
    let listen_arg = listen.to_string();
    let started = std::time::Instant::now();
    let err = run(
        &ra.args(),
        &["-d", NAME, "--http01-listen", &listen_arg, "--timeout", "5"],
    )
    .await
    .expect_err("timeout");
    assert!(matches!(err, Error::Timeout { seconds: 5, .. }), "{err}");
    assert!(started.elapsed() < Duration::from_secs(15));
    assert!(dir_names(&ra.path("out")).is_empty());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(TcpStream::connect(listen).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_deadline_ends_polling_and_the_key_is_not_written() {
    let listen = free_listen_addr().await;
    let ra = Ra::start(
        TestHttp01::new(Fetch::Listener(listen)),
        StubCa::new(Ca::NeverIssues),
    );
    let listen_arg = listen.to_string();
    let started = std::time::Instant::now();
    let err = run(
        &ra.args(),
        &["-d", NAME, "--http01-listen", &listen_arg, "--timeout", "6"],
    )
    .await
    .expect_err("timeout");
    match err {
        Error::Timeout {
            seconds,
            waiting_for,
        } => {
            assert_eq!(seconds, 6);
            assert_eq!(waiting_for, "waiting for the certificate");
        }
        other => panic!("unexpected {other}"),
    }
    assert!(started.elapsed() < Duration::from_secs(15));
    assert_eq!(ra.ca.issues().len(), 1);
    assert!(dir_names(&ra.path("out")).is_empty());
}

/// The CA refuses after the order was finalized. The RA reports that in the
/// finalize response when it learns it at once, and on the order when it
/// learns it later; both reach the user with type and detail.
#[tokio::test(flavor = "multi_thread")]
async fn a_ca_rejection_is_reported_from_finalize_and_from_the_order() {
    for (status_call, expected_context) in [
        (1, "finalizing the order"),
        // The RA asks the CA up to five times while it answers finalize.
        (6, "waiting for the certificate"),
    ] {
        let listen = free_listen_addr().await;
        let ra = Ra::start(
            TestHttp01::new(Fetch::Listener(listen)),
            StubCa::new(Ca::RejectsAtStatusCall(status_call)),
        );
        let listen_arg = listen.to_string();
        let err = run(
            &ra.args(),
            &[
                "-d",
                NAME,
                "--http01-listen",
                &listen_arg,
                "--timeout",
                "60",
            ],
        )
        .await
        .expect_err("rejected");
        let text = err.to_string();
        match err {
            Error::Problem { context, problem } => {
                assert_eq!(context, expected_context);
                assert_eq!(
                    problem.problem_type.as_deref(),
                    Some("urn:ietf:params:acme:error:serverInternal")
                );
                assert_eq!(problem.detail.as_deref(), Some("CA rejected"));
                assert!(text.contains("urn:ietf:params:acme:error:serverInternal: CA rejected"));
            }
            other => panic!("status call {status_call}: unexpected {other}"),
        }
        assert_eq!(ra.ca.issues().len(), 1);
        assert!(dir_names(&ra.path("out")).is_empty());
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn the_account_file_directory_is_created_before_the_account() {
    let listen = free_listen_addr().await;
    let ra = Ra::start(
        TestHttp01::new(Fetch::Listener(listen)),
        StubCa::new(Ca::Issues),
    );
    let mut args = ra.args();
    let at = args
        .iter()
        .position(|arg| arg == "--account-file")
        .expect("flag");
    let account_file = ra.path("state/acme/account.json");
    args[at + 1] = account_file.to_string_lossy().into_owned();
    let listen_arg = listen.to_string();
    let issued = run(&args, &["-d", NAME, "--http01-listen", &listen_arg])
        .await
        .expect("issue");
    assert!(issued.account_created);
    assert_eq!(mode(&account_file), 0o600);
    assert_eq!(mode(&ra.path("state/acme")) & 0o077, 0);
}

/// The RA's own http-01 fetcher always dials TCP port 80, so this run uses the
/// client's default listener address. Binding port 80 needs the privilege
/// described in the README.
#[tokio::test(flavor = "multi_thread")]
async fn default_listener_on_port_80_with_the_ra_fetcher() {
    let resolver = MapResolver::new(NAME, IpAddr::V4(Ipv4Addr::LOCALHOST));
    let ra = Ra::start(Arc::new(TcpHttp01::new(resolver)), StubCa::new(Ca::Issues));
    let issued = run(&ra.args(), &["-d", NAME]).await.expect("issue");
    let issues = ra.ca.issues();
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].identifiers[0].validation.method, "http-01");
    assert_key_matches_request(&issued.key_path, &issues[0], &PKCS_ML_DSA_65);
    assert_eq!(
        std::fs::read_to_string(&issued.chain_path).expect("chain"),
        ra.ca.pem
    );
}
