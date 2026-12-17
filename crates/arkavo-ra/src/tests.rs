#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use arkavo_ca_api::Profile;
use arkavo_ca_api::pqtls;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::CommandFactory;
use http::{Method, Request, Response, Uri};
use http_body::Body;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType,
    Error, HttpClient, Identifier, NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
    RevocationReason, RevocationRequest,
};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use rcgen::{PKCS_ML_DSA_65, PKCS_ML_DSA_87};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing_subscriber::layer::SubscriberExt;

use crate::ca::{CaClient, FakeCa};
use crate::cli::Cli;
use crate::http01::{Http01Client, MapResolver, TcpHttp01};
use crate::serve::{App, serve};
use crate::store::Store;

#[tokio::test]
async fn full_order_omitted_and_mtc_profile() {
    let harness = Harness::start(true).await;
    let (account, creds) = open_account(&harness).await;
    let (pem, url) = complete(&account, &harness, None).await;
    assert_eq!(pem, harness.fake.pem());
    let (pem_mtc, url_mtc) = complete(&account, &harness, Some("mtc")).await;
    assert_eq!(pem_mtc, harness.fake.pem());
    let issues = harness.fake.issues().expect("issues");
    assert_eq!(issues.len(), 2);
    assert_eq!(issues[0].request_id, order_id(&url));
    assert_eq!(issues[1].request_id, order_id(&url_mtc));
    for issue in &issues {
        assert_eq!(issue.profile, Profile::MtcTlsServer);
        assert!(issue.validity_hint.not_after.is_none());
        assert_eq!(issue.identifiers.len(), 1);
        assert_eq!(issue.identifiers[0].kind, "dns");
        assert_eq!(issue.identifiers[0].value, "mtc.example.test");
        assert_eq!(issue.identifiers[0].validation.method, "http-01");
    }
    let downloaded = signed_empty(
        &harness.http,
        &account,
        &creds,
        &format!("{}/acme/cert/{}", harness.base, order_id(&url)),
    )
    .await;
    assert_eq!(downloaded.status(), 200);
    assert!(
        downloaded
            .headers()
            .get_all(http::header::LINK)
            .iter()
            .all(|value| !value
                .to_str()
                .expect("Link header")
                .contains("acme-optional-alternate"))
    );
}

#[tokio::test]
async fn profile_nope_and_x509_are_malformed_and_do_not_call_ca() {
    let harness = Harness::start(false).await;
    let (account, _) = open_account(&harness).await;
    let idents = [Identifier::Dns("mtc.example.test".into())];
    for rejected in ["nope", "x509"] {
        let err = must_err(
            account
                .new_order(&NewOrder::new(&idents).profile(rejected))
                .await,
        );
        assert_problem(&err, "urn:ietf:params:acme:error:malformed");
    }
    assert!(harness.fake.issues().expect("issues").is_empty());
}

#[tokio::test]
async fn rejected_identifier_creates_no_order() {
    let harness = Harness::start(false).await;
    let (account, _) = open_account(&harness).await;
    let wild = [Identifier::Dns("*.example.test".into())];
    let err = must_err(account.new_order(&NewOrder::new(&wild)).await);
    assert_problem(&err, "urn:ietf:params:acme:error:rejectedIdentifier");
    let ip = [Identifier::Ip("127.0.0.1".parse().expect("ip"))];
    let err = must_err(account.new_order(&NewOrder::new(&ip)).await);
    assert_problem(&err, "urn:ietf:params:acme:error:rejectedIdentifier");
    assert!(harness.fake.issues().expect("issues").is_empty());
}

#[tokio::test]
async fn failed_http01_and_redirect_not_followed() {
    let harness = Harness::start(true).await;
    let (account, _) = open_account(&harness).await;
    let mut missing = new_order(&account, None).await;
    let missing_type = fail_challenge(
        &mut missing,
        &harness,
        ChallengeRoute::Body {
            status: 404,
            body: Vec::new(),
        },
    )
    .await;
    assert_eq!(missing_type, "urn:ietf:params:acme:error:incorrectResponse");
    let mut redirect = new_order(&account, None).await;
    let redirect_type = fail_challenge(
        &mut redirect,
        &harness,
        ChallengeRoute::Redirect {
            location: "http://mtc.example.test/redirect-target".into(),
        },
    )
    .await;
    assert_eq!(redirect_type, "urn:ietf:params:acme:error:connection");
    assert_eq!(harness.routes.other.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn directory_and_revocation_are_mtc_only() {
    let harness = Harness::start(true).await;
    let response = harness
        .http
        .get(&format!("{}/acme/directory", harness.base))
        .await
        .expect("directory");
    assert_eq!(response.status(), 200);
    let directory: serde_json::Value =
        serde_json::from_slice(response.body()).expect("directory json");
    assert!(directory["revokeCert"].is_null());
    assert!(directory["meta"]["profiles"].get("mtc").is_some());
    assert!(directory["meta"]["profiles"].get("x509").is_none());

    let (account, _) = open_account(&harness).await;
    let (pem, _) = complete(&account, &harness, None).await;
    let der = arkavo_ca_api::keys::pem_decode(&pem, "CERTIFICATE").expect("pem");
    let cert = CertificateDer::from(der);
    assert!(
        account
            .revoke(&RevocationRequest {
                certificate: &cert,
                reason: Some(RevocationReason::Unspecified),
            })
            .await
            .is_err()
    );
    let revoke_status = harness
        .http
        .send(
            Method::POST,
            &format!("{}/acme/revoke-cert", harness.base),
            &[],
            Vec::new(),
        )
        .await
        .expect("revoke route")
        .status();
    assert_eq!(revoke_status, 404);
}

#[tokio::test]
async fn router_directory_is_mtc_only_without_revoke_or_x509() {
    use tower::ServiceExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("ra.db")).expect("store");
    let ca: Arc<dyn CaClient> = Arc::new(FakeCa::new());
    let http01: Arc<dyn Http01Client> = Arc::new(TcpHttp01::new(MapResolver::new(
        "mtc.example.test",
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    )));
    let app = App::new("https://ra.example.test".into(), store, ca, http01);
    let router = crate::acme::router(app);

    let response = router
        .clone()
        .oneshot(
            http::Request::builder()
                .uri("/acme/directory")
                .body(axum::body::Body::empty())
                .expect("dir req"),
        )
        .await
        .expect("dir resp");
    assert_eq!(response.status(), http::StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("dir body");
    let directory: serde_json::Value = serde_json::from_slice(&bytes).expect("dir json");
    assert!(directory["revokeCert"].is_null());
    assert!(directory["newAuthz"].is_null());
    assert_eq!(
        directory["renewalInfo"],
        "https://ra.example.test/acme/renewal-info"
    );
    assert_eq!(
        directory["meta"]["profiles"],
        serde_json::json!({ "mtc": "https://ra.example.test/acme/profile/mtc" })
    );

    let mtc_profile = router
        .clone()
        .oneshot(
            http::Request::builder()
                .uri("/acme/profile/mtc")
                .body(axum::body::Body::empty())
                .expect("mtc profile req"),
        )
        .await
        .expect("mtc profile resp");
    assert_eq!(mtc_profile.status(), http::StatusCode::OK);

    let x509_profile = router
        .clone()
        .oneshot(
            http::Request::builder()
                .uri("/acme/profile/x509")
                .body(axum::body::Body::empty())
                .expect("x509 profile req"),
        )
        .await
        .expect("x509 profile resp");
    assert_eq!(x509_profile.status(), http::StatusCode::NOT_FOUND);

    let revoke = router
        .oneshot(
            http::Request::builder()
                .method("POST")
                .uri("/acme/revoke-cert")
                .body(axum::body::Body::empty())
                .expect("revoke req"),
        )
        .await
        .expect("revoke resp");
    assert_eq!(revoke.status(), http::StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn eleventh_order_is_rate_limited() {
    let harness = Harness::start(false).await;
    let (account, _) = open_account(&harness).await;
    let idents = [Identifier::Dns("mtc.example.test".into())];
    for _ in 0..10 {
        account
            .new_order(&NewOrder::new(&idents))
            .await
            .expect("order");
    }
    let err = must_err(account.new_order(&NewOrder::new(&idents)).await);
    assert_problem(&err, "urn:ietf:params:acme:error:rateLimited");
    match &err {
        Error::Api(problem) => assert_eq!(problem.status, Some(429)),
        _ => panic!("expected problem"),
    }
    assert!(harness.fake.issues().expect("issues").is_empty());
}

#[tokio::test]
async fn challenge_token_is_absent_from_tracing() {
    install_trace();
    let harness = Harness::start(true).await;
    let (account, _) = open_account(&harness).await;
    let mut order = new_order(&account, None).await;
    let (token, key_auth) = respond_http01(&mut order, &harness, None).await;
    let status = fresh_authz_status(&mut order).await;
    assert_eq!(status, AuthorizationStatus::Valid);
    let text = trace_text();
    assert!(
        text.contains("challenge.result"),
        "challenge result was not traced"
    );
    assert!(
        !text.contains(&token),
        "challenge token appeared in tracing"
    );
    assert!(
        !text.contains(&key_auth),
        "key authorization appeared in tracing"
    );
}

#[test]
fn cli_help_has_no_ca_key_flag() {
    let mut cmd = Cli::command();
    let mut buf = Vec::new();
    cmd.write_long_help(&mut buf).expect("help");
    let help = String::from_utf8(buf).expect("utf8").to_ascii_lowercase();
    let source = include_str!("cli.rs").to_ascii_lowercase();
    let needles = [
        "cosigner",
        "ca key",
        "ca-key",
        "ca_key",
        "signing key",
        "issuer key",
        "mirror key",
        "log-operator",
        "log operator",
    ];
    for needle in needles {
        assert!(!help.contains(needle), "{needle} in help");
        assert!(!source.contains(needle), "{needle} in cli.rs");
    }
    for arg in cmd.get_arguments() {
        let id = arg.get_id().as_str().to_ascii_lowercase();
        let long = arg.get_long().unwrap_or("").to_ascii_lowercase();
        let arg_help = arg
            .get_help()
            .map(ToString::to_string)
            .unwrap_or_default()
            .to_ascii_lowercase();
        for needle in needles {
            assert!(!id.contains(needle), "{needle}");
            assert!(!long.contains(needle), "{needle}");
            assert!(!arg_help.contains(needle), "{needle}");
        }
    }
}

struct Harness {
    base: String,
    server: tokio::task::JoinHandle<()>,
    http01: Option<tokio::task::JoinHandle<()>>,
    fake: Arc<FakeCa>,
    http: PqHttpsClient,
    routes: Arc<Routes>,
    _dir: tempfile::TempDir,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
        if let Some(task) = &self.http01 {
            task.abort();
        }
    }
}

impl Harness {
    async fn start(http01: bool) -> Self {
        let fake = Arc::new(FakeCa::new());
        let ca: Arc<dyn CaClient> = fake.clone();
        let http01_client: Arc<dyn Http01Client> = Arc::new(TcpHttp01::new(MapResolver::new(
            "mtc.example.test",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        )));
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let (server_config, client_config) = test_tls();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblock");
        let port = listener.local_addr().expect("addr").port();
        let base = format!("https://127.0.0.1:{port}");
        let app = App::new(base.clone(), store, ca, http01_client);
        let server = tokio::spawn(async move {
            let _ = serve(listener, server_config, app).await;
        });
        let http = PqHttpsClient {
            tls: Arc::new(client_config),
        };
        let routes = Arc::new(Routes::default());
        let http01 = if http01 {
            Some(spawn_http01(Arc::clone(&routes)).await)
        } else {
            None
        };
        let harness = Self {
            base,
            server,
            http01,
            fake,
            http,
            routes,
            _dir: dir,
        };
        wait_ready(&harness).await;
        harness
    }
}

pub(crate) fn test_tls() -> (Arc<ServerConfig>, ClientConfig) {
    let root_key = KeyPair::generate_for(&PKCS_ML_DSA_87).expect("root key");
    let mut root_params = CertificateParams::default();
    let now = time::OffsetDateTime::now_utc();
    root_params.not_before = now.checked_sub(time::Duration::hours(1)).unwrap_or(now);
    root_params.not_after = now.checked_add(time::Duration::days(1)).unwrap_or(now);
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    root_params.distinguished_name = DistinguishedName::new();
    root_params
        .distinguished_name
        .push(DnType::CommonName, "arkavo-test-root");
    let root_cert = root_params.self_signed(&root_key).expect("root");
    let server_key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("leaf key");
    let mut server_params = CertificateParams::new(vec!["127.0.0.1".into()]).expect("leaf params");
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
    let chain = vec![CertificateDer::from(server_cert.der().as_ref().to_vec())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der()));
    let server = Arc::new(pqtls::server_config(chain, key, None).expect("server tls"));
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(root_cert.der().as_ref().to_vec()))
        .expect("trust root");
    let client = pqtls::client_config(roots, None).expect("client tls");
    (server, client)
}

async fn wait_ready(harness: &Harness) {
    let url = format!("{}/acme/directory", harness.base);
    for _ in 0..100 {
        if let Ok(response) = harness.http.get(&url).await
            && response.status().is_success()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("directory did not become ready");
}

async fn open_account(harness: &Harness) -> (Account, AccountCredentials) {
    Account::builder_with_http(Box::new(PqHttp {
        client: harness.http.clone(),
    }))
    .create(
        &NewAccount {
            contact: &["mailto:ra@example.test"],
            terms_of_service_agreed: true,
            only_return_existing: false,
        },
        format!("{}/acme/directory", harness.base),
        None,
    )
    .await
    .expect("account")
}

async fn new_order(account: &Account, profile: Option<&str>) -> Order {
    let idents = [Identifier::Dns("mtc.example.test".into())];
    let order = match profile {
        Some(profile) => NewOrder::new(&idents).profile(profile),
        None => NewOrder::new(&idents),
    };
    let mut created = account.new_order(&order).await.expect("order");
    assert_eq!(
        created.state().profile.as_deref(),
        Some(profile.unwrap_or("mtc"))
    );
    created
}

async fn complete(account: &Account, harness: &Harness, profile: Option<&str>) -> (String, String) {
    let mut order = new_order(account, profile).await;
    pass_http01(&mut order, harness).await;
    let policy = RetryPolicy::new().initial_delay(Duration::from_millis(10));
    let status = order.poll_ready(&policy).await.expect("poll ready");
    assert_eq!(status, OrderStatus::Ready);
    let key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("csr key");
    let mut params = CertificateParams::new(vec!["mtc.example.test".into()]).expect("csr params");
    params.distinguished_name = DistinguishedName::new();
    let csr = params.serialize_request(&key).expect("csr");
    order
        .finalize_csr(csr.der().as_ref())
        .await
        .expect("finalize");
    let pem = order.poll_certificate(&policy).await.expect("certificate");
    (pem, order.url().to_string())
}

async fn pass_http01(order: &mut Order, harness: &Harness) {
    let _ = respond_http01(order, harness, None).await;
    assert_eq!(fresh_authz_status(order).await, AuthorizationStatus::Valid);
}

async fn fail_challenge(order: &mut Order, harness: &Harness, route: ChallengeRoute) -> String {
    let _ = respond_http01(order, harness, Some(route)).await;
    let (status, error_type) = fresh_authz(&mut *order).await;
    assert_eq!(status, AuthorizationStatus::Invalid);
    error_type
}

/// `route` replaces the key-authorization body. `None` serves the key authorization.
async fn respond_http01(
    order: &mut Order,
    harness: &Harness,
    route: Option<ChallengeRoute>,
) -> (String, String) {
    let mut auths = order.authorizations();
    let mut authz = auths
        .next()
        .await
        .expect("authorization")
        .expect("authorization");
    let mut chall = authz.challenge(ChallengeType::Http01).expect("http-01");
    let token = chall.token.clone();
    let key_auth = chall.key_authorization().as_str().to_string();
    let expect_failure = route.is_some();
    let chosen = match route {
        Some(route) => route,
        None => ChallengeRoute::Body {
            status: 200,
            body: key_auth.clone().into_bytes(),
        },
    };
    harness.routes.set(&token, chosen);
    clear_trace();
    let result = chall.set_ready().await;
    if expect_failure {
        let err = match result {
            Ok(()) => panic!("expected ACME problem"),
            Err(err) => err,
        };
        assert_problem(&err, "");
    } else {
        result.expect("set ready");
    }
    (token, key_auth)
}

async fn fresh_authz_status(order: &mut Order) -> AuthorizationStatus {
    fresh_authz(order).await.0
}

async fn fresh_authz(order: &mut Order) -> (AuthorizationStatus, String) {
    order.refresh().await.expect("refresh");
    let mut auths = order.authorizations();
    let authz = auths
        .next()
        .await
        .expect("authorization")
        .expect("authorization");
    let error_type = authz
        .challenges
        .first()
        .and_then(|c| c.error.as_ref())
        .and_then(|e| e.r#type.clone())
        .unwrap_or_default();
    (authz.status, error_type)
}

fn must_err(result: Result<Order, Error>) -> Error {
    match result {
        Ok(_) => panic!("expected ACME problem"),
        Err(err) => err,
    }
}

fn assert_problem(err: &Error, type_name: &str) {
    match err {
        Error::Api(problem) => {
            if !type_name.is_empty() {
                assert_eq!(problem.r#type.as_deref(), Some(type_name));
            }
        }
        _ => panic!("expected ACME problem"),
    }
}

fn order_id(url: &str) -> &str {
    url.rsplit('/').next().unwrap_or("")
}

async fn signed_empty(
    http: &PqHttpsClient,
    account: &Account,
    creds: &AccountCredentials,
    url: &str,
) -> Response<Vec<u8>> {
    let nonce_url = format!(
        "{}/acme/new-nonce",
        url.split("/acme/").next().unwrap_or("")
    );
    let nonce_response = http.head(&nonce_url).await.expect("nonce");
    assert_eq!(nonce_response.status(), 200);
    let nonce = nonce_response
        .headers()
        .get("replay-nonce")
        .and_then(|v| v.to_str().ok())
        .expect("replay-nonce")
        .to_string();
    let protected =
        serde_json::json!({ "alg": "ES256", "kid": account.id(), "nonce": nonce, "url": url });
    let protected_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&protected).expect("protected"));
    let input = format!("{protected_b64}.");
    let rng = SystemRandom::new();
    let key = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        creds.private_key().secret_pkcs8_der(),
    )
    .expect("account key");
    let signature = key.sign(&rng, input.as_bytes()).expect("sign");
    let body = serde_json::json!({
        "protected": protected_b64,
        "payload": "",
        "signature": URL_SAFE_NO_PAD.encode(signature.as_ref()),
    });
    http.post(
        url,
        "application/jose+json",
        serde_json::to_vec(&body).expect("body"),
    )
    .await
    .expect("post")
}

#[derive(Clone)]
enum ChallengeRoute {
    Body { status: u16, body: Vec<u8> },
    Redirect { location: String },
}

#[derive(Default)]
struct Routes {
    map: Mutex<HashMap<String, ChallengeRoute>>,
    other: AtomicUsize,
}

impl Routes {
    fn set(&self, token: &str, route: ChallengeRoute) {
        if let Ok(mut guard) = self.map.lock() {
            guard.insert(token.to_string(), route);
        }
    }
}

async fn spawn_http01(routes: Arc<Routes>) -> tokio::task::JoinHandle<()> {
    let listener = bind_port_80().await;
    tokio::spawn(async move { accept_http01(listener, routes).await })
}

async fn bind_port_80() -> TcpListener {
    let mut last = String::new();
    for _ in 0..40 {
        match TcpListener::bind("0.0.0.0:80").await {
            Ok(listener) => return listener,
            Err(err) => {
                last = err.to_string();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    panic!("failed to bind 0.0.0.0:80: {last}");
}

async fn accept_http01(listener: TcpListener, routes: Arc<Routes>) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            break;
        };
        let routes = Arc::clone(&routes);
        tokio::spawn(async move {
            let _ = handle_http01(stream, &routes).await;
        });
    }
}

async fn handle_http01(mut stream: TcpStream, routes: &Routes) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    let header_end = loop {
        if buf.len() > 8192 {
            return Ok(());
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos;
        }
    };
    let header = String::from_utf8_lossy(&buf[..header_end]);
    let path = header
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");
    if path == "/redirect-target" {
        routes.other.fetch_add(1, Ordering::SeqCst);
    }
    let response = match path.strip_prefix("/.well-known/acme-challenge/") {
        Some(token) => match routes
            .map
            .lock()
            .ok()
            .and_then(|guard| guard.get(token).cloned())
        {
            Some(ChallengeRoute::Body { status, body }) => http_bytes(status, &[], &body),
            Some(ChallengeRoute::Redirect { location }) => {
                http_bytes(302, &[("Location", location.as_str())], b"")
            }
            None => http_bytes(404, &[], b""),
        },
        None => http_bytes(404, &[], b""),
    };
    stream.write_all(&response).await?;
    Ok(())
}

fn http_bytes(status: u16, extra: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        302 => "Found",
        404 => "Not Found",
        _ => "OK",
    };
    let mut text = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in extra {
        text.push_str(&format!("{name}: {value}\r\n"));
    }
    text.push_str("\r\n");
    let mut bytes = text.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

#[derive(Clone)]
struct PqHttpsClient {
    tls: Arc<ClientConfig>,
}

impl PqHttpsClient {
    async fn send(
        &self,
        method: Method,
        url: &str,
        extra_headers: &[(http::HeaderName, http::HeaderValue)],
        body: Vec<u8>,
    ) -> Result<Response<Vec<u8>>, String> {
        let uri: Uri = url.parse().map_err(|err| format!("uri {url}: {err}"))?;
        if uri.scheme_str() != Some("https") {
            return Err(format!("non-https url: {url}"));
        }
        let authority = uri
            .authority()
            .ok_or_else(|| format!("missing authority: {url}"))?;
        let raw_host = authority.host();
        let connect_host = raw_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw_host)
            .to_owned();
        let port = authority.port_u16().unwrap_or(443);
        let path_and_query = uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);

        let mut builder = Request::builder()
            .method(method)
            .uri(path_and_query)
            .header(http::header::HOST, authority.as_str())
            .header(http::header::CONNECTION, "close");
        if !body.is_empty() {
            builder = builder.header(http::header::CONTENT_LENGTH, body.len());
        }
        for (name, value) in extra_headers {
            builder = builder.header(name.clone(), value.clone());
        }
        let request = builder
            .body(Full::new(bytes::Bytes::from(body)))
            .map_err(|err| err.to_string())?;
        let tls = Arc::clone(&self.tls);

        tokio::time::timeout(Duration::from_secs(20), async move {
            let tcp = TcpStream::connect((connect_host.as_str(), port))
                .await
                .map_err(|err| err.to_string())?;
            let server_name = ServerName::try_from(connect_host).map_err(|err| err.to_string())?;
            let tls_stream = tokio_rustls::TlsConnector::from(tls)
                .connect(server_name, tcp)
                .await
                .map_err(|err| err.to_string())?;
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
                    .await
                    .map_err(|err| err.to_string())?;
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });
            let response = match sender.send_request(request).await {
                Ok(resp) => resp,
                Err(err) => {
                    conn_task.abort();
                    return Err(err.to_string());
                }
            };
            let (parts, body) = response.into_parts();
            let collected = match body.collect().await {
                Ok(collected) => collected.to_bytes().to_vec(),
                Err(err) => {
                    conn_task.abort();
                    return Err(err.to_string());
                }
            };
            conn_task.abort();
            Ok(Response::from_parts(parts, collected))
        })
        .await
        .map_err(|_| format!("timeout: {url}"))?
    }

    async fn get(&self, url: &str) -> Result<Response<Vec<u8>>, String> {
        self.send(Method::GET, url, &[], Vec::new()).await
    }

    async fn head(&self, url: &str) -> Result<Response<Vec<u8>>, String> {
        self.send(Method::HEAD, url, &[], Vec::new()).await
    }

    async fn post(
        &self,
        url: &str,
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<Response<Vec<u8>>, String> {
        let headers = [(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_str(content_type).map_err(|err| err.to_string())?,
        )];
        self.send(Method::POST, url, &headers, body).await
    }
}

struct PqHttp {
    client: PqHttpsClient,
}

impl HttpClient for PqHttp {
    fn request(
        &self,
        req: http::Request<BodyWrapper<bytes::Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, Error>> + Send>> {
        let client = self.client.clone();
        Box::pin(async move {
            let (parts, mut body) = req.into_parts();
            let bytes = match Pin::new(&mut body)
                .poll_frame(&mut Context::from_waker(std::task::Waker::noop()))
            {
                Poll::Ready(Some(Ok(frame))) => frame.into_data().unwrap_or_default(),
                _ => bytes::Bytes::new(),
            };
            let mut extra = Vec::new();
            for (name, value) in &parts.headers {
                if name == http::header::HOST
                    || name == http::header::CONTENT_LENGTH
                    || name == http::header::TRANSFER_ENCODING
                    || name == http::header::CONNECTION
                {
                    continue;
                }
                extra.push((name.clone(), value.clone()));
            }
            let response = client
                .send(parts.method, &parts.uri.to_string(), &extra, bytes.to_vec())
                .await
                .map_err(|err| Error::Other(Box::new(std::io::Error::other(err))))?;
            let (resp_parts, payload) = response.into_parts();
            let mut out = Response::builder().status(resp_parts.status);
            for (name, value) in &resp_parts.headers {
                out = out.header(name.clone(), value.clone());
            }
            let response = out.body(BodyWrapper::from(payload)).map_err(Error::Http)?;
            Ok(BytesResponse::from(response))
        })
    }
}

fn install_trace() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let subscriber = tracing_subscriber::registry().with(TraceCapture);
        let _ = tracing::subscriber::set_global_default(subscriber);
    });
}

fn trace_log() -> &'static Mutex<String> {
    static LOG: OnceLock<Mutex<String>> = OnceLock::new();
    LOG.get_or_init(|| Mutex::new(String::new()))
}

fn clear_trace() {
    if let Ok(mut guard) = trace_log().lock() {
        guard.clear();
    }
}

fn trace_text() -> String {
    trace_log()
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or_default()
}

fn push_trace(text: &str) {
    if let Ok(mut guard) = trace_log().lock() {
        guard.push_str(text);
        guard.push('\n');
    }
}

struct TraceCapture;

impl<S> tracing_subscriber::Layer<S> for TraceCapture
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut visitor = FieldBuf::default();
        event.record(&mut visitor);
        push_trace(&format!(
            "{} {} {}",
            event.metadata().target(),
            event.metadata().name(),
            visitor.0
        ));
    }

    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        _id: &tracing::span::Id,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut visitor = FieldBuf::default();
        attrs.record(&mut visitor);
        push_trace(&format!("span {} {}", attrs.metadata().name(), visitor.0));
    }

    fn on_record(
        &self,
        _id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut visitor = FieldBuf::default();
        values.record(&mut visitor);
        push_trace(&visitor.0);
    }
}

#[derive(Default)]
struct FieldBuf(String);

impl tracing::field::Visit for FieldBuf {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let name = field.name();
        let _ = write!(&mut self.0, "{name}={value:?} ");
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        let name = field.name();
        let _ = write!(&mut self.0, "{name}={value} ");
    }
}

mod protocol_tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use arkavo_ca_api::{
        IssuanceState, IssueRequest, IssueResponse, MlDsaKey, MlDsaLevel, StatusRequest,
        StatusResponse,
    };
    use aws_lc_rs::digest::{SHA256, digest};
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
    use axum::Router;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use http::{Method, Request, StatusCode};
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, IsCa, KeyPair, KeyUsagePurpose,
        PKCS_ML_DSA_65,
    };
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::test_tls;
    use crate::ca::{BoxFuture as CaFuture, CaClient, CaError, FakeCa, HttpCa};
    use crate::http01::{BoxFuture as Http01Future, Http01Client, Http01Error, Http01Outcome};
    use crate::serve::App;
    use crate::store::Store;

    const BASE: &str = "https://ra.example.test";

    enum TestKey {
        Es256(EcdsaKeyPair),
        MlDsa(MlDsaKey),
    }

    impl TestKey {
        fn es256() -> Self {
            let rng = SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .expect("pkcs8");
            let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
                .expect("es256");
            Self::Es256(pair)
        }

        fn mldsa(level: MlDsaLevel) -> Self {
            Self::MlDsa(MlDsaKey::generate(level).expect("mldsa"))
        }

        fn alg(&self) -> &'static str {
            match self {
                Self::Es256(_) => "ES256",
                Self::MlDsa(k) => k.level().name(),
            }
        }

        fn jwk(&self) -> Value {
            match self {
                Self::Es256(k) => {
                    let pub_bytes = k.public_key().as_ref();
                    let x = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
                    let y = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);
                    json!({ "kty": "EC", "crv": "P-256", "x": x, "y": y })
                }
                Self::MlDsa(k) => {
                    let pub_b64 = URL_SAFE_NO_PAD.encode(k.public_key().raw());
                    json!({ "kty": "AKP", "alg": k.level().name(), "pub": pub_b64 })
                }
            }
        }

        fn thumbprint(&self) -> String {
            let canonical = match self {
                Self::Es256(k) => {
                    let pub_bytes = k.public_key().as_ref();
                    let x = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
                    let y = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);
                    format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#)
                }
                Self::MlDsa(k) => {
                    let pub_b64 = URL_SAFE_NO_PAD.encode(k.public_key().raw());
                    format!(
                        r#"{{"alg":"{}","kty":"AKP","pub":"{}"}}"#,
                        k.level().name(),
                        pub_b64
                    )
                }
            };
            URL_SAFE_NO_PAD.encode(digest(&SHA256, canonical.as_bytes()).as_ref())
        }

        fn sign(&self, input: &[u8]) -> Vec<u8> {
            match self {
                Self::Es256(k) => k
                    .sign(&SystemRandom::new(), input)
                    .expect("sign es256")
                    .as_ref()
                    .to_vec(),
                Self::MlDsa(k) => k.sign(input).expect("sign mldsa"),
            }
        }

        fn sign_jws_jwk(&self, url: &str, nonce: Option<&str>, payload: Option<&Value>) -> Vec<u8> {
            let mut hdr = serde_json::Map::new();
            hdr.insert("alg".into(), json!(self.alg()));
            hdr.insert("jwk".into(), self.jwk());
            hdr.insert("url".into(), json!(url));
            if let Some(nonce) = nonce {
                hdr.insert("nonce".into(), json!(nonce));
            }
            self.encode_jws(Value::Object(hdr), payload)
        }

        fn sign_jws_kid(
            &self,
            kid: &str,
            url: &str,
            nonce: Option<&str>,
            payload: Option<&Value>,
        ) -> Vec<u8> {
            let mut hdr = serde_json::Map::new();
            hdr.insert("alg".into(), json!(self.alg()));
            hdr.insert("kid".into(), json!(kid));
            hdr.insert("url".into(), json!(url));
            if let Some(nonce) = nonce {
                hdr.insert("nonce".into(), json!(nonce));
            }
            self.encode_jws(Value::Object(hdr), payload)
        }

        fn encode_jws(&self, protected: Value, payload: Option<&Value>) -> Vec<u8> {
            let protected_b64 =
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(&protected).expect("hdr"));
            let payload_b64 = match payload {
                Some(val) => URL_SAFE_NO_PAD.encode(serde_json::to_vec(val).expect("payload")),
                None => String::new(),
            };
            let signing_input = format!("{protected_b64}.{payload_b64}");
            let sig = self.sign(signing_input.as_bytes());
            serde_json::to_vec(&json!({
                "protected": protected_b64,
                "payload": payload_b64,
                "signature": URL_SAFE_NO_PAD.encode(&sig),
            }))
            .expect("jws")
        }
    }

    struct MockHttp01 {
        fetches: AtomicUsize,
        bodies: Mutex<HashMap<String, Vec<u8>>>,
    }

    impl MockHttp01 {
        fn new() -> Self {
            Self {
                fetches: AtomicUsize::new(0),
                bodies: Mutex::new(HashMap::new()),
            }
        }

        fn set_body(&self, token: &str, body: Vec<u8>) {
            self.bodies
                .lock()
                .expect("lock")
                .insert(token.to_string(), body);
        }

        fn fetch_count(&self) -> usize {
            self.fetches.load(Ordering::SeqCst)
        }
    }

    impl Http01Client for MockHttp01 {
        fn fetch<'a>(
            &'a self,
            _name: &'a str,
            token: &'a str,
        ) -> Http01Future<'a, Result<Http01Outcome, Http01Error>> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            let body = self.bodies.lock().expect("lock").get(token).cloned();
            Box::pin(async move {
                match body {
                    Some(body) => Ok(Http01Outcome::Body { status: 200, body }),
                    None => Ok(Http01Outcome::Body {
                        status: 404,
                        body: Vec::new(),
                    }),
                }
            })
        }
    }

    async fn get_nonce(router: &Router) -> String {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::HEAD)
                    .uri("/acme/new-nonce")
                    .body(axum::body::Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(http::header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers()
                .get(http::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        resp.headers()
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .expect("replay-nonce")
            .to_string()
    }

    async fn post_jose(
        router: &Router,
        path: &str,
        body: Vec<u8>,
    ) -> (StatusCode, http::HeaderMap, Vec<u8>) {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(path)
                    .header(http::header::CONTENT_TYPE, "application/jose+json")
                    .body(axum::body::Body::from(body))
                    .expect("req"),
            )
            .await
            .expect("resp");
        let status = resp.status();
        let headers = resp.headers().clone();
        assert_eq!(
            headers
                .get(http::header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            headers
                .get(http::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .expect("body")
            .to_vec();
        (status, headers, bytes)
    }

    async fn create_account(router: &Router, key: &TestKey) -> String {
        let nonce = get_nonce(router).await;
        let body = key.sign_jws_jwk(
            &format!("{BASE}/acme/new-account"),
            Some(&nonce),
            Some(&json!({"termsOfServiceAgreed": true, "contact": ["mailto:ra@example.test"]})),
        );
        let (status, headers, _) = post_jose(router, "/acme/new-account", body).await;
        assert_eq!(status, StatusCode::CREATED);
        headers
            .get(http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .expect("location")
            .to_string()
    }

    async fn create_order(
        router: &Router,
        key: &TestKey,
        kid: &str,
        domain: &str,
    ) -> (String, Value) {
        let nonce = get_nonce(router).await;
        let body = key.sign_jws_kid(
            kid,
            &format!("{BASE}/acme/new-order"),
            Some(&nonce),
            Some(&json!({"identifiers": [{"type": "dns", "value": domain}]})),
        );
        let (status, headers, bytes) = post_jose(router, "/acme/new-order", body).await;
        assert_eq!(status, StatusCode::CREATED);
        let location = headers
            .get(http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .expect("order loc")
            .to_string();
        let val: Value = serde_json::from_slice(&bytes).expect("order json");
        (location, val)
    }

    fn path_of(url: &str) -> &str {
        url.strip_prefix(BASE).expect("base prefix")
    }

    fn id_of(url: &str) -> &str {
        url.rsplit('/').next().expect("id")
    }

    fn build_csr(domain: &str) -> Vec<u8> {
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("csr key");
        let mut params = CertificateParams::new(vec![domain.into()]).expect("params");
        params.distinguished_name = DistinguishedName::new();
        params.serialize_request(&key).expect("csr").der().to_vec()
    }

    async fn pass_single_http01(
        router: &Router,
        mock: &MockHttp01,
        key: &TestKey,
        kid: &str,
        order_json: &Value,
    ) -> (String, String) {
        let authz_url = order_json["authorizations"][0].as_str().expect("authz url");
        let nonce = get_nonce(router).await;
        let body = key.sign_jws_kid(kid, authz_url, Some(&nonce), None);
        let (status, _, bytes) = post_jose(router, path_of(authz_url), body).await;
        assert_eq!(status, StatusCode::OK);
        let authz: Value = serde_json::from_slice(&bytes).expect("authz json");
        let chall_url = authz["challenges"][0]["url"].as_str().expect("chall url");
        let token = authz["challenges"][0]["token"].as_str().expect("token");
        let key_auth = format!("{token}.{}", key.thumbprint());
        mock.set_body(token, key_auth.into_bytes());

        let nonce = get_nonce(router).await;
        let body = key.sign_jws_kid(kid, chall_url, Some(&nonce), Some(&json!({})));
        let (status, _, bytes) = post_jose(router, path_of(chall_url), body).await;
        assert_eq!(status, StatusCode::OK);
        let chall: Value = serde_json::from_slice(&bytes).expect("chall json");
        assert_eq!(chall["status"], "valid");
        (authz_url.to_string(), chall_url.to_string())
    }

    #[tokio::test]
    async fn mldsa_akp_account_order_and_key_change() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let fake_ca = Arc::new(FakeCa::new());
        let mock_http01 = Arc::new(MockHttp01::new());
        let app = App::new(
            BASE.into(),
            store,
            fake_ca.clone() as Arc<dyn CaClient>,
            mock_http01.clone() as Arc<dyn Http01Client>,
        );
        let router = crate::acme::router(app);

        let key1 = TestKey::mldsa(MlDsaLevel::L65);
        let kid = create_account(&router, &key1).await;
        let (order_url, order_json) = create_order(&router, &key1, &kid, "akp.example.test").await;
        pass_single_http01(&router, &mock_http01, &key1, &kid, &order_json).await;

        // Rotate account key from ML-DSA-65 AKP to ML-DSA-87 AKP per RFC 8555 §7.3.5.
        let key2 = TestKey::mldsa(MlDsaLevel::L87);
        let kc_url = format!("{BASE}/acme/key-change");
        let inner_bytes = key2.sign_jws_jwk(
            &kc_url,
            None,
            Some(&json!({ "account": kid, "oldKey": key1.jwk() })),
        );
        let inner_val: Value = serde_json::from_slice(&inner_bytes).expect("inner");
        let nonce = get_nonce(&router).await;
        let outer = key1.sign_jws_kid(&kid, &kc_url, Some(&nonce), Some(&inner_val));
        let (status, _, _) = post_jose(&router, "/acme/key-change", outer).await;
        assert_eq!(status, StatusCode::OK);

        // Old ML-DSA-65 key is now rejected.
        let nonce = get_nonce(&router).await;
        let old_req = key1.sign_jws_kid(&kid, &order_url, Some(&nonce), None);
        let (status, _, bytes) = post_jose(&router, path_of(&order_url), old_req).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let err: Value = serde_json::from_slice(&bytes).expect("err");
        assert_eq!(err["type"], "urn:ietf:params:acme:error:unauthorized");

        // New ML-DSA-87 key finalizes order and downloads PEM.
        let finalize_url = order_json["finalize"].as_str().expect("finalize");
        let csr = build_csr("akp.example.test");
        let nonce = get_nonce(&router).await;
        let fin_body = key2.sign_jws_kid(
            &kid,
            finalize_url,
            Some(&nonce),
            Some(&json!({ "csr": URL_SAFE_NO_PAD.encode(&csr) })),
        );
        let (status, _, bytes) = post_jose(&router, path_of(finalize_url), fin_body).await;
        assert_eq!(status, StatusCode::OK);
        let fin: Value = serde_json::from_slice(&bytes).expect("fin");
        assert_eq!(fin["status"], "valid");
        let cert_url = fin["certificate"].as_str().expect("cert url");
        let nonce = get_nonce(&router).await;
        let cert_req = key2.sign_jws_kid(&kid, cert_url, Some(&nonce), None);
        let (status, _, cert_bytes) = post_jose(&router, path_of(cert_url), cert_req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            std::str::from_utf8(&cert_bytes).expect("pem"),
            fake_ca.pem()
        );
    }

    #[tokio::test]
    async fn key_change_enforces_rfc8555_url_and_collision_rules() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let app = App::new(
            BASE.into(),
            store,
            Arc::new(FakeCa::new()),
            Arc::new(MockHttp01::new()),
        );
        let router = crate::acme::router(app);

        let key_a = TestKey::es256();
        let key_b = TestKey::es256();
        let key_c = TestKey::es256();
        let acct_a = create_account(&router, &key_a).await;
        let acct_b = create_account(&router, &key_b).await;
        let kc_url = format!("{BASE}/acme/key-change");

        // Inner JWS url set to account URL instead of /acme/key-change must be rejected.
        let wrong_url_inner: Value = serde_json::from_slice(&key_c.sign_jws_jwk(
            &acct_a,
            None,
            Some(&json!({ "account": acct_a, "oldKey": key_a.jwk() })),
        ))
        .expect("inner");
        let nonce = get_nonce(&router).await;
        let body = key_a.sign_jws_kid(&acct_a, &kc_url, Some(&nonce), Some(&wrong_url_inner));
        let (status, _, bytes) = post_jose(&router, "/acme/key-change", body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let err: Value = serde_json::from_slice(&bytes).expect("err");
        assert_eq!(err["type"], "urn:ietf:params:acme:error:unauthorized");

        // Inner JWS carrying a nonce must be rejected per RFC 8555 §7.3.5.
        let nonce_inner: Value = serde_json::from_slice(&key_c.sign_jws_jwk(
            &kc_url,
            Some("forbidden-nonce"),
            Some(&json!({ "account": acct_a, "oldKey": key_a.jwk() })),
        ))
        .expect("inner");
        let nonce = get_nonce(&router).await;
        let body = key_a.sign_jws_kid(&acct_a, &kc_url, Some(&nonce), Some(&nonce_inner));
        let (status, _, _) = post_jose(&router, "/acme/key-change", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Key collision with existing account B returns 409 Conflict + Location: acct_b.
        let collide_inner: Value = serde_json::from_slice(&key_b.sign_jws_jwk(
            &kc_url,
            None,
            Some(&json!({ "account": acct_a, "oldKey": key_a.jwk() })),
        ))
        .expect("inner");
        let nonce = get_nonce(&router).await;
        let body = key_a.sign_jws_kid(&acct_a, &kc_url, Some(&nonce), Some(&collide_inner));
        let (status, headers, _) = post_jose(&router, "/acme/key-change", body).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            headers
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some(acct_b.as_str())
        );

        // Valid RFC 8555 §7.3.5 key-change to fresh key_c succeeds.
        let ok_inner: Value = serde_json::from_slice(&key_c.sign_jws_jwk(
            &kc_url,
            None,
            Some(&json!({ "account": acct_a, "oldKey": key_a.jwk() })),
        ))
        .expect("inner");
        let nonce = get_nonce(&router).await;
        let body = key_a.sign_jws_kid(&acct_a, &kc_url, Some(&nonce), Some(&ok_inner));
        let (status, _, _) = post_jose(&router, "/acme/key-change", body).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn account_deactivation_only_return_existing_and_orders_list() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let app = App::new(
            BASE.into(),
            store,
            Arc::new(FakeCa::new()),
            Arc::new(MockHttp01::new()),
        );
        let router = crate::acme::router(app);
        let key = TestKey::es256();
        let new_acct_url = format!("{BASE}/acme/new-account");

        // onlyReturnExisting before creation -> accountDoesNotExist
        let nonce = get_nonce(&router).await;
        let body = key.sign_jws_jwk(
            &new_acct_url,
            Some(&nonce),
            Some(&json!({ "onlyReturnExisting": true })),
        );
        let (status, _, bytes) = post_jose(&router, "/acme/new-account", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: Value = serde_json::from_slice(&bytes).expect("err");
        assert_eq!(
            err["type"],
            "urn:ietf:params:acme:error:accountDoesNotExist"
        );

        // Create account, then onlyReturnExisting -> 200 OK with same Location.
        let kid = create_account(&router, &key).await;
        let nonce = get_nonce(&router).await;
        let body = key.sign_jws_jwk(
            &new_acct_url,
            Some(&nonce),
            Some(&json!({ "onlyReturnExisting": true })),
        );
        let (status, headers, _) = post_jose(&router, "/acme/new-account", body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some(kid.as_str())
        );

        // Create two orders and fetch POST /acme/acct/{id}/orders.
        let (ord1, _) = create_order(&router, &key, &kid, "one.example.test").await;
        let (ord2, _) = create_order(&router, &key, &kid, "two.example.test").await;
        let orders_url = format!("{kid}/orders");
        let nonce = get_nonce(&router).await;
        let body = key.sign_jws_kid(&kid, &orders_url, Some(&nonce), None);
        let (status, _, bytes) = post_jose(&router, path_of(&orders_url), body).await;
        assert_eq!(status, StatusCode::OK);
        let list: Value = serde_json::from_slice(&bytes).expect("orders");
        let mut got: Vec<String> = list["orders"]
            .as_array()
            .expect("orders array")
            .iter()
            .map(|v| v.as_str().expect("str").to_string())
            .collect();
        got.sort();
        let mut expected = vec![ord1, ord2];
        expected.sort();
        assert_eq!(got, expected);

        // Deactivate account.
        let nonce = get_nonce(&router).await;
        let body = key.sign_jws_kid(
            &kid,
            &kid,
            Some(&nonce),
            Some(&json!({ "status": "deactivated" })),
        );
        let (status, _, bytes) = post_jose(&router, path_of(&kid), body).await;
        assert_eq!(status, StatusCode::OK);
        let acct: Value = serde_json::from_slice(&bytes).expect("acct");
        assert_eq!(acct["status"], "deactivated");

        // POST-as-GET still shows deactivated.
        let nonce = get_nonce(&router).await;
        let body = key.sign_jws_kid(&kid, &kid, Some(&nonce), None);
        let (status, _, bytes) = post_jose(&router, path_of(&kid), body).await;
        assert_eq!(status, StatusCode::OK);
        let acct: Value = serde_json::from_slice(&bytes).expect("acct");
        assert_eq!(acct["status"], "deactivated");

        // Deactivated account cannot create new orders.
        let nonce = get_nonce(&router).await;
        let body = key.sign_jws_kid(
            &kid,
            &format!("{BASE}/acme/new-order"),
            Some(&nonce),
            Some(&json!({"identifiers": [{"type": "dns", "value": "three.example.test"}]})),
        );
        let (status, _, bytes) = post_jose(&router, "/acme/new-order", body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let err: Value = serde_json::from_slice(&bytes).expect("err");
        assert_eq!(err["type"], "urn:ietf:params:acme:error:unauthorized");
    }

    #[tokio::test]
    async fn expired_order_and_expired_authz_fail_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let fake_ca = Arc::new(FakeCa::new());
        let mock_http01 = Arc::new(MockHttp01::new());
        let app = App::new(
            BASE.into(),
            store.clone(),
            fake_ca.clone() as Arc<dyn CaClient>,
            mock_http01.clone() as Arc<dyn Http01Client>,
        );
        let router = crate::acme::router(app);
        let key = TestKey::es256();
        let kid = create_account(&router, &key).await;

        // 1. Expired ready order fails finalize without calling CA.
        let (ord1_url, ord1_json) = create_order(&router, &key, &kid, "exp1.example.test").await;
        pass_single_http01(&router, &mock_http01, &key, &kid, &ord1_json).await;
        store
            .set_order_expires_for_test(id_of(&ord1_url), 1)
            .expect("expire order");

        let fin_url = ord1_json["finalize"].as_str().expect("finalize");
        let csr = build_csr("exp1.example.test");
        let nonce = get_nonce(&router).await;
        let fin_body = key.sign_jws_kid(
            &kid,
            fin_url,
            Some(&nonce),
            Some(&json!({ "csr": URL_SAFE_NO_PAD.encode(&csr) })),
        );
        let (status, _, bytes) = post_jose(&router, path_of(fin_url), fin_body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let err: Value = serde_json::from_slice(&bytes).expect("err");
        assert_eq!(err["type"], "urn:ietf:params:acme:error:orderNotReady");

        // Order GET now reflects invalid status.
        let nonce = get_nonce(&router).await;
        let body = key.sign_jws_kid(&kid, &ord1_url, Some(&nonce), None);
        let (status, _, bytes) = post_jose(&router, path_of(&ord1_url), body).await;
        assert_eq!(status, StatusCode::OK);
        let ord_state: Value = serde_json::from_slice(&bytes).expect("order");
        assert_eq!(ord_state["status"], "invalid");

        // 2. Expired pending authorization refuses challenge validation without calling http01.
        let (_ord2_url, ord2_json) = create_order(&router, &key, &kid, "exp2.example.test").await;
        let authz_url = ord2_json["authorizations"][0].as_str().expect("authz");
        let nonce = get_nonce(&router).await;
        let body = key.sign_jws_kid(&kid, authz_url, Some(&nonce), None);
        let (_, _, bytes) = post_jose(&router, path_of(authz_url), body).await;
        let authz: Value = serde_json::from_slice(&bytes).expect("authz");
        let chall_url = authz["challenges"][0]["url"].as_str().expect("chall");

        let fetches_before = mock_http01.fetch_count();
        store
            .set_authz_expires_for_test(id_of(authz_url), 1)
            .expect("expire authz");
        let nonce = get_nonce(&router).await;
        let body = key.sign_jws_kid(&kid, chall_url, Some(&nonce), Some(&json!({})));
        let (status, _, _) = post_jose(&router, path_of(chall_url), body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(mock_http01.fetch_count(), fetches_before);

        // Authz POST-as-GET reports invalid.
        let nonce = get_nonce(&router).await;
        let body = key.sign_jws_kid(&kid, authz_url, Some(&nonce), None);
        let (status, _, bytes) = post_jose(&router, path_of(authz_url), body).await;
        assert_eq!(status, StatusCode::OK);
        let authz_after: Value = serde_json::from_slice(&bytes).expect("authz");
        assert_eq!(authz_after["status"], "invalid");

        // 3. Valid authz whose expiry passes before finalize rejects finalize.
        let (_ord3_url, ord3_json) = create_order(&router, &key, &kid, "exp3.example.test").await;
        let (authz3_url, _) =
            pass_single_http01(&router, &mock_http01, &key, &kid, &ord3_json).await;
        store
            .set_authz_expires_for_test(id_of(&authz3_url), 1)
            .expect("expire authz3");
        let fin3_url = ord3_json["finalize"].as_str().expect("fin3");
        let csr3 = build_csr("exp3.example.test");
        let nonce = get_nonce(&router).await;
        let body = key.sign_jws_kid(
            &kid,
            fin3_url,
            Some(&nonce),
            Some(&json!({ "csr": URL_SAFE_NO_PAD.encode(&csr3) })),
        );
        let (status, _, bytes) = post_jose(&router, path_of(fin3_url), body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let err: Value = serde_json::from_slice(&bytes).expect("err");
        assert_eq!(err["type"], "urn:ietf:params:acme:error:orderNotReady");
        assert!(fake_ca.issues().expect("issues").is_empty());
    }

    #[tokio::test]
    async fn nonce_replay_cap_bad_alg_private_jwk_and_outer_jws() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("ra.db"))
            .expect("store")
            .with_max_nonces(4);
        let app = App::new(
            BASE.into(),
            store.clone(),
            Arc::new(FakeCa::new()),
            Arc::new(MockHttp01::new()),
        );
        let router = crate::acme::router(app);
        let key = TestKey::es256();
        let new_acct = format!("{BASE}/acme/new-account");

        // GET /acme/new-nonce returns 204 No Content with Replay-Nonce.
        let get_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/acme/new-nonce")
                    .body(axum::body::Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(get_resp.status(), StatusCode::NO_CONTENT);
        assert!(get_resp.headers().contains_key("replay-nonce"));

        // Issuing many nonces does not write to storage or evict live nonces.
        let mut issued = Vec::new();
        for _ in 0..6 {
            issued.push(get_nonce(&router).await);
        }
        assert_eq!(store.nonce_count().expect("count"), 0);

        // Consuming nonces is strictly single-use; replaying a spent nonce returns badNonce
        // and supplies a fresh Replay-Nonce header.
        let ok_req = key.sign_jws_jwk(
            &new_acct,
            Some(&issued[0]),
            Some(&json!({"termsOfServiceAgreed": true})),
        );
        let (status, _, _) = post_jose(&router, "/acme/new-account", ok_req.clone()).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(store.nonce_count().expect("count"), 1);

        let (status, headers, bytes) = post_jose(&router, "/acme/new-account", ok_req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: Value = serde_json::from_slice(&bytes).expect("err");
        assert_eq!(err["type"], "urn:ietf:params:acme:error:badNonce");
        let fresh_nonce = headers
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .expect("fresh nonce")
            .to_string();

        // Consuming up to the spent cap (4) retires gen 0 and rotates to a fresh active key,
        // while keeping outstanding live nonces from gen 0 valid across rotation.
        for n in &issued[1..4] {
            let req = key.sign_jws_jwk(
                &new_acct,
                Some(n),
                Some(&json!({"onlyReturnExisting": true})),
            );
            let (status, _, _) = post_jose(&router, "/acme/new-account", req).await;
            assert_eq!(status, StatusCode::OK);
        }
        // `fresh_nonce` was minted under gen 0 before rotation; it must STILL succeed
        // across rotation so other clients' in-flight nonces are never broken!
        let retired_ok_req = key.sign_jws_jwk(
            &new_acct,
            Some(&fresh_nonce),
            Some(&json!({"onlyReturnExisting": true})),
        );
        let (status, _, _) = post_jose(&router, "/acme/new-account", retired_ok_req.clone()).await;
        assert_eq!(status, StatusCode::OK);
        // Replaying `fresh_nonce` must still fail with badNonce.
        let (status, _, bytes) = post_jose(&router, "/acme/new-account", retired_ok_req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: Value = serde_json::from_slice(&bytes).expect("err");
        assert_eq!(err["type"], "urn:ietf:params:acme:error:badNonce");

        // Drive two more full generations (2 * 4 = 8 consumptions) to evict gen 0 cleanly.
        for _ in 0..8 {
            let n = get_nonce(&router).await;
            let req = key.sign_jws_jwk(
                &new_acct,
                Some(&n),
                Some(&json!({"onlyReturnExisting": true})),
            );
            let (status, _, _) = post_jose(&router, "/acme/new-account", req).await;
            assert_eq!(status, StatusCode::OK);
        }
        // Gen 0 is now evicted past MAX_RETIRED_NONCE_GENS (2); `issued[5]` is rejected.
        let evicted_req = key.sign_jws_jwk(
            &new_acct,
            Some(&issued[5]),
            Some(&json!({"onlyReturnExisting": true})),
        );
        let (status, headers, bytes) = post_jose(&router, "/acme/new-account", evicted_req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: Value = serde_json::from_slice(&bytes).expect("err");
        assert_eq!(err["type"], "urn:ietf:params:acme:error:badNonce");
        let post_rot_nonce = headers
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .expect("post-rotation nonce")
            .to_string();
        let ok_post_rot = key.sign_jws_jwk(
            &new_acct,
            Some(&post_rot_nonce),
            Some(&json!({"onlyReturnExisting": true})),
        );
        let (status, _, _) = post_jose(&router, "/acme/new-account", ok_post_rot).await;
        assert_eq!(status, StatusCode::OK);

        // Unsupported JWS alg ("EdDSA") returns HTTP 400 badSignatureAlgorithm.
        let nonce = get_nonce(&router).await;
        let bad_alg_hdr = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "alg": "EdDSA",
                "jwk": { "kty": "OKP", "crv": "Ed25519", "x": "AAAA" },
                "nonce": nonce,
                "url": new_acct,
            }))
            .expect("hdr"),
        );
        let bad_alg_body = serde_json::to_vec(&json!({
            "protected": bad_alg_hdr,
            "payload": URL_SAFE_NO_PAD.encode(b"{}"),
            "signature": "AAAA",
        }))
        .expect("body");
        let (status, _, bytes) = post_jose(&router, "/acme/new-account", bad_alg_body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: Value = serde_json::from_slice(&bytes).expect("err");
        assert_eq!(
            err["type"],
            "urn:ietf:params:acme:error:badSignatureAlgorithm"
        );
        // RFC 8555 §6.2: the problem lists the accepted algorithms.
        assert_eq!(
            err["algorithms"],
            json!(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ES256"])
        );

        // Private JWK member ("d") rejected with badPublicKey.
        let nonce = get_nonce(&router).await;
        let mut priv_jwk = key.jwk();
        priv_jwk
            .as_object_mut()
            .expect("obj")
            .insert("d".into(), json!("secret"));
        let priv_hdr = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "alg": "ES256",
                "jwk": priv_jwk,
                "nonce": nonce,
                "url": new_acct,
            }))
            .expect("hdr"),
        );
        let priv_body = serde_json::to_vec(&json!({
            "protected": priv_hdr,
            "payload": URL_SAFE_NO_PAD.encode(b"{}"),
            "signature": URL_SAFE_NO_PAD.encode([0u8; 64]),
        }))
        .expect("body");
        let (status, _, bytes) = post_jose(&router, "/acme/new-account", priv_body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: Value = serde_json::from_slice(&bytes).expect("err");
        assert_eq!(err["type"], "urn:ietf:params:acme:error:badPublicKey");

        // Unknown outer JWS field ("header") rejected with malformed.
        let unknown_outer = serde_json::to_vec(&json!({
            "protected": priv_hdr,
            "header": { "unprotected": true },
            "payload": "",
            "signature": "AAAA",
        }))
        .expect("body");
        let (status, _, bytes) = post_jose(&router, "/acme/new-account", unknown_outer).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: Value = serde_json::from_slice(&bytes).expect("err");
        assert_eq!(err["type"], "urn:ietf:params:acme:error:malformed");
    }

    struct ScriptedCa {
        next_error: Mutex<Option<CaError>>,
        calls: AtomicUsize,
    }

    impl ScriptedCa {
        fn new() -> Self {
            Self {
                next_error: Mutex::new(None),
                calls: AtomicUsize::new(0),
            }
        }

        fn fail_with(&self, err: CaError) {
            *self.next_error.lock().expect("lock") = Some(err);
        }
    }

    impl CaClient for ScriptedCa {
        fn issue<'a>(
            &'a self,
            _request: IssueRequest,
        ) -> CaFuture<'a, Result<IssueResponse, CaError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let err = self
                .next_error
                .lock()
                .expect("lock")
                .clone()
                .unwrap_or_else(|| CaError::transport("unexpected"));
            Box::pin(async move { Err(err) })
        }

        fn status<'a>(
            &'a self,
            _request: StatusRequest,
        ) -> CaFuture<'a, Result<StatusResponse, CaError>> {
            Box::pin(async move { Err(CaError::transport("unused")) })
        }
    }

    #[tokio::test]
    async fn csr_ca_flag_rejection_and_ca_error_mapping() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let ca = Arc::new(ScriptedCa::new());
        let mock_http01 = Arc::new(MockHttp01::new());
        let app = App::new(
            BASE.into(),
            store,
            ca.clone() as Arc<dyn CaClient>,
            mock_http01.clone() as Arc<dyn Http01Client>,
        );
        let router = crate::acme::router(app);
        let key = TestKey::es256();
        let kid = create_account(&router, &key).await;

        // CSR with BasicConstraints(cA=TRUE) is pre-rejected with badCSR before calling CA.
        let (_ord_url, ord_json) = create_order(&router, &key, &kid, "caflag.example.test").await;
        pass_single_http01(&router, &mock_http01, &key, &kid, &ord_json).await;
        let csr_key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("key");
        let mut params = CertificateParams::new(vec!["caflag.example.test".into()]).expect("p");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let bad_csr = params.serialize_request(&csr_key).expect("csr");
        let fin_url = ord_json["finalize"].as_str().expect("fin");
        let nonce = get_nonce(&router).await;
        let body = key.sign_jws_kid(
            &kid,
            fin_url,
            Some(&nonce),
            Some(&json!({ "csr": URL_SAFE_NO_PAD.encode(bad_csr.der().as_ref()) })),
        );
        let (status, _, bytes) = post_jose(&router, path_of(fin_url), body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: Value = serde_json::from_slice(&bytes).expect("err");
        assert_eq!(err["type"], "urn:ietf:params:acme:error:badCSR");
        assert_eq!(ca.calls.load(Ordering::SeqCst), 0);

        // Verify CA error mapping across policy / conflict / validation-stale.
        let cases = [
            (
                CaError {
                    http_status: 403,
                    problem_type: "urn:arkavo:ca:error:policy".into(),
                    detail: "namespace".into(),
                },
                StatusCode::BAD_REQUEST,
                "urn:ietf:params:acme:error:rejectedIdentifier",
                "invalid",
            ),
            (
                CaError {
                    http_status: 403,
                    problem_type: "urn:arkavo:ca:error:policy".into(),
                    detail: "caa-unsupported".into(),
                },
                StatusCode::BAD_REQUEST,
                "urn:ietf:params:acme:error:rejectedIdentifier",
                "invalid",
            ),
            (
                CaError {
                    http_status: 403,
                    problem_type: "urn:arkavo:ca:error:policy".into(),
                    detail: "pop-failed".into(),
                },
                StatusCode::BAD_REQUEST,
                "urn:ietf:params:acme:error:badCSR",
                "ready",
            ),
            (
                CaError {
                    http_status: 403,
                    problem_type: "urn:arkavo:ca:error:policy".into(),
                    detail: "lint".into(),
                },
                StatusCode::BAD_REQUEST,
                "urn:ietf:params:acme:error:badCSR",
                "ready",
            ),
            (
                CaError {
                    http_status: 409,
                    problem_type: "urn:arkavo:ca:error:conflict".into(),
                    detail: String::new(),
                },
                StatusCode::FORBIDDEN,
                "urn:ietf:params:acme:error:orderNotReady",
                "invalid",
            ),
            (
                CaError {
                    http_status: 403,
                    problem_type: "urn:arkavo:ca:error:policy".into(),
                    detail: "validation-stale".into(),
                },
                StatusCode::UNAUTHORIZED,
                "urn:ietf:params:acme:error:unauthorized",
                "invalid",
            ),
        ];

        for (idx, (ca_err, expected_status, expected_type, expected_order_status)) in
            cases.into_iter().enumerate()
        {
            let domain = format!("case{idx}.example.test");
            let (ord_url, ord_json) = create_order(&router, &key, &kid, &domain).await;
            pass_single_http01(&router, &mock_http01, &key, &kid, &ord_json).await;
            ca.fail_with(ca_err);
            let fin_url = ord_json["finalize"].as_str().expect("fin");
            let csr = build_csr(&domain);
            let nonce = get_nonce(&router).await;
            let body = key.sign_jws_kid(
                &kid,
                fin_url,
                Some(&nonce),
                Some(&json!({ "csr": URL_SAFE_NO_PAD.encode(&csr) })),
            );
            let (status, _, bytes) = post_jose(&router, path_of(fin_url), body).await;
            assert_eq!(status, expected_status, "case {idx}");
            let err: Value = serde_json::from_slice(&bytes).expect("err");
            assert_eq!(err["type"], expected_type, "case {idx}");

            let nonce = get_nonce(&router).await;
            let get_body = key.sign_jws_kid(&kid, &ord_url, Some(&nonce), None);
            let (status, _, bytes) = post_jose(&router, path_of(&ord_url), get_body).await;
            assert_eq!(status, StatusCode::OK);
            let ord: Value = serde_json::from_slice(&bytes).expect("order");
            assert_eq!(ord["status"], expected_order_status, "case {idx}");
        }
    }

    struct SlowCa {
        calls: AtomicUsize,
        pem: String,
    }

    impl SlowCa {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
                pem: arkavo_ca_api::keys::pem_encode(
                    "CERTIFICATE",
                    &[0x30, 0x03, 0x02, 0x01, 0x01],
                ),
            }
        }
    }

    impl CaClient for SlowCa {
        fn issue<'a>(
            &'a self,
            request: IssueRequest,
        ) -> CaFuture<'a, Result<IssueResponse, CaError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(80)).await;
                Ok(IssueResponse {
                    issuance_id: format!("iss-{}", request.request_id),
                    state: IssuanceState::Logged,
                    serial: "0x1000000000000".into(),
                    log_number: Some(1),
                    index: Some(0),
                    retry_after: 0,
                })
            })
        }

        fn status<'a>(
            &'a self,
            _request: StatusRequest,
        ) -> CaFuture<'a, Result<StatusResponse, CaError>> {
            let pem = self.pem.clone();
            Box::pin(async move {
                Ok(StatusResponse {
                    state: IssuanceState::Issued,
                    serial: "0x1000000000000".into(),
                    certificate_pem: Some(pem),
                    landmark_certificate_pem: None,
                    not_before: Some(1_700_000_000),
                    not_after: Some(1_700_604_799),
                    detail: None,
                })
            })
        }
    }

    #[tokio::test]
    async fn concurrent_finalize_race_only_issues_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let ca = Arc::new(SlowCa::new());
        let mock_http01 = Arc::new(MockHttp01::new());
        let app = App::new(
            BASE.into(),
            store.clone(),
            ca.clone() as Arc<dyn CaClient>,
            mock_http01.clone() as Arc<dyn Http01Client>,
        );
        let router = crate::acme::router(app);
        let key = TestKey::es256();
        let kid = create_account(&router, &key).await;

        let (ord_url, ord_json) = create_order(&router, &key, &kid, "race.example.test").await;
        pass_single_http01(&router, &mock_http01, &key, &kid, &ord_json).await;

        let fin_url = ord_json["finalize"].as_str().expect("fin").to_string();
        let csr1 = build_csr("race.example.test");
        let csr2 = build_csr("race.example.test");
        let n1 = get_nonce(&router).await;
        let n2 = get_nonce(&router).await;
        let body1 = key.sign_jws_kid(
            &kid,
            &fin_url,
            Some(&n1),
            Some(&json!({ "csr": URL_SAFE_NO_PAD.encode(&csr1) })),
        );
        let body2 = key.sign_jws_kid(
            &kid,
            &fin_url,
            Some(&n2),
            Some(&json!({ "csr": URL_SAFE_NO_PAD.encode(&csr2) })),
        );

        let path = path_of(&fin_url).to_string();
        let (r1, r2) = tokio::join!(
            post_jose(&router, &path, body1),
            post_jose(&router, &path, body2),
        );
        let statuses = [r1.0, r2.0];
        assert!(
            statuses == [StatusCode::OK, StatusCode::FORBIDDEN]
                || statuses == [StatusCode::FORBIDDEN, StatusCode::OK],
            "expected one 200 and one 403, got {statuses:?}"
        );
        let losing_bytes = if r1.0 == StatusCode::FORBIDDEN {
            &r1.2
        } else {
            &r2.2
        };
        let err: Value = serde_json::from_slice(losing_bytes).expect("err");
        assert_eq!(err["type"], "urn:ietf:params:acme:error:orderNotReady");
        assert_eq!(ca.calls.load(Ordering::SeqCst), 1);

        let winning_csr = if r1.0 == StatusCode::OK { csr1 } else { csr2 };
        let stored = store.order(id_of(&ord_url)).expect("order").expect("row");
        assert_eq!(stored.csr_der.as_deref(), Some(winning_csr.as_slice()));
    }

    #[tokio::test]
    async fn malformed_new_orders_do_not_use_up_the_address_limit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let app = App::new(
            BASE.into(),
            store,
            Arc::new(FakeCa::new()),
            Arc::new(MockHttp01::new()),
        );
        let router = crate::acme::router(app);
        let key = TestKey::es256();
        let kid = create_account(&router, &key).await;
        let from_one_address = router.layer(axum::Extension(crate::serve::PeerIp(
            std::net::IpAddr::from([192, 0, 2, 7]),
        )));
        let url = format!("{BASE}/acme/new-order");
        for _ in 0..70 {
            let nonce = get_nonce(&from_one_address).await;
            let body = key.sign_jws_kid(&kid, &url, Some(&nonce), Some(&json!({})));
            let (status, _, _) = post_jose(&from_one_address, "/acme/new-order", body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        create_order(&from_one_address, &key, &kid, "valid.example.test").await;
    }

    #[tokio::test]
    async fn http_ca_rejects_oversized_response_body() {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        std_listener.set_nonblocking(true).expect("nonblock");
        let port = std_listener.local_addr().expect("addr").port();
        let (server_tls, client_tls) = test_tls();
        let big_router = axum::Router::new().route(
            "/v1/issue/status",
            axum::routing::post(|| async {
                let huge = vec![b'a'; 1024 * 1024 + 1024];
                (StatusCode::OK, huge)
            }),
        );
        let srv = tokio::spawn(async move {
            let _ = crate::serve::serve_router(std_listener, server_tls, big_router).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        let cose = MlDsaKey::generate(MlDsaLevel::L87).expect("cose");
        let ca = HttpCa::new(
            format!("https://127.0.0.1:{port}"),
            cose,
            client_tls,
            crate::DEFAULT_CLIENT_KID.into(),
            crate::derive_ca_audience("32473.1001").expect("aud"),
        )
        .expect("ca");
        let err = ca
            .status(StatusRequest {
                issuance_id: "iss-1".into(),
            })
            .await
            .expect_err("oversized response must fail");
        srv.abort();
        assert_eq!(err.http_status, 0);
        assert!(
            err.detail.contains("too large"),
            "expected too large, got: {}",
            err.detail
        );
    }

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        }
        out.extend_from_slice(content);
        out
    }

    /// Builds a minimal valid X.509 v3 certificate carrying an MTC-style
    /// `id-rdna-trustAnchorID` issuer DN, non-critical `AuthorityKeyIdentifier`,
    /// and caller-supplied positive `serial_u64` (encoded as minimal DER INTEGER).
    fn build_x509_with_aki_and_serial(ca_id_bytes: &[u8], serial_u64: u64, domain: &str) -> String {
        use der::asn1::{Any, BitString, Ia5String, OctetString, Uint};
        use der::oid::{AssociatedOid, ObjectIdentifier};
        use der::{Decode, Encode, Tag};
        use x509_cert::attr::AttributeTypeAndValue;
        use x509_cert::ext::Extension;
        use x509_cert::ext::pkix::name::GeneralName;
        use x509_cert::ext::pkix::{AuthorityKeyIdentifier, SubjectAltName};
        use x509_cert::name::{Name, RdnSequence, RelativeDistinguishedName};
        use x509_cert::time::{Time, Validity};

        let key = MlDsaKey::generate(MlDsaLevel::L65).expect("sub key");
        let spki_der = key.public_key().spki_der();
        let sig_alg_der = MlDsaLevel::L65.algorithm_identifier_der();

        let mut rdn = RelativeDistinguishedName::default();
        rdn.insert(AttributeTypeAndValue {
            oid: ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.25.3"),
            value: Any::new(Tag::RelativeOid, ca_id_bytes.to_vec()).expect("rel oid"),
        })
        .expect("rdn insert");
        let mut rdns = RdnSequence::default();
        rdns.push(rdn);
        let issuer_der = rdns.to_der().expect("issuer der");

        let serial_be = serial_u64.to_be_bytes();
        let first = serial_be.iter().position(|&b| b != 0).unwrap_or(7);
        let serial_der = Uint::new(&serial_be[first..])
            .expect("serial uint")
            .to_der()
            .expect("uint der");

        let san = SubjectAltName(vec![GeneralName::DnsName(
            Ia5String::new(domain).expect("ia5"),
        )]);
        let aki = AuthorityKeyIdentifier {
            key_identifier: Some(OctetString::new(ca_id_bytes).expect("aki octets")),
            authority_cert_issuer: None,
            authority_cert_serial_number: None,
        };
        let exts = vec![
            Extension {
                extn_id: SubjectAltName::OID,
                critical: true,
                extn_value: OctetString::new(san.to_der().expect("san der")).expect("san oct"),
            },
            Extension {
                extn_id: AuthorityKeyIdentifier::OID,
                critical: false,
                extn_value: OctetString::new(aki.to_der().expect("aki der")).expect("aki oct"),
            },
        ];
        let mut exts_body = Vec::new();
        for ext in &exts {
            exts_body.extend_from_slice(&ext.to_der().expect("ext der"));
        }
        let exts_seq = der_tlv(0x30, &exts_body);

        let nb = der::DateTime::from_unix_duration(Duration::from_secs(1_797_000_000)).expect("nb");
        let na = der::DateTime::from_unix_duration(Duration::from_secs(1_797_000_000 + 604_799))
            .expect("na");
        let validity_der =
            Validity::<x509_cert::certificate::Rfc5280>::new(Time::from(nb), Time::from(na))
                .to_der()
                .expect("validity der");
        let subject_der = Name::default().to_der().expect("subject der");

        let mut tbs_body = Vec::new();
        // version [0] EXPLICIT INTEGER 2 (v3)
        tbs_body.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]);
        tbs_body.extend_from_slice(&serial_der);
        tbs_body.extend_from_slice(&sig_alg_der);
        tbs_body.extend_from_slice(&issuer_der);
        tbs_body.extend_from_slice(&validity_der);
        tbs_body.extend_from_slice(&subject_der);
        tbs_body.extend_from_slice(&spki_der);
        // extensions [3] EXPLICIT SEQUENCE OF Extension
        tbs_body.extend_from_slice(&der_tlv(0xa3, &exts_seq));
        let tbs_der = der_tlv(0x30, &tbs_body);

        let sig = key.sign(&tbs_der).expect("sign");
        let sig_bitstring = BitString::from_bytes(&sig)
            .expect("bitstring")
            .to_der()
            .expect("sig der");
        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs_der);
        cert_body.extend_from_slice(&sig_alg_der);
        cert_body.extend_from_slice(&sig_bitstring);
        let cert_der = der_tlv(0x30, &cert_body);
        // Sanity check that x509_cert parses our synthetic certificate cleanly.
        assert!(x509_cert::Certificate::from_der(&cert_der).is_ok());
        arkavo_ca_api::keys::pem_encode("CERTIFICATE", &cert_der)
    }

    struct DynamicCa {
        entries: Mutex<HashMap<String, (u64, String)>>,
        next_serials: Mutex<Vec<u64>>,
        ca_id_bytes: Vec<u8>,
    }

    impl DynamicCa {
        fn new(ca_id_bytes: Vec<u8>, serials: Vec<u64>) -> Self {
            Self {
                entries: Mutex::new(HashMap::new()),
                next_serials: Mutex::new(serials),
                ca_id_bytes,
            }
        }
    }

    impl CaClient for DynamicCa {
        fn issue<'a>(
            &'a self,
            request: IssueRequest,
        ) -> CaFuture<'a, Result<IssueResponse, CaError>> {
            let serial = self.next_serials.lock().expect("lock").remove(0);
            let domain = request
                .identifiers
                .first()
                .map_or("mtc.example.test", |i| i.value.as_str())
                .to_owned();
            let pem = build_x509_with_aki_and_serial(&self.ca_id_bytes, serial, &domain);
            let issuance_id = format!("iss-{}", request.request_id);
            self.entries
                .lock()
                .expect("lock")
                .insert(issuance_id.clone(), (serial, pem));
            Box::pin(async move {
                Ok(IssueResponse {
                    issuance_id,
                    state: IssuanceState::Logged,
                    serial: arkavo_ca_api::format_serial(serial),
                    log_number: Some(1),
                    index: Some(0),
                    retry_after: 0,
                })
            })
        }

        fn status<'a>(
            &'a self,
            request: StatusRequest,
        ) -> CaFuture<'a, Result<StatusResponse, CaError>> {
            let (serial, pem) = self
                .entries
                .lock()
                .expect("lock")
                .get(&request.issuance_id)
                .cloned()
                .expect("issuance");
            Box::pin(async move {
                Ok(StatusResponse {
                    state: IssuanceState::Issued,
                    serial: arkavo_ca_api::format_serial(serial),
                    certificate_pem: Some(pem),
                    landmark_certificate_pem: None,
                    not_before: Some(1_797_000_000),
                    not_after: Some(1_797_000_000 + 604_799),
                    detail: None,
                })
            })
        }
    }

    async fn get_unauth(router: &Router, path: &str) -> (StatusCode, http::HeaderMap, Vec<u8>) {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .body(axum::body::Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .expect("body")
            .to_vec();
        (status, headers, bytes)
    }

    async fn post_jose_with_accept(
        router: &Router,
        path: &str,
        body: Vec<u8>,
        accept: Option<&str>,
    ) -> (StatusCode, http::HeaderMap, Vec<u8>) {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(http::header::CONTENT_TYPE, "application/jose+json");
        if let Some(accept) = accept {
            builder = builder.header(http::header::ACCEPT, accept);
        }
        let resp = router
            .clone()
            .oneshot(builder.body(axum::body::Body::from(body)).expect("req"))
            .await
            .expect("resp");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .expect("body")
            .to_vec();
        (status, headers, bytes)
    }

    #[tokio::test]
    async fn ari_renewal_info_and_replaces_workflow() {
        let ca_aki = vec![0x81, 0xfd, 0x59, 0x87, 0x69];
        let serial_log1: u64 = (1u64 << 48) | 42;
        let serial_high: u64 = (32_768u64 << 48) | 9; // MSB=1 -> 0x00 prefixed DER INTEGER
        let serial_replacement: u64 = (1u64 << 48) | 43;

        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let ca = Arc::new(DynamicCa::new(
            ca_aki.clone(),
            vec![serial_log1, serial_high, serial_replacement],
        ));
        let mock_http01 = Arc::new(MockHttp01::new());
        let ari_policy = crate::AriPolicy {
            notices: vec![crate::AriNotice {
                serial_start: u128::from(serial_high),
                serial_end: u128::from(serial_high) + 1,
                issuer_aki: Some(ca_aki.clone()),
                explanation_url: Some("https://ca.example.test/incidents/high-bit".into()),
            }],
            ..crate::AriPolicy::default()
        };
        let app = App::new(
            BASE.into(),
            store.clone(),
            ca as Arc<dyn CaClient>,
            mock_http01.clone() as Arc<dyn Http01Client>,
        )
        .with_ari_policy(ari_policy);
        let router = crate::acme::router(app);

        let key1 = TestKey::es256();
        let kid1 = create_account(&router, &key1).await;
        let key2 = TestKey::es256();
        let kid2 = create_account(&router, &key2).await;

        // Issue cert 1 (7-byte log-1 serial) and cert 2 (9-byte 0x00-prefixed high-bit serial).
        for domain in ["ari1.example.test", "ari2.example.test"] {
            let (_ord_url, ord_json) = create_order(&router, &key1, &kid1, domain).await;
            pass_single_http01(&router, &mock_http01, &key1, &kid1, &ord_json).await;
            let fin_url = ord_json["finalize"].as_str().expect("fin");
            let csr = build_csr(domain);
            let nonce = get_nonce(&router).await;
            let body = key1.sign_jws_kid(
                &kid1,
                fin_url,
                Some(&nonce),
                Some(&json!({ "csr": URL_SAFE_NO_PAD.encode(&csr) })),
            );
            let (status, _, bytes) = post_jose(&router, path_of(fin_url), body).await;
            assert_eq!(status, StatusCode::OK);
            let fin: Value = serde_json::from_slice(&bytes).expect("fin");
            assert_eq!(fin["status"], "valid");
        }

        // Cert 1: 7-byte DER serial value octets (MSB = 0).
        let cert_id_1 = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(&ca_aki),
            URL_SAFE_NO_PAD.encode([0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a])
        );
        let (status, headers, bytes) =
            get_unauth(&router, &format!("/acme/renewal-info/{cert_id_1}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        assert!(headers.get(http::header::RETRY_AFTER).is_some());
        assert_eq!(
            headers
                .get(http::header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        let ari1: Value = serde_json::from_slice(&bytes).expect("ari1");
        let start1 = ari1["suggestedWindow"]["start"].as_str().expect("start1");
        let end1 = ari1["suggestedWindow"]["end"].as_str().expect("end1");
        assert!(start1 < end1, "start={start1} end={end1}");
        assert!(ari1.get("explanationURL").is_none());

        // Cert 2: 9-byte 0x00-prefixed DER serial covered by incident notice -> immediate renewal!
        let cert_id_2 = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(&ca_aki),
            URL_SAFE_NO_PAD.encode([0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09])
        );
        let (status, headers, bytes) =
            get_unauth(&router, &format!("/acme/renewal-info/{cert_id_2}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get(http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("300")
        );
        let ari2: Value = serde_json::from_slice(&bytes).expect("ari2");
        let start2 = ari2["suggestedWindow"]["start"].as_str().expect("start2");
        let end2 = ari2["suggestedWindow"]["end"].as_str().expect("end2");
        assert!(start2 < end2, "start={start2} end={end2}");
        assert_eq!(
            ari2["explanationURL"].as_str(),
            Some("https://ca.example.test/incidents/high-bit")
        );

        // Malformed certIDs -> 400 application/problem+json.
        for bad in [
            "missingdot",
            "a.b.c",
            &format!("{cert_id_1}="),
            &format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(&ca_aki),
                URL_SAFE_NO_PAD.encode([0x00, 0x01])
            ),
            &format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(&ca_aki),
                URL_SAFE_NO_PAD.encode([0x80, 0x01])
            ),
        ] {
            let (status, headers, _) =
                get_unauth(&router, &format!("/acme/renewal-info/{bad}")).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "bad={bad}");
            assert_eq!(
                headers
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
                Some("application/problem+json")
            );
        }

        // Well-formed unknown AKI or unknown serial -> 404 application/problem+json.
        let wrong_aki = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode([0x81, 0xfd, 0x59, 0x87, 0x6a]),
            URL_SAFE_NO_PAD.encode([0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a])
        );
        let unknown_serial = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(&ca_aki),
            URL_SAFE_NO_PAD.encode([0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x99])
        );
        for missing in [wrong_aki, unknown_serial] {
            let (status, headers, _) =
                get_unauth(&router, &format!("/acme/renewal-info/{missing}")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "missing={missing}");
            assert_eq!(
                headers
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
                Some("application/problem+json")
            );
        }

        // RFC 9773 §5 `replaces`: non-owning account rejected with 401 unauthorized.
        let nonce = get_nonce(&router).await;
        let non_owner_body = key2.sign_jws_kid(
            &kid2,
            &format!("{BASE}/acme/new-order"),
            Some(&nonce),
            Some(&json!({
                "identifiers": [{"type": "dns", "value": "ari1.example.test"}],
                "replaces": cert_id_1,
            })),
        );
        let (status, _, _) = post_jose(&router, "/acme/new-order", non_owner_body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // Disjoint identifier rejected with 400 malformed.
        let nonce = get_nonce(&router).await;
        let disjoint_body = key1.sign_jws_kid(
            &kid1,
            &format!("{BASE}/acme/new-order"),
            Some(&nonce),
            Some(&json!({
                "identifiers": [{"type": "dns", "value": "other.example.test"}],
                "replaces": cert_id_1,
            })),
        );
        let (status, _, _) = post_jose(&router, "/acme/new-order", disjoint_body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Valid `replaces` succeeds and reflects `replaces` in both create and GET responses.
        let nonce = get_nonce(&router).await;
        let rep_body = key1.sign_jws_kid(
            &kid1,
            &format!("{BASE}/acme/new-order"),
            Some(&nonce),
            Some(&json!({
                "identifiers": [{"type": "dns", "value": "ari1.example.test"}],
                "replaces": cert_id_1,
            })),
        );
        let (status, headers, bytes) = post_jose(&router, "/acme/new-order", rep_body).await;
        assert_eq!(status, StatusCode::CREATED);
        let rep_order_url = headers
            .get(http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .expect("loc")
            .to_string();
        let rep_json: Value = serde_json::from_slice(&bytes).expect("rep json");
        assert_eq!(rep_json["replaces"].as_str(), Some(cert_id_1.as_str()));

        let nonce = get_nonce(&router).await;
        let get_rep = key1.sign_jws_kid(&kid1, &rep_order_url, Some(&nonce), None);
        let (status, _, bytes) = post_jose(&router, path_of(&rep_order_url), get_rep).await;
        assert_eq!(status, StatusCode::OK);
        let rep_get: Value = serde_json::from_slice(&bytes).expect("rep get");
        assert_eq!(rep_get["replaces"].as_str(), Some(cert_id_1.as_str()));

        // Second `replaces` while first replacement order is still active -> 409 alreadyReplaced.
        let nonce = get_nonce(&router).await;
        let dup_rep = key1.sign_jws_kid(
            &kid1,
            &format!("{BASE}/acme/new-order"),
            Some(&nonce),
            Some(&json!({
                "identifiers": [{"type": "dns", "value": "ari1.example.test"}],
                "replaces": cert_id_1,
            })),
        );
        let (status, _, bytes) = post_jose(&router, "/acme/new-order", dup_rep).await;
        assert_eq!(status, StatusCode::CONFLICT);
        let err: Value = serde_json::from_slice(&bytes).expect("err");
        assert_eq!(err["type"], "urn:ietf:params:acme:error:alreadyReplaced");

        // Once the first replacement order expires/becomes invalid, a new replacement succeeds.
        store
            .set_order_expires_for_test(id_of(&rep_order_url), 1)
            .expect("expire rep");
        let nonce = get_nonce(&router).await;
        let retry_rep = key1.sign_jws_kid(
            &kid1,
            &format!("{BASE}/acme/new-order"),
            Some(&nonce),
            Some(&json!({
                "identifiers": [{"type": "dns", "value": "ari1.example.test"}],
                "replaces": cert_id_1,
            })),
        );
        let (status, _, _) = post_jose(&router, "/acme/new-order", retry_rep).await;
        assert_eq!(status, StatusCode::CREATED);
    }

    #[tokio::test]
    async fn certificate_property_list_accept_negotiation() {
        let ca_aki = vec![0x81, 0xfd, 0x59, 0x87, 0x69];
        let serial: u64 = (1u64 << 48) | 100;

        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let ca = Arc::new(DynamicCa::new(ca_aki.clone(), vec![serial]));
        let mock_http01 = Arc::new(MockHttp01::new());
        let app = App::new(
            BASE.into(),
            store,
            ca as Arc<dyn CaClient>,
            mock_http01.clone() as Arc<dyn Http01Client>,
        );
        let router = crate::acme::router(app);

        let key = TestKey::es256();
        let kid = create_account(&router, &key).await;
        let (_ord_url, ord_json) = create_order(&router, &key, &kid, "props.example.test").await;
        pass_single_http01(&router, &mock_http01, &key, &kid, &ord_json).await;

        let fin_url = ord_json["finalize"].as_str().expect("fin");
        let csr = build_csr("props.example.test");
        let nonce = get_nonce(&router).await;
        let fin_body = key.sign_jws_kid(
            &kid,
            fin_url,
            Some(&nonce),
            Some(&json!({ "csr": URL_SAFE_NO_PAD.encode(&csr) })),
        );
        let (status, _, bytes) = post_jose(&router, path_of(fin_url), fin_body).await;
        assert_eq!(status, StatusCode::OK);
        let fin: Value = serde_json::from_slice(&bytes).expect("fin");
        let cert_url = fin["certificate"].as_str().expect("cert url");

        // 1. Default / plain / wildcard / q=0 Accept returns application/pem-certificate-chain.
        for accept in [
            None,
            Some("*/*"),
            Some("application/pem-certificate-chain"),
            Some("application/pem-certificate-chain-with-properties;q=0"),
            Some(
                "application/pem-certificate-chain;q=1.0, application/pem-certificate-chain-with-properties;q=0.5",
            ),
        ] {
            let nonce = get_nonce(&router).await;
            let body = key.sign_jws_kid(&kid, cert_url, Some(&nonce), None);
            let (status, headers, bytes) =
                post_jose_with_accept(&router, path_of(cert_url), body, accept).await;
            assert_eq!(status, StatusCode::OK, "accept={accept:?}");
            assert_eq!(
                headers
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
                Some("application/pem-certificate-chain"),
                "accept={accept:?}"
            );
            assert_eq!(
                headers
                    .get(http::header::VARY)
                    .and_then(|v| v.to_str().ok()),
                Some("Accept")
            );
            assert!(
                headers
                    .get_all(http::header::LINK)
                    .iter()
                    .all(|v| !v.to_str().unwrap_or("").contains("acme-optional-alternate"))
            );
            let text = std::str::from_utf8(&bytes).expect("utf8");
            assert!(text.starts_with("-----BEGIN CERTIFICATE-----\n"));
            assert!(!text.contains("CERTIFICATE PROPERTIES"));
        }

        // 2. Explicit Accept: application/pem-certificate-chain-with-properties returns
        //    CertificatePropertyList block FIRST followed immediately by CERTIFICATE block.
        let nonce = get_nonce(&router).await;
        let body = key.sign_jws_kid(&kid, cert_url, Some(&nonce), None);
        let (status, headers, bytes) = post_jose_with_accept(
            &router,
            path_of(cert_url),
            body,
            Some("application/pem-certificate-chain-with-properties"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/pem-certificate-chain-with-properties")
        );
        assert_eq!(
            headers
                .get(http::header::VARY)
                .and_then(|v| v.to_str().ok()),
            Some("Accept")
        );
        assert!(
            headers
                .get_all(http::header::LINK)
                .iter()
                .all(|v| !v.to_str().unwrap_or("").contains("acme-optional-alternate"))
        );

        let text = std::str::from_utf8(&bytes).expect("utf8");
        assert!(text.starts_with("-----BEGIN CERTIFICATE PROPERTIES-----\n"));
        let prop_end = text
            .find("-----END CERTIFICATE PROPERTIES-----\n")
            .expect("prop end");
        let cert_start = text
            .find("-----BEGIN CERTIFICATE-----\n")
            .expect("cert start");
        assert_eq!(
            prop_end + "-----END CERTIFICATE PROPERTIES-----\n".len(),
            cert_start,
            "strict RFC 7468 PEM must have no explanatory text between blocks"
        );
        let prop_bytes =
            arkavo_ca_api::keys::pem_decode(text, "CERTIFICATE PROPERTIES").expect("props pem");
        let list = crate::CertificatePropertyList::decode(&prop_bytes).expect("decode props");
        assert_eq!(list.properties.len(), 2);
        assert_eq!(list.properties[0].prop_type, 0);
        // Raw binary RELATIVE-OID contents with NO inner 1-byte length prefix!
        assert_eq!(list.properties[0].data, ca_aki);
        assert_eq!(list.properties[1].prop_type, 1);
        assert!(list.properties.iter().all(|p| p.prop_type != 2));
        // Leaf certificate block parses cleanly.
        use der::Decode as _;
        let cert_der = arkavo_ca_api::keys::pem_decode(text, "CERTIFICATE").expect("cert pem");
        assert!(x509_cert::Certificate::from_der(&cert_der).is_ok());
    }

    struct FailingDns01;

    impl crate::dns01::Dns01Resolver for FailingDns01 {
        fn lookup_txt<'a>(
            &'a self,
            _fqdn: &'a str,
        ) -> crate::dns01::BoxFuture<'a, Result<Vec<String>, crate::dns01::Dns01Error>> {
            Box::pin(async { Err(crate::dns01::Dns01Error::Network) })
        }
    }

    fn find_challenge<'a>(authz: &'a Value, chall_type: &str) -> (&'a str, &'a str) {
        let chall = authz["challenges"]
            .as_array()
            .expect("challenges array")
            .iter()
            .find(|c| c["type"].as_str() == Some(chall_type))
            .expect("challenge type present");
        (
            chall["url"].as_str().expect("chall url"),
            chall["token"].as_str().expect("chall token"),
        )
    }

    #[tokio::test]
    async fn dns01_challenge_workflow_and_secret_redaction() {
        super::install_trace();

        // 1. Positive + wrong-TXT dns-01 flow via MapDns01Resolver.
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let fake_ca = Arc::new(FakeCa::new());
        let dns_resolver = Arc::new(crate::dns01::MapDns01Resolver::new());
        let app = App::new(
            BASE.into(),
            store,
            fake_ca.clone() as Arc<dyn CaClient>,
            Arc::new(MockHttp01::new()),
        )
        .with_dns01(dns_resolver.clone() as Arc<dyn crate::dns01::Dns01Resolver>);
        let router = crate::acme::router(app);

        let key = TestKey::mldsa(MlDsaLevel::L65);
        let kid = create_account(&router, &key).await;

        // 1a. Verify authz exposes http-01, dns-01, tls-alpn-01 with http-01 first.
        let (_ord_bad_url, ord_bad) =
            create_order(&router, &key, &kid, "bad-dns.example.test").await;
        let authz_url = ord_bad["authorizations"][0].as_str().expect("authz");
        let nonce = get_nonce(&router).await;
        let body = key.sign_jws_kid(&kid, authz_url, Some(&nonce), None);
        let (_, _, bytes) = post_jose(&router, path_of(authz_url), body).await;
        let authz: Value = serde_json::from_slice(&bytes).expect("authz json");
        let types: Vec<&str> = authz["challenges"]
            .as_array()
            .expect("challs")
            .iter()
            .filter_map(|c| c["type"].as_str())
            .collect();
        assert_eq!(types, vec!["http-01", "dns-01", "tls-alpn-01"]);

        // Wrong TXT record -> invalid + incorrectResponse.
        let (chall_url, bad_token) = find_challenge(&authz, "dns-01");
        dns_resolver.set_txt("_acme-challenge.bad-dns.example.test", vec!["wrong".into()]);
        let nonce = get_nonce(&router).await;
        let body = key.sign_jws_kid(&kid, chall_url, Some(&nonce), Some(&json!({})));
        let (status, _, bytes) = post_jose(&router, path_of(chall_url), body).await;
        assert_eq!(status, StatusCode::OK);
        let res: Value = serde_json::from_slice(&bytes).expect("chall res");
        assert_eq!(res["status"], "invalid");
        assert_eq!(
            res["error"]["type"],
            "urn:ietf:params:acme:error:incorrectResponse"
        );
        assert!(!bad_token.is_empty());

        // 1b. Positive dns-01 validation + finalize forwards Validation.method == "dns-01".
        super::clear_trace();
        let (_ord_ok_url, ord_ok) = create_order(&router, &key, &kid, "ok-dns.example.test").await;
        let authz_url = ord_ok["authorizations"][0].as_str().expect("authz");
        let nonce = get_nonce(&router).await;
        let body = key.sign_jws_kid(&kid, authz_url, Some(&nonce), None);
        let (_, _, bytes) = post_jose(&router, path_of(authz_url), body).await;
        let authz: Value = serde_json::from_slice(&bytes).expect("authz json");
        let (chall_url, ok_token) = find_challenge(&authz, "dns-01");
        let key_auth = format!("{ok_token}.{}", key.thumbprint());
        let txt_val = crate::dns01::expected_txt_value(key_auth.as_bytes());
        dns_resolver.set_txt("_acme-challenge.ok-dns.example.test", vec![txt_val.clone()]);

        let nonce = get_nonce(&router).await;
        let body = key.sign_jws_kid(&kid, chall_url, Some(&nonce), Some(&json!({})));
        let (status, _, bytes) = post_jose(&router, path_of(chall_url), body).await;
        assert_eq!(status, StatusCode::OK);
        let res: Value = serde_json::from_slice(&bytes).expect("chall res");
        assert_eq!(res["status"], "valid");

        let fin_url = ord_ok["finalize"].as_str().expect("fin");
        let csr = build_csr("ok-dns.example.test");
        let nonce = get_nonce(&router).await;
        let fin_body = key.sign_jws_kid(
            &kid,
            fin_url,
            Some(&nonce),
            Some(&json!({ "csr": URL_SAFE_NO_PAD.encode(&csr) })),
        );
        let (status, _, bytes) = post_jose(&router, path_of(fin_url), fin_body).await;
        assert_eq!(status, StatusCode::OK);
        let fin: Value = serde_json::from_slice(&bytes).expect("fin");
        assert_eq!(fin["status"], "valid");

        let issues = fake_ca.issues().expect("issues");
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].identifiers.len(), 1);
        assert_eq!(issues[0].identifiers[0].validation.method, "dns-01");
        assert_eq!(issues[0].identifiers[0].value, "ok-dns.example.test");

        // Secret redaction invariant: token, key_auth, and TXT digest MUST NOT appear in tracing.
        let logs = super::trace_text();
        assert!(!logs.contains(ok_token), "token leaked to tracing");
        assert!(!logs.contains(&key_auth), "key_auth leaked to tracing");
        assert!(
            !logs.contains(&txt_val),
            "dns-01 txt digest leaked to tracing"
        );

        // 2. Resolver error maps cleanly to urn:ietf:params:acme:error:dns.
        let dir2 = tempfile::tempdir().expect("tempdir2");
        let store2 = Store::open(&dir2.path().join("ra.db")).expect("store2");
        let app2 = App::new(
            BASE.into(),
            store2,
            Arc::new(FakeCa::new()),
            Arc::new(MockHttp01::new()),
        )
        .with_dns01(Arc::new(FailingDns01));
        let router2 = crate::acme::router(app2);
        let kid2 = create_account(&router2, &key).await;
        let (_ord_err_url, ord_err) =
            create_order(&router2, &key, &kid2, "err-dns.example.test").await;
        let authz_url = ord_err["authorizations"][0].as_str().expect("authz");
        let nonce = get_nonce(&router2).await;
        let body = key.sign_jws_kid(&kid2, authz_url, Some(&nonce), None);
        let (_, _, bytes) = post_jose(&router2, path_of(authz_url), body).await;
        let authz: Value = serde_json::from_slice(&bytes).expect("authz json");
        let (chall_url, _) = find_challenge(&authz, "dns-01");
        let nonce = get_nonce(&router2).await;
        let body = key.sign_jws_kid(&kid2, chall_url, Some(&nonce), Some(&json!({})));
        let (status, _, bytes) = post_jose(&router2, path_of(chall_url), body).await;
        assert_eq!(status, StatusCode::OK);
        let res: Value = serde_json::from_slice(&bytes).expect("chall res");
        assert_eq!(res["status"], "invalid");
        assert_eq!(res["error"]["type"], "urn:ietf:params:acme:error:dns");
    }

    async fn spawn_tls_alpn01_test_server(
        domain: &str,
        digest_bytes: [u8; 32],
        critical: bool,
        alpn: &[u8],
    ) -> (u16, tokio::task::JoinHandle<()>) {
        use der::Encode as _;
        use der::asn1::OctetString;
        use rcgen::CustomExtension;
        use rustls::ServerConfig;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::sign::{CertifiedKey, SingleCertAndKey};

        let key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("mldsa key");
        let mut params = CertificateParams::new(vec![domain.to_string()]).expect("params");
        let octets = OctetString::new(digest_bytes.to_vec())
            .expect("octets")
            .to_der()
            .expect("der");
        let mut ext = CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 31], octets);
        ext.set_criticality(critical);
        params.custom_extensions.push(ext);
        let cert = params.self_signed(&key).expect("self signed");
        let provider = arkavo_ca_api::pqtls::provider();
        let signing_key = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                key.serialize_der(),
            )))
            .expect("load signing key");
        let certified = CertifiedKey::new(
            vec![CertificateDer::from(cert.der().as_ref().to_vec())],
            signing_key,
        );
        let mut cfg = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls13")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
        cfg.alpn_protocols = vec![alpn.to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(stream).await;
                });
            }
        });
        (port, task)
    }

    #[tokio::test]
    async fn tls_alpn01_challenge_workflow_and_secret_redaction() {
        super::install_trace();
        let key = TestKey::mldsa(MlDsaLevel::L65);

        // 1. Positive end-to-end tls-alpn-01 flow over real TLS 1.3 ALPN acme-tls/1.
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let fake_ca = Arc::new(FakeCa::new());
        // Create order first to learn the token, then bind responder on an ephemeral port
        // and wire TcpTlsAlpn01 pointing at that port (sharing the same SQLite store).
        let setup_router = crate::acme::router(App::new(
            BASE.into(),
            store.clone(),
            fake_ca.clone() as Arc<dyn CaClient>,
            Arc::new(MockHttp01::new()),
        ));
        let kid = create_account(&setup_router, &key).await;
        let (_ord_url, ord_json) =
            create_order(&setup_router, &key, &kid, "alpn-ok.example.test").await;
        let authz_url = ord_json["authorizations"][0].as_str().expect("authz");
        let nonce = get_nonce(&setup_router).await;
        let body = key.sign_jws_kid(&kid, authz_url, Some(&nonce), None);
        let (_, _, bytes) = post_jose(&setup_router, path_of(authz_url), body).await;
        let authz: Value = serde_json::from_slice(&bytes).expect("authz");
        let (chall_url, token) = find_challenge(&authz, "tls-alpn-01");
        let key_auth = format!("{token}.{}", key.thumbprint());
        let expected_digest: [u8; 32] = digest(&SHA256, key_auth.as_bytes())
            .as_ref()
            .try_into()
            .expect("sha256");

        let (port, task) = spawn_tls_alpn01_test_server(
            "alpn-ok.example.test",
            expected_digest,
            true,
            b"acme-tls/1",
        )
        .await;
        let alpn_client = Arc::new(
            crate::tls_alpn01::TcpTlsAlpn01::new(crate::http01::MapResolver::new(
                "alpn-ok.example.test",
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            ))
            .with_port(port),
        );
        let router = crate::acme::router(
            App::new(
                BASE.into(),
                store.clone(),
                fake_ca.clone() as Arc<dyn CaClient>,
                Arc::new(MockHttp01::new()),
            )
            .with_tls_alpn01(alpn_client),
        );

        super::clear_trace();
        let nonce = get_nonce(&router).await;
        let body = key.sign_jws_kid(&kid, chall_url, Some(&nonce), Some(&json!({})));
        let (status, _, bytes) = post_jose(&router, path_of(chall_url), body).await;
        task.abort();
        assert_eq!(status, StatusCode::OK);
        let res: Value = serde_json::from_slice(&bytes).expect("res");
        assert_eq!(res["status"], "valid");

        let fin_url = ord_json["finalize"].as_str().expect("fin");
        let csr = build_csr("alpn-ok.example.test");
        let nonce = get_nonce(&router).await;
        let fin_body = key.sign_jws_kid(
            &kid,
            fin_url,
            Some(&nonce),
            Some(&json!({ "csr": URL_SAFE_NO_PAD.encode(&csr) })),
        );
        let (status, _, bytes) = post_jose(&router, path_of(fin_url), fin_body).await;
        assert_eq!(status, StatusCode::OK);
        let fin: Value = serde_json::from_slice(&bytes).expect("fin");
        assert_eq!(fin["status"], "valid");

        let issues = fake_ca.issues().expect("issues");
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].identifiers[0].validation.method, "tls-alpn-01");

        let logs = super::trace_text();
        let digest_hex = arkavo_ca_api::keys::hex_lower(&expected_digest);
        assert!(!logs.contains(token), "token leaked to tracing");
        assert!(!logs.contains(&key_auth), "key_auth leaked to tracing");
        assert!(!logs.contains(&digest_hex), "digest leaked to tracing");

        // 2. Wrong digest & non-critical extension -> incorrectResponse; wrong ALPN -> tls.
        for (domain, digest_val, critical, alpn, expected_problem) in [
            (
                "alpn-wrong.example.test",
                [0xAAu8; 32],
                true,
                &b"acme-tls/1"[..],
                "urn:ietf:params:acme:error:incorrectResponse",
            ),
            (
                "alpn-noncrit.example.test",
                expected_digest,
                false,
                &b"acme-tls/1"[..],
                "urn:ietf:params:acme:error:incorrectResponse",
            ),
            (
                "alpn-badproto.example.test",
                expected_digest,
                true,
                &b"http/1.1"[..],
                "urn:ietf:params:acme:error:tls",
            ),
        ] {
            let (port, task) =
                spawn_tls_alpn01_test_server(domain, digest_val, critical, alpn).await;
            let alpn_client = Arc::new(
                crate::tls_alpn01::TcpTlsAlpn01::new(crate::http01::MapResolver::new(
                    domain,
                    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                ))
                .with_port(port),
            );
            let neg_router = crate::acme::router(
                App::new(
                    BASE.into(),
                    store.clone(),
                    fake_ca.clone() as Arc<dyn CaClient>,
                    Arc::new(MockHttp01::new()),
                )
                .with_tls_alpn01(alpn_client),
            );
            let (_ord_url, ord_json) = create_order(&neg_router, &key, &kid, domain).await;
            let authz_url = ord_json["authorizations"][0].as_str().expect("authz");
            let nonce = get_nonce(&neg_router).await;
            let body = key.sign_jws_kid(&kid, authz_url, Some(&nonce), None);
            let (_, _, bytes) = post_jose(&neg_router, path_of(authz_url), body).await;
            let authz: Value = serde_json::from_slice(&bytes).expect("authz");
            let (chall_url, _) = find_challenge(&authz, "tls-alpn-01");
            let nonce = get_nonce(&neg_router).await;
            let body = key.sign_jws_kid(&kid, chall_url, Some(&nonce), Some(&json!({})));
            let (status, _, bytes) = post_jose(&neg_router, path_of(chall_url), body).await;
            task.abort();
            assert_eq!(status, StatusCode::OK);
            let res: Value = serde_json::from_slice(&bytes).expect("res");
            assert_eq!(res["status"], "invalid", "domain={domain}");
            assert_eq!(res["error"]["type"], expected_problem, "domain={domain}");
        }
    }

    struct FixedCorroborator {
        agreed: usize,
        attempted: usize,
        required: usize,
    }

    impl crate::mpic::Corroborator for FixedCorroborator {
        fn corroborate<'a>(
            &'a self,
            _request: &'a crate::mpic::CorroborationRequest,
        ) -> crate::mpic::BoxFuture<'a, crate::mpic::CorroborationOutcome> {
            let outcome = crate::mpic::CorroborationOutcome {
                corroborated: self.required > 0 && self.agreed >= self.required,
                agreed: self.agreed,
                attempted: self.attempted,
                required: self.required,
            };
            Box::pin(async move { outcome })
        }
    }

    #[tokio::test]
    async fn mpic_corroboration_quorum_fail_closed_and_public_domain_policy() {
        super::install_trace();
        let key = TestKey::mldsa(MlDsaLevel::L65);

        // 1. Public non-.test domain WITHOUT MPIC configured fails closed even if local http-01 passes.
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let fake_ca = Arc::new(FakeCa::new());
        let mock_http01 = Arc::new(MockHttp01::new());
        let no_mpic_router = crate::acme::router(App::new(
            BASE.into(),
            store.clone(),
            fake_ca.clone() as Arc<dyn CaClient>,
            mock_http01.clone() as Arc<dyn Http01Client>,
        ));
        let kid = create_account(&no_mpic_router, &key).await;
        let (_ord_url, ord_json) =
            create_order(&no_mpic_router, &key, &kid, "public.example.com").await;
        let authz_url = ord_json["authorizations"][0].as_str().expect("authz");
        let nonce = get_nonce(&no_mpic_router).await;
        let body = key.sign_jws_kid(&kid, authz_url, Some(&nonce), None);
        let (_, _, bytes) = post_jose(&no_mpic_router, path_of(authz_url), body).await;
        let authz: Value = serde_json::from_slice(&bytes).expect("authz");
        let (chall_url, token) = find_challenge(&authz, "http-01");
        let key_auth = format!("{token}.{}", key.thumbprint());
        mock_http01.set_body(token, key_auth.as_bytes().to_vec());

        let nonce = get_nonce(&no_mpic_router).await;
        let body = key.sign_jws_kid(&kid, chall_url, Some(&nonce), Some(&json!({})));
        let (status, _, bytes) = post_jose(&no_mpic_router, path_of(chall_url), body).await;
        assert_eq!(status, StatusCode::OK);
        let res: Value = serde_json::from_slice(&bytes).expect("res");
        assert_eq!(res["status"], "invalid");
        assert_eq!(
            res["error"]["type"],
            "urn:ietf:params:acme:error:unauthorized"
        );

        // 2. Public non-.test domain with quorum=1 (< MIN_PUBLIC_MPIC_QUORUM=2) also fails closed.
        let low_quorum_router = crate::acme::router(
            App::new(
                BASE.into(),
                store.clone(),
                fake_ca.clone() as Arc<dyn CaClient>,
                mock_http01.clone() as Arc<dyn Http01Client>,
            )
            .with_corroborator(Arc::new(FixedCorroborator {
                agreed: 1,
                attempted: 1,
                required: 1,
            })),
        );
        let (_ord_url, ord_json) =
            create_order(&low_quorum_router, &key, &kid, "lowq.example.com").await;
        let authz_url = ord_json["authorizations"][0].as_str().expect("authz");
        let nonce = get_nonce(&low_quorum_router).await;
        let body = key.sign_jws_kid(&kid, authz_url, Some(&nonce), None);
        let (_, _, bytes) = post_jose(&low_quorum_router, path_of(authz_url), body).await;
        let authz: Value = serde_json::from_slice(&bytes).expect("authz");
        let (chall_url, token) = find_challenge(&authz, "http-01");
        mock_http01.set_body(token, format!("{token}.{}", key.thumbprint()).into_bytes());
        let nonce = get_nonce(&low_quorum_router).await;
        let body = key.sign_jws_kid(&kid, chall_url, Some(&nonce), Some(&json!({})));
        let (status, _, bytes) = post_jose(&low_quorum_router, path_of(chall_url), body).await;
        assert_eq!(status, StatusCode::OK);
        let res: Value = serde_json::from_slice(&bytes).expect("res");
        assert_eq!(res["status"], "invalid");
        assert_eq!(
            res["error"]["type"],
            "urn:ietf:params:acme:error:unauthorized"
        );

        // 3. Quorum shortfall (1/2 agreeing) fails closed.
        let disagree_router = crate::acme::router(
            App::new(
                BASE.into(),
                store.clone(),
                fake_ca.clone() as Arc<dyn CaClient>,
                mock_http01.clone() as Arc<dyn Http01Client>,
            )
            .with_corroborator(Arc::new(FixedCorroborator {
                agreed: 1,
                attempted: 2,
                required: 2,
            })),
        );
        let (_ord_url, ord_json) =
            create_order(&disagree_router, &key, &kid, "split.example.com").await;
        let authz_url = ord_json["authorizations"][0].as_str().expect("authz");
        let nonce = get_nonce(&disagree_router).await;
        let body = key.sign_jws_kid(&kid, authz_url, Some(&nonce), None);
        let (_, _, bytes) = post_jose(&disagree_router, path_of(authz_url), body).await;
        let authz: Value = serde_json::from_slice(&bytes).expect("authz");
        let (chall_url, token) = find_challenge(&authz, "http-01");
        mock_http01.set_body(token, format!("{token}.{}", key.thumbprint()).into_bytes());
        let nonce = get_nonce(&disagree_router).await;
        let body = key.sign_jws_kid(&kid, chall_url, Some(&nonce), Some(&json!({})));
        let (status, _, bytes) = post_jose(&disagree_router, path_of(chall_url), body).await;
        assert_eq!(status, StatusCode::OK);
        let res: Value = serde_json::from_slice(&bytes).expect("res");
        assert_eq!(res["status"], "invalid");

        // 4. Real PqMtlsCorroborator with 2 agreeing PQ mTLS vantage points succeeds for a public domain
        //    and emits secret-free challenge.corroboration telemetry.
        let (srv_tls, cli_tls) = test_tls();
        let mut vantage_urls = Vec::new();
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind vantage");
            let port = listener.local_addr().expect("addr").port();
            let v_router = axum::Router::new().route(
                "/v1/corroborate",
                axum::routing::post(|| async {
                    (
                        StatusCode::OK,
                        [(http::header::CONTENT_TYPE, "application/json")],
                        r#"{"corroborated":true}"#,
                    )
                }),
            );
            let tls = srv_tls.clone();
            tasks.push(tokio::spawn(async move {
                let _ = crate::serve::serve_router(listener, tls, v_router).await;
            }));
            vantage_urls.push(format!("https://127.0.0.1:{port}"));
        }
        let corroborator = Arc::new(
            crate::mpic::PqMtlsCorroborator::new(&vantage_urls, 2, cli_tls).expect("mpic"),
        );
        let mpic_router = crate::acme::router(
            App::new(
                BASE.into(),
                store,
                fake_ca.clone() as Arc<dyn CaClient>,
                mock_http01.clone() as Arc<dyn Http01Client>,
            )
            .with_corroborator(corroborator),
        );

        super::clear_trace();
        let (_ord_url, ord_json) = create_order(&mpic_router, &key, &kid, "ok.example.com").await;
        let authz_url = ord_json["authorizations"][0].as_str().expect("authz");
        let nonce = get_nonce(&mpic_router).await;
        let body = key.sign_jws_kid(&kid, authz_url, Some(&nonce), None);
        let (_, _, bytes) = post_jose(&mpic_router, path_of(authz_url), body).await;
        let authz: Value = serde_json::from_slice(&bytes).expect("authz");
        let (chall_url, token) = find_challenge(&authz, "http-01");
        let key_auth = format!("{token}.{}", key.thumbprint());
        mock_http01.set_body(token, key_auth.as_bytes().to_vec());

        let nonce = get_nonce(&mpic_router).await;
        let body = key.sign_jws_kid(&kid, chall_url, Some(&nonce), Some(&json!({})));
        let (status, _, bytes) = post_jose(&mpic_router, path_of(chall_url), body).await;
        for t in tasks {
            t.abort();
        }
        assert_eq!(status, StatusCode::OK);
        let res: Value = serde_json::from_slice(&bytes).expect("res");
        assert_eq!(res["status"], "valid");

        let fin_url = ord_json["finalize"].as_str().expect("fin");
        let csr = build_csr("ok.example.com");
        let nonce = get_nonce(&mpic_router).await;
        let fin_body = key.sign_jws_kid(
            &kid,
            fin_url,
            Some(&nonce),
            Some(&json!({ "csr": URL_SAFE_NO_PAD.encode(&csr) })),
        );
        let (status, _, bytes) = post_jose(&mpic_router, path_of(fin_url), fin_body).await;
        assert_eq!(status, StatusCode::OK);
        let fin: Value = serde_json::from_slice(&bytes).expect("fin");
        assert_eq!(fin["status"], "valid");
        assert_eq!(fake_ca.issues().expect("issues").len(), 1);

        let logs = super::trace_text();
        assert!(
            logs.contains("challenge.corroboration"),
            "missing challenge.corroboration trace: {logs}"
        );
        assert!(!logs.contains(token), "token leaked to tracing");
        assert!(!logs.contains(&key_auth), "key_auth leaked to tracing");
    }

    #[tokio::test]
    async fn require_pq_account_jws_policy_enforces_mldsa_and_rejects_es256() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let fake_ca = Arc::new(FakeCa::new());
        let mock_http01 = Arc::new(MockHttp01::new());

        // Pre-create a legacy ES256 account while the policy is off.
        let compat_router = crate::acme::router(App::new(
            BASE.into(),
            store.clone(),
            fake_ca.clone() as Arc<dyn CaClient>,
            mock_http01.clone() as Arc<dyn Http01Client>,
        ));
        let legacy_es256 = TestKey::es256();
        let legacy_kid = create_account(&compat_router, &legacy_es256).await;

        // Enable --require-pq-account-jws.
        let pq_router = crate::acme::router(
            App::new(
                BASE.into(),
                store,
                fake_ca.clone() as Arc<dyn CaClient>,
                mock_http01.clone() as Arc<dyn Http01Client>,
            )
            .with_require_pq_account_jws(true),
        );

        // 1. ES256 /acme/new-account rejected with HTTP 400 badSignatureAlgorithm.
        let fresh_es256 = TestKey::es256();
        let nonce = get_nonce(&pq_router).await;
        let body = fresh_es256.sign_jws_jwk(
            &format!("{BASE}/acme/new-account"),
            Some(&nonce),
            Some(&json!({ "termsOfServiceAgreed": true })),
        );
        let (status, _, bytes) = post_jose(&pq_router, "/acme/new-account", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: Value = serde_json::from_slice(&bytes).expect("err");
        assert_eq!(
            err["type"],
            "urn:ietf:params:acme:error:badSignatureAlgorithm"
        );
        assert_eq!(
            err["algorithms"],
            json!(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
        );

        // 2. Pre-existing ES256 account authenticated kid requests rejected with 400 badSignatureAlgorithm.
        for (path, url, payload) in [
            (
                "/acme/new-order",
                format!("{BASE}/acme/new-order"),
                Some(json!({ "identifiers": [{"type": "dns", "value": "es256.example.test"}] })),
            ),
            (path_of(&legacy_kid), legacy_kid.clone(), None),
        ] {
            let nonce = get_nonce(&pq_router).await;
            let body = legacy_es256.sign_jws_kid(&legacy_kid, &url, Some(&nonce), payload.as_ref());
            let (status, _, bytes) = post_jose(&pq_router, path, body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "path={path}");
            let err: Value = serde_json::from_slice(&bytes).expect("err");
            assert_eq!(
                err["type"], "urn:ietf:params:acme:error:badSignatureAlgorithm",
                "path={path}"
            );
        }

        // 3. ML-DSA-44, ML-DSA-65, and ML-DSA-87 accounts succeed end-to-end under strict PQ policy.
        for (level, domain) in [
            (MlDsaLevel::L44, "pq44.example.test"),
            (MlDsaLevel::L65, "pq65.example.test"),
            (MlDsaLevel::L87, "pq87.example.test"),
        ] {
            let pq_key = TestKey::mldsa(level);
            let pq_kid = create_account(&pq_router, &pq_key).await;
            let (_ord_url, ord_json) = create_order(&pq_router, &pq_key, &pq_kid, domain).await;
            pass_single_http01(&pq_router, &mock_http01, &pq_key, &pq_kid, &ord_json).await;

            let fin_url = ord_json["finalize"].as_str().expect("fin");
            let csr = build_csr(domain);
            let nonce = get_nonce(&pq_router).await;
            let fin_body = pq_key.sign_jws_kid(
                &pq_kid,
                fin_url,
                Some(&nonce),
                Some(&json!({ "csr": URL_SAFE_NO_PAD.encode(&csr) })),
            );
            let (status, _, bytes) = post_jose(&pq_router, path_of(fin_url), fin_body).await;
            assert_eq!(status, StatusCode::OK, "domain={domain}");
            let fin: Value = serde_json::from_slice(&bytes).expect("fin");
            assert_eq!(fin["status"], "valid");
        }

        // 4. key-change: ML-DSA outer + ES256 inner rejected with 400 badSignatureAlgorithm;
        //    ML-DSA-44 -> ML-DSA-87 succeeds.
        let kc_url = format!("{BASE}/acme/key-change");
        let pq_old = TestKey::mldsa(MlDsaLevel::L44);
        let pq_kid = create_account(&pq_router, &pq_old).await;

        let es256_inner: Value = serde_json::from_slice(&fresh_es256.sign_jws_jwk(
            &kc_url,
            None,
            Some(&json!({ "account": pq_kid, "oldKey": pq_old.jwk() })),
        ))
        .expect("es256 inner");
        let nonce = get_nonce(&pq_router).await;
        let body = pq_old.sign_jws_kid(&pq_kid, &kc_url, Some(&nonce), Some(&es256_inner));
        let (status, _, bytes) = post_jose(&pq_router, "/acme/key-change", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: Value = serde_json::from_slice(&bytes).expect("err");
        assert_eq!(
            err["type"],
            "urn:ietf:params:acme:error:badSignatureAlgorithm"
        );

        let pq_new = TestKey::mldsa(MlDsaLevel::L87);
        let pq_inner: Value = serde_json::from_slice(&pq_new.sign_jws_jwk(
            &kc_url,
            None,
            Some(&json!({ "account": pq_kid, "oldKey": pq_old.jwk() })),
        ))
        .expect("pq inner");
        let nonce = get_nonce(&pq_router).await;
        let body = pq_old.sign_jws_kid(&pq_kid, &kc_url, Some(&nonce), Some(&pq_inner));
        let (status, _, _) = post_jose(&pq_router, "/acme/key-change", body).await;
        assert_eq!(status, StatusCode::OK);
    }

    struct LandmarkCa {
        standalone_pem: String,
        landmark_pem: Mutex<Option<String>>,
        not_after: Mutex<Option<u64>>,
        status_calls: std::sync::atomic::AtomicUsize,
    }

    impl LandmarkCa {
        fn new(standalone_pem: String, not_after: u64) -> Self {
            Self {
                standalone_pem,
                landmark_pem: Mutex::new(None),
                not_after: Mutex::new(Some(not_after)),
                status_calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn set_landmark_pem(&self, pem: Option<String>) {
            *self.landmark_pem.lock().expect("lm lock") = pem;
        }

        fn set_not_after(&self, not_after: Option<u64>) {
            *self.not_after.lock().expect("na lock") = not_after;
        }

        fn status_call_count(&self) -> usize {
            self.status_calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl CaClient for LandmarkCa {
        fn issue<'a>(
            &'a self,
            request: IssueRequest,
        ) -> CaFuture<'a, Result<IssueResponse, CaError>> {
            Box::pin(async move {
                Ok(IssueResponse {
                    issuance_id: format!("iss-{}", request.request_id),
                    state: IssuanceState::Logged,
                    serial: "0x1000000000007".to_string(),
                    log_number: Some(1),
                    index: Some(7),
                    retry_after: 1,
                })
            })
        }

        fn status<'a>(
            &'a self,
            _request: StatusRequest,
        ) -> CaFuture<'a, Result<StatusResponse, CaError>> {
            Box::pin(async move {
                self.status_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let lm = self.landmark_pem.lock().expect("lm lock").clone();
                let na = *self.not_after.lock().expect("na lock");
                Ok(StatusResponse {
                    state: IssuanceState::Issued,
                    serial: "0x1000000000007".to_string(),
                    certificate_pem: Some(self.standalone_pem.clone()),
                    landmark_certificate_pem: lm,
                    not_before: Some(1_700_000_000),
                    not_after: na,
                    detail: None,
                })
            })
        }
    }

    #[tokio::test]
    async fn landmark_optional_alternate_lifecycle_and_fail_closed_rules() {
        let ca_aki = vec![0x81, 0xfd, 0x59, 0x87, 0x69];
        let now_u64 = crate::util::try_unix_now().unwrap_or(1_797_000_000);
        let future_na = now_u64 + 7 * 24 * 3600;
        let standalone_pem =
            build_x509_with_aki_and_serial(&ca_aki, (1u64 << 48) | 7, "lm1.example.test");
        let landmark_pem =
            build_x509_with_aki_and_serial(&ca_aki, (1u64 << 48) | 8, "lm1.example.test");
        assert_ne!(standalone_pem, landmark_pem);

        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let ca = Arc::new(LandmarkCa::new(standalone_pem.clone(), future_na));
        let mock_http01 = Arc::new(MockHttp01::new());

        // 1. Disabled by default: NO rel="acme-optional-alternate" Link, and /landmark -> 404.
        let disabled_router = crate::acme::router(App::new(
            BASE.into(),
            store.clone(),
            ca.clone() as Arc<dyn CaClient>,
            mock_http01.clone() as Arc<dyn Http01Client>,
        ));
        let key1 = TestKey::mldsa(MlDsaLevel::L65);
        let key2 = TestKey::mldsa(MlDsaLevel::L65);
        let kid1 = create_account(&disabled_router, &key1).await;
        let kid2 = create_account(&disabled_router, &key2).await;

        let (_ord_url, ord_json) =
            create_order(&disabled_router, &key1, &kid1, "lm1.example.test").await;
        pass_single_http01(&disabled_router, &mock_http01, &key1, &kid1, &ord_json).await;
        let fin_url = ord_json["finalize"].as_str().expect("fin");
        let csr = build_csr("lm1.example.test");
        let nonce = get_nonce(&disabled_router).await;
        let fin_body = key1.sign_jws_kid(
            &kid1,
            fin_url,
            Some(&nonce),
            Some(&json!({ "csr": URL_SAFE_NO_PAD.encode(&csr) })),
        );
        let (status, _, bytes) = post_jose(&disabled_router, path_of(fin_url), fin_body).await;
        assert_eq!(status, StatusCode::OK);
        let fin: Value = serde_json::from_slice(&bytes).expect("fin");
        let cert_url = fin["certificate"].as_str().expect("cert url").to_string();
        let landmark_url = format!("{cert_url}/landmark");

        let nonce = get_nonce(&disabled_router).await;
        let body = key1.sign_jws_kid(&kid1, &cert_url, Some(&nonce), None);
        let (status, headers, _) = post_jose(&disabled_router, path_of(&cert_url), body).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            headers
                .get_all(http::header::LINK)
                .iter()
                .all(|v| !v.to_str().unwrap_or("").contains("acme-optional-alternate"))
        );

        let nonce = get_nonce(&disabled_router).await;
        let body = key1.sign_jws_kid(&kid1, &landmark_url, Some(&nonce), None);
        let (status, headers, _) = post_jose(&disabled_router, path_of(&landmark_url), body).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(
            headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/problem+json")
        );

        // 2. Enabled mode: Link advertised, 401 non-owner, 202 + Retry-After before landmark,
        //    200 + cached PEM after landmark, and CertificatePropertyList Accept negotiation.
        let enabled_router = crate::acme::router(
            App::new(
                BASE.into(),
                store.clone(),
                ca.clone() as Arc<dyn CaClient>,
                mock_http01.clone() as Arc<dyn Http01Client>,
            )
            .with_landmark_alternate(true)
            .with_landmark_retry_after(45)
            .without_ca_poll_delay(),
        );

        let nonce = get_nonce(&enabled_router).await;
        let body = key1.sign_jws_kid(&kid1, &cert_url, Some(&nonce), None);
        let (status, headers, _) = post_jose(&enabled_router, path_of(&cert_url), body).await;
        assert_eq!(status, StatusCode::OK);
        let expected_link = format!("<{landmark_url}>;rel=\"acme-optional-alternate\"");
        assert!(
            headers
                .get_all(http::header::LINK)
                .iter()
                .any(|v| v.to_str().ok() == Some(expected_link.as_str())),
            "expected Link header {expected_link}"
        );

        // Non-owning account receives 401 unauthorized.
        let nonce = get_nonce(&enabled_router).await;
        let body = key2.sign_jws_kid(&kid2, &landmark_url, Some(&nonce), None);
        let (status, _, bytes) = post_jose(&enabled_router, path_of(&landmark_url), body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let err: Value = serde_json::from_slice(&bytes).expect("err");
        assert_eq!(err["type"], "urn:ietf:params:acme:error:unauthorized");

        // Before landmark allocation -> 202 Accepted, empty body, bounded Retry-After.
        let nonce = get_nonce(&enabled_router).await;
        let body = key1.sign_jws_kid(&kid1, &landmark_url, Some(&nonce), None);
        let (status, headers, bytes) =
            post_jose(&enabled_router, path_of(&landmark_url), body).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert!(bytes.is_empty());
        assert_eq!(
            headers
                .get(http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("45")
        );
        assert!(headers.contains_key("replay-nonce"));

        // After landmark allocation -> 200 OK with landmark PEM, persisted locally.
        ca.set_landmark_pem(Some(landmark_pem.clone()));
        let calls_before = ca.status_call_count();
        let nonce = get_nonce(&enabled_router).await;
        let body = key1.sign_jws_kid(&kid1, &landmark_url, Some(&nonce), None);
        let (status, headers, bytes) =
            post_jose(&enabled_router, path_of(&landmark_url), body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ca.status_call_count(), calls_before + 1);
        assert_eq!(
            headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/pem-certificate-chain")
        );
        assert_eq!(
            headers
                .get(http::header::VARY)
                .and_then(|v| v.to_str().ok()),
            Some("Accept")
        );
        assert_eq!(std::str::from_utf8(&bytes).expect("utf8"), landmark_pem);

        // Subsequent download with Accept: application/pem-certificate-chain-with-properties
        // serves from SQLite cache (no extra CA call) with empty CertificatePropertyList first.
        let nonce = get_nonce(&enabled_router).await;
        let body = key1.sign_jws_kid(&kid1, &landmark_url, Some(&nonce), None);
        let (status, headers, bytes) = post_jose_with_accept(
            &enabled_router,
            path_of(&landmark_url),
            body,
            Some("application/pem-certificate-chain-with-properties"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            ca.status_call_count(),
            calls_before + 1,
            "cached landmark cert must not re-query CA"
        );
        assert_eq!(
            headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/pem-certificate-chain-with-properties")
        );
        let text = std::str::from_utf8(&bytes).expect("utf8");
        assert!(text.starts_with("-----BEGIN CERTIFICATE PROPERTIES-----\nAAA=\n-----END CERTIFICATE PROPERTIES-----\n-----BEGIN CERTIFICATE-----\n"));

        // 3. Expired certificate whose landmark was never allocated returns 410 Gone (never loops 202)
        //    and stops advertising Link: rel="acme-optional-alternate".
        ca.set_landmark_pem(None);
        let (ord2_url, ord2_json) =
            create_order(&enabled_router, &key1, &kid1, "lm-exp.example.test").await;
        pass_single_http01(&enabled_router, &mock_http01, &key1, &kid1, &ord2_json).await;
        let fin2_url = ord2_json["finalize"].as_str().expect("fin2");
        let csr2 = build_csr("lm-exp.example.test");
        let nonce = get_nonce(&enabled_router).await;
        let fin2_body = key1.sign_jws_kid(
            &kid1,
            fin2_url,
            Some(&nonce),
            Some(&json!({ "csr": URL_SAFE_NO_PAD.encode(&csr2) })),
        );
        let (status, _, bytes) = post_jose(&enabled_router, path_of(fin2_url), fin2_body).await;
        assert_eq!(status, StatusCode::OK);
        let fin2: Value = serde_json::from_slice(&bytes).expect("fin2");
        let cert2_url = fin2["certificate"].as_str().expect("cert2 url").to_string();
        let landmark2_url = format!("{cert2_url}/landmark");

        // Force expiry of the issued cert.
        store
            .set_order_not_after_for_test(id_of(&ord2_url), 1)
            .expect("expire cert2");
        ca.set_not_after(Some(1));

        let nonce = get_nonce(&enabled_router).await;
        let body = key1.sign_jws_kid(&kid1, &landmark2_url, Some(&nonce), None);
        let (status, headers, _) = post_jose(&enabled_router, path_of(&landmark2_url), body).await;
        assert_eq!(status, StatusCode::GONE);
        assert_eq!(
            headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/problem+json")
        );

        let nonce = get_nonce(&enabled_router).await;
        let body = key1.sign_jws_kid(&kid1, &cert2_url, Some(&nonce), None);
        let (status, headers, _) = post_jose(&enabled_router, path_of(&cert2_url), body).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            headers
                .get_all(http::header::LINK)
                .iter()
                .all(|v| !v.to_str().unwrap_or("").contains("acme-optional-alternate")),
            "expired cert without landmark must not advertise optional alternate"
        );
    }

    #[tokio::test]
    async fn ra_challenge_corroboration_e2e_against_live_vantage_servers_all_methods() {
        use aws_lc_rs::digest::{SHA256, digest};

        struct MapTlsAlpn01 {
            expected: std::sync::Mutex<std::collections::HashMap<String, [u8; 32]>>,
        }
        impl crate::tls_alpn01::TlsAlpn01Client for MapTlsAlpn01 {
            fn verify<'a>(
                &'a self,
                domain: &'a str,
                expected_digest: [u8; 32],
            ) -> crate::tls_alpn01::BoxFuture<'a, Result<(), crate::tls_alpn01::TlsAlpn01Error>>
            {
                let matched = self
                    .expected
                    .lock()
                    .ok()
                    .and_then(|m| m.get(&domain.to_ascii_lowercase()).copied())
                    .is_some_and(|d| d == expected_digest);
                Box::pin(async move {
                    if matched {
                        Ok(())
                    } else {
                        Err(crate::tls_alpn01::TlsAlpn01Error::DigestMismatch)
                    }
                })
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let fake_ca = Arc::new(FakeCa::new());
        let mock_http01 = Arc::new(MockHttp01::new());
        let mock_dns01 = Arc::new(crate::dns01::MapDns01Resolver::new());
        let mock_tls = Arc::new(MapTlsAlpn01 {
            expected: std::sync::Mutex::new(std::collections::HashMap::new()),
        });

        let (srv_tls, cli_tls) = test_tls();
        let mut vantage_urls = Vec::new();
        let mut shutdowns = Vec::new();
        let mut handles = Vec::new();
        for _ in 0..2 {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind vantage");
            let port = listener.local_addr().expect("addr").port();
            let v_app = crate::vantage::VantageApp::new(
                mock_http01.clone() as Arc<dyn Http01Client>,
                mock_dns01.clone() as Arc<dyn crate::dns01::Dns01Resolver>,
                mock_tls.clone() as Arc<dyn crate::tls_alpn01::TlsAlpn01Client>,
            );
            let (tx, rx) = tokio::sync::watch::channel(false);
            let tls = srv_tls.clone();
            handles.push(tokio::spawn(crate::vantage::serve_with_shutdown(
                listener,
                tls,
                v_app,
                rx,
                Duration::from_secs(5),
            )));
            shutdowns.push(tx);
            vantage_urls.push(format!("https://127.0.0.1:{port}"));
        }

        let corroborator = Arc::new(
            crate::mpic::PqMtlsCorroborator::new(&vantage_urls, 2, cli_tls).expect("mpic"),
        );
        let router = crate::acme::router(
            App::new(
                BASE.into(),
                store,
                fake_ca.clone() as Arc<dyn CaClient>,
                mock_http01.clone() as Arc<dyn Http01Client>,
            )
            .with_dns01(mock_dns01.clone() as Arc<dyn crate::dns01::Dns01Resolver>)
            .with_tls_alpn01(mock_tls.clone() as Arc<dyn crate::tls_alpn01::TlsAlpn01Client>)
            .with_corroborator(corroborator),
        );

        let key = TestKey::es256();
        let kid = create_account(&router, &key).await;

        for (method, domain) in [
            ("http-01", "http-e2e.example.com"),
            ("dns-01", "dns-e2e.example.com"),
            ("tls-alpn-01", "tls-e2e.example.com"),
        ] {
            let (_ord_url, ord_json) = create_order(&router, &key, &kid, domain).await;
            let authz_url = ord_json["authorizations"][0].as_str().expect("authz");
            let nonce = get_nonce(&router).await;
            let body = key.sign_jws_kid(&kid, authz_url, Some(&nonce), None);
            let (_, _, bytes) = post_jose(&router, path_of(authz_url), body).await;
            let authz: Value = serde_json::from_slice(&bytes).expect("authz");
            let (chall_url, token) = find_challenge(&authz, method);
            let key_auth = format!("{token}.{}", key.thumbprint());

            match method {
                "http-01" => {
                    mock_http01.set_body(token, key_auth.as_bytes().to_vec());
                }
                "dns-01" => {
                    let txt = URL_SAFE_NO_PAD.encode(digest(&SHA256, key_auth.as_bytes()).as_ref());
                    mock_dns01.set_txt(&format!("_acme-challenge.{domain}"), vec![txt]);
                }
                "tls-alpn-01" => {
                    let expected: [u8; 32] = digest(&SHA256, key_auth.as_bytes())
                        .as_ref()
                        .try_into()
                        .expect("sha256");
                    mock_tls
                        .expected
                        .lock()
                        .expect("lock")
                        .insert(domain.to_owned(), expected);
                }
                _ => unreachable!(),
            }

            let nonce = get_nonce(&router).await;
            let body = key.sign_jws_kid(&kid, chall_url, Some(&nonce), Some(&json!({})));
            let (status, _, bytes) = post_jose(&router, path_of(chall_url), body).await;
            assert_eq!(status, StatusCode::OK, "method={method}");
            let res: Value = serde_json::from_slice(&bytes).expect("chall resp");
            assert_eq!(
                res["status"], "valid",
                "RA -> PqMtlsCorroborator -> live VantageApp failed for {method}: {res}"
            );
        }

        for tx in shutdowns {
            let _ = tx.send(true);
        }
        for h in handles {
            let _ = h.await;
        }
    }

    #[tokio::test]
    async fn contact_validation_deactivated_account_blocking_and_concurrent_challenge_lock() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let fake_ca = Arc::new(FakeCa::new());

        // Slow Http01 mock that delays so two concurrent POST /acme/chall/{id} overlap.
        struct SlowHttp01 {
            calls: AtomicUsize,
            expected: Mutex<HashMap<String, Vec<u8>>>,
        }
        impl Http01Client for SlowHttp01 {
            fn fetch<'a>(
                &'a self,
                _name: &'a str,
                token: &'a str,
            ) -> crate::http01::BoxFuture<'a, Result<Http01Outcome, Http01Error>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let body = self
                    .expected
                    .lock()
                    .expect("lock")
                    .get(token)
                    .cloned()
                    .unwrap_or_default();
                Box::pin(async move {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    Ok(Http01Outcome::Body { status: 200, body })
                })
            }
        }
        let slow_http01 = Arc::new(SlowHttp01 {
            calls: AtomicUsize::new(0),
            expected: Mutex::new(HashMap::new()),
        });
        let router = crate::acme::router(
            App::new(
                BASE.into(),
                store.clone(),
                fake_ca.clone() as Arc<dyn CaClient>,
                slow_http01.clone() as Arc<dyn Http01Client>,
            )
            .with_landmark_alternate(true),
        );

        let key = TestKey::es256();
        let new_acct = format!("{BASE}/acme/new-account");

        // M2: Reject invalid/unsupported/oversized contact lists.
        for (bad_contacts, expected_type) in [
            (
                json!(["https://evil.example/cb"]),
                "urn:ietf:params:acme:error:unsupportedContact",
            ),
            (
                json!(["mailto:not-an-email"]),
                "urn:ietf:params:acme:error:invalidContact",
            ),
            (
                json!(["mailto:ops@localhost"]),
                "urn:ietf:params:acme:error:invalidContact",
            ),
            (
                json!([format!("mailto:{}@example.test", "a".repeat(250))]),
                "urn:ietf:params:acme:error:invalidContact",
            ),
            (
                json!(
                    (0..9)
                        .map(|i| format!("mailto:u{i}@example.test"))
                        .collect::<Vec<_>>()
                ),
                "urn:ietf:params:acme:error:invalidContact",
            ),
        ] {
            let nonce = get_nonce(&router).await;
            let body = key.sign_jws_jwk(
                &new_acct,
                Some(&nonce),
                Some(&json!({
                    "termsOfServiceAgreed": true,
                    "contact": bad_contacts,
                })),
            );
            let (status, _, bytes) = post_jose(&router, "/acme/new-account", body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            let err: Value = serde_json::from_slice(&bytes).expect("err");
            assert_eq!(err["type"], expected_type);
        }

        // Valid mailto contact succeeds.
        let kid = create_account(&router, &key).await;
        let (ord_url, ord_json) = create_order(&router, &key, &kid, "lock.example.test").await;
        let authz_url = ord_json["authorizations"][0].as_str().expect("authz");
        let nonce = get_nonce(&router).await;
        let body = key.sign_jws_kid(&kid, authz_url, Some(&nonce), None);
        let (_, _, bytes) = post_jose(&router, path_of(authz_url), body).await;
        let authz: Value = serde_json::from_slice(&bytes).expect("authz");
        let (chall_url, token) = find_challenge(&authz, "http-01");
        slow_http01.expected.lock().expect("lock").insert(
            token.to_owned(),
            format!("{token}.{}", key.thumbprint()).into_bytes(),
        );

        // L7: Two concurrent POSTs to the same challenge only trigger ONE validation.
        let n1 = get_nonce(&router).await;
        let n2 = get_nonce(&router).await;
        let b1 = key.sign_jws_kid(&kid, chall_url, Some(&n1), Some(&json!({})));
        let b2 = key.sign_jws_kid(&kid, chall_url, Some(&n2), Some(&json!({})));
        let (r1, r2) = tokio::join!(
            post_jose(&router, path_of(chall_url), b1),
            post_jose(&router, path_of(chall_url), b2),
        );
        assert_eq!(r1.0, StatusCode::OK);
        assert_eq!(r2.0, StatusCode::OK);
        assert_eq!(
            slow_http01.calls.load(Ordering::SeqCst),
            1,
            "duplicate concurrent challenge POST must not trigger a second DCV validation"
        );
        let j1: Value = serde_json::from_slice(&r1.2).expect("j1");
        let j2: Value = serde_json::from_slice(&r2.2).expect("j2");
        let statuses = [
            j1["status"].as_str().unwrap_or(""),
            j2["status"].as_str().unwrap_or(""),
        ];
        assert!(
            statuses.contains(&"valid") && statuses.contains(&"processing"),
            "expected one valid and one processing response, got {statuses:?}"
        );

        // Finalize the order so a certificate URL exists.
        let fin_url = ord_json["finalize"].as_str().expect("fin");
        let csr = build_csr("lock.example.test");
        let nonce = get_nonce(&router).await;
        let fin_body = key.sign_jws_kid(
            &kid,
            fin_url,
            Some(&nonce),
            Some(&json!({ "csr": URL_SAFE_NO_PAD.encode(&csr) })),
        );
        let (status, _, bytes) = post_jose(&router, path_of(fin_url), fin_body).await;
        assert_eq!(status, StatusCode::OK);
        let fin: Value = serde_json::from_slice(&bytes).expect("fin");
        let cert_url = fin["certificate"].as_str().expect("cert url").to_owned();
        let landmark_url = format!("{cert_url}/landmark");
        let orders_url = format!("{kid}/orders");

        // Deactivate account.
        let nonce = get_nonce(&router).await;
        let deact = key.sign_jws_kid(
            &kid,
            &kid,
            Some(&nonce),
            Some(&json!({"status": "deactivated"})),
        );
        let (status, _, _) = post_jose(&router, path_of(&kid), deact).await;
        assert_eq!(status, StatusCode::OK);

        // L6: Deactivated account must be rejected (401 unauthorized) on orders list,
        // order read, certificate download, and landmark endpoint.
        for protected_url in [orders_url, ord_url, cert_url, landmark_url] {
            let nonce = get_nonce(&router).await;
            let body = key.sign_jws_kid(&kid, &protected_url, Some(&nonce), None);
            let (status, _, bytes) = post_jose(&router, path_of(&protected_url), body).await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "deactivated account must not access {protected_url}"
            );
            let err: Value = serde_json::from_slice(&bytes).expect("err");
            assert_eq!(err["type"], "urn:ietf:params:acme:error:unauthorized");
        }
    }

    #[tokio::test]
    async fn transient_mpic_outage_returns_retryable_503_and_transient_ca_502_does_not_invalidate_order()
     {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let mock_http01 = Arc::new(MockHttp01::new());

        // M1: Corroborator whose remote vantages are unreachable (agreed=1, unreachable=2, required=2).
        struct UnreachableCorroborator;
        impl crate::mpic::Corroborator for UnreachableCorroborator {
            fn corroborate<'a>(
                &'a self,
                _request: &'a crate::mpic::CorroborationRequest,
            ) -> crate::mpic::BoxFuture<'a, crate::mpic::CorroborationOutcome> {
                Box::pin(async {
                    crate::mpic::CorroborationOutcome {
                        corroborated: false,
                        agreed: 1,
                        attempted: 3,
                        required: 2,
                    }
                })
            }

            fn corroborate_detailed<'a>(
                &'a self,
                _request: &'a crate::mpic::CorroborationRequest,
            ) -> crate::mpic::BoxFuture<'a, crate::mpic::DetailedCorroborationOutcome> {
                Box::pin(async {
                    crate::mpic::DetailedCorroborationOutcome {
                        outcome: crate::mpic::CorroborationOutcome {
                            corroborated: false,
                            agreed: 1,
                            attempted: 3,
                            required: 2,
                        },
                        unreachable: 2,
                    }
                })
            }
        }

        let mpic_router = crate::acme::router(
            App::new(
                BASE.into(),
                store.clone(),
                Arc::new(FakeCa::new()),
                mock_http01.clone() as Arc<dyn Http01Client>,
            )
            .with_corroborator(Arc::new(UnreachableCorroborator)),
        );
        let key = TestKey::es256();
        let kid = create_account(&mpic_router, &key).await;
        let (_ord_url, ord_json) =
            create_order(&mpic_router, &key, &kid, "outage.example.com").await;
        let authz_url = ord_json["authorizations"][0].as_str().expect("authz");
        let nonce = get_nonce(&mpic_router).await;
        let body = key.sign_jws_kid(&kid, authz_url, Some(&nonce), None);
        let (_, _, bytes) = post_jose(&mpic_router, path_of(authz_url), body).await;
        let authz: Value = serde_json::from_slice(&bytes).expect("authz");
        let (chall_url, token) = find_challenge(&authz, "http-01");
        mock_http01.set_body(token, format!("{token}.{}", key.thumbprint()).into_bytes());

        let nonce = get_nonce(&mpic_router).await;
        let body = key.sign_jws_kid(&kid, chall_url, Some(&nonce), Some(&json!({})));
        let (status, headers, _) = post_jose(&mpic_router, path_of(chall_url), body).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(headers.contains_key(http::header::RETRY_AFTER));
        // Challenge must remain `pending`, NOT permanently burned to `invalid`.
        let nonce = get_nonce(&mpic_router).await;
        let poll = key.sign_jws_kid(&kid, chall_url, Some(&nonce), None);
        let (status, _, bytes) = post_jose(&mpic_router, path_of(chall_url), poll).await;
        assert_eq!(status, StatusCode::OK);
        let chall_state: Value = serde_json::from_slice(&bytes).expect("chall");
        assert_eq!(chall_state["status"], "pending");

        // M3 + L1: CA returns 502 on first issue, then logs on retry, then returns 502 on first
        // status poll before returning Issued on second poll. Order must stay valid, never invalid.
        struct FlakyCa {
            issue_calls: AtomicUsize,
            status_calls: AtomicUsize,
            pem: String,
        }
        impl CaClient for FlakyCa {
            fn issue<'a>(
                &'a self,
                request: IssueRequest,
            ) -> CaFuture<'a, Result<IssueResponse, CaError>> {
                let n = self.issue_calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    if n == 0 {
                        return Err(CaError {
                            http_status: 502,
                            problem_type: "urn:arkavo:ca:error:bad-gateway".into(),
                            detail: "bad gateway".into(),
                        });
                    }
                    Ok(IssueResponse {
                        issuance_id: format!("iss-flaky-{}", request.request_id),
                        state: IssuanceState::Logged,
                        serial: "0x42".into(),
                        log_number: Some(1),
                        index: Some(0),
                        retry_after: 0,
                    })
                })
            }

            fn status<'a>(
                &'a self,
                _request: StatusRequest,
            ) -> CaFuture<'a, Result<StatusResponse, CaError>> {
                let n = self.status_calls.fetch_add(1, Ordering::SeqCst);
                let pem = self.pem.clone();
                Box::pin(async move {
                    if n == 0 {
                        return Err(CaError {
                            http_status: 502,
                            problem_type: "urn:arkavo:ca:error:bad-gateway".into(),
                            detail: "bad gateway".into(),
                        });
                    }
                    if n == 1 {
                        // Ambiguous unclassified 401 (e.g. temporary CA auth glitch) must also
                        // preserve `processing` rather than destroying a logged issuance.
                        return Err(CaError {
                            http_status: 401,
                            problem_type: "urn:arkavo:ca:error:auth".into(),
                            detail: "temporary credential error".into(),
                        });
                    }
                    Ok(StatusResponse {
                        state: IssuanceState::Issued,
                        serial: "0x42".into(),
                        certificate_pem: Some(pem),
                        landmark_certificate_pem: None,
                        not_before: Some(1_700_000_000),
                        not_after: Some(1_700_600_000),
                        detail: None,
                    })
                })
            }
        }

        let flaky_ca = Arc::new(FlakyCa {
            issue_calls: AtomicUsize::new(0),
            status_calls: AtomicUsize::new(0),
            pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into(),
        });
        let ca_router = crate::acme::router(
            App::new(
                BASE.into(),
                store.clone(),
                flaky_ca.clone() as Arc<dyn CaClient>,
                mock_http01.clone() as Arc<dyn Http01Client>,
            )
            .without_ca_poll_delay(),
        );

        let (ord2_url, ord2_json) =
            create_order(&ca_router, &key, &kid, "flaky.example.test").await;
        pass_single_http01(&ca_router, &mock_http01, &key, &kid, &ord2_json).await;
        let fin_url = ord2_json["finalize"].as_str().expect("fin");
        let csr_a = build_csr("flaky.example.test");
        let csr_b = build_csr("flaky.example.test");

        // First finalize hits CA 502 -> reverts ready keeping csr_a.
        let nonce = get_nonce(&ca_router).await;
        let b_a = key.sign_jws_kid(
            &kid,
            fin_url,
            Some(&nonce),
            Some(&json!({ "csr": URL_SAFE_NO_PAD.encode(&csr_a) })),
        );
        let (status, _, _) = post_jose(&ca_router, path_of(fin_url), b_a).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

        // Retrying with a DIFFERENT CSR must fail with badCSR instead of risking CA 409.
        let nonce = get_nonce(&ca_router).await;
        let b_b = key.sign_jws_kid(
            &kid,
            fin_url,
            Some(&nonce),
            Some(&json!({ "csr": URL_SAFE_NO_PAD.encode(&csr_b) })),
        );
        let (status, _, bytes) = post_jose(&ca_router, path_of(fin_url), b_b).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: Value = serde_json::from_slice(&bytes).expect("err");
        assert_eq!(err["type"], "urn:ietf:params:acme:error:badCSR");

        // Retrying with the IDENTICAL CSR succeeds; status poll 1 gets 502 -> stays `processing`
        // (NOT invalid!), and polling the order succeeds with `valid`.
        let nonce = get_nonce(&ca_router).await;
        let b_a2 = key.sign_jws_kid(
            &kid,
            fin_url,
            Some(&nonce),
            Some(&json!({ "csr": URL_SAFE_NO_PAD.encode(&csr_a) })),
        );
        let (status, headers, bytes) = post_jose(&ca_router, path_of(fin_url), b_a2).await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.contains_key(http::header::RETRY_AFTER));
        let proc_ord: Value = serde_json::from_slice(&bytes).expect("proc");
        assert_eq!(proc_ord["status"], "processing");

        // Poll 2 hits ambiguous unmapped 401 -> still stays `processing` with Retry-After!
        let nonce = get_nonce(&ca_router).await;
        let poll_ord_401 = key.sign_jws_kid(&kid, &ord2_url, Some(&nonce), None);
        let (status, headers, bytes) =
            post_jose(&ca_router, path_of(&ord2_url), poll_ord_401).await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.contains_key(http::header::RETRY_AFTER));
        let proc_ord_2: Value = serde_json::from_slice(&bytes).expect("proc2");
        assert_eq!(proc_ord_2["status"], "processing");

        // Poll 3 succeeds and delivers the logged certificate (`valid`).
        let nonce = get_nonce(&ca_router).await;
        let poll_ord = key.sign_jws_kid(&kid, &ord2_url, Some(&nonce), None);
        let (status, _, bytes) = post_jose(&ca_router, path_of(&ord2_url), poll_ord).await;
        assert_eq!(status, StatusCode::OK);
        let done_ord: Value = serde_json::from_slice(&bytes).expect("done");
        assert_eq!(done_ord["status"], "valid");

        // Non-transient CA status error (e.g. HTTP 404 unknown issuance -> CaClass::Internal)
        // must transition the order to terminal `invalid` instead of looping in `processing`.
        struct PermanentStatusErrorCa;
        impl CaClient for PermanentStatusErrorCa {
            fn issue<'a>(
                &'a self,
                request: IssueRequest,
            ) -> CaFuture<'a, Result<IssueResponse, CaError>> {
                Box::pin(async move {
                    Ok(IssueResponse {
                        issuance_id: format!("iss-perm-{}", request.request_id),
                        state: IssuanceState::Logged,
                        serial: "0x43".into(),
                        log_number: Some(1),
                        index: Some(0),
                        retry_after: 0,
                    })
                })
            }

            fn status<'a>(
                &'a self,
                _request: StatusRequest,
            ) -> CaFuture<'a, Result<StatusResponse, CaError>> {
                Box::pin(async {
                    Err(CaError {
                        http_status: 404,
                        problem_type: "urn:arkavo:ca:error:not-found".into(),
                        detail: "unknown issuance".into(),
                    })
                })
            }
        }
        let perm_router = crate::acme::router(App::new(
            BASE.into(),
            store.clone(),
            Arc::new(PermanentStatusErrorCa),
            mock_http01.clone() as Arc<dyn Http01Client>,
        ));
        let (ord3_url, ord3_json) =
            create_order(&perm_router, &key, &kid, "perm404.example.test").await;
        pass_single_http01(&perm_router, &mock_http01, &key, &kid, &ord3_json).await;
        let fin3_url = ord3_json["finalize"].as_str().expect("fin3");
        let csr3 = build_csr("perm404.example.test");
        let nonce = get_nonce(&perm_router).await;
        let b3 = key.sign_jws_kid(
            &kid,
            fin3_url,
            Some(&nonce),
            Some(&json!({ "csr": URL_SAFE_NO_PAD.encode(&csr3) })),
        );
        let (status, _, _) = post_jose(&perm_router, path_of(fin3_url), b3).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        let nonce = get_nonce(&perm_router).await;
        let poll3 = key.sign_jws_kid(&kid, &ord3_url, Some(&nonce), None);
        let (status, _, bytes) = post_jose(&perm_router, path_of(&ord3_url), poll3).await;
        assert_eq!(status, StatusCode::OK);
        let ord3_final: Value = serde_json::from_slice(&bytes).expect("ord3");
        assert_eq!(ord3_final["status"], "invalid");

        // POST to GET-only route returns 405 Method Not Allowed WITHOUT minting Replay-Nonce.
        let (status, headers, _) = post_jose(&perm_router, "/acme/directory", Vec::new()).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert!(
            !headers.contains_key("replay-nonce"),
            "405 response must not mint a Replay-Nonce"
        );

        // Background `recover_stuck_orders` keeps `processing` on transient CA 503 and
        // completes issuance on a subsequent tick once the CA recovers.
        struct RecoveringCa {
            fail_once: std::sync::atomic::AtomicBool,
            pem: String,
        }
        impl CaClient for RecoveringCa {
            fn issue<'a>(
                &'a self,
                request: IssueRequest,
            ) -> CaFuture<'a, Result<IssueResponse, CaError>> {
                let should_fail = self.fail_once.swap(false, Ordering::SeqCst);
                Box::pin(async move {
                    if should_fail {
                        return Err(CaError {
                            http_status: 503,
                            problem_type: "urn:arkavo:ca:error:overloaded".into(),
                            detail: "starting up".into(),
                        });
                    }
                    Ok(IssueResponse {
                        issuance_id: format!("iss-rec-{}", request.request_id),
                        state: IssuanceState::Logged,
                        serial: "0x44".into(),
                        log_number: Some(1),
                        index: Some(0),
                        retry_after: 0,
                    })
                })
            }

            fn status<'a>(
                &'a self,
                _request: StatusRequest,
            ) -> CaFuture<'a, Result<StatusResponse, CaError>> {
                let pem = self.pem.clone();
                Box::pin(async move {
                    Ok(StatusResponse {
                        state: IssuanceState::Issued,
                        serial: "0x44".into(),
                        certificate_pem: Some(pem),
                        landmark_certificate_pem: None,
                        not_before: Some(1_700_000_000),
                        not_after: Some(1_700_600_000),
                        detail: None,
                    })
                })
            }
        }
        let rec_ca = Arc::new(RecoveringCa {
            fail_once: std::sync::atomic::AtomicBool::new(true),
            pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into(),
        });
        let rec_app = App::new(
            BASE.into(),
            store.clone(),
            rec_ca,
            mock_http01.clone() as Arc<dyn Http01Client>,
        );
        let rec_router = crate::acme::router(rec_app.clone());
        let (ord4_url, ord4_json) =
            create_order(&rec_router, &key, &kid, "recover.example.test").await;
        pass_single_http01(&rec_router, &mock_http01, &key, &kid, &ord4_json).await;
        let csr4 = build_csr("recover.example.test");
        let ord4_id = id_of(&ord4_url);
        // Simulate an interrupted finalize: order claimed in `processing` with `issuance_id = NULL`.
        assert!(matches!(
            store.claim_finalize(ord4_id, &csr4).expect("claim"),
            crate::store::ClaimFinalize::Claimed(_)
        ));
        // First recovery sweep hits CA 503 -> must remain `processing` (not reverted to `ready`).
        crate::acme::recover_stuck_orders(&rec_app).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mid = store.order(ord4_id).expect("order").expect("row");
        assert_eq!(mid.status, "processing");
        assert!(mid.issuance_id.is_none());
        // Second recovery sweep succeeds and marks order `valid`.
        crate::acme::recover_stuck_orders(&rec_app).await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        let recovered = store.order(ord4_id).expect("order").expect("row");
        assert_eq!(recovered.status, "valid");

        // Deterministic unmapped 400 on status poll terminates the order as `invalid`.
        struct BadStatus400Ca;
        impl CaClient for BadStatus400Ca {
            fn issue<'a>(
                &'a self,
                request: IssueRequest,
            ) -> CaFuture<'a, Result<IssueResponse, CaError>> {
                Box::pin(async move {
                    Ok(IssueResponse {
                        issuance_id: format!("iss-400-{}", request.request_id),
                        state: IssuanceState::Logged,
                        serial: "0x45".into(),
                        log_number: Some(1),
                        index: Some(0),
                        retry_after: 0,
                    })
                })
            }

            fn status<'a>(
                &'a self,
                _request: StatusRequest,
            ) -> CaFuture<'a, Result<StatusResponse, CaError>> {
                Box::pin(async {
                    Err(CaError {
                        http_status: 400,
                        problem_type: "urn:arkavo:ca:error:bad-request".into(),
                        detail: "malformed status request".into(),
                    })
                })
            }
        }
        let bad400_router = crate::acme::router(App::new(
            BASE.into(),
            store,
            Arc::new(BadStatus400Ca),
            mock_http01.clone() as Arc<dyn Http01Client>,
        ));
        let (ord5_url, ord5_json) =
            create_order(&bad400_router, &key, &kid, "bad400.example.test").await;
        pass_single_http01(&bad400_router, &mock_http01, &key, &kid, &ord5_json).await;
        let fin5_url = ord5_json["finalize"].as_str().expect("fin5");
        let csr5 = build_csr("bad400.example.test");
        let nonce = get_nonce(&bad400_router).await;
        let b5 = key.sign_jws_kid(
            &kid,
            fin5_url,
            Some(&nonce),
            Some(&json!({ "csr": URL_SAFE_NO_PAD.encode(&csr5) })),
        );
        let (status, _, _) = post_jose(&bad400_router, path_of(fin5_url), b5).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        let nonce = get_nonce(&bad400_router).await;
        let poll5 = key.sign_jws_kid(&kid, &ord5_url, Some(&nonce), None);
        let (status, _, bytes) = post_jose(&bad400_router, path_of(&ord5_url), poll5).await;
        assert_eq!(status, StatusCode::OK);
        let ord5_final: Value = serde_json::from_slice(&bytes).expect("ord5");
        assert_eq!(ord5_final["status"], "invalid");
    }

    /// Counts calls. Issues only when told to, and can refuse submissions with
    /// the 401 an older CA sends when its replay memory is full.
    struct CountingCa {
        issue_calls: AtomicUsize,
        status_calls: AtomicUsize,
        refuse_issue: std::sync::atomic::AtomicBool,
        issued: std::sync::atomic::AtomicBool,
    }

    impl CountingCa {
        fn new(refuse_issue: bool) -> Arc<Self> {
            Arc::new(Self {
                issue_calls: AtomicUsize::new(0),
                status_calls: AtomicUsize::new(0),
                refuse_issue: refuse_issue.into(),
                issued: false.into(),
            })
        }
    }

    impl CaClient for CountingCa {
        fn issue<'a>(
            &'a self,
            request: IssueRequest,
        ) -> CaFuture<'a, Result<IssueResponse, CaError>> {
            self.issue_calls.fetch_add(1, Ordering::SeqCst);
            let refuse = self.refuse_issue.load(Ordering::SeqCst);
            Box::pin(async move {
                if refuse {
                    return Err(CaError {
                        http_status: 401,
                        problem_type: "urn:arkavo:ca:error:replay".into(),
                        detail: "replay".into(),
                    });
                }
                Ok(IssueResponse {
                    issuance_id: format!("iss-{}", request.request_id),
                    state: IssuanceState::Logged,
                    serial: "0x42".into(),
                    log_number: Some(1),
                    index: Some(0),
                    retry_after: 0,
                })
            })
        }

        fn status<'a>(
            &'a self,
            _request: StatusRequest,
        ) -> CaFuture<'a, Result<StatusResponse, CaError>> {
            self.status_calls.fetch_add(1, Ordering::SeqCst);
            let issued = self.issued.load(Ordering::SeqCst);
            let now = u64::try_from(crate::util::try_unix_now_i64().expect("now")).expect("now");
            Box::pin(async move {
                // Keep the call open so concurrent polls overlap.
                tokio::time::sleep(Duration::from_millis(20)).await;
                Ok(StatusResponse {
                    state: if issued {
                        IssuanceState::Issued
                    } else {
                        IssuanceState::Logged
                    },
                    serial: "0x42".into(),
                    certificate_pem: issued.then(|| {
                        "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into()
                    }),
                    landmark_certificate_pem: None,
                    not_before: Some(now),
                    not_after: Some(now + 600_000),
                    detail: None,
                })
            })
        }
    }

    async fn post_kid(
        router: &Router,
        key: &TestKey,
        kid: &str,
        url: &str,
        payload: Option<&Value>,
    ) -> (StatusCode, http::HeaderMap, Vec<u8>) {
        let nonce = get_nonce(router).await;
        let body = key.sign_jws_kid(kid, url, Some(&nonce), payload);
        let (status, headers, bytes) = post_jose(router, path_of(url), body).await;
        (status, headers, bytes.to_vec())
    }

    /// Sends ten signed polls for `url` concurrently.
    async fn poll_at_once(
        router: &Router,
        key: &TestKey,
        kid: &str,
        url: &str,
    ) -> Vec<(StatusCode, http::HeaderMap, Vec<u8>)> {
        let mut polls = tokio::task::JoinSet::new();
        for _ in 0..10 {
            let nonce = get_nonce(router).await;
            let body = key.sign_jws_kid(kid, url, Some(&nonce), None);
            let (router, path) = (router.clone(), path_of(url).to_owned());
            polls.spawn(async move {
                let (status, headers, bytes) = post_jose(&router, &path, body).await;
                (status, headers, bytes.to_vec())
            });
        }
        polls.join_all().await
    }

    #[tokio::test]
    async fn repeated_polling_does_not_multiply_ca_calls() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let http01 = Arc::new(MockHttp01::new());
        let ca = CountingCa::new(false);
        let router = crate::acme::router(
            App::new(
                BASE.into(),
                store,
                ca.clone() as Arc<dyn CaClient>,
                http01.clone() as Arc<dyn Http01Client>,
            )
            .with_landmark_alternate(true),
        );
        let key = TestKey::es256();
        let kid = create_account(&router, &key).await;
        let (order_url, order) = create_order(&router, &key, &kid, "poll.example.test").await;
        pass_single_http01(&router, &http01, &key, &kid, &order).await;
        let finalize_url = order["finalize"].as_str().expect("finalize");
        let csr = json!({ "csr": URL_SAFE_NO_PAD.encode(build_csr("poll.example.test")) });
        let (status, headers, bytes) =
            post_kid(&router, &key, &kid, finalize_url, Some(&csr)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.contains_key(http::header::RETRY_AFTER));
        let body: Value = serde_json::from_slice(&bytes).expect("order");
        assert_eq!(body["status"], "processing");
        let after_finalize = ca.status_calls.load(Ordering::SeqCst);
        assert_eq!(after_finalize, 5);

        for (status, headers, bytes) in poll_at_once(&router, &key, &kid, &order_url).await {
            assert_eq!(status, StatusCode::OK);
            assert!(headers.contains_key(http::header::RETRY_AFTER));
            let body: Value = serde_json::from_slice(&bytes).expect("order");
            assert_eq!(body["status"], "processing");
        }
        assert_eq!(
            ca.status_calls.load(Ordering::SeqCst),
            after_finalize,
            "polls within a second of the last call must not reach the CA"
        );

        tokio::time::sleep(Duration::from_millis(1_050)).await;
        poll_at_once(&router, &key, &kid, &order_url).await;
        assert_eq!(
            ca.status_calls.load(Ordering::SeqCst),
            after_finalize + 1,
            "concurrent polls share one CA call"
        );

        // A client that waits as told still gets its certificate.
        ca.issued.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(1_050)).await;
        let (_, headers, bytes) = post_kid(&router, &key, &kid, &order_url, None).await;
        let body: Value = serde_json::from_slice(&bytes).expect("order");
        assert_eq!(body["status"], "valid");
        assert!(!headers.contains_key(http::header::RETRY_AFTER));

        // Landmark downloads for the issued certificate share one call too.
        let before = ca.status_calls.load(Ordering::SeqCst);
        let landmark_url = format!("{}/landmark", body["certificate"].as_str().expect("cert"));
        for (status, headers, _) in poll_at_once(&router, &key, &kid, &landmark_url).await {
            assert_eq!(status, StatusCode::ACCEPTED);
            assert!(headers.contains_key(http::header::RETRY_AFTER));
        }
        assert_eq!(ca.status_calls.load(Ordering::SeqCst), before + 1);
    }

    #[tokio::test]
    async fn ca_401_on_submission_keeps_the_order_and_limits_retries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("ra.db")).expect("store");
        let http01 = Arc::new(MockHttp01::new());
        let ca = CountingCa::new(true);
        let app = App::new(
            BASE.into(),
            store.clone(),
            ca.clone() as Arc<dyn CaClient>,
            http01.clone() as Arc<dyn Http01Client>,
        );
        let router = crate::acme::router(app.clone());
        let key = TestKey::es256();
        let kid = create_account(&router, &key).await;
        let (order_url, order) = create_order(&router, &key, &kid, "refused.example.test").await;
        pass_single_http01(&router, &http01, &key, &kid, &order).await;
        let finalize_url = order["finalize"].as_str().expect("finalize");
        let der = build_csr("refused.example.test");
        let csr = json!({ "csr": URL_SAFE_NO_PAD.encode(&der) });

        let (status, _, _) = post_kid(&router, &key, &kid, finalize_url, Some(&csr)).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        let id = id_of(&order_url);
        let row = store.order(id).expect("order").expect("row");
        assert_eq!(row.status, "ready", "the order must survive a CA 401");

        // Retrying at once must not reach the CA again.
        let (status, headers, _) = post_kid(&router, &key, &kid, finalize_url, Some(&csr)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(headers.contains_key(http::header::RETRY_AFTER));
        assert_eq!(ca.issue_calls.load(Ordering::SeqCst), 1);

        // An interrupted submission stays `processing` through a 401, and order
        // polls don't resubmit it more than once a second.
        assert!(matches!(
            store.claim_finalize(id, &der).expect("claim"),
            crate::store::ClaimFinalize::Claimed(_)
        ));
        tokio::time::sleep(Duration::from_millis(1_050)).await;
        for _ in 0..5 {
            let (status, headers, bytes) = post_kid(&router, &key, &kid, &order_url, None).await;
            assert_eq!(status, StatusCode::OK);
            assert!(headers.contains_key(http::header::RETRY_AFTER));
            let body: Value = serde_json::from_slice(&bytes).expect("order");
            assert_eq!(body["status"], "processing");
        }
        assert_eq!(ca.issue_calls.load(Ordering::SeqCst), 2);

        // The certificate is issued once the CA accepts requests again.
        ca.refuse_issue.store(false, Ordering::SeqCst);
        ca.issued.store(true, Ordering::SeqCst);
        crate::acme::recover_stuck_orders(&app).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let row = store.order(id).expect("order").expect("row");
        assert_eq!(row.status, "valid");
    }
}
