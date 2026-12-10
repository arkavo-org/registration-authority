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
    assert!(directory["renewalInfo"].is_null());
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

fn test_tls() -> (Arc<ServerConfig>, ClientConfig) {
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

        // Nonce cap: issuing 6 nonces keeps table bounded at 4; oldest 2 are evicted.
        let mut issued = Vec::new();
        for _ in 0..6 {
            issued.push(get_nonce(&router).await);
        }
        assert_eq!(store.nonce_count().expect("count"), 4);

        // Evicted oldest nonce triggers badNonce and supplies a fresh Replay-Nonce header.
        let evicted_req = key.sign_jws_jwk(
            &new_acct,
            Some(&issued[0]),
            Some(&json!({"termsOfServiceAgreed": true})),
        );
        let (status, headers, bytes) = post_jose(&router, "/acme/new-account", evicted_req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: Value = serde_json::from_slice(&bytes).expect("err");
        assert_eq!(err["type"], "urn:ietf:params:acme:error:badNonce");
        let fresh_nonce = headers
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .expect("fresh nonce")
            .to_string();

        // Using the fresh nonce from badNonce succeeds; replaying it fails with badNonce.
        let ok_req = key.sign_jws_jwk(
            &new_acct,
            Some(&fresh_nonce),
            Some(&json!({"termsOfServiceAgreed": true})),
        );
        let (status, _, _) = post_jose(&router, "/acme/new-account", ok_req.clone()).await;
        assert_eq!(status, StatusCode::CREATED);
        let (status, headers, bytes) = post_jose(&router, "/acme/new-account", ok_req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let err: Value = serde_json::from_slice(&bytes).expect("err");
        assert_eq!(err["type"], "urn:ietf:params:acme:error:badNonce");
        assert!(headers.contains_key("replay-nonce"));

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
        let ca = HttpCa::new(format!("https://127.0.0.1:{port}"), cose, client_tls).expect("ca");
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
}
