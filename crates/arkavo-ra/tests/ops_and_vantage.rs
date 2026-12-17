//! Integration tests for:
//! - #12 Parameterized CA COSE `aud` and RA `client_kid` (`iss`)
//! - #13 Stateless `arkavo-mpic-vantage` PQ mTLS corroboration server
//! - #14 Production operational readiness: TOML config, `/healthz`, `/readyz`,
//!   `/metrics`, and graceful `SIGTERM` drain + SQLite WAL checkpoint.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use arkavo_ca_api::envelope::{ReplayGuard, VerifierPolicy, verify_request};
use arkavo_ca_api::{
    IssuanceState, IssueRequest, IssueResponse, MlDsaKey, MlDsaLevel, Operation, StatusRequest,
    StatusResponse, pqtls,
};
use arkavo_ra::admin::{ra_admin_router, serve_admin, vantage_admin_router};
use arkavo_ra::vantage::{
    VantageApp, VantageCli, VantageConfig, serve_with_shutdown as serve_vantage_with_shutdown,
};
use arkavo_ra::{
    App, CaClient, CaError, Cli, CorroborationOutcome, CorroborationRequest, Corroborator,
    Dns01Resolver, Http01Client, Http01Error, Http01Outcome, HttpCa, MapDns01Resolver,
    PqMtlsCorroborator, RaMetrics, ResolvedConfig, Store, TlsAlpn01Client, TlsAlpn01Error,
    derive_ca_audience, serve_with_shutdown,
};
use aws_lc_rs::digest::{SHA256, digest};
use axum::Router;
use axum::body::Bytes;
use axum::routing::post;
use clap::Parser;
use http::{HeaderMap, StatusCode};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ML_DSA_65, PKCS_ML_DSA_87,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Notify, watch};
use tokio_rustls::TlsConnector;

struct MtlsBundle {
    server_tls: Arc<ServerConfig>,
    client_tls: ClientConfig,
    untrusted_client_tls: ClientConfig,
    server_cert_pem: String,
    server_key_pem: String,
    server_root_pem: String,
    client_cert_pem: String,
    client_key_pem: String,
    client_root_pem: String,
}

fn generate_mtls_bundle() -> Result<MtlsBundle, String> {
    let srv_root_key = KeyPair::generate_for(&PKCS_ML_DSA_87).map_err(|e| e.to_string())?;
    let mut srv_root_params = CertificateParams::default();
    srv_root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    srv_root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    srv_root_params
        .distinguished_name
        .push(DnType::CommonName, "test-server-root");
    let srv_root = srv_root_params
        .self_signed(&srv_root_key)
        .map_err(|e| e.to_string())?;
    let srv_root_pem = srv_root.pem();
    let srv_root_der = CertificateDer::from(srv_root.der().as_ref().to_vec());

    let cli_root_key = KeyPair::generate_for(&PKCS_ML_DSA_87).map_err(|e| e.to_string())?;
    let mut cli_root_params = CertificateParams::default();
    cli_root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    cli_root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    cli_root_params
        .distinguished_name
        .push(DnType::CommonName, "test-client-root");
    let cli_root = cli_root_params
        .self_signed(&cli_root_key)
        .map_err(|e| e.to_string())?;
    let cli_root_pem = cli_root.pem();
    let cli_root_der = CertificateDer::from(cli_root.der().as_ref().to_vec());

    let srv_issuer = Issuer::new(srv_root_params, srv_root_key);
    let srv_key = KeyPair::generate_for(&PKCS_ML_DSA_65).map_err(|e| e.to_string())?;
    let mut srv_params =
        CertificateParams::new(vec!["127.0.0.1".into()]).map_err(|e| e.to_string())?;
    srv_params.is_ca = IsCa::NoCa;
    srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    srv_params.distinguished_name = DistinguishedName::new();
    srv_params
        .distinguished_name
        .push(DnType::CommonName, "test-server");
    let srv_cert = srv_params
        .signed_by(&srv_key, &srv_issuer)
        .map_err(|e| e.to_string())?;
    let srv_cert_pem = srv_cert.pem();
    let srv_key_pem = srv_key.serialize_pem();
    let srv_cert_der = CertificateDer::from(srv_cert.der().as_ref().to_vec());
    let srv_key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der()));

    let cli_issuer = Issuer::new(cli_root_params, cli_root_key);
    let cli_key = KeyPair::generate_for(&PKCS_ML_DSA_65).map_err(|e| e.to_string())?;
    let mut cli_params = CertificateParams::default();
    cli_params.is_ca = IsCa::NoCa;
    cli_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    cli_params.distinguished_name = DistinguishedName::new();
    cli_params
        .distinguished_name
        .push(DnType::CommonName, "test-client");
    let cli_cert = cli_params
        .signed_by(&cli_key, &cli_issuer)
        .map_err(|e| e.to_string())?;
    let cli_cert_pem = cli_cert.pem();
    let cli_key_pem = cli_key.serialize_pem();
    let cli_cert_der = CertificateDer::from(cli_cert.der().as_ref().to_vec());
    let cli_key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cli_key.serialize_der()));

    let mut client_roots = RootCertStore::empty();
    client_roots.add(cli_root_der).map_err(|e| e.to_string())?;
    let server_tls = Arc::new(
        pqtls::server_config(vec![srv_cert_der], srv_key_der, Some(client_roots))
            .map_err(|e| e.to_string())?,
    );

    let mut server_roots = RootCertStore::empty();
    server_roots
        .add(srv_root_der.clone())
        .map_err(|e| e.to_string())?;
    let client_tls = pqtls::client_config(server_roots, Some((vec![cli_cert_der], cli_key_der)))
        .map_err(|e| e.to_string())?;

    let mut untrusted_roots = RootCertStore::empty();
    untrusted_roots
        .add(srv_root_der)
        .map_err(|e| e.to_string())?;
    let untrusted_client_tls =
        pqtls::client_config(untrusted_roots, None).map_err(|e| e.to_string())?;

    Ok(MtlsBundle {
        server_tls,
        client_tls,
        untrusted_client_tls,
        server_cert_pem: srv_cert_pem,
        server_key_pem: srv_key_pem,
        server_root_pem: srv_root_pem,
        client_cert_pem: cli_cert_pem,
        client_key_pem: cli_key_pem,
        client_root_pem: cli_root_pem,
    })
}

fn write_private_file(path: &Path, content: &str) -> Result<(), String> {
    std::fs::write(path, content).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    arkavo_ca_api::keys::hex_lower(digest(&SHA256, bytes).as_ref())
}

struct MockHttp01 {
    responses: HashMap<(String, String), Vec<u8>>,
}

impl Http01Client for MockHttp01 {
    fn fetch<'a>(
        &'a self,
        name: &'a str,
        token: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Http01Outcome, Http01Error>> + Send + 'a>,
    > {
        let key = (name.to_ascii_lowercase(), token.to_owned());
        let body = self.responses.get(&key).cloned();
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

struct MockTlsAlpn01 {
    expected: HashMap<String, [u8; 32]>,
}

impl TlsAlpn01Client for MockTlsAlpn01 {
    fn verify<'a>(
        &'a self,
        domain: &'a str,
        expected_digest: [u8; 32],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), TlsAlpn01Error>> + Send + 'a>>
    {
        let matched = self
            .expected
            .get(&domain.to_ascii_lowercase())
            .is_some_and(|d| *d == expected_digest);
        Box::pin(async move {
            if matched {
                Ok(())
            } else {
                Err(TlsAlpn01Error::DigestMismatch)
            }
        })
    }
}

struct StubCa {
    ready: Arc<AtomicBool>,
    delay: Option<(Arc<Notify>, Arc<Notify>)>,
}

impl CaClient for StubCa {
    fn issue<'a>(
        &'a self,
        request: IssueRequest,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<IssueResponse, CaError>> + Send + 'a>,
    > {
        Box::pin(async move {
            Ok(IssueResponse {
                issuance_id: format!("iss-{}", request.request_id),
                state: IssuanceState::Logged,
                serial: "0x1".into(),
                log_number: Some(1),
                index: Some(0),
                retry_after: 0,
            })
        })
    }

    fn status<'a>(
        &'a self,
        _request: StatusRequest,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<StatusResponse, CaError>> + Send + 'a>,
    > {
        let delay = self.delay.clone();
        Box::pin(async move {
            if let Some((entered, release)) = delay {
                entered.notify_one();
                release.notified().await;
            }
            Ok(StatusResponse {
                state: IssuanceState::Issued,
                serial: "0x1".into(),
                certificate_pem: None,
                landmark_certificate_pem: None,
                not_before: None,
                not_after: None,
                detail: None,
            })
        })
    }

    fn check_ready<'a>(
        &'a self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaError>> + Send + 'a>> {
        let ok = self.ready.load(Ordering::Acquire);
        Box::pin(async move {
            if ok {
                Ok(())
            } else {
                Err(CaError::transport("ca down"))
            }
        })
    }
}

async fn http_get_plain(addr: SocketAddr, path: &str) -> Result<(u16, String, String), String> {
    let mut stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .await
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8(raw).map_err(|e| e.to_string())?;
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "missing HTTP header terminator".to_owned())?;
    let status_line = head.lines().next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("bad status line: {status_line}"))?
        .parse()
        .map_err(|e: std::num::ParseIntError| e.to_string())?;
    Ok((status, head.to_owned(), body.to_owned()))
}

async fn pq_https_post(
    addr: SocketAddr,
    tls: ClientConfig,
    path: &str,
    content_type: &str,
    body: &[u8],
) -> Result<(u16, String), String> {
    let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let sni = ServerName::try_from("127.0.0.1").map_err(|e| e.to_string())?;
    let mut stream = TlsConnector::from(Arc::new(tls))
        .connect(sni, tcp)
        .await
        .map_err(|e| e.to_string())?;
    let header = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        addr.port(),
        body.len()
    );
    stream
        .write_all(header.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream.write_all(body).await.map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .await
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8(raw).map_err(|e| e.to_string())?;
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "missing HTTP header terminator".to_owned())?;
    let status: u16 = head
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| "missing status".to_owned())?
        .parse()
        .map_err(|e: std::num::ParseIntError| e.to_string())?;
    Ok((status, resp_body.to_owned()))
}

#[tokio::test]
async fn http_ca_wire_cose_headers_match_configured_kid_and_audience() -> Result<(), String> {
    let bundle = generate_mtls_bundle()?;
    let cose = MlDsaKey::generate(MlDsaLevel::L87).map_err(|e| e.to_string())?;
    let pk = cose.public_key().clone();
    let expected_kid = pk.key_id();

    let expected_aud = derive_ca_audience("54321.1001").map_err(|e| e.to_string())?;
    let captured: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_srv = Arc::clone(&captured);
    let pk_srv = pk.clone();
    let expected_kid_srv = expected_kid.clone();
    let expected_aud_srv = expected_aud.clone();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let router = Router::new().route(
        "/v1/issue/status",
        post(move |_headers: HeaderMap, body: Bytes| {
            let captured = Arc::clone(&captured_srv);
            let pk = pk_srv.clone();
            let expected_kid = expected_kid_srv.clone();
            let expected_aud = expected_aud_srv.clone();
            async move {
                let policy = VerifierPolicy::new(&expected_aud);
                let guard = ReplayGuard::default();
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let verified = verify_request(
                    &body,
                    |k| (k == expected_kid).then(|| pk.clone()),
                    &policy,
                    &guard,
                    Operation::IssueStatus,
                    now,
                );
                match verified {
                    Ok(v) => {
                        captured
                            .lock()
                            .await
                            .push((v.kid, v.claims.iss, v.claims.aud));
                        let resp = StatusResponse {
                            state: IssuanceState::Issued,
                            serial: "0x1".into(),
                            certificate_pem: None,
                            landmark_certificate_pem: None,
                            not_before: None,
                            not_after: None,
                            detail: None,
                        };
                        let json = serde_json::to_string(&resp).unwrap_or_default();
                        (StatusCode::OK, json)
                    }
                    Err(_) => (StatusCode::UNAUTHORIZED, "{}".to_owned()),
                }
            }
        }),
    );

    let server_tls = Arc::clone(&bundle.server_tls);
    let srv = tokio::spawn(async move {
        let mut rx = shutdown_rx;
        listener.set_nonblocking(true).ok();
        let Ok(listener) = tokio::net::TcpListener::from_std(listener) else {
            return;
        };
        let acceptor = tokio_rustls::TlsAcceptor::from(server_tls);
        loop {
            let stream = tokio::select! {
                _ = rx.changed() => break,
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                }
            };
            let acceptor = acceptor.clone();
            let router = router.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(stream).await {
                    let io = hyper_util::rt::TokioIo::new(tls);
                    let svc = hyper_util::service::TowerToHyperService::new(router);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                }
            });
        }
    });

    let ca = HttpCa::new(
        format!("https://127.0.0.1:{}", addr.port()),
        cose,
        bundle.client_tls,
        "ra-region-ap-south-1".into(),
        expected_aud.clone(),
    )
    .map_err(|e| e.to_string())?;

    // check_ready verifies live PQ mTLS connectivity AND client-cert acceptance.
    ca.check_ready().await.map_err(|e| e.to_string())?;

    // A client without a trusted mTLS client cert must fail check_ready()
    // (catches TLS 1.3 post-handshake client-certificate alert).
    let untrusted_cose = MlDsaKey::generate(MlDsaLevel::L87).map_err(|e| e.to_string())?;
    let untrusted_ca = HttpCa::new(
        format!("https://127.0.0.1:{}", addr.port()),
        untrusted_cose,
        bundle.untrusted_client_tls,
        "ra-untrusted".into(),
        expected_aud,
    )
    .map_err(|e| e.to_string())?;
    assert!(
        untrusted_ca.check_ready().await.is_err(),
        "untrusted mTLS client must fail check_ready"
    );

    let status = ca
        .status(StatusRequest {
            issuance_id: "iss-99".into(),
        })
        .await
        .map_err(|e| e.to_string())?;
    assert_eq!(status.state, IssuanceState::Issued);

    let records = captured.lock().await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].0, expected_kid);
    assert_eq!(records[0].1, "ra-region-ap-south-1");
    assert_eq!(records[0].2, "oid/1.3.6.1.4.1.54321.1001");

    let _ = shutdown_tx.send(true);
    let _ = srv.await;
    Ok(())
}

async fn spawn_live_vantage(
    tls: Arc<ServerConfig>,
    app: VantageApp,
) -> Result<
    (
        SocketAddr,
        watch::Sender<bool>,
        tokio::task::JoinHandle<std::io::Result<()>>,
    ),
    String,
> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let (tx, rx) = watch::channel(false);
    let handle = tokio::spawn(serve_vantage_with_shutdown(
        listener,
        tls,
        app,
        rx,
        Duration::from_secs(5),
    ));
    Ok((addr, tx, handle))
}

#[tokio::test]
async fn mpic_corroborator_against_live_vantages_quorum_disagreement_and_unreachable()
-> Result<(), String> {
    let bundle = generate_mtls_bundle()?;
    let domain = "app.example.com";
    let token = "super-secret-http01-token";
    let key_auth = format!("{token}.thumbprint-xyz");
    let expected_sha = sha256_hex(key_auth.as_bytes());
    let expected_digest: [u8; 32] = digest(&SHA256, key_auth.as_bytes())
        .as_ref()
        .try_into()
        .map_err(|_| "digest len".to_owned())?;
    let expected_txt = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        expected_digest,
    );

    let mut agree_http = HashMap::new();
    agree_http.insert(
        (domain.to_owned(), token.to_owned()),
        key_auth.as_bytes().to_vec(),
    );
    let agree_dns = Arc::new(MapDns01Resolver::new());
    agree_dns.set_txt(
        &format!("_acme-challenge.{domain}"),
        vec![expected_txt.clone()],
    );
    let mut agree_tls = HashMap::new();
    agree_tls.insert(domain.to_owned(), expected_digest);

    let v1_app = VantageApp::new(
        Arc::new(MockHttp01 {
            responses: agree_http.clone(),
        }),
        agree_dns.clone() as Arc<dyn Dns01Resolver>,
        Arc::new(MockTlsAlpn01 {
            expected: agree_tls.clone(),
        }),
    );
    let v1_metrics = v1_app.metrics();
    let v2_app = VantageApp::new(
        Arc::new(MockHttp01 {
            responses: agree_http,
        }),
        agree_dns as Arc<dyn Dns01Resolver>,
        Arc::new(MockTlsAlpn01 {
            expected: agree_tls,
        }),
    );
    // Vantage 3 disagrees on all three challenge methods.
    let v3_app = VantageApp::new(
        Arc::new(MockHttp01 {
            responses: HashMap::new(),
        }),
        Arc::new(MapDns01Resolver::new()),
        Arc::new(MockTlsAlpn01 {
            expected: HashMap::new(),
        }),
    );

    let (a1, s1, h1) = spawn_live_vantage(Arc::clone(&bundle.server_tls), v1_app).await?;
    let (a2, s2, h2) = spawn_live_vantage(Arc::clone(&bundle.server_tls), v2_app).await?;
    let (a3, s3, h3) = spawn_live_vantage(Arc::clone(&bundle.server_tls), v3_app).await?;

    let u1 = format!("https://127.0.0.1:{}", a1.port());
    let u2 = format!("https://127.0.0.1:{}", a2.port());
    let u3 = format!("https://127.0.0.1:{}", a3.port());

    let corr_2_of_3 = PqMtlsCorroborator::new(
        &[u1.clone(), u2.clone(), u3.clone()],
        2,
        bundle.client_tls.clone(),
    )
    .map_err(|e| e.to_string())?;

    // 1. Quorum pass (2-of-3) across http-01, dns-01, and tls-alpn-01.
    let http_req = CorroborationRequest {
        method: "http-01".into(),
        domain: domain.into(),
        token: Some(token.into()),
        expected_sha256: Some(expected_sha.clone()),
        expected_txt: None,
    };
    assert_eq!(
        corr_2_of_3.corroborate(&http_req).await,
        CorroborationOutcome {
            corroborated: true,
            agreed: 2,
            attempted: 3,
            required: 2,
        }
    );

    let dns_req = CorroborationRequest {
        method: "dns-01".into(),
        domain: domain.into(),
        token: None,
        expected_sha256: None,
        expected_txt: Some(expected_txt.clone()),
    };
    assert_eq!(
        corr_2_of_3.corroborate(&dns_req).await,
        CorroborationOutcome {
            corroborated: true,
            agreed: 2,
            attempted: 3,
            required: 2,
        }
    );

    let tls_req = CorroborationRequest {
        method: "tls-alpn-01".into(),
        domain: domain.into(),
        token: None,
        expected_sha256: Some(expected_sha.clone()),
        expected_txt: None,
    };
    assert_eq!(
        corr_2_of_3.corroborate(&tls_req).await,
        CorroborationOutcome {
            corroborated: true,
            agreed: 2,
            attempted: 3,
            required: 2,
        }
    );

    // 2. Disagreement fails closed when quorum is 3-of-3 (only 2 agree, 1 disagrees).
    let corr_3_of_3 = PqMtlsCorroborator::new(
        &[u1.clone(), u2.clone(), u3.clone()],
        3,
        bundle.client_tls.clone(),
    )
    .map_err(|e| e.to_string())?;
    assert_eq!(
        corr_3_of_3.corroborate(&http_req).await,
        CorroborationOutcome {
            corroborated: false,
            agreed: 2,
            attempted: 3,
            required: 3,
        }
    );

    // 3. Unauthenticated client (no mTLS client cert) is rejected by PQ mTLS handshake.
    let unauth_res = pq_https_post(
        a1,
        bundle.untrusted_client_tls.clone(),
        "/v1/corroborate",
        "application/json",
        br#"{"method":"http-01","domain":"app.example.com"}"#,
    )
    .await;
    assert!(
        unauth_res.is_err(),
        "client without mTLS cert must fail TLS"
    );

    // 4. Malformed requests & wrong content type fail closed without echoing secrets.
    let (status_ct, body_ct) = pq_https_post(
        a1,
        bundle.client_tls.clone(),
        "/v1/corroborate",
        "text/plain",
        format!(r#"{{"token":"{token}"}}"#).as_bytes(),
    )
    .await?;
    assert_eq!(status_ct, 415);
    assert!(!body_ct.contains(token));

    let (status_unk, body_unk) = pq_https_post(
        a1,
        bundle.client_tls.clone(),
        "/v1/corroborate",
        "application/json",
        format!(r#"{{"method":"http-01","domain":"app.example.com","token":"{token}","expected_sha256":"{expected_sha}","extra":1}}"#).as_bytes(),
    )
    .await?;
    assert_eq!(status_unk, 400);
    assert_eq!(body_unk, r#"{"corroborated":false}"#);
    assert!(!body_unk.contains(token));
    assert!(!body_unk.contains(&expected_sha));

    // 5. Verify vantage metrics contain counts and zero secrets/domains.
    let prom = v1_metrics.render_prometheus();
    assert!(prom.contains(
        r#"arkavo_mpic_corroborations_total{method="http-01",outcome="corroborated"} 2"#
    ));
    assert!(
        prom.contains(
            r#"arkavo_mpic_corroborations_total{method="dns-01",outcome="corroborated"} 1"#
        )
    );
    assert!(prom.contains(
        r#"arkavo_mpic_corroborations_total{method="tls-alpn-01",outcome="corroborated"} 1"#
    ));
    assert!(!prom.contains(token));
    assert!(!prom.contains(&expected_sha));
    assert!(!prom.contains(domain));

    // 6. Shut down vantage 2 -> unreachable vantage causes 2-of-3 quorum to fail closed.
    let _ = s2.send(true);
    let _ = h2.await;
    assert_eq!(
        corr_2_of_3.corroborate(&http_req).await,
        CorroborationOutcome {
            corroborated: false,
            agreed: 1,
            attempted: 3,
            required: 2,
        }
    );

    let _ = s1.send(true);
    let _ = s3.send(true);
    let _ = h1.await;
    let _ = h3.await;
    Ok(())
}

#[test]
fn ra_and_vantage_toml_config_parsing_cli_overrides_and_unknown_field_rejection()
-> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let ra_toml = dir.path().join("ra.toml");
    std::fs::write(
        &ra_toml,
        r#"
listen = "127.0.0.1:9444"
external_base = "https://ra.example.test:9444"
sqlite = "/var/lib/arkavo-ra/ra.db"
ca_base = "https://ca.internal:8445"
cose_key = "/etc/arkavo-ra/cose.key"
server_cert = "/etc/arkavo-ra/server.crt"
server_key = "/etc/arkavo-ra/server.key"
ca_server_root = "/etc/arkavo-ra/ca-root.crt"
client_cert = "/etc/arkavo-ra/client.crt"
client_key = "/etc/arkavo-ra/client.key"
client_kid = "ra-eu-central-1"
ca_trust_anchor_id = "54321.1001"
require_pq_account_jws = true
require_dnssec_ad = true
dns_resolver = ["127.0.0.1:53"]
mpic_vantage = ["https://v1.example:8446", "https://v2.example:8446"]
mpic_quorum = 2
mpic_root = "/etc/arkavo-ra/mpic-root.crt"
enable_landmark_alternate = true
landmark_retry_after = 120
admin_listen = "127.0.0.1:9090"
shutdown_timeout = 25
"#,
    )
    .map_err(|e| e.to_string())?;

    // Pure TOML config.
    let cli = Cli::try_parse_from(["arkavo-ra", "--config", ra_toml.to_str().unwrap_or("")])
        .map_err(|e| e.to_string())?;
    let cfg = ResolvedConfig::from_cli(cli).map_err(|e| e.to_string())?;
    assert_eq!(
        cfg.listen,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9444)
    );
    assert_eq!(cfg.client_kid, "ra-eu-central-1");
    assert_eq!(cfg.ca_audience, "oid/1.3.6.1.4.1.54321.1001");
    assert!(cfg.require_pq_account_jws);
    assert!(cfg.require_dnssec_ad);
    assert!(cfg.enable_landmark_alternate);
    assert_eq!(cfg.landmark_retry_after, 120);
    assert_eq!(
        cfg.admin_listen,
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9090))
    );
    assert_eq!(cfg.shutdown_timeout, 25);

    // CLI overrides TOML values, including explicit boolean override and explicit ca_audience.
    let cli_override = Cli::try_parse_from([
        "arkavo-ra",
        "--config",
        ra_toml.to_str().unwrap_or(""),
        "--listen",
        "127.0.0.1:9555",
        "--client-kid",
        "ra-override",
        "--ca-audience",
        "urn:arkavo:ca:override",
        "--require-pq-account-jws=false",
        "--shutdown-timeout",
        "10",
    ])
    .map_err(|e| e.to_string())?;
    let cfg2 = ResolvedConfig::from_cli(cli_override).map_err(|e| e.to_string())?;
    assert_eq!(cfg2.listen.port(), 9555);
    assert_eq!(cfg2.client_kid, "ra-override");
    assert_eq!(cfg2.ca_audience, "urn:arkavo:ca:override");
    assert!(!cfg2.require_pq_account_jws);
    assert_eq!(cfg2.shutdown_timeout, 10);

    // Unknown TOML field must be rejected.
    let bad_ra_toml = dir.path().join("bad-ra.toml");
    std::fs::write(
        &bad_ra_toml,
        r#"
sqlite = "/tmp/ra.db"
unknown_setting = true
"#,
    )
    .map_err(|e| e.to_string())?;
    let bad_cli =
        Cli::try_parse_from(["arkavo-ra", "--config", bad_ra_toml.to_str().unwrap_or("")])
            .map_err(|e| e.to_string())?;
    assert!(ResolvedConfig::from_cli(bad_cli).is_err());

    // Vantage TOML config + CLI override + unknown field rejection.
    let v_toml = dir.path().join("vantage.toml");
    std::fs::write(
        &v_toml,
        r#"
listen = "127.0.0.1:8446"
server_cert = "/etc/vantage/server.crt"
server_key = "/etc/vantage/server.key"
client_auth_root = "/etc/vantage/client-root.crt"
dns_resolver = ["9.9.9.9:53"]
require_dnssec_ad = true
admin_listen = "127.0.0.1:9091"
shutdown_timeout = 20
"#,
    )
    .map_err(|e| e.to_string())?;
    let v_cli = VantageCli::try_parse_from([
        "arkavo-mpic-vantage",
        "--config",
        v_toml.to_str().unwrap_or(""),
        "--require-dnssec-ad=false",
    ])
    .map_err(|e| e.to_string())?;
    let v_cfg = VantageConfig::from_cli(v_cli).map_err(|e| e.to_string())?;
    assert_eq!(v_cfg.listen.port(), 8446);
    assert!(!v_cfg.require_dnssec_ad);
    assert_eq!(v_cfg.shutdown_timeout, 20);
    assert_eq!(v_cfg.admin_listen.map(|a| a.port()), Some(9091));

    let bad_v_toml = dir.path().join("bad-vantage.toml");
    std::fs::write(&bad_v_toml, "bogus_key = 123\n").map_err(|e| e.to_string())?;
    let bad_v_cli = VantageCli::try_parse_from([
        "arkavo-mpic-vantage",
        "--config",
        bad_v_toml.to_str().unwrap_or(""),
    ])
    .map_err(|e| e.to_string())?;
    assert!(VantageConfig::from_cli(bad_v_cli).is_err());

    // Error paths: missing --config, missing required option, out-of-range shutdown_timeout,
    // Unicode bidi/zero-width client_kid, non-.test --resolve on vantage, group-writable TOML,
    // and forward-compatible CorroborationResponse parsing.
    let missing_cli = Cli::try_parse_from(["arkavo-ra", "--config", "/nonexistent/ra.toml"])
        .map_err(|e| e.to_string())?;
    assert!(ResolvedConfig::from_cli(missing_cli).is_err());

    let empty_cli = Cli::try_parse_from(["arkavo-ra"]).map_err(|e| e.to_string())?;
    assert!(ResolvedConfig::from_cli(empty_cli).is_err());

    for bad_timeout in ["0", "301"] {
        let cli_t = Cli::try_parse_from([
            "arkavo-ra",
            "--config",
            ra_toml.to_str().unwrap_or(""),
            "--shutdown-timeout",
            bad_timeout,
        ])
        .map_err(|e| e.to_string())?;
        assert!(ResolvedConfig::from_cli(cli_t).is_err());
    }

    for bad_kid in ["ra\u{200b}1", "ra\u{202e}1", "ra$1"] {
        let cli_k = Cli::try_parse_from([
            "arkavo-ra",
            "--config",
            ra_toml.to_str().unwrap_or(""),
            "--client-kid",
            bad_kid,
        ])
        .map_err(|e| e.to_string())?;
        assert!(ResolvedConfig::from_cli(cli_k).is_err(), "kid={bad_kid:?}");
    }

    let bad_resolve_v = VantageCli::try_parse_from([
        "arkavo-mpic-vantage",
        "--config",
        v_toml.to_str().unwrap_or(""),
        "--resolve",
        "example.com=127.0.0.1",
    ])
    .map_err(|e| e.to_string())?;
    assert!(
        VantageConfig::from_cli(bad_resolve_v).is_err(),
        "vantage must reject non-.test --resolve overrides"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let writable_toml = dir.path().join("group-writable.toml");
        std::fs::copy(&ra_toml, &writable_toml).map_err(|e| e.to_string())?;
        std::fs::set_permissions(&writable_toml, std::fs::Permissions::from_mode(0o664))
            .map_err(|e| e.to_string())?;
        let gw_cli = Cli::try_parse_from([
            "arkavo-ra",
            "--config",
            writable_toml.to_str().unwrap_or(""),
        ])
        .map_err(|e| e.to_string())?;
        assert!(
            ResolvedConfig::from_cli(gw_cli).is_err(),
            "group-writable TOML must be rejected"
        );
    }

    let forward_compat: arkavo_ra::CorroborationResponse =
        serde_json::from_str(r#"{"corroborated":true,"vantage_id":"us-east-1"}"#)
            .map_err(|e| e.to_string())?;
    assert!(forward_compat.corroborated);

    // Custom --block-cidr / blocked_cidrs union and validation + readyz_require_ca.
    let cidr_toml = dir.path().join("ra-cidr.toml");
    std::fs::write(
        &cidr_toml,
        r#"
sqlite = "/var/lib/arkavo-ra/ra.db"
ca_base = "https://ca.internal:8445"
cose_key = "/etc/arkavo-ra/cose.key"
server_cert = "/etc/arkavo-ra/server.crt"
server_key = "/etc/arkavo-ra/server.key"
ca_server_root = "/etc/arkavo-ra/ca-root.crt"
client_cert = "/etc/arkavo-ra/client.crt"
client_key = "/etc/arkavo-ra/client.key"
blocked_cidrs = ["34.118.224.0/20"]
readyz_require_ca = true
"#,
    )
    .map_err(|e| e.to_string())?;
    let cli_cidr = Cli::try_parse_from([
        "arkavo-ra",
        "--config",
        cidr_toml.to_str().unwrap_or(""),
        "--block-cidr",
        "2606:2800:220::/48",
        "--readyz-require-ca=false",
    ])
    .map_err(|e| e.to_string())?;
    let cfg_cidr = ResolvedConfig::from_cli(cli_cidr).map_err(|e| e.to_string())?;
    assert_eq!(cfg_cidr.blocked_cidrs.len(), 2);
    assert!(
        cfg_cidr
            .blocked_cidrs
            .contains(&arkavo_ra::IpCidr::parse("34.118.224.0/20").map_err(str::to_owned)?)
    );
    assert!(
        cfg_cidr
            .blocked_cidrs
            .contains(&arkavo_ra::IpCidr::parse("2606:2800:220::/48").map_err(str::to_owned)?)
    );
    assert!(!cfg_cidr.readyz_require_ca);

    let bad_cidr_cli = Cli::try_parse_from([
        "arkavo-ra",
        "--config",
        cidr_toml.to_str().unwrap_or(""),
        "--block-cidr",
        "10.0.0.0/33",
    ])
    .map_err(|e| e.to_string())?;
    assert!(ResolvedConfig::from_cli(bad_cidr_cli).is_err());

    // Verify deduplication of equivalent CIDRs (host bits masked), TOML-only
    // readyz_require_ca, bare --readyz-require-ca flag, and vantage TOML+CLI union.
    let cli_dedup = Cli::try_parse_from([
        "arkavo-ra",
        "--config",
        cidr_toml.to_str().unwrap_or(""),
        "--block-cidr",
        "34.118.224.99/20",
    ])
    .map_err(|e| e.to_string())?;
    let cfg_dedup = ResolvedConfig::from_cli(cli_dedup).map_err(|e| e.to_string())?;
    assert_eq!(cfg_dedup.blocked_cidrs.len(), 1);
    assert!(cfg_dedup.readyz_require_ca);

    let cli_bare_flag = Cli::try_parse_from([
        "arkavo-ra",
        "--config",
        ra_toml.to_str().unwrap_or(""),
        "--readyz-require-ca",
    ])
    .map_err(|e| e.to_string())?;
    let cfg_bare = ResolvedConfig::from_cli(cli_bare_flag).map_err(|e| e.to_string())?;
    assert!(cfg_bare.readyz_require_ca);

    let v_cidr_toml = dir.path().join("vantage-cidr.toml");
    std::fs::write(
        &v_cidr_toml,
        r#"
server_cert = "/etc/vantage/server.crt"
server_key = "/etc/vantage/server.key"
client_auth_root = "/etc/vantage/client-root.crt"
blocked_cidrs = ["34.118.224.0/20"]
"#,
    )
    .map_err(|e| e.to_string())?;
    let v_cidr_cli = VantageCli::try_parse_from([
        "arkavo-mpic-vantage",
        "--config",
        v_cidr_toml.to_str().unwrap_or(""),
        "--block-cidr",
        "2606:2800:220::/48",
    ])
    .map_err(|e| e.to_string())?;
    let v_cidr_cfg = VantageConfig::from_cli(v_cidr_cli).map_err(|e| e.to_string())?;
    assert_eq!(v_cidr_cfg.blocked_cidrs.len(), 2);

    // Verify TcpHttp01 and TcpTlsAlpn01 reject Azure WireServer, OCI metadata, and custom CIDRs.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let blocked_resolver = arkavo_ra::OverrideResolver::with_blocked_cidrs(
        HashMap::new(),
        cfg_cidr.blocked_cidrs.clone(),
    );
    let http_client = arkavo_ra::TcpHttp01::new(blocked_resolver);
    for target in ["168.63.129.16", "192.0.0.192", "34.118.224.10"] {
        assert_eq!(
            rt.block_on(http_client.fetch(target, "tok")),
            Err(Http01Error::Resolve),
            "http-01 must block {target}"
        );
    }
    let tls_resolver =
        arkavo_ra::OverrideResolver::with_blocked_cidrs(HashMap::new(), cfg_cidr.blocked_cidrs);
    let tls_client = arkavo_ra::TcpTlsAlpn01::new(tls_resolver);
    for target in ["168.63.129.16", "192.0.0.192", "34.118.224.10"] {
        assert_eq!(
            rt.block_on(tls_client.verify(target, [0u8; 32])),
            Err(TlsAlpn01Error::Resolve),
            "tls-alpn-01 must block {target}"
        );
    }

    Ok(())
}

#[tokio::test]
async fn admin_healthz_readyz_and_metrics_endpoints() -> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let db_path = dir.path().join("ra.db");
    let store = Store::open(&db_path).map_err(|e| e.to_string())?;
    let ca_ready = Arc::new(AtomicBool::new(true));
    let ca = Arc::new(StubCa {
        ready: Arc::clone(&ca_ready),
        delay: None,
    });
    let metrics = Arc::new(RaMetrics::new());
    metrics.record_order(arkavo_ra::OrderOutcome::Created);
    metrics.record_challenge("http-01", true, Duration::from_millis(12));
    metrics.record_ca_call(
        arkavo_ra::CaOp::Issue,
        arkavo_ra::CaCallOutcome::Ok,
        Duration::from_millis(45),
    );
    let draining = Arc::new(AtomicBool::new(false));

    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let (tx, rx) = watch::channel(false);
    // Default mode (readyz_require_ca = false): decoupled from transient CA blips.
    let router = ra_admin_router(
        store.clone(),
        Arc::clone(&ca) as Arc<dyn CaClient>,
        Arc::clone(&metrics),
        Arc::clone(&draining),
        false,
    );
    let admin_task = tokio::spawn(serve_admin(listener, router, rx, Duration::from_secs(5)));

    let (status, headers, body) = http_get_plain(addr, "/healthz").await?;
    assert_eq!(status, 200);
    assert_eq!(body, r#"{"status":"ok"}"#);
    assert!(
        headers
            .to_ascii_lowercase()
            .contains("cache-control: no-store")
    );

    // Before any CA observation or /readyz probe, ra_ca_reachable is omitted
    // so fresh/idle RAs do not trigger false unreachable alerts.
    let (status, _, initial_metrics) = http_get_plain(addr, "/metrics").await?;
    assert_eq!(status, 200);
    assert!(!initial_metrics.contains("ra_ca_reachable"));

    let (status, _, body) = http_get_plain(addr, "/readyz").await?;
    assert_eq!(status, 200);
    assert!(body.contains(r#""status":"ready""#));
    assert!(body.contains(r#""sqlite":"ok""#));
    assert!(body.contains(r#""ca":"ok""#));
    assert!(body.contains(r#""ca_reachable":true"#));

    let (status, _, m_body) = http_get_plain(addr, "/metrics").await?;
    assert_eq!(status, 200);
    assert!(m_body.contains("ra_ca_reachable 1"));

    // When CA is transiently unreachable, default /readyz stays 200 OK while
    // exposing ca_reachable=false and ra_ca_reachable 0.
    ca_ready.store(false, Ordering::Release);
    let (status, _, body) = http_get_plain(addr, "/readyz").await?;
    assert_eq!(status, 200);
    assert!(body.contains(r#""status":"ready""#));
    assert!(body.contains(r#""sqlite":"ok""#));
    assert!(body.contains(r#""ca":"error""#));
    assert!(body.contains(r#""ca_reachable":false"#));
    let (h_status, _, _) = http_get_plain(addr, "/healthz").await?;
    assert_eq!(h_status, 200);
    let (_, _, m_body) = http_get_plain(addr, "/metrics").await?;
    assert!(m_body.contains("ra_ca_reachable 0"));

    // When draining begins, /readyz immediately returns 503 with draining=true
    // and ca_reachable=null because the CA check is skipped.
    ca_ready.store(true, Ordering::Release);
    draining.store(true, Ordering::Release);
    let (status, _, body) = http_get_plain(addr, "/readyz").await?;
    assert_eq!(status, 503);
    assert!(body.contains(r#""draining":true"#));
    assert!(body.contains(r#""ca_reachable":null"#));

    let (status, headers, body) = http_get_plain(addr, "/metrics").await?;
    assert_eq!(status, 200);
    assert!(headers.to_ascii_lowercase().contains("text/plain"));
    assert!(body.contains(r#"arkavo_ra_acme_orders_total{outcome="created"} 1"#));
    assert!(
        body.contains(r#"arkavo_ra_acme_challenges_total{method="http-01",outcome="valid"} 1"#)
    );
    assert!(body.contains(r#"arkavo_ra_ca_calls_total{op="issue",outcome="ok"} 1"#));
    assert!(body.contains(r#"arkavo_ra_ca_call_duration_seconds_count{op="issue"} 1"#));

    let _ = tx.send(true);
    let _ = admin_task.await;

    // Strict opt-in mode (--readyz-require-ca): /readyz returns 503 when CA is down.
    draining.store(false, Ordering::Release);
    ca_ready.store(false, Ordering::Release);
    let strict_listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let strict_addr = strict_listener.local_addr().map_err(|e| e.to_string())?;
    let (s_tx, s_rx) = watch::channel(false);
    let strict_router =
        ra_admin_router(store, ca, Arc::clone(&metrics), Arc::clone(&draining), true);
    let strict_task = tokio::spawn(serve_admin(
        strict_listener,
        strict_router,
        s_rx,
        Duration::from_secs(5),
    ));
    let (status, _, body) = http_get_plain(strict_addr, "/readyz").await?;
    assert_eq!(status, 503);
    assert!(body.contains(r#""status":"not_ready""#));
    assert!(body.contains(r#""ca":"error""#));
    assert!(body.contains(r#""ca_reachable":false"#));
    ca_ready.store(true, Ordering::Release);
    let (status, _, body) = http_get_plain(strict_addr, "/readyz").await?;
    assert_eq!(status, 200);
    assert!(body.contains(r#""ca_reachable":true"#));
    let _ = s_tx.send(true);
    let _ = strict_task.await;

    // Hanging CA readiness check must NOT stall /readyz past its tight 500ms budget
    // (keeps K8s kubelet probes with 1s timeout from dropping RA pods).
    struct HangingCa;
    impl CaClient for HangingCa {
        fn issue<'a>(
            &'a self,
            _req: IssueRequest,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<IssueResponse, CaError>> + Send + 'a>,
        > {
            Box::pin(async { Err(CaError::transport("unused")) })
        }
        fn status<'a>(
            &'a self,
            _req: StatusRequest,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<StatusResponse, CaError>> + Send + 'a>,
        > {
            Box::pin(async { Err(CaError::transport("unused")) })
        }
        fn check_ready<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaError>> + Send + 'a>>
        {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok(())
            })
        }
    }
    let hang_metrics = Arc::new(RaMetrics::new());
    let hang_draining = Arc::new(AtomicBool::new(false));
    let hang_store = Store::open(&dir.path().join("hang.db")).map_err(|e| e.to_string())?;
    let hang_listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let hang_addr = hang_listener.local_addr().map_err(|e| e.to_string())?;
    let (h_tx, h_rx) = watch::channel(false);
    let hang_task = tokio::spawn(serve_admin(
        hang_listener,
        ra_admin_router(
            hang_store,
            Arc::new(HangingCa),
            Arc::clone(&hang_metrics),
            hang_draining,
            false,
        ),
        h_rx,
        Duration::from_secs(5),
    ));
    let probe_start = std::time::Instant::now();
    let (status, _, body) = http_get_plain(hang_addr, "/readyz").await?;
    assert!(
        probe_start.elapsed() < Duration::from_secs(2),
        "hanging CA probe must time out quickly, took {:?}",
        probe_start.elapsed()
    );
    assert_eq!(status, 200);
    assert!(body.contains(r#""ca_reachable":false"#));
    let _ = h_tx.send(true);
    let _ = hang_task.await;

    // Monotonic timestamp guard: an older slow Ok result must not overwrite a newer false.
    let mono = RaMetrics::new();
    let older = std::time::Instant::now();
    tokio::time::sleep(Duration::from_millis(5)).await;
    let newer = std::time::Instant::now();
    mono.set_ca_reachable_at(newer, false);
    mono.set_ca_reachable_at(older, true);
    assert!(mono.render_prometheus().contains("ra_ca_reachable 0"));

    // Also verify vantage admin router /healthz, /readyz, /metrics.
    let v_metrics = Arc::new(arkavo_ra::VantageMetrics::new());
    let v_draining = Arc::new(AtomicBool::new(false));
    let v_listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let v_addr = v_listener.local_addr().map_err(|e| e.to_string())?;
    let (v_tx, v_rx) = watch::channel(false);
    let v_task = tokio::spawn(serve_admin(
        v_listener,
        vantage_admin_router(v_metrics, Arc::clone(&v_draining)),
        v_rx,
        Duration::from_secs(5),
    ));
    let (s, _, b) = http_get_plain(v_addr, "/readyz").await?;
    assert_eq!(s, 200);
    assert_eq!(b, r#"{"status":"ready"}"#);
    v_draining.store(true, Ordering::Release);
    let (s, _, b) = http_get_plain(v_addr, "/readyz").await?;
    assert_eq!(s, 503);
    assert_eq!(b, r#"{"status":"draining"}"#);
    let _ = v_tx.send(true);
    let _ = v_task.await;

    Ok(())
}

struct BlockingHttp01 {
    body: Vec<u8>,
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

impl Http01Client for BlockingHttp01 {
    fn fetch<'a>(
        &'a self,
        _name: &'a str,
        _token: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Http01Outcome, Http01Error>> + Send + 'a>,
    > {
        let body = self.body.clone();
        let entered = Arc::clone(&self.entered);
        let release = Arc::clone(&self.release);
        Box::pin(async move {
            entered.notify_one();
            release.notified().await;
            Ok(Http01Outcome::Body { status: 200, body })
        })
    }
}

#[tokio::test]
async fn graceful_shutdown_drains_inflight_request_and_checkpoints_wal() -> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let db_path = dir.path().join("drain.db");
    let store = Store::open(&db_path).map_err(|e| e.to_string())?;
    // Write a nonce so WAL has committed frames before checkpoint.
    let _ = store.issue_nonce().map_err(|e| e.to_string())?;

    let bundle = generate_mtls_bundle()?;
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let token = "drain-test-token";
    let key_auth = format!("{token}.thumbprint-drain");
    let expected_sha = sha256_hex(key_auth.as_bytes());

    let vantage_app = VantageApp::new(
        Arc::new(BlockingHttp01 {
            body: key_auth.as_bytes().to_vec(),
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        }),
        Arc::new(MapDns01Resolver::new()),
        Arc::new(MockTlsAlpn01 {
            expected: HashMap::new(),
        }),
    );

    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_vantage_with_shutdown(
        listener,
        Arc::clone(&bundle.server_tls),
        vantage_app,
        shutdown_rx,
        Duration::from_secs(5),
    ));

    // Send a complete HTTP/1.1 request whose handler blocks deterministically
    // until `release` is notified.
    let req_body = serde_json::to_vec(&CorroborationRequest {
        method: "http-01".into(),
        domain: "drain.example.test".into(),
        token: Some(token.into()),
        expected_sha256: Some(expected_sha),
        expected_txt: None,
    })
    .map_err(|e| e.to_string())?;
    let client_tls = bundle.client_tls.clone();
    let client_task = tokio::spawn(async move {
        pq_https_post(
            addr,
            client_tls,
            "/v1/corroborate",
            "application/json",
            &req_body,
        )
        .await
    });

    // Wait until the handler is actively executing mid-flight.
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .map_err(|_| "handler did not enter in time".to_owned())?;

    // Trigger graceful shutdown while the request is in flight.
    let _ = shutdown_tx.send(true);

    // Wait for the listener to close and verify new TCP connections are refused.
    let mut refused = false;
    for _ in 0..40 {
        if TcpStream::connect(addr).await.is_err() {
            refused = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        refused,
        "listener must stop accepting new connections on shutdown"
    );
    assert!(
        !srv.is_finished(),
        "server must remain draining until in-flight request finishes"
    );

    // Release the in-flight handler and verify the client receives 200 OK.
    release.notify_one();
    let (status, resp_body) = client_task.await.map_err(|e| e.to_string())??;
    assert_eq!(status, 200);
    assert_eq!(resp_body, r#"{"corroborated":true}"#);

    srv.await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;

    // Also verify arkavo-ra serve_with_shutdown stops cleanly and checkpoints SQLite WAL.
    let srv_certs = pqtls::certs_from_pem(&bundle.server_cert_pem).map_err(|e| e.to_string())?;
    let srv_key_path = dir.path().join("srv.key");
    write_private_file(&srv_key_path, &bundle.server_key_pem)?;
    let srv_key = pqtls::load_private_key(&srv_key_path).map_err(|e| e.to_string())?;
    let acme_tls =
        Arc::new(pqtls::server_config(srv_certs, srv_key, None).map_err(|e| e.to_string())?);
    let ca = Arc::new(StubCa {
        ready: Arc::new(AtomicBool::new(true)),
        delay: None,
    });
    let app = App::new(
        "https://127.0.0.1:0".into(),
        store.clone(),
        ca,
        Arc::new(MockHttp01 {
            responses: HashMap::new(),
        }),
    );
    let ra_listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let (ra_tx, ra_rx) = watch::channel(false);
    let ra_srv = tokio::spawn(serve_with_shutdown(
        ra_listener,
        acme_tls,
        app,
        ra_rx,
        Duration::from_secs(5),
    ));
    let _ = ra_tx.send(true);
    ra_srv
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;

    // Flush SQLite WAL cleanly: verify WAL is non-empty before checkpoint and
    // truncated to 0 bytes afterward.
    let wal_path = dir.path().join("drain.db-wal");
    let pre_len = std::fs::metadata(&wal_path)
        .map_err(|e| e.to_string())?
        .len();
    assert!(
        pre_len > 0,
        "WAL should contain uncommitted frames before checkpoint"
    );
    store.checkpoint_wal().map_err(|e| e.to_string())?;
    let post_len = std::fs::metadata(&wal_path)
        .map_err(|e| e.to_string())?
        .len();
    assert_eq!(
        post_len, 0,
        "WAL should be truncated to 0 bytes after checkpoint"
    );

    // Verify drain_timeout aborts stuck handlers cleanly and returns within budget.
    let stuck_entered = Arc::new(Notify::new());
    let never_release = Arc::new(Notify::new());
    let stuck_app = VantageApp::new(
        Arc::new(BlockingHttp01 {
            body: key_auth.as_bytes().to_vec(),
            entered: Arc::clone(&stuck_entered),
            release: Arc::clone(&never_release),
        }),
        Arc::new(MapDns01Resolver::new()),
        Arc::new(MockTlsAlpn01 {
            expected: HashMap::new(),
        }),
    );
    let stuck_listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let stuck_addr = stuck_listener.local_addr().map_err(|e| e.to_string())?;
    let (stuck_tx, stuck_rx) = watch::channel(false);
    let stuck_srv = tokio::spawn(serve_vantage_with_shutdown(
        stuck_listener,
        Arc::clone(&bundle.server_tls),
        stuck_app,
        stuck_rx,
        Duration::from_millis(120),
    ));
    let stuck_body = serde_json::to_vec(&CorroborationRequest {
        method: "http-01".into(),
        domain: "stuck.example.test".into(),
        token: Some(token.into()),
        expected_sha256: Some(sha256_hex(key_auth.as_bytes())),
        expected_txt: None,
    })
    .map_err(|e| e.to_string())?;
    let stuck_cli_tls = bundle.client_tls.clone();
    let _stuck_client = tokio::spawn(async move {
        let _ = pq_https_post(
            stuck_addr,
            stuck_cli_tls,
            "/v1/corroborate",
            "application/json",
            &stuck_body,
        )
        .await;
    });
    tokio::time::timeout(Duration::from_secs(5), stuck_entered.notified())
        .await
        .map_err(|_| "stuck handler did not enter".to_owned())?;
    let _ = stuck_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), stuck_srv)
        .await
        .map_err(|_| "drain_timeout did not abort stuck handler in time".to_owned())?
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn binaries_handle_sigterm_gracefully_with_toml_config_and_admin_listener()
-> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let bundle = generate_mtls_bundle()?;
    let cose = MlDsaKey::generate(MlDsaLevel::L87).map_err(|e| e.to_string())?;

    let cose_path = dir.path().join("cose.key");
    let srv_cert_path = dir.path().join("server.crt");
    let srv_key_path = dir.path().join("server.key");
    let cli_cert_path = dir.path().join("client.crt");
    let cli_key_path = dir.path().join("client.key");
    let srv_root_path = dir.path().join("ca-root.crt");
    let cli_root_path = dir.path().join("client-root.crt");
    let db_path = dir.path().join("ra.db");

    write_private_file(&cose_path, &cose.to_pkcs8_pem().map_err(|e| e.to_string())?)?;
    std::fs::write(&srv_cert_path, &bundle.server_cert_pem).map_err(|e| e.to_string())?;
    write_private_file(&srv_key_path, &bundle.server_key_pem)?;
    std::fs::write(&cli_cert_path, &bundle.client_cert_pem).map_err(|e| e.to_string())?;
    write_private_file(&cli_key_path, &bundle.client_key_pem)?;
    std::fs::write(&srv_root_path, &bundle.server_root_pem).map_err(|e| e.to_string())?;
    std::fs::write(&cli_root_path, &bundle.client_root_pem).map_err(|e| e.to_string())?;

    // Reserve free ephemeral ports for RA and vantage listeners.
    let pick_port = || -> Result<u16, String> {
        let l = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        Ok(l.local_addr().map_err(|e| e.to_string())?.port())
    };
    let ra_port = pick_port()?;
    let ra_admin_port = pick_port()?;
    let v_port = pick_port()?;
    let v_admin_port = pick_port()?;

    let ra_toml = dir.path().join("ra.toml");
    std::fs::write(
        &ra_toml,
        format!(
            r#"
listen = "127.0.0.1:{ra_port}"
external_base = "https://127.0.0.1:{ra_port}"
sqlite = "{}"
ca_base = "https://127.0.0.1:1"
cose_key = "{}"
server_cert = "{}"
server_key = "{}"
ca_server_root = "{}"
client_cert = "{}"
client_key = "{}"
client_kid = "ra-sigterm-test"
ca_trust_anchor_id = "54321.1001"
admin_listen = "127.0.0.1:{ra_admin_port}"
shutdown_timeout = 5
"#,
            db_path.display(),
            cose_path.display(),
            srv_cert_path.display(),
            srv_key_path.display(),
            srv_root_path.display(),
            cli_cert_path.display(),
            cli_key_path.display(),
        ),
    )
    .map_err(|e| e.to_string())?;

    let ra_child = std::process::Command::new(env!("CARGO_BIN_EXE_arkavo-ra"))
        .args(["--config", ra_toml.to_str().unwrap_or("")])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;

    let ra_admin_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ra_admin_port);
    let mut ready = false;
    for _ in 0..50 {
        if let Ok((200, _, body)) = http_get_plain(ra_admin_addr, "/healthz").await
            && body.contains("ok")
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "arkavo-ra admin /healthz did not become ready");

    // Send SIGTERM to arkavo-ra and assert clean exit 0 + WAL checkpointed.
    let kill_status = std::process::Command::new("kill")
        .args(["-TERM", &ra_child.id().to_string()])
        .status()
        .map_err(|e| e.to_string())?;
    assert!(kill_status.success());

    let ra_exit = tokio::task::spawn_blocking(move || ra_child.wait_with_output())
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    assert!(
        ra_exit.status.success(),
        "arkavo-ra should exit 0 on SIGTERM, stderr={}",
        String::from_utf8_lossy(&ra_exit.stderr)
    );
    let wal_path = dir.path().join("ra.db-wal");
    if wal_path.exists() {
        assert_eq!(
            std::fs::metadata(&wal_path)
                .map_err(|e| e.to_string())?
                .len(),
            0
        );
    }

    // Now test arkavo-mpic-vantage binary with TOML config + admin listener + SIGTERM.
    let v_toml = dir.path().join("vantage.toml");
    std::fs::write(
        &v_toml,
        format!(
            r#"
listen = "127.0.0.1:{v_port}"
server_cert = "{}"
server_key = "{}"
client_auth_root = "{}"
admin_listen = "127.0.0.1:{v_admin_port}"
shutdown_timeout = 5
"#,
            srv_cert_path.display(),
            srv_key_path.display(),
            cli_root_path.display(),
        ),
    )
    .map_err(|e| e.to_string())?;

    let v_child = std::process::Command::new(env!("CARGO_BIN_EXE_arkavo-mpic-vantage"))
        .args(["--config", v_toml.to_str().unwrap_or("")])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;

    let v_admin_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v_admin_port);
    let mut v_ready = false;
    for _ in 0..50 {
        if let Ok((200, _, body)) = http_get_plain(v_admin_addr, "/readyz").await
            && body.contains("ready")
        {
            v_ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        v_ready,
        "arkavo-mpic-vantage admin /readyz did not become ready"
    );

    let kill_v = std::process::Command::new("kill")
        .args(["-TERM", &v_child.id().to_string()])
        .status()
        .map_err(|e| e.to_string())?;
    assert!(kill_v.success());

    let v_exit = tokio::task::spawn_blocking(move || v_child.wait_with_output())
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    assert!(
        v_exit.status.success(),
        "arkavo-mpic-vantage should exit 0 on SIGTERM, stderr={}",
        String::from_utf8_lossy(&v_exit.stderr)
    );

    Ok(())
}

#[tokio::test]
async fn security_hardening_config_gates_and_vantage_client_allowlist() -> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let base_ra_toml = dir.path().join("base-ra.toml");
    write_private_file(
        &base_ra_toml,
        r#"
sqlite = "/tmp/ra.db"
ca_base = "https://ca.internal:8445"
cose_key = "/etc/ra/cose.key"
server_cert = "/etc/ra/server.crt"
server_key = "/etc/ra/server.key"
ca_server_root = "/etc/ra/ca-root.crt"
client_cert = "/etc/ra/client.crt"
client_key = "/etc/ra/client.key"
"#,
    )?;

    // L2: --mpic-vantage without --mpic-root must be rejected.
    let no_mpic_root = Cli::try_parse_from([
        "arkavo-ra",
        "--config",
        base_ra_toml.to_str().unwrap_or(""),
        "--mpic-vantage",
        "https://v1.example:8446",
    ])
    .map_err(|e| e.to_string())?;
    assert!(
        ResolvedConfig::from_cli(no_mpic_root).is_err(),
        "must reject --mpic-vantage without --mpic-root"
    );

    // L2: --mpic-client-cert without --mpic-client-key must be rejected.
    let half_mpic_client = Cli::try_parse_from([
        "arkavo-ra",
        "--config",
        base_ra_toml.to_str().unwrap_or(""),
        "--mpic-client-cert",
        "/etc/ra/mpic-client.crt",
    ])
    .map_err(|e| e.to_string())?;
    assert!(ResolvedConfig::from_cli(half_mpic_client).is_err());

    // L4: RA --resolve must reject non-.test domains.
    let bad_ra_resolve = Cli::try_parse_from([
        "arkavo-ra",
        "--config",
        base_ra_toml.to_str().unwrap_or(""),
        "--resolve",
        "example.com=127.0.0.1",
    ])
    .map_err(|e| e.to_string())?;
    assert!(
        ResolvedConfig::from_cli(bad_ra_resolve).is_err(),
        "RA must reject non-.test --resolve overrides"
    );

    // L5: --require-dnssec-ad with non-loopback --dns-resolver must be rejected.
    let remote_ad = Cli::try_parse_from([
        "arkavo-ra",
        "--config",
        base_ra_toml.to_str().unwrap_or(""),
        "--require-dnssec-ad",
        "--dns-resolver",
        "1.1.1.1:53",
    ])
    .map_err(|e| e.to_string())?;
    assert!(
        ResolvedConfig::from_cli(remote_ad).is_err(),
        "RA must reject non-loopback --dns-resolver when --require-dnssec-ad is set"
    );

    // L8: Non-loopback --admin-listen must be rejected unless --allow-non-loopback-admin is set.
    let non_loopback_admin = Cli::try_parse_from([
        "arkavo-ra",
        "--config",
        base_ra_toml.to_str().unwrap_or(""),
        "--admin-listen",
        "0.0.0.0:9090",
    ])
    .map_err(|e| e.to_string())?;
    assert!(
        ResolvedConfig::from_cli(non_loopback_admin).is_err(),
        "RA must reject non-loopback --admin-listen without opt-in"
    );
    let opted_in_admin = Cli::try_parse_from([
        "arkavo-ra",
        "--config",
        base_ra_toml.to_str().unwrap_or(""),
        "--admin-listen",
        "0.0.0.0:9090",
        "--allow-non-loopback-admin",
    ])
    .map_err(|e| e.to_string())?;
    assert!(ResolvedConfig::from_cli(opted_in_admin).is_ok());

    // Vantage L5 & L8 checks.
    let base_v_toml = dir.path().join("base-v.toml");
    write_private_file(
        &base_v_toml,
        r#"
server_cert = "/etc/v/server.crt"
server_key = "/etc/v/server.key"
client_auth_root = "/etc/v/client-root.crt"
"#,
    )?;
    let v_remote_ad = VantageCli::try_parse_from([
        "arkavo-mpic-vantage",
        "--config",
        base_v_toml.to_str().unwrap_or(""),
        "--require-dnssec-ad",
        "--dns-resolver",
        "9.9.9.9:53",
    ])
    .map_err(|e| e.to_string())?;
    assert!(VantageConfig::from_cli(v_remote_ad).is_err());

    let v_non_loopback_admin = VantageCli::try_parse_from([
        "arkavo-mpic-vantage",
        "--config",
        base_v_toml.to_str().unwrap_or(""),
        "--admin-listen",
        "0.0.0.0:9091",
    ])
    .map_err(|e| e.to_string())?;
    assert!(VantageConfig::from_cli(v_non_loopback_admin).is_err());

    // M1: Vantage source-IP allowlist drops connections from unlisted peers before TLS handshake.
    let bundle = generate_mtls_bundle()?;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let vantage_app = VantageApp::new(
        Arc::new(MockHttp01 {
            responses: HashMap::new(),
        }),
        Arc::new(MapDns01Resolver::new()),
        Arc::new(MockTlsAlpn01 {
            expected: HashMap::new(),
        }),
    );
    let allowlist = vec![arkavo_ra::IpCidr::parse("198.51.100.0/24").map_err(|e| e.to_string())?];
    let srv_tls = Arc::clone(&bundle.server_tls);
    let handle = tokio::spawn(async move {
        let _ = arkavo_ra::vantage::serve_with_shutdown_and_allowlist(
            listener,
            srv_tls,
            vantage_app,
            &allowlist,
            shutdown_rx,
            Duration::from_secs(2),
        )
        .await;
    });
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Connecting from 127.0.0.1 must fail TLS handshake because 127.0.0.1 is not in 198.51.100.0/24.
    let res = pq_https_post(
        addr,
        bundle.client_tls.clone(),
        "/v1/corroborate",
        "application/json",
        br#"{"method":"http-01","domain":"a.test","token":"tok","expected_sha256":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
    )
    .await;
    assert!(
        res.is_err(),
        "vantage must drop unlisted source IP before TLS handshake"
    );

    let _ = shutdown_tx.send(true);
    let _ = handle.await;

    // H1: Per-IP connection cap drops connections beyond MAX_ACME_CONNECTIONS_PER_IP from one IP.
    let acme_listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let acme_addr = acme_listener.local_addr().map_err(|e| e.to_string())?;
    let (acme_tx, acme_rx) = watch::channel(false);
    let store = Store::open(&dir.path().join("h1.db")).map_err(|e| e.to_string())?;
    let app = App::new(
        format!("https://127.0.0.1:{}", acme_addr.port()),
        store,
        Arc::new(StubCa {
            ready: Arc::new(AtomicBool::new(true)),
            delay: None,
        }),
        Arc::new(MockHttp01 {
            responses: HashMap::new(),
        }),
    );
    let acme_srv = tokio::spawn(serve_with_shutdown(
        acme_listener,
        Arc::clone(&bundle.server_tls),
        app,
        acme_rx,
        Duration::from_secs(2),
    ));
    tokio::time::sleep(Duration::from_millis(30)).await;

    let mut held_conns = Vec::new();
    for _ in 0..arkavo_ra::MAX_ACME_CONNECTIONS_PER_IP {
        let s = TcpStream::connect(acme_addr)
            .await
            .map_err(|e| e.to_string())?;
        held_conns.push(s);
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    // The (MAX_ACME_CONNECTIONS_PER_IP + 1)-th connection from 127.0.0.1 must be immediately closed.
    let mut extra = TcpStream::connect(acme_addr)
        .await
        .map_err(|e| e.to_string())?;
    let mut probe = [0u8; 1];
    let read_res = tokio::time::timeout(Duration::from_secs(1), extra.read(&mut probe)).await;
    assert!(
        matches!(read_res, Ok(Ok(0)) | Ok(Err(_))),
        "excess connection from single IP must be closed immediately, got {read_res:?}"
    );
    drop(held_conns);
    let _ = acme_tx.send(true);
    let _ = acme_srv.await;
    Ok(())
}
