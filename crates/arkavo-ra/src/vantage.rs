//! Stateless MPIC remote vantage-point server (`arkavo-mpic-vantage`).
//!
//! Serves `POST /v1/corroborate` over PQ-only TLS 1.3 mutual authentication
//! (`X25519MLKEM768` / `MLKEM1024`, ML-DSA leaf certificate, dedicated
//! client-auth trust root). Reuses the SSRF-hardened `http-01`, `dns-01`, and
//! `tls-alpn-01` validators and never logs or echoes challenge tokens, key
//! authorizations, or validation digests.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use arkavo_ca_api::{MlDsaPublicKey, pqtls};
use aws_lc_rs::constant_time::verify_slices_are_equal;
use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::error_handling::HandleErrorLayer;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::post;
use clap::Parser;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER, X_CONTENT_TYPE_OPTIONS};
use http::{HeaderMap, HeaderValue, StatusCode};
use rustls::ServerConfig;
use rustls_pki_types::CertificateDer;
use serde::Deserialize;
use tokio::sync::watch;
use tower::ServiceBuilder;
use tower::limit::ConcurrencyLimitLayer;
use tower::load_shed::LoadShedLayer;
use tower::timeout::TimeoutLayer;

use crate::admin::{serve_admin, vantage_admin_router};
use crate::cli::{
    DEFAULT_SHUTDOWN_TIMEOUT_SECS, MAX_SHUTDOWN_TIMEOUT_SECS, parse_blocked_cidrs, parse_cidrs,
    read_toml_file, require_opt,
};
use crate::dns01::{self, Dns01Resolver, UdpTcpDnsResolver};
use crate::error::RaError;
use crate::http01::{
    Http01Client, Http01Outcome, IpCidr, OverrideResolver, SystemResolver, TcpHttp01,
};
use crate::metrics::{VantageMetrics, VantageOutcome};
use crate::mpic::{CorroborationRequest, CorroborationResponse, is_test_domain};
use crate::names::normalize_dns;
use crate::serve::{
    MAX_VANTAGE_CONNECTIONS_PER_IP, ShutdownSignals, serve_router_with_shutdown,
};
use crate::tls_alpn01::{TcpTlsAlpn01, TlsAlpn01Client};
use crate::util::sha256_hex;
use crate::{certificate_spki, first_cert, parse_resolves, require_distinct_spkis};

/// Default PQ mTLS bind address for `arkavo-mpic-vantage`.
pub const DEFAULT_VANTAGE_LISTEN: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8446);
/// Maximum concurrent PQ mTLS connections accepted by the vantage server.
pub const MAX_VANTAGE_CONNECTIONS: usize = 128;

const MAX_VANTAGE_BODY_BYTES: usize = 16 * 1024;
const VANTAGE_BODY_READ_TIMEOUT: Duration = Duration::from_secs(5);
const VANTAGE_CONCURRENCY_LIMIT: usize = 64;
const VANTAGE_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_TOKEN_LEN: usize = 256;
const MAX_TXT_LEN: usize = 128;

/// CLI flags for the stateless `arkavo-mpic-vantage` server.
#[derive(Debug, Clone, Default, Parser)]
#[command(
    name = "arkavo-mpic-vantage",
    about = "Arkavo stateless MPIC remote vantage-point server"
)]
pub struct VantageCli {
    /// Optional TOML configuration file path (unknown fields rejected; CLI flags override TOML).
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Address the PQ mTLS corroboration listener binds (default: 127.0.0.1:8446).
    #[arg(long)]
    pub listen: Option<SocketAddr>,
    /// Vantage TLS certificate chain PEM (ML-DSA leaf).
    #[arg(long)]
    pub server_cert: Option<PathBuf>,
    /// Vantage TLS private key PEM (mode 0600).
    #[arg(long)]
    pub server_key: Option<PathBuf>,
    /// Dedicated PEM trust root(s) authenticating RA mTLS clients.
    #[arg(long)]
    pub client_auth_root: Option<PathBuf>,
    /// Upstream DNS resolver socket address for dns-01 TXT queries. Repeatable; defaults to /etc/resolv.conf.
    #[arg(long = "dns-resolver", value_name = "ADDR")]
    pub dns_resolver: Vec<SocketAddr>,
    /// Require the DNSSEC Authenticated Data (AD) flag on dns-01 TXT responses.
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub require_dnssec_ad: Option<bool>,
    /// http-01 and tls-alpn-01 address override, host=ip. Repeatable. Restricted to `.test` domains.
    #[arg(long = "resolve", value_name = "HOST=IP")]
    pub resolve: Vec<String>,
    /// Additional IPv4/IPv6 CIDR to block for http-01 and tls-alpn-01 DCV connections. Repeatable; combined with TOML `blocked_cidrs`.
    #[arg(long = "block-cidr", value_name = "CIDR")]
    pub block_cidr: Vec<String>,
    /// Source IPv4/IPv6 CIDR allowed to connect to the vantage PQ mTLS listener (drops unlisted peers before TLS handshake). Repeatable; combined with TOML `allow_client_cidrs`.
    #[arg(long = "allow-client-cidr", value_name = "CIDR")]
    pub allow_client_cidr: Vec<String>,
    /// Optional loopback/admin HTTP listener exposing /healthz, /readyz, and /metrics (default: disabled).
    #[arg(long)]
    pub admin_listen: Option<SocketAddr>,
    /// Explicitly permit binding --admin-listen to a non-loopback address (unauthenticated HTTP; default: false).
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub allow_non_loopback_admin: Option<bool>,
    /// Bounded graceful shutdown drain timeout in seconds (1..=300, default: 30).
    #[arg(long)]
    pub shutdown_timeout: Option<u64>,
}

/// Strict TOML configuration schema for `arkavo-mpic-vantage`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VantageConfigFile {
    pub listen: Option<SocketAddr>,
    pub server_cert: Option<PathBuf>,
    pub server_key: Option<PathBuf>,
    pub client_auth_root: Option<PathBuf>,
    #[serde(default)]
    pub dns_resolver: Vec<SocketAddr>,
    pub require_dnssec_ad: Option<bool>,
    #[serde(default)]
    pub resolve: Vec<String>,
    #[serde(default)]
    pub blocked_cidrs: Vec<String>,
    #[serde(default)]
    pub allow_client_cidrs: Vec<String>,
    pub admin_listen: Option<SocketAddr>,
    pub allow_non_loopback_admin: Option<bool>,
    pub shutdown_timeout: Option<u64>,
}

/// Fully merged and validated `arkavo-mpic-vantage` configuration.
#[derive(Debug, Clone)]
pub struct VantageConfig {
    pub listen: SocketAddr,
    pub server_cert: PathBuf,
    pub server_key: PathBuf,
    pub client_auth_root: PathBuf,
    pub dns_resolver: Vec<SocketAddr>,
    pub require_dnssec_ad: bool,
    pub resolve: Vec<String>,
    pub blocked_cidrs: Vec<IpCidr>,
    pub allow_client_cidrs: Vec<IpCidr>,
    pub admin_listen: Option<SocketAddr>,
    pub allow_non_loopback_admin: bool,
    pub shutdown_timeout: u64,
}

impl VantageConfig {
    /// Loads optional `--config` TOML, merges CLI overrides, applies defaults,
    /// and validates configuration fields.
    ///
    /// # Errors
    /// Returns [`RaError::Config`] on invalid TOML, unknown fields, missing
    /// required options, or out-of-range timeouts.
    pub fn from_cli(cli: VantageCli) -> Result<Self, RaError> {
        let file = match &cli.config {
            Some(path) => read_toml_file::<VantageConfigFile>(path)?,
            None => VantageConfigFile::default(),
        };

        let listen = cli
            .listen
            .or(file.listen)
            .unwrap_or(DEFAULT_VANTAGE_LISTEN);
        let server_cert = require_opt(cli.server_cert.or(file.server_cert), "server_cert")?;
        let server_key = require_opt(cli.server_key.or(file.server_key), "server_key")?;
        let client_auth_root = require_opt(
            cli.client_auth_root.or(file.client_auth_root),
            "client_auth_root",
        )?;
        let dns_resolver = if cli.dns_resolver.is_empty() {
            file.dns_resolver
        } else {
            cli.dns_resolver
        };
        let require_dnssec_ad = cli
            .require_dnssec_ad
            .or(file.require_dnssec_ad)
            .unwrap_or(false);
        if require_dnssec_ad
            && dns_resolver
                .iter()
                .any(|addr| !addr.ip().is_loopback())
        {
            return Err(RaError::Config(
                "require_dnssec_ad requires loopback --dns-resolver addresses (plain UDP/TCP AD bit cannot be trusted over a remote network)".into(),
            ));
        }
        let resolve = if cli.resolve.is_empty() {
            file.resolve
        } else {
            cli.resolve
        };
        for entry in &resolve {
            let Some((host, _)) = entry.split_once('=') else {
                return Err(RaError::Config(format!("resolve: {entry}")));
            };
            let normalized = host.to_ascii_lowercase();
            if !is_test_domain(&normalized) {
                return Err(RaError::Config(format!(
                    "vantage resolve override is restricted to .test domains: {host}"
                )));
            }
        }
        let blocked_cidrs = parse_blocked_cidrs(&file.blocked_cidrs, &cli.block_cidr)?;
        let allow_client_cidrs = parse_cidrs(
            &file.allow_client_cidrs,
            "allow_client_cidrs",
            &cli.allow_client_cidr,
            "--allow-client-cidr",
        )?;
        let admin_listen = cli.admin_listen.or(file.admin_listen);
        let allow_non_loopback_admin = cli
            .allow_non_loopback_admin
            .or(file.allow_non_loopback_admin)
            .unwrap_or(false);
        if let Some(admin_addr) = admin_listen
            && !admin_addr.ip().is_loopback()
            && !allow_non_loopback_admin
        {
            return Err(RaError::Config(format!(
                "admin_listen {admin_addr} is non-loopback; pass --allow-non-loopback-admin (or `allow_non_loopback_admin = true`) to expose unauthenticated admin endpoints"
            )));
        }
        let shutdown_timeout = cli
            .shutdown_timeout
            .or(file.shutdown_timeout)
            .unwrap_or(DEFAULT_SHUTDOWN_TIMEOUT_SECS);
        if !(1..=MAX_SHUTDOWN_TIMEOUT_SECS).contains(&shutdown_timeout) {
            return Err(RaError::Config(format!(
                "shutdown_timeout must be between 1 and {MAX_SHUTDOWN_TIMEOUT_SECS} seconds"
            )));
        }

        Ok(Self {
            listen,
            server_cert,
            server_key,
            client_auth_root,
            dns_resolver,
            require_dnssec_ad,
            resolve,
            blocked_cidrs,
            allow_client_cidrs,
            admin_listen,
            allow_non_loopback_admin,
            shutdown_timeout,
        })
    }
}

/// Shared stateless handler state for `arkavo-mpic-vantage`.
#[derive(Clone)]
pub struct VantageApp {
    http01: Arc<dyn Http01Client>,
    dns01: Arc<dyn Dns01Resolver>,
    tls_alpn01: Arc<dyn TlsAlpn01Client>,
    metrics: Arc<VantageMetrics>,
}

impl VantageApp {
    /// Builds a vantage app with explicit DCV validators.
    #[must_use]
    pub fn new(
        http01: Arc<dyn Http01Client>,
        dns01: Arc<dyn Dns01Resolver>,
        tls_alpn01: Arc<dyn TlsAlpn01Client>,
    ) -> Self {
        Self {
            http01,
            dns01,
            tls_alpn01,
            metrics: Arc::new(VantageMetrics::new()),
        }
    }

    /// Builds a vantage app using default SSRF-hardened production validators.
    #[must_use]
    pub fn with_system_validators(dns01: Arc<dyn Dns01Resolver>) -> Self {
        Self::new(
            Arc::new(TcpHttp01::new(SystemResolver)),
            dns01,
            Arc::new(TcpTlsAlpn01::new(SystemResolver)),
        )
    }

    /// Returns the shared Prometheus metrics registry.
    #[must_use]
    pub fn metrics(&self) -> Arc<VantageMetrics> {
        Arc::clone(&self.metrics)
    }
}

/// Builds the Axum router serving `POST /v1/corroborate`.
pub fn router(app: VantageApp) -> Router {
    Router::new()
        .route("/v1/corroborate", post(corroborate_handler))
        .layer(DefaultBodyLimit::max(MAX_VANTAGE_BODY_BYTES))
        .layer(
            ServiceBuilder::new()
                .layer(HandleErrorLayer::new(middleware_error))
                .layer(LoadShedLayer::new())
                .layer(ConcurrencyLimitLayer::new(VANTAGE_CONCURRENCY_LIMIT))
                .layer(TimeoutLayer::new(VANTAGE_REQUEST_TIMEOUT)),
        )
        .layer(middleware::from_fn(buffer_vantage_body))
        .with_state(app)
}

async fn buffer_vantage_body(request: Request, next: Next) -> Response {
    let (parts, body) = request.into_parts();
    let bytes = match tokio::time::timeout(
        VANTAGE_BODY_READ_TIMEOUT,
        to_bytes(body, MAX_VANTAGE_BODY_BYTES),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => return json_response(StatusCode::PAYLOAD_TOO_LARGE, false, None),
        Err(_) => return json_response(StatusCode::REQUEST_TIMEOUT, false, None),
    };
    next.run(Request::from_parts(parts, Body::from(bytes))).await
}

async fn middleware_error(err: tower::BoxError) -> Response {
    if err.is::<tower::timeout::error::Elapsed>() {
        json_response(StatusCode::REQUEST_TIMEOUT, false, None)
    } else if err.is::<tower::load_shed::error::Overloaded>() {
        json_response(StatusCode::SERVICE_UNAVAILABLE, false, Some("1"))
    } else {
        json_response(StatusCode::INTERNAL_SERVER_ERROR, false, None)
    }
}

async fn corroborate_handler(
    State(app): State<VantageApp>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let started = Instant::now();
    if !is_json_content_type(&headers) {
        app.metrics
            .record("unknown", VantageOutcome::BadRequest, started.elapsed());
        return json_response(StatusCode::UNSUPPORTED_MEDIA_TYPE, false, None);
    }
    let Ok(req) = serde_json::from_slice::<CorroborationRequest>(&body) else {
        app.metrics
            .record("unknown", VantageOutcome::BadRequest, started.elapsed());
        return json_response(StatusCode::BAD_REQUEST, false, None);
    };
    let Some(domain) = normalize_dns(&req.domain) else {
        app.metrics
            .record(&req.method, VantageOutcome::BadRequest, started.elapsed());
        return json_response(StatusCode::BAD_REQUEST, false, None);
    };

    let result = match req.method.as_str() {
        "http-01" => verify_http01(&app, &domain, &req).await,
        "dns-01" => verify_dns01(&app, &domain, &req).await,
        "tls-alpn-01" => verify_tls_alpn01(&app, &domain, &req).await,
        _ => Err(StatusCode::BAD_REQUEST),
    };

    let elapsed = started.elapsed();
    match result {
        Ok(corroborated) => {
            let outcome = if corroborated {
                VantageOutcome::Corroborated
            } else {
                VantageOutcome::Rejected
            };
            app.metrics.record(&req.method, outcome, elapsed);
            tracing::info!(
                target: "arkavo_mpic_vantage",
                method = %req.method,
                domain = %domain,
                corroborated,
                "corroborate.result"
            );
            json_response(StatusCode::OK, corroborated, None)
        }
        Err(status) => {
            app.metrics
                .record(&req.method, VantageOutcome::BadRequest, elapsed);
            json_response(status, false, None)
        }
    }
}

async fn verify_http01(
    app: &VantageApp,
    domain: &str,
    req: &CorroborationRequest,
) -> Result<bool, StatusCode> {
    if req.expected_txt.is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let Some(token) = req.token.as_deref() else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let Some(expected_hex) = req.expected_sha256.as_deref() else {
        return Err(StatusCode::BAD_REQUEST);
    };
    if !is_valid_token(token) || decode_sha256_hex(expected_hex).is_none() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let Ok(Http01Outcome::Body { status: 200, body }) = app.http01.fetch(domain, token).await
    else {
        return Ok(false);
    };
    let actual_hex = sha256_hex(&body);
    Ok(verify_slices_are_equal(actual_hex.as_bytes(), expected_hex.as_bytes()).is_ok())
}

async fn verify_dns01(
    app: &VantageApp,
    domain: &str,
    req: &CorroborationRequest,
) -> Result<bool, StatusCode> {
    if req.token.is_some() || req.expected_sha256.is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let Some(expected_txt) = req.expected_txt.as_deref() else {
        return Err(StatusCode::BAD_REQUEST);
    };
    if !is_valid_txt_digest(expected_txt) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let fqdn = dns01::challenge_fqdn(domain);
    let Ok(records) = app.dns01.lookup_txt(&fqdn).await else {
        return Ok(false);
    };
    Ok(records
        .iter()
        .any(|val| verify_slices_are_equal(val.as_bytes(), expected_txt.as_bytes()).is_ok()))
}

async fn verify_tls_alpn01(
    app: &VantageApp,
    domain: &str,
    req: &CorroborationRequest,
) -> Result<bool, StatusCode> {
    if req.token.is_some() || req.expected_txt.is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let Some(expected_hex) = req.expected_sha256.as_deref() else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let Some(digest) = decode_sha256_hex(expected_hex) else {
        return Err(StatusCode::BAD_REQUEST);
    };
    Ok(app.tls_alpn01.verify(domain, digest).await.is_ok())
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    let Some(raw) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let media_type = raw.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("application/json")
}

fn is_valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_TOKEN_LEN
        && token
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
}

fn is_valid_txt_digest(txt: &str) -> bool {
    !txt.is_empty()
        && txt.len() <= MAX_TXT_LEN
        && txt
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
}

fn decode_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble_lower(bytes[i * 2])?;
        let lo = hex_nibble_lower(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble_lower(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn json_response(status: StatusCode, corroborated: bool, retry_after: Option<&str>) -> Response {
    let body = serde_json::to_vec(&CorroborationResponse { corroborated })
        .unwrap_or_else(|_| br#"{"corroborated":false}"#.to_vec());
    let mut builder = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header(CACHE_CONTROL, HeaderValue::from_static("no-store"))
        .header(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    if let Some(retry) = retry_after {
        builder = builder.header(RETRY_AFTER, retry);
    }
    builder
        .body(axum::body::Body::from(body))
        .unwrap_or_else(|_| Response::new(axum::body::Body::empty()))
}

/// Validates that the vantage server leaf is an ML-DSA certificate and its SPKI
/// is distinct from all configured client-auth trust roots.
pub(crate) fn validate_vantage_keys(
    server_chain: &[CertificateDer<'_>],
    client_auth_roots: &[CertificateDer<'_>],
) -> Result<(), RaError> {
    let server_leaf = first_cert(server_chain, "server_cert")?;
    if client_auth_roots.is_empty() {
        return Err(RaError::Config(
            "client_auth_root has no certificates".into(),
        ));
    }
    let server_spki = certificate_spki(server_leaf, "server_cert")?;
    let _ = MlDsaPublicKey::from_spki_der(&server_spki)?;
    let mut root_spkis = Vec::with_capacity(client_auth_roots.len());
    for root in client_auth_roots {
        root_spkis.push(certificate_spki(root, "client_auth_root")?);
    }
    let mut distinct: Vec<(&str, &[u8])> = vec![("server_cert", server_spki.as_slice())];
    for spki in &root_spkis {
        distinct.push(("client_auth_root", spki.as_slice()));
    }
    require_distinct_spkis(distinct)
}

/// Serves `POST /v1/corroborate` over PQ mTLS until `shutdown` signals `true`,
/// draining active requests up to `drain_timeout`.
///
/// # Errors
/// Returns an I/O error if the listener fails unexpectedly.
pub async fn serve_with_shutdown(
    listener: std::net::TcpListener,
    tls: Arc<ServerConfig>,
    app: VantageApp,
    shutdown: watch::Receiver<bool>,
    drain_timeout: Duration,
) -> io::Result<()> {
    serve_with_shutdown_and_allowlist(listener, tls, app, &[], shutdown, drain_timeout).await
}

/// Serves `POST /v1/corroborate` over PQ mTLS, enforcing an optional source IP
/// allowlist (`allow_client_cidrs`) before consuming connection slots or starting
/// TLS handshakes.
///
/// # Errors
/// Returns an I/O error if the listener fails unexpectedly.
pub async fn serve_with_shutdown_and_allowlist(
    listener: std::net::TcpListener,
    tls: Arc<ServerConfig>,
    app: VantageApp,
    allow_client_cidrs: &[IpCidr],
    shutdown: watch::Receiver<bool>,
    drain_timeout: Duration,
) -> io::Result<()> {
    let active = app.metrics.active_connections_gauge();
    serve_router_with_shutdown(
        listener,
        tls,
        router(app),
        MAX_VANTAGE_CONNECTIONS,
        MAX_VANTAGE_CONNECTIONS_PER_IP,
        allow_client_cidrs,
        Some(active),
        shutdown,
        drain_timeout,
    )
    .await
}

/// Loads configuration, enforces PQ mTLS key validation, binds listeners, and
/// serves `POST /v1/corroborate` until `SIGTERM` or `SIGINT`.
///
/// # Errors
/// Returns [`RaError`] on configuration, key, TLS, or listener failure.
pub async fn run(cli: VantageCli) -> Result<(), RaError> {
    let _ = tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();

    let cfg = VantageConfig::from_cli(cli)?;
    let server_chain = pqtls::load_certs(&cfg.server_cert)?;
    let client_auth_roots = pqtls::load_certs(&cfg.client_auth_root)?;
    validate_vantage_keys(&server_chain, &client_auth_roots)?;
    let server_key = pqtls::load_private_key(&cfg.server_key)?;
    let client_store = pqtls::root_store(&client_auth_roots)?;
    let server_tls = Arc::new(pqtls::server_config(
        server_chain,
        server_key,
        Some(client_store),
    )?);

    let resolves = parse_resolves(&cfg.resolve)?;
    let http01 = Arc::new(TcpHttp01::new(OverrideResolver::with_blocked_cidrs(
        resolves.clone(),
        cfg.blocked_cidrs.clone(),
    )));
    let tls_alpn01 = Arc::new(TcpTlsAlpn01::new(OverrideResolver::with_blocked_cidrs(
        resolves,
        cfg.blocked_cidrs,
    )));
    let dns01 = Arc::new(if cfg.dns_resolver.is_empty() {
        UdpTcpDnsResolver::from_system_resolv_conf(cfg.require_dnssec_ad)
    } else {
        UdpTcpDnsResolver::new(cfg.dns_resolver, cfg.require_dnssec_ad)
    });

    let app = VantageApp::new(http01, dns01, tls_alpn01);
    let signals = ShutdownSignals::install()?;
    let metrics = app.metrics();
    let listener = std::net::TcpListener::bind(cfg.listen)?;
    let drain_timeout = Duration::from_secs(cfg.shutdown_timeout);
    let (main_shutdown_tx, main_shutdown_rx) = watch::channel(false);
    let (admin_shutdown_tx, admin_shutdown_rx) = watch::channel(false);
    let draining = Arc::new(AtomicBool::new(false));

    let admin_handle = if let Some(admin_addr) = cfg.admin_listen {
        if !admin_addr.ip().is_loopback() {
            tracing::warn!(
                target: "arkavo_mpic_vantage",
                addr = %admin_addr,
                "admin listener bound to non-loopback address"
            );
        }
        let admin_listener = std::net::TcpListener::bind(admin_addr)?;
        let admin_router = vantage_admin_router(metrics, Arc::clone(&draining));
        Some(tokio::spawn(async move {
            if let Err(err) =
                serve_admin(admin_listener, admin_router, admin_shutdown_rx, drain_timeout).await
            {
                tracing::warn!(
                    target: "arkavo_mpic_vantage",
                    error = %err,
                    "admin.listener_failed"
                );
            }
        }))
    } else {
        None
    };

    let allow_client_cidrs = cfg.allow_client_cidrs;
    let mut main_task = tokio::spawn(async move {
        serve_with_shutdown_and_allowlist(
            listener,
            server_tls,
            app,
            &allow_client_cidrs,
            main_shutdown_rx,
            drain_timeout,
        )
        .await
    });

    tokio::select! {
        res = &mut main_task => {
            draining.store(true, Ordering::Release);
            let _ = main_shutdown_tx.send(true);
            let _ = admin_shutdown_tx.send(true);
            if let Some(admin) = admin_handle {
                let _ = admin.await;
            }
            match res {
                Ok(inner) => inner?,
                Err(err) => return Err(RaError::Io(io::Error::other(err.to_string()))),
            }
        }
        sig = signals.wait() => {
            tracing::info!(target: "arkavo_mpic_vantage", "shutdown.signal_received");
            draining.store(true, Ordering::Release);
            let _ = main_shutdown_tx.send(true);
            let main_res = main_task.await;
            let _ = admin_shutdown_tx.send(true);
            if let Some(admin) = admin_handle {
                let _ = admin.await;
            }
            sig?;
            match main_res {
                Ok(inner) => inner?,
                Err(err) => return Err(RaError::Io(io::Error::other(err.to_string()))),
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
        KeyUsagePurpose, PKCS_ML_DSA_65, PKCS_ML_DSA_87,
    };
    use rustls_pki_types::CertificateDer;

    use super::validate_vantage_keys;

    fn self_signed(cn: &str, key: &KeyPair, is_ca: bool) -> Result<CertificateDer<'static>, String> {
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, cn);
        if is_ca {
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        } else {
            params.is_ca = IsCa::NoCa;
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        }
        let cert = params.self_signed(key).map_err(|e| e.to_string())?;
        Ok(CertificateDer::from(cert.der().as_ref().to_vec()))
    }

    #[test]
    fn vantage_startup_validates_distinct_ml_dsa_keys() -> Result<(), String> {
        let srv_key = KeyPair::generate_for(&PKCS_ML_DSA_65).map_err(|e| e.to_string())?;
        let root_key = KeyPair::generate_for(&PKCS_ML_DSA_87).map_err(|e| e.to_string())?;
        let srv_cert = self_signed("vantage-srv", &srv_key, false)?;
        let root_cert = self_signed("vantage-cli-root", &root_key, true)?;

        validate_vantage_keys(
            std::slice::from_ref(&srv_cert),
            std::slice::from_ref(&root_cert),
        )
        .map_err(|e| e.to_string())?;

        // Reusing server leaf SPKI as client-auth root must fail.
        assert!(
            validate_vantage_keys(
                std::slice::from_ref(&srv_cert),
                std::slice::from_ref(&srv_cert),
            )
            .is_err()
        );
        // Empty roots or empty server chain must fail.
        assert!(validate_vantage_keys(&[], std::slice::from_ref(&root_cert)).is_err());
        assert!(validate_vantage_keys(std::slice::from_ref(&srv_cert), &[]).is_err());
        Ok(())
    }
}
