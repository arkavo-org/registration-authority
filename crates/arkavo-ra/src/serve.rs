//! ACME TLS listener with connection, handshake, HTTP/1.1 header limits,
//! and graceful SIGTERM/SIGINT drain.
//! Client authentication is not required on the ACME socket; PQ mTLS is
//! supported via [`serve_router_with_shutdown`] for `arkavo-mpic-vantage`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::IpAddr;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arkavo_ca_api::pqtls;
use axum::Router;
use rustls::{ClientConfig, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

use crate::acme;
use crate::ari::AriPolicy;
use crate::ca::CaClient;
use crate::dns01::{Dns01Resolver, UdpTcpDnsResolver};
use crate::error::RaError;
use crate::http01::{Http01Client, IpCidr, SystemResolver};
use crate::metrics::{ActiveConnectionGuard, RaMetrics};
use crate::mpic::Corroborator;
use crate::store::Store;
use crate::tai::TrustAnchorId;
use crate::tls_alpn01::{TcpTlsAlpn01, TlsAlpn01Client};

/// Maximum concurrent TLS connections accepted on the ACME listener.
pub const MAX_ACME_CONNECTIONS: usize = 128;
/// Maximum concurrent TLS connections accepted from a single source IP on the ACME listener.
pub const MAX_ACME_CONNECTIONS_PER_IP: usize = 16;
/// Maximum concurrent PQ mTLS connections accepted from a single source IP on a vantage listener.
pub const MAX_VANTAGE_CONNECTIONS_PER_IP: usize = 32;

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP1_MAX_HEADERS: usize = 32;
const HTTP1_MAX_BUF_SIZE: usize = 32 * 1024;

const MAX_TRACKED_RATE_LIMIT_IPS: usize = 16_384;
const MAX_POST_CONCURRENCY_PER_IP: usize = 16;
const NEW_NONCE_LIMIT_PER_MIN: usize = 300;
const NEW_ACCOUNT_LIMIT_PER_HOUR: usize = 30;
const NEW_ORDER_LIMIT_PER_HOUR_PER_IP: usize = 60;

/// Canonicalized peer IP address injected into HTTP request extensions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PeerIp(pub(crate) IpAddr);

#[derive(Clone)]
struct PeerIpService {
    inner: Router,
    peer_ip: IpAddr,
}

impl tower::Service<http::Request<hyper::body::Incoming>> for PeerIpService {
    type Response = <Router as tower::Service<http::Request<hyper::body::Incoming>>>::Response;
    type Error = <Router as tower::Service<http::Request<hyper::body::Incoming>>>::Error;
    type Future = <Router as tower::Service<http::Request<hyper::body::Incoming>>>::Future;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        <Router as tower::Service<http::Request<hyper::body::Incoming>>>::poll_ready(
            &mut self.inner,
            cx,
        )
    }

    fn call(&mut self, mut req: http::Request<hyper::body::Incoming>) -> Self::Future {
        req.extensions_mut().insert(PeerIp(self.peer_ip));
        <Router as tower::Service<http::Request<hyper::body::Incoming>>>::call(&mut self.inner, req)
    }
}

pub(crate) fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// Per-IP active slot tracker with RAII drop guards.
#[derive(Clone)]
pub(crate) struct PerIpLimiter {
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    max_per_ip: usize,
}

pub(crate) struct PerIpPermit {
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl PerIpLimiter {
    pub(crate) fn new(max_per_ip: usize) -> Self {
        Self {
            counts: Arc::new(Mutex::new(HashMap::new())),
            max_per_ip: max_per_ip.max(1),
        }
    }

    pub(crate) fn try_acquire(&self, ip: IpAddr) -> Option<PerIpPermit> {
        let ip = canonical_ip(ip);
        let mut guard = self.counts.lock().ok()?;
        let current = guard.get(&ip).copied().unwrap_or(0);
        if current >= self.max_per_ip {
            return None;
        }
        guard.insert(ip, current + 1);
        Some(PerIpPermit {
            counts: Arc::clone(&self.counts),
            ip,
        })
    }
}

impl Drop for PerIpPermit {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.counts.lock()
            && let Some(count) = guard.get_mut(&self.ip)
        {
            if *count <= 1 {
                guard.remove(&self.ip);
            } else {
                *count -= 1;
            }
        }
    }
}

/// Bounded in-memory per-IP sliding-window rate limiter for ACME endpoints.
struct SlidingWindowLimiter {
    window: Duration,
    max_hits: usize,
    entries: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
}

impl SlidingWindowLimiter {
    fn new(window: Duration, max_hits: usize) -> Self {
        Self {
            window,
            max_hits: max_hits.max(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn allow(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        let now = Instant::now();
        let Ok(mut map) = self.entries.lock() else {
            return false;
        };
        if map.len() >= MAX_TRACKED_RATE_LIMIT_IPS && !map.contains_key(&ip) {
            map.retain(|_, hits| {
                while hits
                    .front()
                    .is_some_and(|t| now.saturating_duration_since(*t) >= self.window)
                {
                    hits.pop_front();
                }
                !hits.is_empty()
            });
            if map.len() >= MAX_TRACKED_RATE_LIMIT_IPS {
                // Fail closed on table saturation so an IP-spray cannot exhaust RAM.
                return false;
            }
        }
        let hits = map.entry(ip).or_default();
        while hits
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= self.window)
        {
            hits.pop_front();
        }
        if hits.len() >= self.max_hits {
            return false;
        }
        hits.push_back(now);
        true
    }
}

/// Per-IP concurrency and rate limits for the ACME HTTP surface.
pub(crate) struct AcmeIpLimits {
    post_concurrency: PerIpLimiter,
    new_nonce: SlidingWindowLimiter,
    new_account: SlidingWindowLimiter,
    new_order: SlidingWindowLimiter,
}

impl AcmeIpLimits {
    pub(crate) fn new() -> Self {
        Self {
            post_concurrency: PerIpLimiter::new(MAX_POST_CONCURRENCY_PER_IP),
            new_nonce: SlidingWindowLimiter::new(Duration::from_secs(60), NEW_NONCE_LIMIT_PER_MIN),
            new_account: SlidingWindowLimiter::new(
                Duration::from_secs(3600),
                NEW_ACCOUNT_LIMIT_PER_HOUR,
            ),
            new_order: SlidingWindowLimiter::new(
                Duration::from_secs(3600),
                NEW_ORDER_LIMIT_PER_HOUR_PER_IP,
            ),
        }
    }

    pub(crate) fn try_acquire_post(&self, ip: IpAddr) -> Option<PerIpPermit> {
        self.post_concurrency.try_acquire(ip)
    }

    pub(crate) fn allow_new_nonce(&self, ip: IpAddr) -> bool {
        self.new_nonce.allow(ip)
    }

    pub(crate) fn allow_new_account(&self, ip: IpAddr) -> bool {
        self.new_account.allow(ip)
    }

    pub(crate) fn allow_new_order(&self, ip: IpAddr) -> bool {
        self.new_order.allow(ip)
    }
}

/// Default `Retry-After` seconds for `202 Accepted` landmark alternate polling.
pub(crate) const DEFAULT_LANDMARK_RETRY_AFTER: u64 = 60;
/// Maximum `Retry-After` seconds allowed for landmark alternate polling.
pub(crate) const MAX_LANDMARK_RETRY_AFTER: u64 = 3600;

/// Shared handler state.
#[derive(Clone)]
pub struct App {
    pub(crate) base: String,
    pub(crate) store: Store,
    pub(crate) ca: Arc<dyn CaClient>,
    pub(crate) http01: Arc<dyn Http01Client>,
    pub(crate) dns01: Arc<dyn Dns01Resolver>,
    pub(crate) tls_alpn01: Arc<dyn TlsAlpn01Client>,
    pub(crate) corroborator: Option<Arc<dyn Corroborator>>,
    pub(crate) require_pq_account_jws: bool,
    pub(crate) ca_trust_anchor_id: TrustAnchorId,
    pub(crate) ari_policy: AriPolicy,
    pub(crate) enable_landmark_alternate: bool,
    pub(crate) landmark_retry_after: u64,
    pub(crate) metrics: Arc<RaMetrics>,
    pub(crate) ip_limits: Arc<AcmeIpLimits>,
    pub(crate) active_finalizes: Arc<Mutex<HashSet<String>>>,
}

impl App {
    /// `base` is the external origin. A trailing slash is removed.
    pub fn new(
        base: String,
        store: Store,
        ca: Arc<dyn CaClient>,
        http01: Arc<dyn Http01Client>,
    ) -> Self {
        Self {
            base: base.trim_end_matches('/').to_string(),
            store,
            ca,
            http01,
            dns01: Arc::new(UdpTcpDnsResolver::new(Vec::new(), false)),
            tls_alpn01: Arc::new(TcpTlsAlpn01::new(SystemResolver)),
            corroborator: None,
            require_pq_account_jws: false,
            ca_trust_anchor_id: TrustAnchorId::arkavo_default(),
            ari_policy: AriPolicy::default(),
            enable_landmark_alternate: false,
            landmark_retry_after: DEFAULT_LANDMARK_RETRY_AFTER,
            metrics: Arc::new(RaMetrics::new()),
            ip_limits: Arc::new(AcmeIpLimits::new()),
            active_finalizes: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    /// Returns the shared Prometheus metrics registry for this application.
    #[must_use]
    pub fn metrics(&self) -> Arc<RaMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Configures a shared metrics registry.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<RaMetrics>) -> Self {
        self.metrics = metrics;
        self
    }

    /// Configures the `dns-01` TXT resolver.
    #[must_use]
    pub fn with_dns01(mut self, dns01: Arc<dyn Dns01Resolver>) -> Self {
        self.dns01 = dns01;
        self
    }

    /// Configures the `tls-alpn-01` validator client.
    #[must_use]
    pub fn with_tls_alpn01(mut self, tls_alpn01: Arc<dyn TlsAlpn01Client>) -> Self {
        self.tls_alpn01 = tls_alpn01;
        self
    }

    /// Configures remote Multi-Perspective Issuance Corroboration (MPIC).
    #[must_use]
    pub fn with_corroborator(mut self, corroborator: Arc<dyn Corroborator>) -> Self {
        self.corroborator = Some(corroborator);
        self
    }

    /// Enables or disables strict post-quantum ML-DSA (`RFC 9964` AKP) account JWS enforcement.
    #[must_use]
    pub fn with_require_pq_account_jws(mut self, require: bool) -> Self {
        self.require_pq_account_jws = require;
        self
    }

    /// Configures the public CA Trust Anchor ID used for `CertificatePropertyList`
    /// metadata and ARI fallback AKI.
    #[must_use]
    pub fn with_ca_trust_anchor_id(mut self, id: TrustAnchorId) -> Self {
        self.ca_trust_anchor_id = id;
        self
    }

    /// Configures the `RFC 9773` ARI policy (renewal windows and incident notices).
    #[must_use]
    pub fn with_ari_policy(mut self, policy: AriPolicy) -> Self {
        self.ari_policy = policy;
        self
    }

    /// Enables or disables `Link: rel="acme-optional-alternate"` advertisement
    /// and `POST /acme/cert/{id}/landmark` (`PLANTS-09` §9.1).
    #[must_use]
    pub fn with_landmark_alternate(mut self, enabled: bool) -> Self {
        self.enable_landmark_alternate = enabled;
        self
    }

    /// Configures the bounded `Retry-After` seconds (`1..=3600`) returned on
    /// `202 Accepted` while awaiting landmark allocation.
    #[must_use]
    pub fn with_landmark_retry_after(mut self, secs: u64) -> Self {
        self.landmark_retry_after = secs.clamp(1, MAX_LANDMARK_RETRY_AFTER);
        self
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }
}

pub(crate) fn server_config_from(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, RaError> {
    Ok(Arc::new(pqtls::server_config(chain, key, None)?))
}

pub(crate) fn ca_client_config_from(
    roots: &[CertificateDer<'static>],
    cert: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ClientConfig, RaError> {
    let store = pqtls::root_store(roots)?;
    Ok(pqtls::client_config(store, Some((cert, key)))?)
}

/// Pre-registered OS shutdown signal listener (`SIGINT` and Unix `SIGTERM`).
///
/// Construct via [`ShutdownSignals::install`] before binding listeners so an
/// early `SIGTERM` during startup cannot terminate the process before the
/// handler is registered.
pub struct ShutdownSignals {
    #[cfg(unix)]
    sigterm: tokio::signal::unix::Signal,
}

impl ShutdownSignals {
    /// Installs signal handlers eagerly.
    ///
    /// # Errors
    /// Returns an I/O error if OS signal registration fails.
    pub fn install() -> io::Result<Self> {
        #[cfg(unix)]
        let sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        Ok(Self {
            #[cfg(unix)]
            sigterm,
        })
    }

    /// Waits until either `SIGINT` (`Ctrl-C`) or Unix `SIGTERM` is received.
    ///
    /// # Errors
    /// Returns an I/O error if waiting for `SIGINT` fails.
    pub async fn wait(mut self) -> io::Result<()> {
        #[cfg(unix)]
        {
            tokio::select! {
                ctrl = tokio::signal::ctrl_c() => ctrl,
                _ = self.sigterm.recv() => Ok(()),
            }
        }
        #[cfg(not(unix))]
        {
            tokio::signal::ctrl_c().await
        }
    }
}

/// Waits for either `SIGINT` (`Ctrl-C`) or Unix `SIGTERM`.
///
/// # Errors
/// Returns an I/O error if signal handlers cannot be installed.
pub async fn shutdown_signal() -> io::Result<()> {
    ShutdownSignals::install()?.wait().await
}

/// Serves ACME on `listener` until the task stops.
///
/// # Errors
/// Returns an error when the listener stops with an I/O failure.
pub async fn serve(
    listener: std::net::TcpListener,
    tls: Arc<ServerConfig>,
    app: App,
) -> io::Result<()> {
    let (_tx, rx) = watch::channel(false);
    serve_with_shutdown(listener, tls, app, rx, Duration::from_secs(15)).await
}

/// Serves ACME on `listener` until `shutdown` signals `true`, then stops
/// accepting new connections and drains active requests up to `drain_timeout`.
///
/// # Errors
/// Returns an error when the listener stops with an I/O failure.
pub async fn serve_with_shutdown(
    listener: std::net::TcpListener,
    tls: Arc<ServerConfig>,
    app: App,
    shutdown: watch::Receiver<bool>,
    drain_timeout: Duration,
) -> io::Result<()> {
    let active = app.metrics.active_connections_gauge();
    serve_router_with_shutdown(
        listener,
        tls,
        acme::router(app),
        MAX_ACME_CONNECTIONS,
        MAX_ACME_CONNECTIONS_PER_IP,
        &[],
        Some(active),
        shutdown,
        drain_timeout,
    )
    .await
}

#[cfg(test)]
pub(crate) async fn serve_router(
    listener: std::net::TcpListener,
    tls: Arc<ServerConfig>,
    router: Router,
) -> io::Result<()> {
    let (_tx, rx) = watch::channel(false);
    serve_router_with_shutdown(
        listener,
        tls,
        router,
        MAX_ACME_CONNECTIONS,
        MAX_VANTAGE_CONNECTIONS_PER_IP,
        &[],
        None,
        rx,
        Duration::from_secs(5),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_router_with_shutdown(
    listener: std::net::TcpListener,
    tls: Arc<ServerConfig>,
    router: Router,
    max_connections: usize,
    max_connections_per_ip: usize,
    allow_client_cidrs: &[IpCidr],
    active_connections: Option<Arc<AtomicU64>>,
    mut shutdown: watch::Receiver<bool>,
    drain_timeout: Duration,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(listener)?;
    let acceptor = TlsAcceptor::from(tls);
    let permits = Arc::new(Semaphore::new(max_connections));
    let per_ip = PerIpLimiter::new(max_connections_per_ip);
    let allow_cidrs = allow_client_cidrs.to_vec();
    let mut tasks = JoinSet::new();

    loop {
        while tasks.try_join_next().is_some() {}
        if *shutdown.borrow() {
            break;
        }
        let (stream, peer_addr) = tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, addr)) => (stream, addr),
                Err(err) if is_transient_accept_error(&err) => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    continue;
                }
                Err(err) => return Err(err),
            }
        };
        let peer_ip = canonical_ip(peer_addr.ip());
        if !allow_cidrs.is_empty() && !allow_cidrs.iter().any(|cidr| cidr.contains(peer_ip)) {
            drop(stream);
            continue;
        }
        let Some(ip_permit) = per_ip.try_acquire(peer_ip) else {
            drop(stream);
            continue;
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            drop(ip_permit);
            drop(stream);
            continue;
        };
        let acceptor = acceptor.clone();
        let router = router.clone();
        let active = active_connections.clone();
        let mut conn_shutdown = shutdown.clone();
        tasks.spawn(async move {
            let _permit = permit;
            let _ip_permit = ip_permit;
            let _active_guard = active.map(ActiveConnectionGuard::acquire);
            if *conn_shutdown.borrow() {
                return;
            }
            let tls_stream = tokio::select! {
                biased;
                _ = conn_shutdown.changed() => return,
                res = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)) => {
                    match res {
                        Ok(Ok(stream)) => stream,
                        _ => return,
                    }
                }
            };
            let io = hyper_util::rt::TokioIo::new(tls_stream);
            let service = hyper_util::service::TowerToHyperService::new(PeerIpService {
                inner: router,
                peer_ip,
            });
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(HTTP1_HEADER_READ_TIMEOUT)
                .keep_alive(true)
                .max_headers(HTTP1_MAX_HEADERS)
                .max_buf_size(HTTP1_MAX_BUF_SIZE);
            let conn = builder.serve_connection(io, service);
            tokio::pin!(conn);
            if *conn_shutdown.borrow() {
                conn.as_mut().graceful_shutdown();
                let _ = conn.await;
                return;
            }
            tokio::select! {
                _ = &mut conn => {}
                _ = conn_shutdown.changed() => {
                    conn.as_mut().graceful_shutdown();
                    let _ = conn.await;
                }
            }
        });
    }

    // Stop accepting new TCP connections immediately and drain in-flight tasks.
    drop(listener);
    if tokio::time::timeout(drain_timeout, async {
        while tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tracing::warn!(
            target: "arkavo_ra",
            remaining = tasks.len(),
            timeout_secs = drain_timeout.as_secs(),
            "shutdown.drain_timeout"
        );
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    Ok(())
}

pub(crate) fn is_transient_accept_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    ) {
        return true;
    }
    #[cfg(unix)]
    if matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) {
        return true;
    }
    false
}
