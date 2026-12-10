//! ACME TLS listener with connection, handshake, and HTTP/1.1 header limits.
//! Client authentication is not required on this socket.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use arkavo_ca_api::pqtls;
use axum::Router;
use rustls::{ClientConfig, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

use crate::acme;
use crate::ari::AriPolicy;
use crate::ca::CaClient;
use crate::dns01::{Dns01Resolver, UdpTcpDnsResolver};
use crate::error::RaError;
use crate::http01::{Http01Client, SystemResolver};
use crate::mpic::Corroborator;
use crate::store::Store;
use crate::tai::TrustAnchorId;
use crate::tls_alpn01::{TcpTlsAlpn01, TlsAlpn01Client};

/// Maximum concurrent TLS connections accepted on the ACME listener.
pub const MAX_ACME_CONNECTIONS: usize = 128;

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP1_MAX_HEADERS: usize = 32;
const HTTP1_MAX_BUF_SIZE: usize = 32 * 1024;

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
        }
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

/// Serves ACME on `listener` until the task stops.
///
/// # Errors
/// Returns an error when the listener stops with an I/O failure.
pub async fn serve(
    listener: std::net::TcpListener,
    tls: Arc<ServerConfig>,
    app: App,
) -> std::io::Result<()> {
    serve_router(listener, tls, acme::router(app)).await
}

pub(crate) async fn serve_router(
    listener: std::net::TcpListener,
    tls: Arc<ServerConfig>,
    router: Router,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(listener)?;
    let acceptor = TlsAcceptor::from(tls);
    let permits = Arc::new(Semaphore::new(MAX_ACME_CONNECTIONS));
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(err) if is_transient_accept_error(&err) => {
                tokio::time::sleep(Duration::from_millis(5)).await;
                continue;
            }
            Err(err) => return Err(err),
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let acceptor = acceptor.clone();
        let router = router.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(tls_stream)) =
                tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
            else {
                return;
            };
            let io = hyper_util::rt::TokioIo::new(tls_stream);
            let service = hyper_util::service::TowerToHyperService::new(router);
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(HTTP1_HEADER_READ_TIMEOUT)
                .keep_alive(true)
                .max_headers(HTTP1_MAX_HEADERS)
                .max_buf_size(HTTP1_MAX_BUF_SIZE);
            let _ = builder.serve_connection(io, service).await;
        });
    }
}

fn is_transient_accept_error(err: &io::Error) -> bool {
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
