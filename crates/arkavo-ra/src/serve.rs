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
use crate::ca::CaClient;
use crate::error::RaError;
use crate::http01::Http01Client;
use crate::store::Store;

/// Maximum concurrent TLS connections accepted on the ACME listener.
pub const MAX_ACME_CONNECTIONS: usize = 128;

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP1_MAX_HEADERS: usize = 32;
const HTTP1_MAX_BUF_SIZE: usize = 32 * 1024;

/// Shared handler state.
#[derive(Clone)]
pub struct App {
    pub(crate) base: String,
    pub(crate) store: Store,
    pub(crate) ca: Arc<dyn CaClient>,
    pub(crate) http01: Arc<dyn Http01Client>,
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
        }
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
