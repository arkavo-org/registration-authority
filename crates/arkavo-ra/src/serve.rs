//! ACME TLS listener with connection, handshake, and HTTP/1.1 header limits.
//! Client authentication is not required on this socket.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use arkavo_ca_api::pqtls;
use axum_server::accept::Accept;
use axum_server::tls_rustls::RustlsConfig;
use rustls::{ClientConfig, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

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

/// Stream wrapper that holds a connection semaphore permit until dropped.
pub struct PermittedStream<S> {
    inner: S,
    _permit: OwnedSemaphorePermit,
}

impl<S: AsyncRead + Unpin> AsyncRead for PermittedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PermittedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Acceptor wrapper enforcing a hard concurrent-connection cap and TLS
/// handshake timeout so connection floods or Slowloris handshakes cannot
/// exhaust file descriptors.
#[derive(Clone)]
pub struct BoundedAcceptor<A> {
    inner: A,
    permits: Arc<Semaphore>,
    handshake_timeout: Duration,
}

impl<A> BoundedAcceptor<A> {
    /// Wraps `inner` with a maximum concurrent connection count and default handshake timeout.
    pub fn new(inner: A, max_connections: usize) -> Self {
        Self {
            inner,
            permits: Arc::new(Semaphore::new(max_connections)),
            handshake_timeout: TLS_HANDSHAKE_TIMEOUT,
        }
    }
}

impl<I, S, A> Accept<I, S> for BoundedAcceptor<A>
where
    A: Accept<I, S> + Clone + Send + Sync + 'static,
    A::Stream: Send + Unpin + 'static,
    A::Service: Send + 'static,
    A::Future: Send + 'static,
    I: Send + 'static,
    S: Send + 'static,
{
    type Stream = PermittedStream<A::Stream>;
    type Service = A::Service;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        let inner = self.inner.clone();
        let permits = Arc::clone(&self.permits);
        let timeout = self.handshake_timeout;
        Box::pin(async move {
            let Ok(permit) = permits.try_acquire_owned() else {
                return Err(io::Error::other("connection limit exceeded"));
            };
            match tokio::time::timeout(timeout, inner.accept(stream, service)).await {
                Ok(Ok((tls_stream, svc))) => Ok((
                    PermittedStream {
                        inner: tls_stream,
                        _permit: permit,
                    },
                    svc,
                )),
                Ok(Err(err)) => Err(err),
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "tls handshake timed out",
                )),
            }
        })
    }
}

/// Applies HTTP/1.1-only enforcement and header/buffer limits after acceptor wrapping
/// (because `axum_server::Server::map` resets `http_version`).
fn configure_http1_server<A: axum_server::Address, Acc>(
    server: axum_server::Server<A, Acc>,
) -> axum_server::Server<A, Acc> {
    let mut server = server.http1_only();
    server
        .http_builder()
        .http1()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(HTTP1_HEADER_READ_TIMEOUT)
        .keep_alive(true)
        .max_headers(HTTP1_MAX_HEADERS)
        .max_buf_size(HTTP1_MAX_BUF_SIZE);
    server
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
    listener.set_nonblocking(true)?;
    let config = RustlsConfig::from_config(tls);
    let router = acme::router(app);
    let server = axum_server::from_tcp_rustls(listener, config)?
        .map(|acceptor| BoundedAcceptor::new(acceptor, MAX_ACME_CONNECTIONS));
    configure_http1_server(server)
        .serve(router.into_make_service())
        .await
}
