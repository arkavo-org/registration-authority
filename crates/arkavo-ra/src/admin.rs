//! Optional loopback/admin HTTP/1.1 listener exposing `/healthz`, `/readyz`,
//! and Prometheus `/metrics`.
//!
//! Never exposes ACME tokens, private keys, or challenge secrets.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Router;
use axum::error_handling::HandleErrorLayer;
use axum::extract::State;
use axum::response::Response;
use axum::routing::get;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
use http::{HeaderValue, StatusCode};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tower::ServiceBuilder;
use tower::limit::ConcurrencyLimitLayer;
use tower::load_shed::LoadShedLayer;
use tower::timeout::TimeoutLayer;

use crate::ca::CaClient;
use crate::metrics::{RaMetrics, VantageMetrics};
use crate::serve::is_transient_accept_error;
use crate::store::Store;

const MAX_ADMIN_CONNECTIONS: usize = 32;
const ADMIN_CONCURRENCY_LIMIT: usize = 32;
const ADMIN_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
const ADMIN_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const READYZ_CA_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const ADMIN_MAX_HEADERS: usize = 32;
const ADMIN_MAX_BUF_SIZE: usize = 16 * 1024;
const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

type BoxReadyFuture = Pin<Box<dyn Future<Output = (StatusCode, String)> + Send>>;

#[derive(Clone)]
struct AdminState {
    ready: Arc<dyn Fn() -> BoxReadyFuture + Send + Sync>,
    metrics: Arc<dyn Fn() -> String + Send + Sync>,
}

/// Builds the admin router for `arkavo-ra` (`GET /healthz`, `/readyz`, `/metrics`).
///
/// By default (`readyz_require_ca = false`), `/readyz` returns `200 OK` when
/// the RA itself is healthy (not draining and SQLite reachable) even if the CA
/// is transiently unreachable, reporting `"ca_reachable": false` in the JSON
/// body and setting the `ra_ca_reachable` Prometheus gauge to `0`. Setting
/// `readyz_require_ca = true` restores strict `503` behavior when the CA is
/// unreachable.
pub fn ra_admin_router(
    store: Store,
    ca: Arc<dyn CaClient>,
    metrics: Arc<RaMetrics>,
    draining: Arc<AtomicBool>,
    readyz_require_ca: bool,
) -> Router {
    let ready_metrics = Arc::clone(&metrics);
    let state = AdminState {
        ready: Arc::new(move || {
            let store = store.clone();
            let ca = Arc::clone(&ca);
            let metrics = Arc::clone(&ready_metrics);
            let draining = Arc::clone(&draining);
            Box::pin(async move {
                if draining.load(Ordering::Acquire) {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        r#"{"status":"not_ready","draining":true,"sqlite":"skipped","ca":"skipped","ca_reachable":null}"#
                            .to_owned(),
                    );
                }
                let sqlite_store = store.clone();
                let sqlite_ok = matches!(
                    tokio::task::spawn_blocking(move || sqlite_store.check_ready()).await,
                    Ok(Ok(()))
                );
                let probe_started = std::time::Instant::now();
                let ca_ok = matches!(
                    tokio::time::timeout(READYZ_CA_PROBE_TIMEOUT, ca.check_ready()).await,
                    Ok(Ok(()))
                );
                metrics.set_ca_reachable_at(probe_started, ca_ok);
                let sqlite_str = if sqlite_ok { "ok" } else { "error" };
                let ca_str = if ca_ok { "ok" } else { "error" };
                let ready = sqlite_ok && (!readyz_require_ca || ca_ok);
                if ready {
                    (
                        StatusCode::OK,
                        format!(
                            r#"{{"status":"ready","draining":false,"sqlite":"{sqlite_str}","ca":"{ca_str}","ca_reachable":{ca_ok}}}"#
                        ),
                    )
                } else {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        format!(
                            r#"{{"status":"not_ready","draining":false,"sqlite":"{sqlite_str}","ca":"{ca_str}","ca_reachable":{ca_ok}}}"#
                        ),
                    )
                }
            })
        }),
        metrics: Arc::new(move || metrics.render_prometheus()),
    };
    build_router(state)
}

/// Builds the admin router for `arkavo-mpic-vantage` (`GET /healthz`, `/readyz`, `/metrics`).
pub fn vantage_admin_router(metrics: Arc<VantageMetrics>, draining: Arc<AtomicBool>) -> Router {
    let state = AdminState {
        ready: Arc::new(move || {
            let draining = Arc::clone(&draining);
            Box::pin(async move {
                if draining.load(Ordering::Acquire) {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        r#"{"status":"draining"}"#.to_owned(),
                    )
                } else {
                    (StatusCode::OK, r#"{"status":"ready"}"#.to_owned())
                }
            })
        }),
        metrics: Arc::new(move || metrics.render_prometheus()),
    };
    build_router(state)
}

fn build_router(state: AdminState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics_handler))
        .layer(
            ServiceBuilder::new()
                .layer(HandleErrorLayer::new(admin_middleware_error))
                .layer(LoadShedLayer::new())
                .layer(ConcurrencyLimitLayer::new(ADMIN_CONCURRENCY_LIMIT))
                .layer(TimeoutLayer::new(ADMIN_REQUEST_TIMEOUT)),
        )
        .with_state(state)
}

async fn admin_middleware_error(err: tower::BoxError) -> Response {
    let status = if err.is::<tower::timeout::error::Elapsed>() {
        StatusCode::REQUEST_TIMEOUT
    } else if err.is::<tower::load_shed::error::Overloaded>() {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    plain_response(
        status,
        "application/json",
        r#"{"status":"error"}"#.to_owned(),
    )
}

async fn healthz() -> Response {
    plain_response(
        StatusCode::OK,
        "application/json",
        r#"{"status":"ok"}"#.to_owned(),
    )
}

async fn readyz(State(state): State<AdminState>) -> Response {
    let (status, body) = (state.ready)().await;
    plain_response(status, "application/json", body)
}

async fn metrics_handler(State(state): State<AdminState>) -> Response {
    let body = (state.metrics)();
    plain_response(StatusCode::OK, PROMETHEUS_CONTENT_TYPE, body)
}

fn plain_response(status: StatusCode, content_type: &'static str, body: String) -> Response {
    match Response::builder()
        .status(status)
        .header(CONTENT_TYPE, content_type)
        .header(CACHE_CONTROL, HeaderValue::from_static("no-store"))
        .header(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"))
        .body(axum::body::Body::from(body))
    {
        Ok(response) => response,
        Err(_) => {
            let mut fallback = Response::new(axum::body::Body::empty());
            *fallback.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            fallback
        }
    }
}

/// Serves the plain HTTP/1.1 admin router until `shutdown` signals `true`, then
/// drains active admin requests up to `drain_timeout`.
///
/// # Errors
/// Returns an I/O error if the listener fails unexpectedly.
pub async fn serve_admin(
    listener: std::net::TcpListener,
    router: Router,
    mut shutdown: watch::Receiver<bool>,
    drain_timeout: Duration,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(listener)?;
    let permits = Arc::new(Semaphore::new(MAX_ADMIN_CONNECTIONS));
    let mut tasks = JoinSet::new();

    loop {
        while tasks.try_join_next().is_some() {}
        if *shutdown.borrow() {
            break;
        }
        let stream = tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(err) if is_transient_accept_error(&err) => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    continue;
                }
                Err(err) => return Err(err),
            }
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let router = router.clone();
        let mut conn_shutdown = shutdown.clone();
        tasks.spawn(async move {
            let _permit = permit;
            let io = hyper_util::rt::TokioIo::new(stream);
            let service = hyper_util::service::TowerToHyperService::new(router);
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(ADMIN_HEADER_READ_TIMEOUT)
                .keep_alive(false)
                .max_headers(ADMIN_MAX_HEADERS)
                .max_buf_size(ADMIN_MAX_BUF_SIZE);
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

    drop(listener);
    let _ = tokio::time::timeout(drain_timeout, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}
