//! RFC 8555 / RFC 9773 ACME HTTP handlers (MTC-only profile).
//!
//! Directory JSON keeps `newAuthz` and `revokeCert` as null (`instant-acme` 0.8.6
//! deserializes those `Option` fields without `#[serde(default)]`) and advertises
//! `renewalInfo` (`RFC 9773`). `http-01` redirects are not followed. Per RFC 8555
//! §7.3.5, a key-change inner JWS protected `url` must equal `/acme/key-change`
//! while its payload `account` equals `/acme/acct/{id}`.

mod account;
mod ari;
mod auth;
mod challenge;
mod finalize;
mod json;
mod order;
mod problem;

use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::error_handling::HandleErrorLayer;
use axum::extract::{Request, State};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use http::header::{CACHE_CONTROL, RETRY_AFTER, X_CONTENT_TYPE_OPTIONS};
use http::{HeaderName, HeaderValue, Method, StatusCode};
use tower::ServiceBuilder;
use tower::limit::ConcurrencyLimitLayer;
use tower::load_shed::LoadShedLayer;
use tower::timeout::TimeoutLayer;

use crate::serve::{App, PeerIp};

pub(crate) use finalize::recover_stuck_orders;
use problem::{AcmeProblem, SERVER_INTERNAL, empty};

const BODY_LIMIT: usize = 256 * 1024;
const ACME_GET_CONCURRENCY_LIMIT: usize = 32;
const ACME_GET_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const ACME_CONCURRENCY_LIMIT: usize = 64;
const ACME_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const POST_BODY_READ_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) fn router(app: App) -> Router {
    let get_routes = Router::new()
        .route("/acme/directory", get(directory))
        .route("/acme/new-nonce", get(new_nonce_get).head(new_nonce_head))
        .route("/acme/terms", get(terms))
        .route("/acme/profile/{name}", get(profile_doc))
        .route("/acme/renewal-info/{cert_id}", get(ari::renewal_info))
        .layer(
            ServiceBuilder::new()
                .layer(HandleErrorLayer::new(middleware_error))
                .layer(LoadShedLayer::new())
                .layer(ConcurrencyLimitLayer::new(ACME_GET_CONCURRENCY_LIMIT))
                .layer(TimeoutLayer::new(ACME_GET_REQUEST_TIMEOUT)),
        );

    let post_routes = Router::new()
        .route("/acme/new-account", post(account::new_account))
        .route("/acme/new-order", post(order::new_order))
        .route("/acme/key-change", post(account::key_change))
        .route("/acme/acct/{id}", post(account::account))
        .route("/acme/acct/{id}/orders", post(account::orders))
        .route("/acme/order/{id}", post(order::get_order))
        .route("/acme/order/{id}/finalize", post(finalize::finalize))
        .route("/acme/authz/{id}", post(challenge::authz))
        .route("/acme/chall/{id}", post(challenge::challenge))
        .route("/acme/cert/{id}", post(order::certificate))
        .route(
            "/acme/cert/{id}/landmark",
            post(order::landmark_certificate),
        )
        .layer(axum::extract::DefaultBodyLimit::max(BODY_LIMIT))
        .layer(
            ServiceBuilder::new()
                .layer(HandleErrorLayer::new(middleware_error))
                .layer(LoadShedLayer::new())
                .layer(ConcurrencyLimitLayer::new(ACME_CONCURRENCY_LIMIT))
                .layer(TimeoutLayer::new(ACME_REQUEST_TIMEOUT)),
        )
        .layer(middleware::from_fn_with_state(
            app.clone(),
            buffer_and_limit_post,
        ));

    get_routes
        .merge(post_routes)
        .layer(middleware::from_fn_with_state(app.clone(), acme_headers))
        .with_state(app)
}

/// Runs OUTSIDE the global POST concurrency semaphore so slow-body POSTs
/// cannot hold any of the 64 handler slots while dribbling request bytes, and
/// caps per-IP concurrent POSTs.
async fn buffer_and_limit_post(
    State(app): State<App>,
    request: Request,
    next: Next,
) -> Response {
    let _ip_permit = if let Some(PeerIp(ip)) = request.extensions().get::<PeerIp>().copied() {
        let Some(permit) = app.ip_limits.try_acquire_post(ip) else {
            return problem::service_unavailable("too many concurrent requests", "1");
        };
        Some(permit)
    } else {
        None
    };

    let (parts, body) = request.into_parts();
    let bytes = match tokio::time::timeout(POST_BODY_READ_TIMEOUT, to_bytes(body, BODY_LIMIT)).await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => return AcmeProblem::malformed("body").into_response(),
        Err(_) => {
            return problem::problem_with_status(
                StatusCode::REQUEST_TIMEOUT,
                SERVER_INTERNAL,
                "request body timed out",
                None,
            );
        }
    };
    let rebuilt = Request::from_parts(parts, Body::from(bytes));
    next.run(rebuilt).await
}

async fn middleware_error(err: tower::BoxError) -> Response {
    if err.is::<tower::timeout::error::Elapsed>() {
        problem::problem_with_status(
            StatusCode::REQUEST_TIMEOUT,
            SERVER_INTERNAL,
            "request timed out",
            None,
        )
    } else if err.is::<tower::load_shed::error::Overloaded>() {
        let mut response = problem::problem_with_status(
            StatusCode::SERVICE_UNAVAILABLE,
            SERVER_INTERNAL,
            "service overloaded",
            None,
        );
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("1"));
        response
    } else {
        problem::problem_with_status(
            StatusCode::INTERNAL_SERVER_ERROR,
            SERVER_INTERNAL,
            "internal error",
            None,
        )
    }
}

async fn directory(State(app): State<App>) -> Response {
    let body = serde_json::json!({
        "newNonce": app.url("/acme/new-nonce"),
        "newAccount": app.url("/acme/new-account"),
        "newOrder": app.url("/acme/new-order"),
        "newAuthz": null,
        "revokeCert": null,
        "keyChange": app.url("/acme/key-change"),
        "renewalInfo": app.url("/acme/renewal-info"),
        "meta": {
            "termsOfService": app.url("/acme/terms"),
            "profiles": {
                "mtc": app.url("/acme/profile/mtc")
            }
        }
    });
    problem::json_response(StatusCode::OK, &body, None)
}

async fn new_nonce_head(State(app): State<App>, request: Request) -> Response {
    if let Some(PeerIp(ip)) = request.extensions().get::<PeerIp>().copied()
        && !app.ip_limits.allow_new_nonce(ip)
    {
        return AcmeProblem::rate_limited().into_response();
    }
    empty(StatusCode::OK, None)
}

async fn new_nonce_get(State(app): State<App>, request: Request) -> Response {
    if let Some(PeerIp(ip)) = request.extensions().get::<PeerIp>().copied()
        && !app.ip_limits.allow_new_nonce(ip)
    {
        return AcmeProblem::rate_limited().into_response();
    }
    empty(StatusCode::NO_CONTENT, None)
}

async fn terms() -> &'static str {
    "Arkavo registration authority terms of service."
}

async fn profile_doc(axum::extract::Path(name): axum::extract::Path<String>) -> Response {
    let (status, text) = match name.as_str() {
        "mtc" => (StatusCode::OK, "mtc: MTC TLS server certificates."),
        _ => (StatusCode::NOT_FOUND, "unknown profile"),
    };
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(axum::body::Body::from(text))
        .unwrap_or_else(|_| empty(status, None))
}

async fn acme_headers(State(app): State<App>, request: Request, next: Next) -> Response {
    let is_new_nonce = request.uri().path() == "/acme/new-nonce";
    let is_post = request.method() == Method::POST;
    let mut response = next.run(request).await;
    let status = response.status();
    app.metrics.record_acme_response(status.as_u16());
    let attach_nonce = if is_new_nonce {
        status.is_success()
    } else {
        is_post
            && !matches!(
                status,
                StatusCode::NOT_FOUND
                    | StatusCode::METHOD_NOT_ALLOWED
                    | StatusCode::TOO_MANY_REQUESTS
                    | StatusCode::REQUEST_TIMEOUT
            )
    };
    if attach_nonce
        && let Ok(nonce) = app.store.issue_nonce()
        && let Ok(value) = HeaderValue::from_str(&nonce)
    {
        response
            .headers_mut()
            .insert(HeaderName::from_static("replay-nonce"), value);
    }
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    response
}
