//! Order finalization: CSR checks, atomic finalize claim, and CA issue/status calls.

use std::collections::{BTreeSet, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arkavo_ca_api::{
    Identifier, IssuanceState, IssueRequest, IssueResponse, Profile, StatusRequest, StatusResponse,
    Validation, ValidityHint,
};
use axum::extract::{Path, Request, State};
use axum::response::Response;
use http::StatusCode;
use tokio::sync::oneshot;

use crate::ca::{self, CaError};
use crate::ca_gate::CaUse;
use crate::csr::{self, CsrError};
use crate::metrics::{CaCallOutcome, CaOp};
use crate::serve::App;
use crate::store::{ClaimFinalize, OrderRow, ValidatedName};
use crate::util::{b64url, b64url_decode, try_unix_now_i64};

use super::auth::{self, PostMode};
use super::json;
use super::order::owned_order;
use super::problem::{
    self, AcmeProblem, BAD_CSR, ORDER_NOT_READY, PROFILE_UNAVAILABLE, REJECTED_IDENTIFIER,
    SERVER_INTERNAL, UNAUTHORIZED,
};

pub(crate) async fn finalize(
    State(app): State<App>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    problem::into_response(finalize_inner(app, id, request).await)
}

struct ActiveFinalizeGuard {
    active: Arc<Mutex<HashSet<String>>>,
    order_id: String,
}

impl ActiveFinalizeGuard {
    fn try_acquire(active: &Arc<Mutex<HashSet<String>>>, order_id: &str) -> Option<Self> {
        let mut guard = active.lock().ok()?;
        if guard.insert(order_id.to_owned()) {
            Some(Self {
                active: Arc::clone(active),
                order_id: order_id.to_owned(),
            })
        } else {
            None
        }
    }
}

impl Drop for ActiveFinalizeGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.active.lock() {
            guard.remove(&self.order_id);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IssueCaller {
    /// Direct client `POST /acme/order/{id}/finalize` call.
    DirectFinalize,
    /// Recovery from `POST /acme/order/{id}` (`refresh`) or startup/periodic sweep.
    Recovery,
}

pub(crate) async fn refresh(app: &App, order: &OrderRow) -> Result<Response, AcmeProblem> {
    let Some(issuance_id) = order.issuance_id.clone() else {
        // If another task is already submitting this order to the CA, ask the client to retry.
        // If no task is driving it (e.g. interrupted by restart or drain abort), acquire the
        // in-memory finalize lock FIRST and then reload the order from SQLite so a concurrent
        // task that just finished cannot be overwritten by stale state.
        if let Some(guard) = ActiveFinalizeGuard::try_acquire(&app.active_finalizes, &order.id) {
            let oid = order.id.clone();
            let fresh = app
                .store
                .blocking(move |s| s.order(&oid))
                .await
                .map_err(auth::store_problem)?
                .ok_or_else(AcmeProblem::internal)?;
            if fresh.status != "processing" {
                drop(guard);
                return json::order_response(app, &fresh, StatusCode::OK, false);
            }
            if let Some(fresh_issuance_id) = fresh.issuance_id {
                drop(guard);
                return poll_status(app, &fresh.id, &fresh_issuance_id, 1).await;
            }
            if let Some(csr) = fresh.csr_der.as_deref()
                && app
                    .ca_gate
                    .try_start(&fresh.id, &fresh.account_id, CaUse::Issue)
                    .is_some()
            {
                let oid_v = fresh.id.clone();
                let validated = app
                    .store
                    .blocking(move |s| s.validated_names(&oid_v))
                    .await
                    .map_err(auth::store_problem)?;
                if let Ok(request) = build_issue(&fresh, csr, &validated) {
                    return spawn_issue_and_finish(
                        app.clone(),
                        fresh.id.clone(),
                        request,
                        guard,
                        IssueCaller::Recovery,
                    )
                    .await;
                }
            }
            drop(guard);
            let mut response = json::order_response(app, &fresh, StatusCode::OK, false)?;
            response.headers_mut().insert(
                http::header::RETRY_AFTER,
                http::HeaderValue::from_static("1"),
            );
            return Ok(response);
        }
        let mut response = json::order_response(app, order, StatusCode::OK, false)?;
        response.headers_mut().insert(
            http::header::RETRY_AFTER,
            http::HeaderValue::from_static("1"),
        );
        return Ok(response);
    };
    poll_status(app, &order.id, &issuance_id, 1).await
}

/// Re-drives `processing` orders that have a persisted CSR but no `issuance_id`
/// (e.g. interrupted by an abrupt shutdown or drain timeout).
pub(crate) async fn recover_stuck_orders(app: &App) {
    let Ok(orders) = app
        .store
        .blocking(crate::store::Store::stuck_processing_orders)
        .await
    else {
        return;
    };
    for order in orders {
        let Some(guard) = ActiveFinalizeGuard::try_acquire(&app.active_finalizes, &order.id) else {
            continue;
        };
        // Reload from SQLite after acquiring the guard to avoid acting on stale rows
        // if a live finalize task finished right before we acquired the guard.
        let oid = order.id.clone();
        let Ok(Some(fresh)) = app.store.blocking(move |s| s.order(&oid)).await else {
            drop(guard);
            continue;
        };
        if fresh.status != "processing" || fresh.issuance_id.is_some() {
            drop(guard);
            continue;
        }
        let Some(csr) = fresh.csr_der.as_deref() else {
            drop(guard);
            continue;
        };
        let oid_v = fresh.id.clone();
        let Ok(validated) = app
            .store
            .blocking(move |s| s.validated_names(&oid_v))
            .await
        else {
            drop(guard);
            continue;
        };
        let Ok(request) = build_issue(&fresh, csr, &validated) else {
            drop(guard);
            continue;
        };
        let app_clone = app.clone();
        let order_id = fresh.id.clone();
        tokio::spawn(async move {
            let _guard = guard;
            let _ = issue_and_finish(&app_clone, &order_id, request, IssueCaller::Recovery).await;
        });
    }
}

async fn finalize_inner(app: App, id: String, request: Request) -> Result<Response, AcmeProblem> {
    let url = app.url(&format!("/acme/order/{id}/finalize"));
    let body = auth::read_jose(request).await?;
    let post = auth::verify_post(&app, &body, &url, PostMode::Kid)?;
    let account = post
        .account
        .ok_or_else(|| AcmeProblem::unauthorized("account"))?;
    auth::require_active(&account)?;
    let order = owned_order(&app, &account, &id)?;
    match order.status.as_str() {
        "pending" | "processing" => Err(AcmeProblem::order_not_ready()),
        "invalid" => Ok(stored_problem(&order)),
        "valid" => json::order_response(&app, &order, StatusCode::OK, false),
        "ready" => finalize_ready(&app, &order, &post.payload).await,
        _ => Err(AcmeProblem::internal()),
    }
}

fn stored_problem(order: &OrderRow) -> Response {
    let type_name = order.error_type.as_deref().unwrap_or(SERVER_INTERNAL);
    let detail = order.error_detail.as_deref().unwrap_or("invalid");
    problem::problem_response(type_name, detail)
}

async fn finalize_ready(
    app: &App,
    order: &OrderRow,
    payload: &[u8],
) -> Result<Response, AcmeProblem> {
    let csr = decode_csr(payload)?;
    let expected = name_set(order)?;
    if let Err(err) = csr::check_csr(&csr, &expected) {
        return Err(map_csr(err));
    }
    if profile_of(&order.profile).is_none() {
        let _ = app
            .store
            .set_invalid(&order.id, PROFILE_UNAVAILABLE, "profile unavailable");
        return Err(AcmeProblem::profile_unavailable());
    }
    // Acquire the in-memory active-finalize guard BEFORE transitioning the DB row
    // ready -> processing so a concurrent retry or recovery task can never leave
    // the order stranded in `processing` without a driving task.
    let Some(guard) = ActiveFinalizeGuard::try_acquire(&app.active_finalizes, &order.id) else {
        return Err(AcmeProblem::order_not_ready());
    };
    // A failed submission leaves the order `ready`, so retries need a limit too.
    if app
        .ca_gate
        .try_start(&order.id, &order.account_id, CaUse::Issue)
        .is_none()
    {
        return Ok(problem::service_unavailable("retry later", "1"));
    }
    // Atomically transition ready -> processing and persist CSR so concurrent
    // duplicate finalize requests cannot overwrite CSR bytes or double-call CA.
    let order_id_claim = order.id.clone();
    let csr_claim = csr.clone();
    let validated = match app
        .store
        .blocking(move |s| s.claim_finalize(&order_id_claim, &csr_claim))
        .await
        .map_err(auth::store_problem)?
    {
        ClaimFinalize::Claimed(validated) => validated,
        ClaimFinalize::Expired => {
            drop(guard);
            let fresh = reload(app, &order.id)?;
            return Ok(stored_problem(&fresh));
        }
        ClaimFinalize::CsrMismatch => return Err(AcmeProblem::bad_csr()),
        ClaimFinalize::NotReady(_) => return Err(AcmeProblem::order_not_ready()),
    };
    let request = match build_issue(order, &csr, &validated) {
        Ok(req) => req,
        Err(problem) => {
            let _ = app.store.revert_ready(&order.id);
            return Err(problem);
        }
    };
    spawn_issue_and_finish(
        app.clone(),
        order.id.clone(),
        request,
        guard,
        IssueCaller::DirectFinalize,
    )
    .await
}

async fn spawn_issue_and_finish(
    app: App,
    order_id: String,
    request: IssueRequest,
    guard: ActiveFinalizeGuard,
    caller: IssueCaller,
) -> Result<Response, AcmeProblem> {
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let result = issue_and_finish(&app, &order_id, request, caller).await;
        // Release the active-finalize guard BEFORE waking the HTTP caller so an
        // immediate retry after a transient failure cannot race with guard drop.
        drop(guard);
        let _ = tx.send(result);
    });
    rx.await.unwrap_or_else(|_| Err(AcmeProblem::internal()))
}

fn map_csr(err: CsrError) -> AcmeProblem {
    match err {
        CsrError::Shape | CsrError::Names => AcmeProblem::bad_csr(),
    }
}

fn decode_csr(payload: &[u8]) -> Result<Vec<u8>, AcmeProblem> {
    let object = auth::payload_object(payload)?;
    let text = object
        .get("csr")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(AcmeProblem::bad_csr)?;
    b64url_decode(text)
        .filter(|bytes| !bytes.is_empty())
        .ok_or_else(AcmeProblem::bad_csr)
}

fn name_set(order: &OrderRow) -> Result<BTreeSet<String>, AcmeProblem> {
    Ok(order
        .names()
        .map_err(|_| AcmeProblem::internal())?
        .into_iter()
        .collect())
}

fn profile_of(wire: &str) -> Option<Profile> {
    match wire {
        "mtc-tls-server" => Some(Profile::MtcTlsServer),
        _ => None,
    }
}

fn build_issue(
    order: &OrderRow,
    csr: &[u8],
    validated: &[ValidatedName],
) -> Result<IssueRequest, AcmeProblem> {
    let profile = profile_of(&order.profile).ok_or_else(AcmeProblem::profile_unavailable)?;
    let expected = name_set(order)?;
    let mut got = BTreeSet::new();
    let mut identifiers = Vec::new();
    for name in validated {
        got.insert(name.value.clone());
        identifiers.push(Identifier {
            kind: "dns".to_string(),
            value: name.value.clone(),
            validation: Validation {
                method: name.method.clone(),
                validated_at: u64::try_from(name.validated_at).unwrap_or(0),
            },
        });
    }
    if got != expected {
        return Err(AcmeProblem::order_not_ready());
    }
    identifiers.sort_by(|left, right| left.value.cmp(&right.value));
    Ok(IssueRequest {
        request_id: order.id.clone(),
        profile,
        csr: b64url(csr),
        identifiers,
        validity_hint: ValidityHint::default(),
    })
}

async fn issue_and_finish(
    app: &App,
    order_id: &str,
    request: IssueRequest,
    caller: IssueCaller,
) -> Result<Response, AcmeProblem> {
    let body = match ca::issue_signing_body(&request) {
        Ok(body) => body,
        Err(_) => {
            if caller == IssueCaller::DirectFinalize {
                let _ = app.store.revert_ready(order_id);
            }
            return Err(AcmeProblem::new(SERVER_INTERNAL, "CA request"));
        }
    };
    let sha = match ca::body_sha256(&body) {
        Ok(sha) => sha,
        Err(_) => {
            if caller == IssueCaller::DirectFinalize {
                let _ = app.store.revert_ready(order_id);
            }
            return Err(AcmeProblem::new(SERVER_INTERNAL, "CA request"));
        }
    };
    let started = Instant::now();
    match app.ca.issue(request).await {
        Ok(response) => {
            app.metrics.set_ca_reachable_at(started, true);
            app.metrics
                .record_ca_call(CaOp::Issue, CaCallOutcome::Ok, started.elapsed());
            on_issue(app, order_id, &sha, response).await
        }
        Err(err) => {
            let reachable = !matches!(err.http_status, 0 | 502 | 503 | 504);
            app.metrics.set_ca_reachable_at(started, reachable);
            app.metrics.record_ca_call(
                CaOp::Issue,
                CaCallOutcome::from_http_status(err.http_status),
                started.elapsed(),
            );
            on_issue_error(app, order_id, &sha, &err, caller)
        }
    }
}

async fn on_issue(
    app: &App,
    order_id: &str,
    sha: &str,
    response: IssueResponse,
) -> Result<Response, AcmeProblem> {
    record(app, order_id, sha, Some(&response.issuance_id), 202);
    log_ok("issue", sha, &response.issuance_id);
    if response.state == IssuanceState::Rejected {
        let _ = app
            .store
            .set_invalid(order_id, SERVER_INTERNAL, "CA rejected");
        return Ok(problem::problem_response(SERVER_INTERNAL, "CA rejected"));
    }
    app.store
        .set_issuance_id(order_id, &response.issuance_id)
        .map_err(auth::store_problem)?;
    poll_status(app, order_id, &response.issuance_id, SUBMIT_POLLS).await
}

fn on_issue_error(
    app: &App,
    order_id: &str,
    sha: &str,
    err: &CaError,
    caller: IssueCaller,
) -> Result<Response, AcmeProblem> {
    record(app, order_id, sha, None, err.http_status);
    log_problem("issue", sha, &err.problem_type);
    let class = match classify(err) {
        // The CA answers 401 when it can't accept the RA's signed request. That
        // says nothing about the order, so treat it like an unreachable CA.
        CaClass::Internal if err.http_status == 401 => CaClass::Transport,
        class => class,
    };
    let response = match class {
        CaClass::BadCsr => {
            let _ = app.store.revert_ready(order_id);
            AcmeProblem::bad_csr().into_response()
        }
        CaClass::Rejected => {
            let _ = app
                .store
                .set_invalid(order_id, REJECTED_IDENTIFIER, "identifier rejected");
            AcmeProblem::rejected().into_response()
        }
        CaClass::Profile => {
            let _ = app
                .store
                .set_invalid(order_id, PROFILE_UNAVAILABLE, "profile unavailable");
            AcmeProblem::profile_unavailable().into_response()
        }
        CaClass::Conflict => {
            let _ = app
                .store
                .set_invalid(order_id, ORDER_NOT_READY, "order conflict");
            AcmeProblem::order_not_ready().into_response()
        }
        CaClass::ValidationStale => {
            let _ = app
                .store
                .set_invalid(order_id, UNAUTHORIZED, "validation stale");
            AcmeProblem::unauthorized("validation stale").into_response()
        }
        CaClass::Transport => match caller {
            IssueCaller::DirectFinalize => {
                // Preserve `csr_der` so a client retry must resend the identical CSR
                // (matching the CA's `(kid, request_id, body_hash)` idempotency key).
                let _ = app.store.revert_ready_keeping_csr(order_id);
                problem::problem_response(SERVER_INTERNAL, "CA unreachable")
            }
            IssueCaller::Recovery => {
                // Keep `status = processing` so subsequent `recover_stuck_orders` ticks
                // and client `refresh()` polls continue retrying once the CA recovers.
                let order = reload(app, order_id)?;
                let mut resp = json::order_response(app, &order, StatusCode::OK, false)?;
                resp.headers_mut().insert(
                    http::header::RETRY_AFTER,
                    http::HeaderValue::from_static("1"),
                );
                resp
            }
        },
        CaClass::NotFound | CaClass::Internal => {
            let _ = app.store.set_invalid(order_id, SERVER_INTERNAL, "CA error");
            problem::problem_response(SERVER_INTERNAL, "CA error")
        }
    };
    Ok(response)
}

/// Status calls made right after a submission, in case the CA issues at once.
const SUBMIT_POLLS: u32 = 5;

/// Asks the CA about a submitted order up to `attempts` times. Returns the
/// stored order when the CA gate allows no call now.
async fn poll_status(
    app: &App,
    order_id: &str,
    issuance_id: &str,
    attempts: u32,
) -> Result<Response, AcmeProblem> {
    let account_id = reload(app, order_id)?.account_id;
    if let Some(permit) = app
        .ca_gate
        .try_start(order_id, &account_id, CaUse::OrderStatus)
    {
        for attempt in 0..attempts {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
                if !permit.charge() {
                    break;
                }
            }
            if let Some(response) = poll_once(app, order_id, issuance_id).await? {
                return Ok(response);
            }
        }
    }
    let order = reload(app, order_id)?;
    let mut response = json::order_response(app, &order, StatusCode::OK, false)?;
    if order.status == "processing" {
        response.headers_mut().insert(
            http::header::RETRY_AFTER,
            http::HeaderValue::from_static("1"),
        );
    }
    Ok(response)
}

async fn poll_once(
    app: &App,
    order_id: &str,
    issuance_id: &str,
) -> Result<Option<Response>, AcmeProblem> {
    let request = StatusRequest {
        issuance_id: issuance_id.to_string(),
    };
    let body = serde_json::to_value(&request)
        .map_err(|_| AcmeProblem::new(SERVER_INTERNAL, "CA request"))?;
    let sha =
        ca::body_sha256(&body).map_err(|_| AcmeProblem::new(SERVER_INTERNAL, "CA request"))?;
    let started = Instant::now();
    match app.ca.status(request).await {
        Ok(status) => {
            app.metrics.set_ca_reachable_at(started, true);
            app.metrics
                .record_ca_call(CaOp::IssueStatus, CaCallOutcome::Ok, started.elapsed());
            apply_status(app, order_id, issuance_id, &sha, status)
        }
        Err(err) => {
            let reachable = !matches!(err.http_status, 0 | 502 | 503 | 504);
            app.metrics.set_ca_reachable_at(started, reachable);
            app.metrics.record_ca_call(
                CaOp::IssueStatus,
                CaCallOutcome::from_http_status(err.http_status),
                started.elapsed(),
            );
            Ok(Some(apply_status_error(app, order_id, &sha, &err)?))
        }
    }
}

fn apply_status(
    app: &App,
    order_id: &str,
    issuance_id: &str,
    sha: &str,
    status: StatusResponse,
) -> Result<Option<Response>, AcmeProblem> {
    record(app, order_id, sha, Some(issuance_id), 200);
    log_ok("issue-status", sha, issuance_id);
    match status.state {
        IssuanceState::Logged => Ok(None),
        IssuanceState::Issued => issued(app, order_id, status),
        IssuanceState::Rejected => {
            let _ = app
                .store
                .set_invalid(order_id, SERVER_INTERNAL, "CA rejected");
            Ok(Some(problem::problem_response(
                SERVER_INTERNAL,
                "CA rejected",
            )))
        }
    }
}

fn issued(
    app: &App,
    order_id: &str,
    status: StatusResponse,
) -> Result<Option<Response>, AcmeProblem> {
    let Some(pem) = status.certificate_pem else {
        return Ok(None);
    };
    let ari_id =
        crate::ari::extract_cert_ari_id(&pem, app.ca_trust_anchor_id.as_bytes(), &status.serial);
    app.store
        .set_valid(
            order_id,
            crate::store::IssuedOrderCert {
                pem: &pem,
                landmark_pem: status.landmark_certificate_pem.as_deref(),
                serial: &status.serial,
                not_before: status.not_before,
                not_after: status.not_after,
                ari_id: ari_id.as_ref(),
            },
        )
        .map_err(auth::store_problem)?;
    let order = reload(app, order_id)?;
    Ok(Some(json::order_response(
        app,
        &order,
        StatusCode::OK,
        false,
    )?))
}

fn apply_status_error(
    app: &App,
    order_id: &str,
    sha: &str,
    err: &CaError,
) -> Result<Response, AcmeProblem> {
    record(app, order_id, sha, None, err.http_status);
    log_problem("issue-status", sha, &err.problem_type);
    let response = match classify(err) {
        CaClass::BadCsr => {
            // `apply_status_error` only runs when `issuance_id IS NOT NULL`, so
            // `revert_ready` would be a no-op; mark the order terminal `invalid`.
            let _ = app.store.set_invalid(order_id, BAD_CSR, "bad CSR");
            AcmeProblem::bad_csr().into_response()
        }
        CaClass::Rejected => {
            let _ = app
                .store
                .set_invalid(order_id, REJECTED_IDENTIFIER, "identifier rejected");
            AcmeProblem::rejected().into_response()
        }
        CaClass::Profile => {
            let _ = app
                .store
                .set_invalid(order_id, PROFILE_UNAVAILABLE, "profile unavailable");
            AcmeProblem::profile_unavailable().into_response()
        }
        CaClass::Conflict => {
            let _ = app
                .store
                .set_invalid(order_id, ORDER_NOT_READY, "order conflict");
            AcmeProblem::order_not_ready().into_response()
        }
        CaClass::ValidationStale => {
            let _ = app
                .store
                .set_invalid(order_id, UNAUTHORIZED, "validation stale");
            AcmeProblem::unauthorized("validation stale").into_response()
        }
        CaClass::NotFound => {
            // Explicit CA signal (404/410/not-found) that the issuance does not exist.
            let _ = app.store.set_invalid(order_id, SERVER_INTERNAL, "CA error");
            problem::problem_response(SERVER_INTERNAL, "CA error")
        }
        CaClass::Transport => return retry_or_expire_processing(app, order_id),
        CaClass::Internal if matches!(err.http_status, 401 | 403) => {
            return retry_or_expire_processing(app, order_id);
        }
        CaClass::Internal => {
            // Deterministic unclassified 4xx (e.g. 400/422) terminates the order.
            let _ = app.store.set_invalid(order_id, SERVER_INTERNAL, "CA error");
            problem::problem_response(SERVER_INTERNAL, "CA error")
        }
    };
    Ok(response)
}

/// Preserves `processing` with `Retry-After: 1` on transient CA status errors
/// (0, 408, 429, 5xx) and temporary auth/policy glitches (unmapped 401/403)
/// while the order is unexpired, and terminates the order once `order.expires`
/// has passed.
fn retry_or_expire_processing(app: &App, order_id: &str) -> Result<Response, AcmeProblem> {
    let order = reload(app, order_id)?;
    if try_unix_now_i64().is_some_and(|now| order.expires <= now) {
        let _ = app.store.set_invalid(order_id, SERVER_INTERNAL, "CA error");
        return Ok(problem::problem_response(SERVER_INTERNAL, "CA error"));
    }
    let mut resp = json::order_response(app, &order, StatusCode::OK, false)?;
    resp.headers_mut().insert(
        http::header::RETRY_AFTER,
        http::HeaderValue::from_static("1"),
    );
    Ok(resp)
}

fn reload(app: &App, order_id: &str) -> Result<OrderRow, AcmeProblem> {
    app.store
        .order(order_id)
        .map_err(auth::store_problem)?
        .ok_or_else(AcmeProblem::internal)
}

fn record(app: &App, order_id: &str, sha: &str, issuance_id: Option<&str>, status: u16) {
    let _ = app
        .store
        .record_ca_call(order_id, sha, issuance_id, i64::from(status));
}

fn log_ok(op: &str, sha: &str, issuance_id: &str) {
    tracing::info!(target: "arkavo_ra", op, request_sha256 = %sha, issuance_id, "ca.call");
}

fn log_problem(op: &str, sha: &str, problem: &str) {
    tracing::info!(target: "arkavo_ra", op, request_sha256 = %sha, problem, "ca.call");
}

#[derive(Debug, PartialEq, Eq)]
enum CaClass {
    BadCsr,
    Rejected,
    Profile,
    Conflict,
    ValidationStale,
    NotFound,
    Transport,
    Internal,
}

fn classify(err: &CaError) -> CaClass {
    let kind = err.problem_type.to_ascii_lowercase();
    let detail = err.detail.to_ascii_lowercase();
    let blob = format!("{kind} {detail}");
    if err.http_status == 0
        || err.http_status == 408
        || err.http_status == 429
        || (500..=599).contains(&err.http_status)
    {
        CaClass::Transport
    } else if err.http_status == 404 || err.http_status == 410 || kind.contains("not-found") {
        CaClass::NotFound
    } else if kind.contains("profile-unavailable") || detail == "profile" {
        CaClass::Profile
    } else if err.http_status == 409 || kind.contains("conflict") || detail == "conflict" {
        CaClass::Conflict
    } else if blob.contains("validation-stale") {
        CaClass::ValidationStale
    } else if blob.contains("pop-failed") || blob.contains("lint") || blob.contains("forbidden-key")
    {
        CaClass::BadCsr
    } else if blob.contains("caa-unsupported")
        || blob.contains("name-set")
        || blob.contains("namespace")
    {
        CaClass::Rejected
    } else {
        CaClass::Internal
    }
}

#[cfg(test)]
mod class_tests {
    use super::{CaClass, classify};
    use crate::ca::CaError;

    #[test]
    fn maps_ca_problem_text() {
        let profile = CaError {
            http_status: 403,
            problem_type: "urn:arkavo:ca:error:profile-unavailable".into(),
            detail: String::new(),
        };
        assert_eq!(classify(&profile), CaClass::Profile);
        let lint = CaError {
            http_status: 403,
            problem_type: "urn:arkavo:ca:error:policy".into(),
            detail: "lint".into(),
        };
        assert_eq!(classify(&lint), CaClass::BadCsr);
        let pop = CaError {
            http_status: 403,
            problem_type: "urn:arkavo:ca:error:policy".into(),
            detail: "pop-failed".into(),
        };
        assert_eq!(classify(&pop), CaClass::BadCsr);
        let forbidden_key = CaError {
            http_status: 403,
            problem_type: "urn:arkavo:ca:error:policy".into(),
            detail: "forbidden-key".into(),
        };
        assert_eq!(classify(&forbidden_key), CaClass::BadCsr);
        let names = CaError {
            http_status: 403,
            problem_type: "urn:arkavo:ca:error:policy".into(),
            detail: "name-set".into(),
        };
        assert_eq!(classify(&names), CaClass::Rejected);
        let caa = CaError {
            http_status: 403,
            problem_type: "urn:arkavo:ca:error:policy".into(),
            detail: "caa-unsupported".into(),
        };
        assert_eq!(classify(&caa), CaClass::Rejected);
        let namespace = CaError {
            http_status: 403,
            problem_type: "urn:arkavo:ca:error:policy".into(),
            detail: "namespace".into(),
        };
        assert_eq!(classify(&namespace), CaClass::Rejected);
        let stale = CaError {
            http_status: 403,
            problem_type: "urn:arkavo:ca:error:policy".into(),
            detail: "validation-stale".into(),
        };
        assert_eq!(classify(&stale), CaClass::ValidationStale);
        let conflict = CaError {
            http_status: 409,
            problem_type: "urn:arkavo:ca:error:conflict".into(),
            detail: String::new(),
        };
        assert_eq!(classify(&conflict), CaClass::Conflict);
        let down = CaError::transport("down");
        assert_eq!(classify(&down), CaClass::Transport);
        let overloaded = CaError {
            http_status: 503,
            problem_type: "urn:arkavo:ca:error:overloaded".into(),
            detail: "overloaded".into(),
        };
        assert_eq!(classify(&overloaded), CaClass::Transport);
        for transient_status in [408, 429, 500, 502, 503, 504] {
            let err = CaError {
                http_status: transient_status,
                problem_type: "urn:arkavo:ca:error:transient".into(),
                detail: "temporary".into(),
            };
            assert_eq!(
                classify(&err),
                CaClass::Transport,
                "status {transient_status} must be retryable"
            );
        }
        for gone_status in [404, 410] {
            let err = CaError {
                http_status: gone_status,
                problem_type: "urn:arkavo:ca:error:not-found".into(),
                detail: "missing".into(),
            };
            assert_eq!(classify(&err), CaClass::NotFound);
        }
        let unmapped_401 = CaError {
            http_status: 401,
            problem_type: "urn:arkavo:ca:error:auth".into(),
            detail: "temporary credential mismatch".into(),
        };
        assert_eq!(classify(&unmapped_401), CaClass::Internal);
    }
}
