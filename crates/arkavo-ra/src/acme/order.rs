//! New orders, order reads, certificate download.

use std::collections::BTreeSet;
use std::time::Instant;

use arkavo_ca_api::{IssuanceState, StatusRequest};
use axum::extract::{Path, Request, State};
use axum::response::Response;
use http::{HeaderValue, StatusCode};
use serde_json::Value;

use crate::ari::AriCertId;
use crate::ca;
use crate::ca_gate::CaUse;
use crate::metrics::{CaCallOutcome, CaOp, OrderOutcome};
use crate::names::normalize_dns;
use crate::serve::{App, MAX_LANDMARK_RETRY_AFTER, PeerIp};
use crate::store::{AccountRow, InsertOrder, OrderRow};
use crate::tai::{self, CertificatePropertyList, TrustAnchorId};
use crate::util::try_unix_now_i64;

use super::auth::{self, PostMode};
use super::finalize;
use super::json;
use super::problem::{self, AcmeProblem, MALFORMED, SERVER_INTERNAL};

pub(crate) async fn new_order(State(app): State<App>, request: Request) -> Response {
    problem::into_response(create_order(app, request).await)
}

pub(crate) async fn get_order(
    State(app): State<App>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    problem::into_response(read_order(app, id, request).await)
}

pub(crate) async fn certificate(
    State(app): State<App>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    problem::into_response(read_certificate(app, id, request).await)
}

pub(crate) async fn landmark_certificate(
    State(app): State<App>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    problem::into_response(read_landmark_certificate(app, id, request).await)
}

pub(crate) fn owned_order(
    app: &App,
    account: &AccountRow,
    id: &str,
) -> Result<OrderRow, AcmeProblem> {
    let order = app
        .store
        .order(id)
        .map_err(auth::store_problem)?
        .ok_or_else(|| AcmeProblem::unauthorized("order"))?;
    if order.account_id != account.id {
        return Err(AcmeProblem::unauthorized("order"));
    }
    Ok(order)
}

async fn create_order(app: App, request: Request) -> Result<Response, AcmeProblem> {
    let peer_ip = request.extensions().get::<PeerIp>().copied();
    let url = app.url("/acme/new-order");
    let body = auth::read_jose(request).await?;
    let post = auth::verify_post(&app, &body, &url, PostMode::Kid)?;
    let account = post
        .account
        .ok_or_else(|| AcmeProblem::unauthorized("account"))?;
    auth::require_active(&account)?;
    let parsed = match parse_new_order(&post.payload) {
        Ok(parsed) => parsed,
        Err(err) => {
            app.metrics.record_order(OrderOutcome::Rejected);
            return Err(err);
        }
    };
    if let Some(PeerIp(ip)) = peer_ip
        && !app.ip_limits.allow_new_order(ip)
    {
        app.metrics.record_order(OrderOutcome::RateLimited);
        return Err(AcmeProblem::rate_limited());
    }
    let account_id = account.id.clone();
    let wire = parsed.wire;
    let names_for_db = parsed.names.clone();
    let replaces = parsed.replaces;
    match app
        .store
        .blocking(move |s| s.insert_order(&account_id, wire, &names_for_db, replaces.as_ref()))
        .await
        .map_err(auth::store_problem)?
    {
        InsertOrder::RateLimited => {
            app.metrics.record_order(OrderOutcome::RateLimited);
            Err(AcmeProblem::rate_limited())
        }
        InsertOrder::ReplacesNotFound => {
            app.metrics.record_order(OrderOutcome::Rejected);
            Err(AcmeProblem::malformed("replaces certificate not found"))
        }
        InsertOrder::ReplacesUnauthorized => {
            app.metrics.record_order(OrderOutcome::Rejected);
            Err(AcmeProblem::unauthorized("replaces account mismatch"))
        }
        InsertOrder::ReplacesMismatch => {
            app.metrics.record_order(OrderOutcome::Rejected);
            Err(AcmeProblem::malformed("replaces identifier mismatch"))
        }
        InsertOrder::AlreadyReplaced => {
            app.metrics.record_order(OrderOutcome::Rejected);
            Err(AcmeProblem::already_replaced())
        }
        InsertOrder::Created(created) => {
            app.metrics.record_order(OrderOutcome::Created);
            let names = parsed.names.join(",");
            tracing::info!(
                target: "arkavo_ra",
                account_id = %account.id,
                order_id = %created.id,
                names = %names,
                profile = %parsed.wire,
                "order.created"
            );
            let order = app
                .store
                .order(&created.id)
                .map_err(auth::store_problem)?
                .ok_or_else(AcmeProblem::internal)?;
            json::order_response(&app, &order, StatusCode::CREATED, true)
        }
    }
}

async fn read_order(app: App, id: String, request: Request) -> Result<Response, AcmeProblem> {
    let url = app.url(&format!("/acme/order/{id}"));
    let body = auth::read_jose(request).await?;
    let post = auth::verify_post(&app, &body, &url, PostMode::Kid)?;
    if !post.payload.is_empty() {
        return Err(AcmeProblem::malformed("payload"));
    }
    let account = post
        .account
        .ok_or_else(|| AcmeProblem::unauthorized("account"))?;
    auth::require_active(&account)?;
    let order = owned_order(&app, &account, &id)?;
    if order.status == "processing" {
        finalize::refresh(&app, &order).await
    } else {
        json::order_response(&app, &order, StatusCode::OK, false)
    }
}

async fn read_certificate(app: App, id: String, request: Request) -> Result<Response, AcmeProblem> {
    let url = app.url(&format!("/acme/cert/{id}"));
    let wants_props = tai::accepts_certificate_properties(request.headers());
    let body = auth::read_jose(request).await?;
    let post = auth::verify_post(&app, &body, &url, PostMode::Kid)?;
    if !post.payload.is_empty() {
        return Err(AcmeProblem::malformed("payload"));
    }
    let account = post
        .account
        .ok_or_else(|| AcmeProblem::unauthorized("account"))?;
    auth::require_active(&account)?;
    let order = owned_order(&app, &account, &id)?;
    let Some(pem) = order
        .certificate_pem
        .as_deref()
        .filter(|_| order.status == "valid")
    else {
        return Err(AcmeProblem::order_not_ready());
    };
    let now = try_unix_now_i64();
    let optional_alternate = if app.enable_landmark_alternate
        && (order.landmark_certificate_pem.is_some() || cert_unexpired(&order, now))
    {
        Some(app.url(&format!("/acme/cert/{id}/landmark")))
    } else {
        None
    };
    if wants_props {
        let ca_id =
            TrustAnchorId::from_cert_pem(pem).unwrap_or_else(|| app.ca_trust_anchor_id.clone());
        let props = CertificatePropertyList::for_standalone_mtc(&ca_id)
            .map_err(|_| AcmeProblem::internal())?;
        let combined = tai::encode_pem_chain_with_properties(&props, pem)
            .map_err(|_| AcmeProblem::internal())?;
        Ok(problem::pem_chain_with_properties(
            &combined,
            optional_alternate.as_deref(),
        ))
    } else {
        Ok(problem::pem_chain(pem, optional_alternate.as_deref()))
    }
}

async fn read_landmark_certificate(
    app: App,
    id: String,
    request: Request,
) -> Result<Response, AcmeProblem> {
    if !app.enable_landmark_alternate {
        return Ok(problem::problem_with_status(
            StatusCode::NOT_FOUND,
            MALFORMED,
            "landmark alternate not enabled",
            None,
        ));
    }
    let url = app.url(&format!("/acme/cert/{id}/landmark"));
    let wants_props = tai::accepts_certificate_properties(request.headers());
    let body = auth::read_jose(request).await?;
    let post = auth::verify_post(&app, &body, &url, PostMode::Kid)?;
    if !post.payload.is_empty() {
        return Err(AcmeProblem::malformed("payload"));
    }
    let account = post
        .account
        .ok_or_else(|| AcmeProblem::unauthorized("account"))?;
    auth::require_active(&account)?;
    let order = owned_order(&app, &account, &id)?;
    if order.status != "valid" || order.certificate_pem.is_none() {
        return Err(AcmeProblem::order_not_ready());
    }
    if let Some(lm_pem) = order.landmark_certificate_pem.as_deref() {
        return landmark_pem_response(lm_pem, wants_props);
    }
    let now = try_unix_now_i64().ok_or_else(AcmeProblem::internal)?;
    if !cert_unexpired(&order, Some(now)) {
        return Ok(problem::problem_with_status(
            StatusCode::GONE,
            MALFORMED,
            "landmark certificate unavailable for expired certificate",
            None,
        ));
    }
    let Some(issuance_id) = order.issuance_id.as_deref() else {
        return Ok(problem::problem_with_status(
            StatusCode::NOT_FOUND,
            MALFORMED,
            "landmark certificate unavailable",
            None,
        ));
    };

    let Some(_permit) = app
        .ca_gate
        .try_start(&order.id, &order.account_id, CaUse::LandmarkStatus)
    else {
        let retry_after = app.landmark_retry_after.to_string();
        return Ok(problem::empty(StatusCode::ACCEPTED, Some(&retry_after)));
    };
    let status_req = StatusRequest {
        issuance_id: issuance_id.to_owned(),
    };
    let req_json = serde_json::to_value(&status_req)
        .map_err(|_| AcmeProblem::new(SERVER_INTERNAL, "CA request"))?;
    let sha =
        ca::body_sha256(&req_json).map_err(|_| AcmeProblem::new(SERVER_INTERNAL, "CA request"))?;

    let started = Instant::now();
    match app.ca.status(status_req).await {
        Ok(status) => {
            app.metrics.set_ca_reachable_at(started, true);
            app.metrics
                .record_ca_call(CaOp::IssueStatus, CaCallOutcome::Ok, started.elapsed());
            let _ = app
                .store
                .record_ca_call(&order.id, &sha, Some(issuance_id), 200);
            if let Some(lm_pem) = status.landmark_certificate_pem.as_deref() {
                app.store
                    .set_landmark_cert(&order.id, lm_pem)
                    .map_err(auth::store_problem)?;
                tracing::info!(
                    target: "arkavo_ra",
                    order_id = %order.id,
                    issuance_id = %issuance_id,
                    "landmark.available"
                );
                return landmark_pem_response(lm_pem, wants_props);
            }
            if status.state == IssuanceState::Rejected {
                return Ok(problem::problem_with_status(
                    StatusCode::GONE,
                    MALFORMED,
                    "landmark certificate unavailable",
                    None,
                ));
            }
            let effective_not_after = status
                .not_after
                .and_then(|v| i64::try_from(v).ok())
                .or(order.not_after)
                .unwrap_or(order.expires);
            if now >= effective_not_after {
                return Ok(problem::problem_with_status(
                    StatusCode::GONE,
                    MALFORMED,
                    "landmark certificate unavailable for expired certificate",
                    None,
                ));
            }
            let remaining = u64::try_from(effective_not_after - now).unwrap_or(1).max(1);
            let retry_after = app
                .landmark_retry_after
                .min(remaining)
                .clamp(1, MAX_LANDMARK_RETRY_AFTER);
            let retry_text = retry_after.to_string();
            Ok(problem::empty(StatusCode::ACCEPTED, Some(&retry_text)))
        }
        Err(err) => {
            let reachable = !matches!(err.http_status, 0 | 502 | 503 | 504);
            app.metrics.set_ca_reachable_at(started, reachable);
            app.metrics.record_ca_call(
                CaOp::IssueStatus,
                CaCallOutcome::from_http_status(err.http_status),
                started.elapsed(),
            );
            let _ = app.store.record_ca_call(
                &order.id,
                &sha,
                Some(issuance_id),
                i64::from(err.http_status),
            );
            if matches!(err.http_status, 404 | 410) {
                return Ok(problem::problem_with_status(
                    StatusCode::GONE,
                    MALFORMED,
                    "landmark certificate unavailable",
                    None,
                ));
            }
            let mut resp = problem::problem_with_status(
                StatusCode::SERVICE_UNAVAILABLE,
                SERVER_INTERNAL,
                "CA unavailable",
                None,
            );
            if let Ok(val) = HeaderValue::from_str(&app.landmark_retry_after.to_string()) {
                resp.headers_mut().insert(http::header::RETRY_AFTER, val);
            }
            Ok(resp)
        }
    }
}

fn cert_unexpired(order: &OrderRow, now: Option<i64>) -> bool {
    let Some(now) = now else {
        return false;
    };
    let expiry = order.not_after.unwrap_or(order.expires);
    now < expiry
}

fn landmark_pem_response(pem: &str, wants_props: bool) -> Result<Response, AcmeProblem> {
    if wants_props {
        // Without a CA-reported landmark ordinal, emit an empty CertificatePropertyList
        // (`AAA=`) rather than misrepresenting standalone `trust_anchor_id` metadata.
        let props = CertificatePropertyList::empty();
        let combined = tai::encode_pem_chain_with_properties(&props, pem)
            .map_err(|_| AcmeProblem::internal())?;
        Ok(problem::pem_chain_with_properties(&combined, None))
    } else {
        Ok(problem::pem_chain(pem, None))
    }
}

struct ParsedOrder {
    wire: &'static str,
    names: Vec<String>,
    replaces: Option<AriCertId>,
}

fn parse_new_order(payload: &[u8]) -> Result<ParsedOrder, AcmeProblem> {
    let object = auth::payload_object(payload)?;
    let wire = match object.get("profile") {
        None | Some(Value::Null) => "mtc-tls-server",
        Some(Value::String(name)) if name == "mtc" => "mtc-tls-server",
        Some(_) => return Err(AcmeProblem::malformed("profile")),
    };
    let replaces = match object.get("replaces") {
        None | Some(Value::Null) => None,
        Some(Value::String(cert_id)) => {
            Some(AriCertId::parse(cert_id).map_err(|_| AcmeProblem::malformed("replaces"))?)
        }
        Some(_) => return Err(AcmeProblem::malformed("replaces")),
    };
    let identifiers = object
        .get("identifiers")
        .and_then(Value::as_array)
        .ok_or_else(|| AcmeProblem::malformed("identifiers"))?;
    if identifiers.is_empty() || identifiers.len() > 100 {
        return Err(AcmeProblem::malformed("identifiers"));
    }
    let mut names = BTreeSet::new();
    for identifier in identifiers {
        let kind = identifier
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| AcmeProblem::malformed("identifier"))?;
        if kind != "dns" {
            return Err(AcmeProblem::rejected());
        }
        let value = identifier
            .get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| AcmeProblem::malformed("identifier"))?;
        let name = normalize_dns(value).ok_or_else(AcmeProblem::rejected)?;
        names.insert(name);
    }
    Ok(ParsedOrder {
        wire,
        names: names.into_iter().collect(),
        replaces,
    })
}
