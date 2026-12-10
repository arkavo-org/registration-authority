//! New orders, order reads, certificate download.

use std::collections::BTreeSet;

use axum::extract::{Path, Request, State};
use axum::response::Response;
use http::StatusCode;
use serde_json::Value;

use crate::ari::AriCertId;
use crate::names::normalize_dns;
use crate::serve::App;
use crate::store::{AccountRow, InsertOrder, OrderRow};
use crate::tai::{self, CertificatePropertyList, TrustAnchorId};

use super::auth::{self, PostMode};
use super::finalize;
use super::json;
use super::problem::{self, AcmeProblem};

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
    let url = app.url("/acme/new-order");
    let body = auth::read_jose(request).await?;
    let post = auth::verify_post(&app, &body, &url, PostMode::Kid)?;
    let account = post
        .account
        .ok_or_else(|| AcmeProblem::unauthorized("account"))?;
    auth::require_active(&account)?;
    let parsed = parse_new_order(&post.payload)?;
    match app
        .store
        .insert_order(
            &account.id,
            parsed.wire,
            &parsed.names,
            parsed.replaces.as_ref(),
        )
        .map_err(auth::store_problem)?
    {
        InsertOrder::RateLimited => Err(AcmeProblem::rate_limited()),
        InsertOrder::ReplacesNotFound => {
            Err(AcmeProblem::malformed("replaces certificate not found"))
        }
        InsertOrder::ReplacesUnauthorized => {
            Err(AcmeProblem::unauthorized("replaces account mismatch"))
        }
        InsertOrder::ReplacesMismatch => {
            Err(AcmeProblem::malformed("replaces identifier mismatch"))
        }
        InsertOrder::AlreadyReplaced => Err(AcmeProblem::already_replaced()),
        InsertOrder::Created(created) => {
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
    let order = owned_order(&app, &account, &id)?;
    let Some(pem) = order.certificate_pem.filter(|_| order.status == "valid") else {
        return Err(AcmeProblem::order_not_ready());
    };
    if wants_props {
        let ca_id =
            TrustAnchorId::from_cert_pem(&pem).unwrap_or_else(|| app.ca_trust_anchor_id.clone());
        let props = CertificatePropertyList::for_standalone_mtc(&ca_id)
            .map_err(|_| AcmeProblem::internal())?;
        let combined = tai::encode_pem_chain_with_properties(&props, &pem)
            .map_err(|_| AcmeProblem::internal())?;
        Ok(problem::pem_chain_with_properties(&combined))
    } else {
        Ok(problem::pem_chain(&pem))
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
