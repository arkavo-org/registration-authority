//! Account creation, updates, order lists, and key changes.

use axum::extract::{Path, Request, State};
use axum::response::Response;
use serde_json::Value;

use crate::jws;
use crate::serve::{App, PeerIp};
use crate::store::{KeyChangeOutcome, StoreError};

use super::auth::{self, PostMode};
use super::json;
use super::problem::{self, AcmeProblem, MALFORMED};

pub(crate) async fn new_account(State(app): State<App>, request: Request) -> Response {
    problem::into_response(create_account(app, request).await)
}

pub(crate) async fn account(
    State(app): State<App>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    problem::into_response(update_account(app, id, request).await)
}

pub(crate) async fn orders(
    State(app): State<App>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    problem::into_response(list_orders(app, id, request).await)
}

pub(crate) async fn key_change(State(app): State<App>, request: Request) -> Response {
    problem::into_response(change_key(app, request).await)
}

async fn create_account(app: App, request: Request) -> Result<Response, AcmeProblem> {
    let peer_ip = request.extensions().get::<PeerIp>().copied();
    let url = app.url("/acme/new-account");
    let body = auth::read_jose(request).await?;
    let post = auth::verify_post(&app, &body, &url, PostMode::Jwk)?;
    let object = auth::payload_object(&post.payload)?;
    let only_existing = match object.get("onlyReturnExisting") {
        Some(Value::Bool(value)) => *value,
        None | Some(Value::Null) => false,
        Some(_) => return Err(AcmeProblem::malformed("onlyReturnExisting")),
    };
    if only_existing {
        let thumb = post.thumb.clone();
        let existing = app
            .store
            .blocking(move |s| s.account_by_thumbprint(&thumb))
            .await
            .map_err(auth::store_problem)?;
        return match existing {
            Some(account) => Ok(json::account_response(&app, &account, false)),
            None => Err(AcmeProblem::account_missing()),
        };
    }
    let agreed = object
        .get("termsOfServiceAgreed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !agreed {
        return Err(AcmeProblem::user_action());
    }
    let contacts = json::contacts_from(&object)?;
    let jwk_json = jws::stored_jwk(&post.jwk).map_err(|_| AcmeProblem::bad_public_key())?;
    let thumb_lookup = post.thumb.clone();
    if let Some(existing) = app
        .store
        .blocking(move |s| s.account_by_thumbprint(&thumb_lookup))
        .await
        .map_err(auth::store_problem)?
    {
        return Ok(json::account_response(&app, &existing, false));
    }
    if let Some(PeerIp(ip)) = peer_ip
        && !app.ip_limits.allow_new_account(ip)
    {
        return Err(AcmeProblem::rate_limited());
    }
    let thumb_insert = post.thumb.clone();
    match app
        .store
        .blocking(move |s| s.insert_account(&thumb_insert, &jwk_json, &contacts))
        .await
    {
        Ok((account, created)) => Ok(json::account_response(&app, &account, created)),
        Err(err) if is_constraint(&err) => {
            let thumb_retry = post.thumb.clone();
            let account = app
                .store
                .blocking(move |s| s.account_by_thumbprint(&thumb_retry))
                .await
                .map_err(auth::store_problem)?;
            match account {
                Some(account) => Ok(json::account_response(&app, &account, false)),
                None => Err(AcmeProblem::internal()),
            }
        }
        Err(err) => Err(auth::store_problem(err)),
    }
}

async fn update_account(app: App, id: String, request: Request) -> Result<Response, AcmeProblem> {
    let url = app.url(&format!("/acme/acct/{id}"));
    let body = auth::read_jose(request).await?;
    let post = auth::verify_post(&app, &body, &url, PostMode::Kid)?;
    let account = post
        .account
        .ok_or_else(|| AcmeProblem::unauthorized("account"))?;
    if account.id != id {
        return Err(AcmeProblem::unauthorized("account"));
    }
    if body_payload_empty(&post.payload) {
        return Ok(json::account_response(&app, &account, false));
    }
    if account.status != "valid" {
        return Err(AcmeProblem::unauthorized("deactivated"));
    }
    let object = auth::payload_object(&post.payload)?;
    if let Some(status) = object.get("status") {
        match status {
            Value::Null => {}
            Value::String(s) if s == "deactivated" => {
                app.store
                    .set_account_status(&account.id, "deactivated")
                    .map_err(auth::store_problem)?;
            }
            _ => return Err(AcmeProblem::malformed("status")),
        }
    }
    if object.contains_key("contact") {
        let contacts = json::contacts_from(&object)?;
        app.store
            .set_account_contacts(&account.id, &contacts)
            .map_err(auth::store_problem)?;
    }
    let fresh = app
        .store
        .account_by_id(&account.id)
        .map_err(auth::store_problem)?
        .ok_or_else(AcmeProblem::internal)?;
    Ok(json::account_response(&app, &fresh, false))
}

async fn list_orders(app: App, id: String, request: Request) -> Result<Response, AcmeProblem> {
    let url = app.url(&format!("/acme/acct/{id}/orders"));
    let body = auth::read_jose(request).await?;
    let post = auth::verify_post(&app, &body, &url, PostMode::Kid)?;
    if !post.payload.is_empty() {
        return Err(AcmeProblem::malformed("payload"));
    }
    let account = post
        .account
        .ok_or_else(|| AcmeProblem::unauthorized("account"))?;
    auth::require_active(&account)?;
    if account.id != id {
        return Err(AcmeProblem::unauthorized("account"));
    }
    let acct_id = account.id.clone();
    let ids = app
        .store
        .blocking(move |s| s.order_ids(&acct_id))
        .await
        .map_err(auth::store_problem)?;
    let mut orders = Vec::new();
    for order_id in ids {
        orders.push(app.url(&format!("/acme/order/{order_id}")));
    }
    Ok(problem::json_response(
        http::StatusCode::OK,
        &serde_json::json!({ "orders": orders }),
        None,
    ))
}

async fn change_key(app: App, request: Request) -> Result<Response, AcmeProblem> {
    let url = app.url("/acme/key-change");
    let body = auth::read_jose(request).await?;
    let outer = auth::verify_post(&app, &body, &url, PostMode::Kid)?;
    let account = outer
        .account
        .ok_or_else(|| AcmeProblem::unauthorized("account"))?;
    auth::require_active(&account)?;
    // RFC 8555 §7.3.5: inner JWS protected `url` MUST equal the outer request URL (`/acme/key-change`).
    let inner = auth::verify_inner(&app, &outer.payload, &url)?;
    let account_url = {
        let id = &account.id;
        app.url(&format!("/acme/acct/{id}"))
    };
    let object = auth::payload_object(&inner.payload)?;
    let claimed = object
        .get("account")
        .and_then(Value::as_str)
        .ok_or_else(|| AcmeProblem::malformed("account"))?;
    if claimed != account_url {
        return Err(AcmeProblem::malformed("account"));
    }
    let old_key = object
        .get("oldKey")
        .and_then(Value::as_object)
        .ok_or_else(|| AcmeProblem::malformed("oldKey"))?;
    let old_thumb = jws::thumbprint(old_key).map_err(|_| AcmeProblem::unauthorized("old key"))?;
    if old_thumb != account.thumbprint || inner.thumb == account.thumbprint {
        return Err(AcmeProblem::unauthorized("old key"));
    }
    let jwk_json = jws::stored_jwk(&inner.jwk).map_err(|_| AcmeProblem::bad_public_key())?;
    match app
        .store
        .set_account_key(&account.id, &account.thumbprint, &inner.thumb, &jwk_json)
        .map_err(auth::store_problem)?
    {
        KeyChangeOutcome::Updated => {}
        KeyChangeOutcome::Stale => return Err(AcmeProblem::unauthorized("old key")),
        KeyChangeOutcome::Conflict {
            existing_account_id,
        } => {
            // RFC 8555 §7.3.5: 409 Conflict with Location pointing to the existing account.
            let existing_url = app.url(&format!("/acme/acct/{existing_account_id}"));
            return Ok(problem::problem_with_status(
                http::StatusCode::CONFLICT,
                MALFORMED,
                "key already in use",
                Some(&existing_url),
            ));
        }
    }
    let fresh = app
        .store
        .account_by_id(&account.id)
        .map_err(auth::store_problem)?
        .ok_or_else(AcmeProblem::internal)?;
    Ok(json::account_response(&app, &fresh, false))
}

fn body_payload_empty(payload: &[u8]) -> bool {
    payload.is_empty()
}

fn is_constraint(err: &StoreError) -> bool {
    matches!(
        err,
        StoreError::Sqlite(rusqlite::Error::SqliteFailure(code, _)) if code.code == rusqlite::ErrorCode::ConstraintViolation
    )
}
