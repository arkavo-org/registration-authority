//! Authorization objects and http-01 challenge attempts.
//!
//! The token is returned to the client and stored. It is not a tracing field.

use axum::extract::{Path, Request, State};
use axum::response::Response;
use http::StatusCode;

use crate::http01::{Http01Error, Http01Outcome};
use crate::serve::App;
use crate::store::ChallengeMark;
use crate::util::try_unix_now_i64;

use super::auth::{self, PostMode};
use super::json;
use super::problem::{self, AcmeProblem, CONNECTION, INCORRECT_RESPONSE, SERVER_INTERNAL};

pub(crate) async fn authz(
    State(app): State<App>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    problem::into_response(read_authz(app, id, request).await)
}

pub(crate) async fn challenge(
    State(app): State<App>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    problem::into_response(respond_challenge(app, id, request).await)
}

async fn read_authz(app: App, id: String, request: Request) -> Result<Response, AcmeProblem> {
    let url = app.url(&format!("/acme/authz/{id}"));
    let body = auth::read_jose(request).await?;
    let post = auth::verify_post(&app, &body, &url, PostMode::Kid)?;
    let account = post
        .account
        .ok_or_else(|| AcmeProblem::unauthorized("account"))?;
    auth::require_active(&account)?;
    let view = app
        .store
        .authz(&id)
        .map_err(auth::store_problem)?
        .ok_or_else(|| AcmeProblem::unauthorized("authorization"))?;
    if view.account_id != account.id {
        return Err(AcmeProblem::unauthorized("authorization"));
    }
    if post.payload.is_empty() {
        return Ok(problem::json_response(
            StatusCode::OK,
            &json::authz_body(&app, &view),
            None,
        ));
    }
    let object = auth::payload_object(&post.payload)?;
    if object.get("status").and_then(serde_json::Value::as_str) == Some("deactivated") {
        let updated = app
            .store
            .deactivate_authz(&view.id, &view.order_id)
            .map_err(auth::store_problem)?;
        if !updated {
            return Err(AcmeProblem::malformed("authorization cannot be deactivated"));
        }
        let fresh = app
            .store
            .authz(&id)
            .map_err(auth::store_problem)?
            .ok_or_else(AcmeProblem::internal)?;
        return Ok(problem::json_response(
            StatusCode::OK,
            &json::authz_body(&app, &fresh),
            None,
        ));
    }
    Err(AcmeProblem::malformed("authorization"))
}

async fn respond_challenge(
    app: App,
    id: String,
    request: Request,
) -> Result<Response, AcmeProblem> {
    let url = app.url(&format!("/acme/chall/{id}"));
    let body = auth::read_jose(request).await?;
    let post = auth::verify_post(&app, &body, &url, PostMode::Kid)?;
    let account = post
        .account
        .ok_or_else(|| AcmeProblem::unauthorized("account"))?;
    auth::require_active(&account)?;
    let view = app
        .store
        .challenge(&id)
        .map_err(auth::store_problem)?
        .ok_or_else(|| AcmeProblem::unauthorized("challenge"))?;
    if view.account_id != account.id {
        return Err(AcmeProblem::unauthorized("challenge"));
    }
    if post.payload.is_empty() {
        return Ok(problem::json_response(
            StatusCode::OK,
            &json::challenge_body(&app, &view),
            None,
        ));
    }
    let _ = auth::payload_object(&post.payload)?;
    let now = try_unix_now_i64().ok_or_else(AcmeProblem::internal)?;
    if view.authz_expires <= now || view.order_expires <= now {
        return Err(AcmeProblem::malformed("authorization expired"));
    }
    if view.challenge_status == "valid" && view.authz_status == "valid" {
        return Ok(problem::json_response(
            StatusCode::OK,
            &json::challenge_body(&app, &view),
            None,
        ));
    }
    if view.challenge_status != "pending"
        || view.authz_status != "pending"
        || view.order_status != "pending"
    {
        return Err(AcmeProblem::malformed("challenge is not pending"));
    }
    let token = &view.token;
    let thumb = &account.thumbprint;
    let key_auth = format!("{token}.{thumb}");
    let mark = challenge_mark(&app, &view.name, token, key_auth.as_bytes()).await;
    let status = match &mark {
        ChallengeMark::Valid { .. } => "valid",
        ChallengeMark::Invalid { .. } => "invalid",
    };
    tracing::info!(
        target: "arkavo_ra",
        authz_id = %view.authz_id,
        name = %view.name,
        method = "http-01",
        status,
        "challenge.result"
    );
    let applied = app
        .store
        .mark_challenge(&view, mark)
        .map_err(auth::store_problem)?;
    if !applied {
        return Err(AcmeProblem::malformed("authorization expired"));
    }
    let fresh = app
        .store
        .challenge(&id)
        .map_err(auth::store_problem)?
        .ok_or_else(AcmeProblem::internal)?;
    Ok(problem::json_response(
        StatusCode::OK,
        &json::challenge_body(&app, &fresh),
        None,
    ))
}

async fn challenge_mark(app: &App, name: &str, token: &str, key_auth: &[u8]) -> ChallengeMark {
    match app.http01.fetch(name, token).await {
        Ok(Http01Outcome::Body { status: 200, body }) if body == key_auth => {
            match try_unix_now_i64() {
                Some(at) => ChallengeMark::Valid { at },
                None => invalid(SERVER_INTERNAL, "system clock unavailable"),
            }
        }
        Ok(Http01Outcome::Redirect { .. })
        | Err(
            Http01Error::Resolve
            | Http01Error::Connect
            | Http01Error::Timeout
            | Http01Error::Protocol
            | Http01Error::TooLarge,
        ) => invalid(CONNECTION, "connection failed"),
        Ok(Http01Outcome::Body { .. }) => invalid(INCORRECT_RESPONSE, "incorrect response"),
    }
}

fn invalid(error_type: &str, detail: &str) -> ChallengeMark {
    ChallengeMark::Invalid {
        error_type: error_type.to_string(),
        detail: detail.to_string(),
    }
}
