//! Flattened JWS checks for ACME POST requests.

use axum::body::to_bytes;
use axum::extract::Request;
use serde_json::{Map, Value};

use crate::jws::{self, JwsError, ParsedJws};
use crate::serve::App;
use crate::store::{AccountRow, StoreError};

use super::BODY_LIMIT;
use super::problem::AcmeProblem;

pub(crate) struct VerifiedPost {
    pub payload: Vec<u8>,
    pub thumb: String,
    pub jwk: Map<String, Value>,
    pub account: Option<AccountRow>,
}

pub(crate) enum PostMode {
    /// `newAccount`: the protected header carries `jwk`.
    Jwk,
    /// Account requests: the protected header carries `kid`.
    Kid,
}

pub(crate) async fn read_jose(request: Request) -> Result<Vec<u8>, AcmeProblem> {
    let content_type = request
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if !content_type
        .to_ascii_lowercase()
        .starts_with("application/jose+json")
    {
        return Err(AcmeProblem::malformed("content type"));
    }
    let bytes = to_bytes(request.into_body(), BODY_LIMIT)
        .await
        .map_err(|_| AcmeProblem::malformed("body"))?;
    Ok(bytes.to_vec())
}

pub(crate) fn verify_post(
    app: &App,
    body: &[u8],
    url: &str,
    mode: PostMode,
) -> Result<VerifiedPost, AcmeProblem> {
    let parsed = jws::parse(body).map_err(|err| map_jws(err, app.require_pq_account_jws))?;
    let nonce = parsed
        .header
        .nonce
        .as_deref()
        .ok_or_else(AcmeProblem::bad_nonce)?;
    let consumed = app.store.consume_nonce(nonce).map_err(store_problem)?;
    if !consumed {
        return Err(AcmeProblem::bad_nonce());
    }
    if parsed.header.url != url {
        return Err(AcmeProblem::unauthorized("url"));
    }
    match mode {
        PostMode::Jwk => verify_jwk(app, parsed),
        PostMode::Kid => verify_kid(app, parsed),
    }
}

/// Inner key-change JWS (RFC 8555 §7.3.5). Must carry `jwk`, must not carry
/// `kid` or `nonce`, and its `url` must match the outer request URL.
pub(crate) fn verify_inner(
    app: &App,
    body: &[u8],
    expected_url: &str,
) -> Result<VerifiedPost, AcmeProblem> {
    let parsed = jws::parse(body).map_err(|err| map_jws(err, app.require_pq_account_jws))?;
    if parsed.header.kid.is_some() || parsed.header.nonce.is_some() {
        return Err(AcmeProblem::malformed("inner jws"));
    }
    if parsed.header.url != expected_url {
        return Err(AcmeProblem::unauthorized("url"));
    }
    verify_jwk(app, parsed)
}

pub(crate) fn require_active(account: &AccountRow) -> Result<(), AcmeProblem> {
    if account.status == "valid" {
        Ok(())
    } else {
        Err(AcmeProblem::unauthorized("deactivated"))
    }
}

fn verify_jwk(app: &App, parsed: ParsedJws) -> Result<VerifiedPost, AcmeProblem> {
    let jwk = parsed
        .header
        .jwk
        .clone()
        .ok_or_else(|| AcmeProblem::malformed("jwk"))?;
    let thumb = jws::verify_with_policy(&parsed, &jwk, app.require_pq_account_jws)
        .map_err(|err| map_jws(err, app.require_pq_account_jws))?;
    Ok(VerifiedPost {
        payload: parsed.payload,
        thumb,
        jwk,
        account: None,
    })
}

fn verify_kid(app: &App, parsed: ParsedJws) -> Result<VerifiedPost, AcmeProblem> {
    if app.require_pq_account_jws && parsed.header.alg == "ES256" {
        return Err(AcmeProblem::bad_signature_algorithm(true));
    }
    let kid = parsed
        .header
        .kid
        .clone()
        .ok_or_else(|| AcmeProblem::malformed("kid"))?;
    let id = account_id(app, &kid).ok_or_else(|| AcmeProblem::unauthorized("kid"))?;
    let account = app
        .store
        .account_by_id(&id)
        .map_err(store_problem)?
        .ok_or_else(|| AcmeProblem::unauthorized("account"))?;
    let canonical = app.url(&format!("/acme/acct/{id}"));
    if canonical != kid {
        return Err(AcmeProblem::unauthorized("kid"));
    }
    let jwk = stored_jwk(&account)?;
    let thumb =
        jws::verify_with_policy(&parsed, &jwk, app.require_pq_account_jws).map_err(|err| {
            match err {
                // The stored account key is already validated; a key-type/level mismatch
                // against the request's JWS `alg` means the caller signed with the wrong key.
                JwsError::BadKey => AcmeProblem::unauthorized("signature"),
                other => map_jws(other, app.require_pq_account_jws),
            }
        })?;
    if thumb != account.thumbprint {
        return Err(AcmeProblem::unauthorized("thumbprint"));
    }
    Ok(VerifiedPost {
        payload: parsed.payload,
        thumb,
        jwk,
        account: Some(account),
    })
}

fn stored_jwk(account: &AccountRow) -> Result<Map<String, Value>, AcmeProblem> {
    let value: Value = serde_json::from_str(&account.jwk_json)
        .map_err(|_| AcmeProblem::unauthorized("account key"))?;
    value
        .as_object()
        .cloned()
        .ok_or_else(|| AcmeProblem::unauthorized("account key"))
}

fn account_id(app: &App, kid: &str) -> Option<String> {
    let prefix = app.url("/acme/acct/");
    let id = kid.strip_prefix(&prefix)?;
    if id.is_empty() || id.contains('/') {
        None
    } else {
        Some(id.to_string())
    }
}

fn map_jws(err: JwsError, require_pq: bool) -> AcmeProblem {
    match err {
        JwsError::Malformed => AcmeProblem::malformed("jws"),
        JwsError::BadAlg => AcmeProblem::bad_signature_algorithm(require_pq),
        JwsError::BadKey => AcmeProblem::bad_public_key(),
        JwsError::BadSig => AcmeProblem::unauthorized("signature"),
    }
}

pub(crate) fn store_problem(err: StoreError) -> AcmeProblem {
    let _ = err;
    AcmeProblem::internal()
}

pub(crate) fn payload_object(bytes: &[u8]) -> Result<Map<String, Value>, AcmeProblem> {
    if bytes.is_empty() {
        return Err(AcmeProblem::malformed("payload"));
    }
    let value: Value =
        serde_json::from_slice(bytes).map_err(|_| AcmeProblem::malformed("payload"))?;
    value
        .as_object()
        .cloned()
        .ok_or_else(|| AcmeProblem::malformed("payload"))
}
