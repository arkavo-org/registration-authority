//! Authorization objects and DCV challenge attempts (`http-01`, `dns-01`,
//! `tls-alpn-01`) with optional Multi-Perspective Issuance Corroboration (MPIC).
//!
//! Challenge tokens, key authorizations, and validation digests are never
//! written to `tracing`.

use std::time::Instant;

use aws_lc_rs::digest::{SHA256, digest};
use axum::extract::{Path, Request, State};
use axum::response::Response;
use http::StatusCode;

use crate::dns01;
use crate::http01::{Http01Error, Http01Outcome};
use crate::mpic::{self, CorroborationRequest};
use crate::serve::App;
use crate::store::{ChallengeMark, ChallengeView, ClaimChallenge, Store};
use crate::tls_alpn01::TlsAlpn01Error;
use crate::util::{sha256_hex, try_unix_now_i64};

use super::auth::{self, PostMode};
use super::json;
use super::problem::{
    self, AcmeProblem, CONNECTION, DNS, INCORRECT_RESPONSE, MALFORMED, SERVER_INTERNAL, TLS,
    UNAUTHORIZED,
};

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
            return Err(AcmeProblem::malformed(
                "authorization cannot be deactivated",
            ));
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
    let claimed_id = id.clone();
    let view = match app
        .store
        .blocking(move |s| s.claim_challenge(&claimed_id))
        .await
        .map_err(auth::store_problem)?
    {
        ClaimChallenge::Claimed(view) => view,
        ClaimChallenge::AlreadyValid(view) => {
            return Ok(problem::json_response(
                StatusCode::OK,
                &json::challenge_body(&app, &view),
                None,
            ));
        }
        ClaimChallenge::AlreadyProcessing(view) => {
            let mut resp = problem::json_response(
                StatusCode::OK,
                &json::challenge_body(&app, &view),
                None,
            );
            resp.headers_mut().insert(
                http::header::RETRY_AFTER,
                http::HeaderValue::from_static("1"),
            );
            return Ok(resp);
        }
        ClaimChallenge::Expired => return Err(AcmeProblem::malformed("authorization expired")),
        ClaimChallenge::NotPending => {
            return Err(AcmeProblem::malformed("challenge is not pending"));
        }
    };
    let mut guard = ChallengeProcessingGuard::new(app.store.clone(), view.challenge_id.clone());
    let token = &view.token;
    let thumb = &account.thumbprint;
    let key_auth = format!("{token}.{thumb}");
    let started = Instant::now();
    let outcome = challenge_outcome(&app, &view, key_auth.as_bytes()).await;
    let mark = match outcome {
        ChallengeOutcome::Final(mark) => mark,
        ChallengeOutcome::TransientRetry => {
            let cid = view.challenge_id.clone();
            let _ = app
                .store
                .blocking(move |s| s.revert_challenge_pending(&cid))
                .await;
            guard.disarm();
            return Ok(problem::service_unavailable(
                "multi-perspective corroboration temporarily unavailable",
                "5",
            ));
        }
    };
    let is_valid = matches!(&mark, ChallengeMark::Valid { .. });
    app.metrics
        .record_challenge(&view.challenge_type, is_valid, started.elapsed());
    let status = if is_valid { "valid" } else { "invalid" };
    tracing::info!(
        target: "arkavo_ra",
        authz_id = %view.authz_id,
        name = %view.name,
        method = %view.challenge_type,
        status,
        "challenge.result"
    );
    let applied = app
        .store
        .blocking(move |s| s.mark_challenge(&view, mark))
        .await
        .map_err(auth::store_problem)?;
    guard.disarm();
    if !applied {
        let fresh_id = id.clone();
        let detail = match app.store.blocking(move |s| s.challenge(&fresh_id)).await {
            Ok(Some(c))
                if c.authz_status != "pending"
                    && try_unix_now_i64().is_some_and(|now| c.authz_expires > now && c.order_expires > now) =>
            {
                "challenge is not pending"
            }
            _ => "authorization expired",
        };
        return Err(AcmeProblem::malformed(detail));
    }
    let fresh_id = id.clone();
    let fresh = app
        .store
        .blocking(move |s| s.challenge(&fresh_id))
        .await
        .map_err(auth::store_problem)?
        .ok_or_else(AcmeProblem::internal)?;
    Ok(problem::json_response(
        StatusCode::OK,
        &json::challenge_body(&app, &fresh),
        None,
    ))
}

struct ChallengeProcessingGuard {
    store: Store,
    challenge_id: String,
    active: bool,
}

impl ChallengeProcessingGuard {
    fn new(store: Store, challenge_id: String) -> Self {
        Self {
            store,
            challenge_id,
            active: true,
        }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for ChallengeProcessingGuard {
    fn drop(&mut self) {
        if self.active {
            let store = self.store.clone();
            let challenge_id = self.challenge_id.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(move || {
                    let _ = store.revert_challenge_pending(&challenge_id);
                });
            } else {
                let _ = store.revert_challenge_pending(&challenge_id);
            }
        }
    }
}

enum ChallengeOutcome {
    Final(ChallengeMark),
    TransientRetry,
}

async fn challenge_outcome(
    app: &App,
    view: &ChallengeView,
    key_auth: &[u8],
) -> ChallengeOutcome {
    let local_err = match view.challenge_type.as_str() {
        "http-01" => verify_local_http01(app, &view.name, &view.token, key_auth).await,
        "dns-01" => verify_local_dns01(app, &view.name, key_auth).await,
        "tls-alpn-01" => verify_local_tls_alpn01(app, &view.name, key_auth).await,
        _ => Some(invalid(MALFORMED, "unsupported challenge type")),
    };
    if let Some(mark) = local_err {
        return ChallengeOutcome::Final(mark);
    }

    // Multi-Perspective Issuance Corroboration (MPIC):
    // - Always enforced when remote vantage points are configured.
    // - Strictly required (quorum >= 2) for all non-.test domains; fails closed if absent.
    // - Transient vantage unreachability returns a retryable 503 rather than
    //   permanently burning the challenge and order.
    // - Local .test testbed flows work seamlessly without remote vantage points.
    if let Some(corroborator) = &app.corroborator {
        let req = build_corroboration_request(view, key_auth);
        let detailed = corroborator.corroborate_detailed(&req).await;
        let outcome = &detailed.outcome;
        tracing::info!(
            target: "arkavo_ra",
            authz_id = %view.authz_id,
            name = %view.name,
            method = %view.challenge_type,
            mpic_agreed = outcome.agreed,
            mpic_attempted = outcome.attempted,
            mpic_required = outcome.required,
            mpic_unreachable = detailed.unreachable,
            corroborated = outcome.corroborated,
            "challenge.corroboration"
        );
        if !mpic::is_test_domain(&view.name) && outcome.required < mpic::MIN_PUBLIC_MPIC_QUORUM {
            app.metrics.record_mpic(false);
            return ChallengeOutcome::Final(invalid(
                UNAUTHORIZED,
                "insufficient corroboration quorum",
            ));
        }
        if !outcome.corroborated {
            app.metrics.record_mpic(false);
            if detailed.is_transient_shortfall() {
                return ChallengeOutcome::TransientRetry;
            }
            return ChallengeOutcome::Final(invalid(
                UNAUTHORIZED,
                "multi-perspective corroboration failed",
            ));
        }
        app.metrics.record_mpic(true);
    } else if !mpic::is_test_domain(&view.name) {
        app.metrics.record_mpic(false);
        return ChallengeOutcome::Final(invalid(
            UNAUTHORIZED,
            "multi-perspective corroboration required for non-.test domain",
        ));
    }

    match try_unix_now_i64() {
        Some(at) => ChallengeOutcome::Final(ChallengeMark::Valid { at }),
        None => ChallengeOutcome::Final(invalid(SERVER_INTERNAL, "system clock unavailable")),
    }
}

async fn verify_local_http01(
    app: &App,
    name: &str,
    token: &str,
    key_auth: &[u8],
) -> Option<ChallengeMark> {
    match app.http01.fetch(name, token).await {
        Ok(Http01Outcome::Body { status: 200, body }) if body == key_auth => None,
        Ok(Http01Outcome::Redirect { .. })
        | Err(
            Http01Error::Resolve
            | Http01Error::Connect
            | Http01Error::Timeout
            | Http01Error::Protocol
            | Http01Error::TooLarge,
        ) => Some(invalid(CONNECTION, "connection failed")),
        Ok(Http01Outcome::Body { .. }) => Some(invalid(INCORRECT_RESPONSE, "incorrect response")),
    }
}

async fn verify_local_dns01(app: &App, name: &str, key_auth: &[u8]) -> Option<ChallengeMark> {
    let fqdn = dns01::challenge_fqdn(name);
    let expected = dns01::expected_txt_value(key_auth);
    match app.dns01.lookup_txt(&fqdn).await {
        Ok(records) if records.iter().any(|value| value == &expected) => None,
        Ok(_) => Some(invalid(INCORRECT_RESPONSE, "incorrect response")),
        Err(_) => Some(invalid(DNS, "dns validation failed")),
    }
}

async fn verify_local_tls_alpn01(app: &App, name: &str, key_auth: &[u8]) -> Option<ChallengeMark> {
    let raw_digest = digest(&SHA256, key_auth);
    let Ok(expected): Result<[u8; 32], _> = raw_digest.as_ref().try_into() else {
        return Some(invalid(SERVER_INTERNAL, "digest failed"));
    };
    match app.tls_alpn01.verify(name, expected).await {
        Ok(()) => None,
        Err(TlsAlpn01Error::Resolve | TlsAlpn01Error::Connect | TlsAlpn01Error::Timeout) => {
            Some(invalid(CONNECTION, "connection failed"))
        }
        Err(TlsAlpn01Error::Tls | TlsAlpn01Error::AlpnMismatch) => {
            Some(invalid(TLS, "tls-alpn-01 handshake failed"))
        }
        Err(TlsAlpn01Error::InvalidCert | TlsAlpn01Error::DigestMismatch) => {
            Some(invalid(INCORRECT_RESPONSE, "incorrect response"))
        }
    }
}

fn build_corroboration_request(view: &ChallengeView, key_auth: &[u8]) -> CorroborationRequest {
    match view.challenge_type.as_str() {
        "http-01" => CorroborationRequest {
            method: "http-01".to_owned(),
            domain: view.name.clone(),
            token: Some(view.token.clone()),
            expected_sha256: Some(sha256_hex(key_auth)),
            expected_txt: None,
        },
        "dns-01" => CorroborationRequest {
            method: "dns-01".to_owned(),
            domain: view.name.clone(),
            token: None,
            expected_sha256: None,
            expected_txt: Some(dns01::expected_txt_value(key_auth)),
        },
        _ => CorroborationRequest {
            method: view.challenge_type.clone(),
            domain: view.name.clone(),
            token: None,
            expected_sha256: Some(sha256_hex(key_auth)),
            expected_txt: None,
        },
    }
}

fn invalid(error_type: &str, detail: &str) -> ChallengeMark {
    ChallengeMark::Invalid {
        error_type: error_type.to_string(),
        detail: detail.to_string(),
    }
}
