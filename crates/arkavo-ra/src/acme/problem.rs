//! ACME problem documents (RFC 8555 §6.7).

use axum::body::Body;
use axum::response::Response;
use http::StatusCode;
use serde_json::Value;

pub(crate) const MALFORMED: &str = "urn:ietf:params:acme:error:malformed";
pub(crate) const BAD_NONCE: &str = "urn:ietf:params:acme:error:badNonce";
pub(crate) const BAD_SIGNATURE_ALGORITHM: &str = "urn:ietf:params:acme:error:badSignatureAlgorithm";
pub(crate) const BAD_CSR: &str = "urn:ietf:params:acme:error:badCSR";
pub(crate) const ACCOUNT_DOES_NOT_EXIST: &str = "urn:ietf:params:acme:error:accountDoesNotExist";
pub(crate) const REJECTED_IDENTIFIER: &str = "urn:ietf:params:acme:error:rejectedIdentifier";
pub(crate) const BAD_PUBLIC_KEY: &str = "urn:ietf:params:acme:error:badPublicKey";
pub(crate) const UNAUTHORIZED: &str = "urn:ietf:params:acme:error:unauthorized";
pub(crate) const USER_ACTION_REQUIRED: &str = "urn:ietf:params:acme:error:userActionRequired";
pub(crate) const ORDER_NOT_READY: &str = "urn:ietf:params:acme:error:orderNotReady";
pub(crate) const RATE_LIMITED: &str = "urn:ietf:params:acme:error:rateLimited";
pub(crate) const SERVER_INTERNAL: &str = "urn:ietf:params:acme:error:serverInternal";
pub(crate) const CONNECTION: &str = "urn:ietf:params:acme:error:connection";
pub(crate) const DNS: &str = "urn:ietf:params:acme:error:dns";
pub(crate) const TLS: &str = "urn:ietf:params:acme:error:tls";
pub(crate) const INCORRECT_RESPONSE: &str = "urn:ietf:params:acme:error:incorrectResponse";
pub(crate) const PROFILE_UNAVAILABLE: &str = "urn:arkavo:ra:error:profile-unavailable";
pub(crate) const ALREADY_REPLACED: &str = "urn:ietf:params:acme:error:alreadyReplaced";
pub(crate) const INVALID_CONTACT: &str = "urn:ietf:params:acme:error:invalidContact";
pub(crate) const UNSUPPORTED_CONTACT: &str = "urn:ietf:params:acme:error:unsupportedContact";

/// JWS `alg` values accepted for account requests (RFC 9964 ML-DSA, plus ES256).
pub(crate) const ACCOUNT_JWS_ALGS: &[&str] = &["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ES256"];
/// JWS `alg` values accepted when `--require-pq-account-jws` is set.
pub(crate) const ACCOUNT_JWS_ALGS_PQ: &[&str] = &["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

pub(crate) struct AcmeProblem {
    type_name: &'static str,
    detail: &'static str,
    /// RFC 8555 §6.2: `badSignatureAlgorithm` carries the accepted `alg` values.
    algorithms: Option<&'static [&'static str]>,
}

impl AcmeProblem {
    pub(crate) fn new(type_name: &'static str, detail: &'static str) -> Self {
        Self {
            type_name,
            detail,
            algorithms: None,
        }
    }

    pub(crate) fn malformed(detail: &'static str) -> Self {
        Self::new(MALFORMED, detail)
    }

    pub(crate) fn bad_nonce() -> Self {
        Self::new(BAD_NONCE, "bad nonce")
    }

    pub(crate) fn bad_signature_algorithm(require_pq: bool) -> Self {
        Self {
            algorithms: Some(if require_pq {
                ACCOUNT_JWS_ALGS_PQ
            } else {
                ACCOUNT_JWS_ALGS
            }),
            ..Self::new(BAD_SIGNATURE_ALGORITHM, "unsupported signature algorithm")
        }
    }

    pub(crate) fn unauthorized(detail: &'static str) -> Self {
        Self::new(UNAUTHORIZED, detail)
    }

    pub(crate) fn bad_public_key() -> Self {
        Self::new(BAD_PUBLIC_KEY, "bad public key")
    }

    pub(crate) fn bad_csr() -> Self {
        Self::new(BAD_CSR, "bad CSR")
    }

    pub(crate) fn internal() -> Self {
        Self::new(SERVER_INTERNAL, "storage failed")
    }

    pub(crate) fn order_not_ready() -> Self {
        Self::new(ORDER_NOT_READY, "order not ready")
    }

    pub(crate) fn user_action() -> Self {
        Self::new(USER_ACTION_REQUIRED, "terms of service not agreed")
    }

    pub(crate) fn account_missing() -> Self {
        Self::new(ACCOUNT_DOES_NOT_EXIST, "account does not exist")
    }

    pub(crate) fn rejected() -> Self {
        Self::new(REJECTED_IDENTIFIER, "identifier rejected")
    }

    pub(crate) fn rate_limited() -> Self {
        Self::new(RATE_LIMITED, "too many orders")
    }

    pub(crate) fn profile_unavailable() -> Self {
        Self::new(PROFILE_UNAVAILABLE, "profile unavailable")
    }

    pub(crate) fn already_replaced() -> Self {
        Self::new(ALREADY_REPLACED, "certificate already replaced")
    }

    pub(crate) fn invalid_contact(detail: &'static str) -> Self {
        Self::new(INVALID_CONTACT, detail)
    }

    pub(crate) fn unsupported_contact() -> Self {
        Self::new(UNSUPPORTED_CONTACT, "only mailto: contacts are supported")
    }

    pub(crate) fn into_response(self) -> Response {
        match self.algorithms {
            Some(algorithms) => {
                let status = status_for(self.type_name);
                let mut body = problem_value(self.type_name, self.detail, status.as_u16());
                body["algorithms"] = serde_json::json!(algorithms);
                problem_body(status, &body, None)
            }
            None => problem_response(self.type_name, self.detail),
        }
    }
}

pub(crate) fn problem_response(type_name: &str, detail: &str) -> Response {
    problem_with_status(status_for(type_name), type_name, detail, None)
}

pub(crate) fn problem_with_status(
    status: StatusCode,
    type_name: &str,
    detail: &str,
    location: Option<&str>,
) -> Response {
    let body = problem_value(type_name, detail, status.as_u16());
    problem_body(status, &body, location)
}

fn problem_body(status: StatusCode, body: &Value, location: Option<&str>) -> Response {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| Vec::new());
    let mut builder = Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/problem+json")
        .header(http::header::CACHE_CONTROL, "no-store")
        .header(http::header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    if let Some(location) = location {
        builder = builder.header(http::header::LOCATION, location);
    }
    match builder.body(Body::from(bytes)) {
        Ok(response) => response,
        Err(_) => Response::new(Body::empty()),
    }
}

pub(crate) fn service_unavailable(detail: &str, retry_after: &str) -> Response {
    let mut resp = problem_with_status(
        StatusCode::SERVICE_UNAVAILABLE,
        SERVER_INTERNAL,
        detail,
        None,
    );
    if let Ok(val) = http::HeaderValue::from_str(retry_after) {
        resp.headers_mut().insert(http::header::RETRY_AFTER, val);
    }
    resp
}

pub(crate) fn into_response(result: Result<Response, AcmeProblem>) -> Response {
    match result {
        Ok(response) => response,
        Err(problem) => problem.into_response(),
    }
}

pub(crate) fn status_for(type_name: &str) -> StatusCode {
    match type_name {
        UNAUTHORIZED => StatusCode::UNAUTHORIZED,
        USER_ACTION_REQUIRED | ORDER_NOT_READY | PROFILE_UNAVAILABLE => StatusCode::FORBIDDEN,
        ALREADY_REPLACED => StatusCode::CONFLICT,
        RATE_LIMITED => StatusCode::TOO_MANY_REQUESTS,
        SERVER_INTERNAL => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_REQUEST,
    }
}

pub(crate) fn problem_value(type_name: &str, detail: &str, status: u16) -> Value {
    serde_json::json!({ "type": type_name, "detail": detail, "status": status })
}

pub(crate) fn json_response(status: StatusCode, body: &Value, location: Option<&str>) -> Response {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let mut builder = Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json");
    if let Some(location) = location {
        builder = builder.header(http::header::LOCATION, location);
    }
    match builder.body(Body::from(bytes)) {
        Ok(response) => response,
        Err(_) => Response::new(Body::from("{}")),
    }
}

pub(crate) fn empty(status: StatusCode, retry_after: Option<&str>) -> Response {
    let mut builder = Response::builder().status(status);
    if let Some(retry_after) = retry_after {
        builder = builder.header(http::header::RETRY_AFTER, retry_after);
    }
    builder
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

pub(crate) fn pem_chain(pem: &str, optional_alternate_url: Option<&str>) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, crate::tai::MEDIA_PEM_CHAIN)
        .header(http::header::VARY, "Accept");
    if let Some(alt_url) = optional_alternate_url {
        builder = builder.header(
            http::header::LINK,
            format!("<{alt_url}>;rel=\"acme-optional-alternate\""),
        );
    }
    match builder.body(Body::from(pem.to_string())) {
        Ok(response) => response,
        Err(_) => Response::new(Body::from(pem.to_string())),
    }
}

pub(crate) fn pem_chain_with_properties(
    pem: &str,
    optional_alternate_url: Option<&str>,
) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(
            http::header::CONTENT_TYPE,
            crate::tai::MEDIA_PEM_CHAIN_WITH_PROPERTIES,
        )
        .header(http::header::VARY, "Accept");
    if let Some(alt_url) = optional_alternate_url {
        builder = builder.header(
            http::header::LINK,
            format!("<{alt_url}>;rel=\"acme-optional-alternate\""),
        );
    }
    match builder.body(Body::from(pem.to_string())) {
        Ok(response) => response,
        Err(_) => Response::new(Body::from(pem.to_string())),
    }
}
