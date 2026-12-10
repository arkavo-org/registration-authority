//! Unauthenticated `GET /acme/renewal-info/{cert_id}` handler (`RFC 9773` §4.1).

use axum::extract::{Path, State};
use axum::response::Response;
use http::{HeaderValue, StatusCode};

use crate::ari::AriCertId;
use crate::serve::App;
use crate::util::try_unix_now_i64;

use super::problem::{self, MALFORMED, SERVER_INTERNAL};

pub(crate) async fn renewal_info(State(app): State<App>, Path(cert_id): Path<String>) -> Response {
    let Ok(parsed) = AriCertId::parse(&cert_id) else {
        return problem::problem_with_status(
            StatusCode::BAD_REQUEST,
            MALFORMED,
            "malformed renewal info certID",
            None,
        );
    };
    let Some(now) = try_unix_now_i64() else {
        return problem::problem_with_status(
            StatusCode::INTERNAL_SERVER_ERROR,
            SERVER_INTERNAL,
            "system clock unavailable",
            None,
        );
    };
    let aki = parsed.aki.clone();
    let serial_der = parsed.serial_der.clone();
    let cert = match app
        .store
        .blocking(move |s| s.issued_cert_by_aki_serial(&aki, &serial_der))
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            return problem::problem_with_status(
                StatusCode::NOT_FOUND,
                MALFORMED,
                "certificate not found",
                None,
            );
        }
        Err(_) => {
            return problem::problem_with_status(
                StatusCode::INTERNAL_SERVER_ERROR,
                SERVER_INTERNAL,
                "storage failed",
                None,
            );
        }
    };

    let info = app.ari_policy.evaluate(
        &cert.issuer_aki,
        &cert.serial_der,
        cert.not_before,
        cert.not_after,
        now,
    );
    let mut response = problem::json_response(StatusCode::OK, &info.to_json(), None);
    if let Ok(retry_after) = HeaderValue::from_str(&info.retry_after_secs.to_string()) {
        response
            .headers_mut()
            .insert(http::header::RETRY_AFTER, retry_after);
    }
    response
}
