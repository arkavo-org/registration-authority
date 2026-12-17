//! ACME object JSON. Absent errors and certificate URLs are JSON null.

use http::StatusCode;
use serde_json::{Map, Value};

use crate::serve::App;
use crate::store::{AccountRow, AuthzView, ChallengeView, OrderRow};
use crate::util::rfc3339;

use super::problem::{self, AcmeProblem, SERVER_INTERNAL};

pub(crate) fn account_body(app: &App, account: &AccountRow) -> Value {
    let contact = serde_json::from_str::<Value>(&account.contacts_json)
        .unwrap_or_else(|_| Value::Array(Vec::new()));
    let orders = {
        let id = &account.id;
        app.url(&format!("/acme/acct/{id}/orders"))
    };
    serde_json::json!({
        "status": account.status,
        "contact": contact,
        "orders": orders,
    })
}

pub(crate) fn account_response(
    app: &App,
    account: &AccountRow,
    created: bool,
) -> axum::response::Response {
    let id = &account.id;
    let location = app.url(&format!("/acme/acct/{id}"));
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    problem::json_response(status, &account_body(app, account), Some(&location))
}

pub(crate) fn echo_profile(wire: &str) -> &'static str {
    let _ = wire;
    "mtc"
}

pub(crate) fn order_body(
    app: &App,
    order: &OrderRow,
    authz_ids: &[String],
) -> Result<Value, AcmeProblem> {
    let names = order.names().map_err(|_| AcmeProblem::internal())?;
    let mut identifiers = Vec::new();
    for name in names {
        identifiers.push(serde_json::json!({"type": "dns", "value": name}));
    }
    let mut authorizations = Vec::new();
    for id in authz_ids {
        authorizations.push(Value::String(app.url(&format!("/acme/authz/{id}"))));
    }
    let id = &order.id;
    let finalize = app.url(&format!("/acme/order/{id}/finalize"));
    let certificate = if order.status == "valid" {
        Value::String(app.url(&format!("/acme/cert/{id}")))
    } else {
        Value::Null
    };
    let error = order_error(order);
    let mut body = serde_json::json!({
        "status": order.status,
        "identifiers": identifiers,
        "authorizations": authorizations,
        "finalize": finalize,
        "certificate": certificate,
        "error": error,
        "expires": rfc3339(order.expires),
        "profile": echo_profile(&order.profile),
    });
    if let Some(replaces) = &order.replaces
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert("replaces".to_string(), Value::String(replaces.clone()));
    }
    Ok(body)
}

pub(crate) fn order_response(
    app: &App,
    order: &OrderRow,
    status: StatusCode,
    location: bool,
) -> Result<axum::response::Response, AcmeProblem> {
    let ids = app
        .store
        .authz_ids(&order.id)
        .map_err(|_| AcmeProblem::internal())?;
    let body = order_body(app, order, &ids)?;
    let loc = if location {
        let id = &order.id;
        Some(app.url(&format!("/acme/order/{id}")))
    } else {
        None
    };
    Ok(problem::json_response(status, &body, loc.as_deref()))
}

fn order_error(order: &OrderRow) -> Value {
    match (&order.error_type, &order.error_detail) {
        (Some(type_name), detail) => {
            let text = detail.as_deref().unwrap_or("");
            problem::problem_value(type_name, text, problem::status_for(type_name).as_u16())
        }
        (None, _) if order.status == "invalid" => {
            problem::problem_value(SERVER_INTERNAL, "invalid", 500)
        }
        _ => Value::Null,
    }
}

pub(crate) fn challenge_body(app: &App, view: &ChallengeView) -> Value {
    let id = &view.challenge_id;
    let url = app.url(&format!("/acme/chall/{id}"));
    serde_json::json!({
        "type": view.challenge_type,
        "url": url,
        "status": view.challenge_status,
        "token": view.token,
        "error": error_field(view.error_type.as_deref(), view.error_detail.as_deref()),
    })
}

pub(crate) fn authz_body(app: &App, view: &AuthzView) -> Value {
    let challenges: Vec<Value> = view
        .challenges
        .iter()
        .map(|chall| {
            let challenge_id = &chall.id;
            let challenge_url = app.url(&format!("/acme/chall/{challenge_id}"));
            serde_json::json!({
                "type": chall.kind,
                "url": challenge_url,
                "status": chall.status,
                "token": chall.token,
                "error": error_field(chall.error_type.as_deref(), chall.error_detail.as_deref()),
            })
        })
        .collect();
    serde_json::json!({
        "identifier": {"type": "dns", "value": view.name},
        "status": view.status,
        "challenges": challenges,
        "wildcard": false,
        "expires": rfc3339(view.expires),
    })
}

fn error_field(type_name: Option<&str>, detail: Option<&str>) -> Value {
    match type_name {
        Some(type_name) => problem::problem_value(
            type_name,
            detail.unwrap_or(""),
            problem::status_for(type_name).as_u16(),
        ),
        None => Value::Null,
    }
}

const MAX_ACCOUNT_CONTACTS: usize = 8;
const MAX_CONTACT_LEN: usize = 254;

pub(crate) fn contacts_from(object: &Map<String, Value>) -> Result<String, AcmeProblem> {
    match object.get("contact") {
        None | Some(Value::Null) => Ok("[]".to_string()),
        Some(Value::Array(items)) => {
            if items.len() > MAX_ACCOUNT_CONTACTS {
                return Err(AcmeProblem::invalid_contact("too many contacts"));
            }
            let mut contacts = Vec::with_capacity(items.len());
            for item in items {
                let contact = item
                    .as_str()
                    .ok_or_else(|| AcmeProblem::malformed("contact"))?;
                validate_contact_uri(contact)?;
                contacts.push(contact);
            }
            serde_json::to_string(&contacts).map_err(|_| AcmeProblem::internal())
        }
        Some(_) => Err(AcmeProblem::malformed("contact")),
    }
}

fn validate_contact_uri(raw: &str) -> Result<(), AcmeProblem> {
    if raw.is_empty() || raw.len() > MAX_CONTACT_LEN || !raw.is_ascii() {
        return Err(AcmeProblem::invalid_contact(
            "invalid contact length or encoding",
        ));
    }
    if raw
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(AcmeProblem::invalid_contact(
            "contact contains whitespace or control chars",
        ));
    }
    let Some(prefix) = raw.get(..7) else {
        return Err(AcmeProblem::unsupported_contact());
    };
    if !prefix.eq_ignore_ascii_case("mailto:") {
        return Err(AcmeProblem::unsupported_contact());
    }
    let addr = &raw[7..];
    let Some((local, domain)) = addr.split_once('@') else {
        return Err(AcmeProblem::invalid_contact("malformed mailto address"));
    };
    if local.is_empty() || local.len() > 64 || domain.contains('@') {
        return Err(AcmeProblem::invalid_contact("malformed mailto address"));
    }
    if !local.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'.' | b'_'
                    | b'-'
                    | b'+'
                    | b'!'
                    | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'/'
                    | b'='
                    | b'?'
                    | b'^'
                    | b'`'
                    | b'{'
                    | b'|'
                    | b'}'
                    | b'~'
            )
    }) {
        return Err(AcmeProblem::invalid_contact("invalid mailto local part"));
    }
    if crate::names::normalize_dns(domain).is_none() {
        return Err(AcmeProblem::invalid_contact("invalid mailto domain"));
    }
    Ok(())
}
