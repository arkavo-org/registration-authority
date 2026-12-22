//! ACME client (RFC 8555) for the requests the first increment needs:
//! directory, nonces, account, order, authorization, challenge, finalize and
//! certificate download.
//!
//! - Nonces are single-use. A `badNonce` answer is retried with the nonce it
//!   carries, at most [`BAD_NONCE_RETRIES`] times.
//! - Every URL the client posts to passes [`AcmeClient::check_url`]: `https`
//!   and the same origin as the directory.
//! - A 3xx answer is an error. Signed requests are never re-sent elsewhere.

pub(crate) mod jws;
pub mod types;

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::header::{CONTENT_TYPE, LOCATION, RETRY_AFTER};
use http::{HeaderMap, Method};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::error::{Error, Result};
use crate::http::{HttpClient, HttpRequest, HttpResponse};
use crate::keys::AccountKey;
use crate::secret::{Redactor, printable};
use crate::url::AcmeUrl;

use self::jws::KeyId;
use self::types::{Authorization, DirectoryDocument, Order, Problem};

const MAX_JSON: usize = 256 * 1024;
/// The error types of RFC 8555 §6.7 and of the profiles draft.
const ERROR_TYPES: [&str; 25] = [
    "accountDoesNotExist",
    "alreadyRevoked",
    "badCSR",
    "badNonce",
    "badPublicKey",
    "badRevocationReason",
    "badSignatureAlgorithm",
    "caa",
    "compound",
    "connection",
    "dns",
    "externalAccountRequired",
    "incorrectResponse",
    "invalidContact",
    "invalidProfile",
    "malformed",
    "orderNotReady",
    "rateLimited",
    "rejectedIdentifier",
    "serverInternal",
    "tls",
    "unauthorized",
    "unsupportedContact",
    "unsupportedIdentifier",
    "userActionRequired",
];
/// The most challenges one authorization may offer. Servers offer three.
const MAX_CHALLENGES: usize = 16;
const MAX_PEM: usize = 1024 * 1024;
const BAD_NONCE_RETRIES: usize = 3;
const JOSE: &str = "application/jose+json";
const PEM_CHAIN: &str = "application/pem-certificate-chain";
const ERROR_PREFIX: &str = "urn:ietf:params:acme:error:";

/// An account: its key and the URL the server gave it. The URL is the `kid`
/// of every later request, byte for byte.
#[derive(Debug)]
pub struct Account {
    /// The account key.
    pub key: AccountKey,
    /// The account URL.
    pub url: AcmeUrl,
}

/// What the directory advertises.
#[derive(Clone, Debug)]
pub struct Directory {
    new_nonce: AcmeUrl,
    new_account: AcmeUrl,
    new_order: AcmeUrl,
    /// Terms of service URL, with control characters removed. Display only.
    pub terms_of_service: Option<String>,
    /// Advertised profile names.
    pub profiles: BTreeSet<String>,
}

/// The answer to a challenge POST.
#[derive(Debug)]
pub enum ChallengeAnswer {
    /// The server took the response.
    Accepted,
    /// `503`: validation could not run now. Try again after the delay.
    RetryAfter(Option<Duration>),
}

/// One signed request.
struct Signed<'a> {
    /// The kind of request, for the debug log.
    what: &'static str,
    key: &'a AccountKey,
    key_id: KeyId<'a>,
    url: &'a AcmeUrl,
    /// `None` is POST-as-GET.
    payload: Option<&'a Value>,
    accept: Option<&'static str>,
    max_response: usize,
}

/// A connection to one ACME server.
pub struct AcmeClient {
    http: HttpClient,
    server: AcmeUrl,
    directory: Directory,
    nonce: Option<String>,
    redactor: Redactor,
}

impl AcmeClient {
    /// Reads the directory at `server`.
    ///
    /// # Errors
    /// Fails if the directory cannot be fetched, is not valid, or names a
    /// URL outside the server's origin.
    pub async fn connect(http: HttpClient, server: AcmeUrl, redactor: Redactor) -> Result<Self> {
        let response = http
            .send(HttpRequest {
                method: Method::GET,
                url: &server,
                content_type: None,
                accept: Some("application/json"),
                body: Vec::new(),
                max_response: MAX_JSON,
            })
            .await?;
        tracing::debug!(
            request = "directory",
            status = response.status.as_u16(),
            "ACME request"
        );
        if response.status.as_u16() != 200 {
            return Err(Error::Protocol(format!(
                "the directory request was answered with {}",
                response.status.as_u16()
            )));
        }
        let document: DirectoryDocument = serde_json::from_slice(&response.body)
            .map_err(|_| Error::Protocol("the directory is not a valid ACME directory".into()))?;
        let check = |raw: &str| -> Result<AcmeUrl> {
            let url = AcmeUrl::parse(raw)?;
            if url.same_origin(&server) {
                Ok(url)
            } else {
                Err(off_origin())
            }
        };
        let directory = Directory {
            new_nonce: check(&document.new_nonce)?,
            new_account: check(&document.new_account)?,
            new_order: check(&document.new_order)?,
            terms_of_service: document.meta.terms_of_service.as_deref().map(printable),
            profiles: document.meta.profiles.keys().cloned().collect(),
        };
        Ok(Self {
            http,
            server,
            directory,
            nonce: None,
            redactor,
        })
    }

    /// What the directory advertises.
    #[must_use]
    pub fn directory(&self) -> &Directory {
        &self.directory
    }

    /// Checks a URL the server returned: `https`, no userinfo or fragment,
    /// same origin as the directory.
    ///
    /// # Errors
    /// Fails for any other URL.
    pub fn check_url(&self, raw: &str) -> Result<AcmeUrl> {
        let url = AcmeUrl::parse(raw)?;
        if url.same_origin(&self.server) {
            Ok(url)
        } else {
            Err(off_origin())
        }
    }

    /// Looks up the account for `key` without creating one
    /// (`onlyReturnExisting`, RFC 8555 §7.3.1).
    ///
    /// # Errors
    /// Fails on transport errors or any answer other than the account or
    /// `accountDoesNotExist`.
    pub async fn find_account(&mut self, key: &AccountKey) -> Result<Option<AcmeUrl>> {
        let url = self.directory.new_account.clone();
        let payload = json!({ "onlyReturnExisting": true });
        let response = self
            .post(
                "newAccount (lookup)",
                key,
                &KeyId::Jwk,
                &url,
                Some(&payload),
                None,
            )
            .await?;
        if response.status.as_u16() == 200 {
            require_valid_account(&response)?;
            return self.location(&response).map(Some);
        }
        let error = self.problem(&response);
        if error.acme_kind() == Some("accountDoesNotExist") {
            Ok(None)
        } else {
            Err(error)
        }
    }

    /// Creates the account for `key`. `agree_tos` states the user's
    /// agreement to the terms of service. `contact` is an email address; it
    /// is sent as a `mailto:` URI.
    ///
    /// # Errors
    /// Fails if the server refuses the account or returns no `Location`.
    pub async fn create_account(
        &mut self,
        key: &AccountKey,
        agree_tos: bool,
        contact: Option<&str>,
    ) -> Result<AcmeUrl> {
        let url = self.directory.new_account.clone();
        let payload = new_account_payload(agree_tos, contact);
        let response = self
            .post("newAccount", key, &KeyId::Jwk, &url, Some(&payload), None)
            .await?;
        let response = self.success(response)?;
        require_valid_account(&response)?;
        self.location(&response)
    }

    /// Creates an order for `names` under `profile`. The profile is always
    /// sent, and an echoed profile must match it.
    ///
    /// # Errors
    /// Fails if the server refuses the order or records other identifiers.
    pub async fn new_order(
        &mut self,
        account: &Account,
        names: &[String],
        profile: &str,
    ) -> Result<(AcmeUrl, Order)> {
        let url = self.directory.new_order.clone();
        let payload = new_order_payload(names, profile);
        let response = self
            .post(
                "newOrder",
                &account.key,
                &KeyId::Kid(account.url.as_str()),
                &url,
                Some(&payload),
                None,
            )
            .await?;
        let response = self.success(response)?;
        let order: Order = parse_json(&response)?;
        let order_url = self.location(&response)?;
        check_order(&order, names, profile)?;
        Ok((order_url, order))
    }

    /// Reads an order (POST-as-GET).
    ///
    /// # Errors
    /// Fails on transport errors or a problem answer.
    pub async fn order(
        &mut self,
        account: &Account,
        url: &AcmeUrl,
    ) -> Result<(Order, Option<Duration>)> {
        let response = self
            .post_as_get("order", account, url, None, MAX_JSON)
            .await?;
        let response = self.success(response)?;
        Ok((parse_json(&response)?, retry_after(&response.headers)))
    }

    /// Reads an authorization (POST-as-GET).
    ///
    /// # Errors
    /// Fails on transport errors or a problem answer.
    pub async fn authorization(
        &mut self,
        account: &Account,
        url: &AcmeUrl,
    ) -> Result<(Authorization, Option<Duration>)> {
        let response = self
            .post_as_get("authorization", account, url, None, MAX_JSON)
            .await?;
        let response = self.success(response)?;
        let authorization: Authorization = parse_json(&response)?;
        if authorization.challenges.len() > MAX_CHALLENGES {
            return Err(Error::Protocol(
                "the authorization offers more challenges than certark accepts".into(),
            ));
        }
        // Every token is registered as soon as it is seen, whatever the
        // status and whatever its shape, so that an authorization that
        // arrives already `invalid` cannot show one in its error text.
        let thumbprint = account.key.thumbprint();
        for token in authorization
            .challenges
            .iter()
            .filter_map(|challenge| challenge.token.as_deref())
        {
            self.redactor.add(token);
            self.redactor.add(&format!("{token}.{thumbprint}"));
        }
        Ok((authorization, retry_after(&response.headers)))
    }

    /// Tells the server the challenge response is in place. The payload is
    /// `{}`; an empty payload would only read the challenge (RFC 8555 §7.5.1).
    ///
    /// # Errors
    /// Fails on transport errors or a problem answer other than `503`.
    pub async fn respond_to_challenge(
        &mut self,
        account: &Account,
        url: &AcmeUrl,
    ) -> Result<ChallengeAnswer> {
        let response = self
            .post(
                "challenge response",
                &account.key,
                &KeyId::Kid(account.url.as_str()),
                url,
                Some(&json!({})),
                None,
            )
            .await?;
        if response.status.as_u16() == 503 {
            return Ok(ChallengeAnswer::RetryAfter(retry_after(&response.headers)));
        }
        self.success(response)?;
        Ok(ChallengeAnswer::Accepted)
    }

    /// Sends the CSR. The caller keeps `csr_der` and sends the same bytes on
    /// a retry: `arkavo-ra` refuses a different CSR for the same order.
    ///
    /// # Errors
    /// Fails on transport errors or a problem answer.
    pub async fn finalize(
        &mut self,
        account: &Account,
        url: &AcmeUrl,
        csr_der: &[u8],
    ) -> Result<(Order, Option<Duration>)> {
        let payload = json!({ "csr": URL_SAFE_NO_PAD.encode(csr_der) });
        let response = self
            .post(
                "finalize",
                &account.key,
                &KeyId::Kid(account.url.as_str()),
                url,
                Some(&payload),
                None,
            )
            .await?;
        let response = self.success(response)?;
        Ok((parse_json(&response)?, retry_after(&response.headers)))
    }

    /// Downloads the certificate chain as PEM text.
    ///
    /// # Errors
    /// Fails unless the answer is `application/pem-certificate-chain` text.
    pub async fn certificate(&mut self, account: &Account, url: &AcmeUrl) -> Result<String> {
        let response = self
            .post_as_get("certificate", account, url, Some(PEM_CHAIN), MAX_PEM)
            .await?;
        let response = self.success(response)?;
        let media_type = response
            .headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(|value| value.trim().to_ascii_lowercase());
        if media_type.as_deref() != Some(PEM_CHAIN) {
            return Err(Error::Certificate(format!(
                "the server did not answer with {PEM_CHAIN}"
            )));
        }
        String::from_utf8(response.body.to_vec())
            .map_err(|_| Error::Certificate("the certificate chain is not text".into()))
    }

    async fn post_as_get(
        &mut self,
        what: &'static str,
        account: &Account,
        url: &AcmeUrl,
        accept: Option<&'static str>,
        max_response: usize,
    ) -> Result<HttpResponse> {
        self.send_signed(Signed {
            what,
            key: &account.key,
            key_id: KeyId::Kid(account.url.as_str()),
            url,
            payload: None,
            accept,
            max_response,
        })
        .await
    }

    async fn post(
        &mut self,
        what: &'static str,
        key: &AccountKey,
        key_id: &KeyId<'_>,
        url: &AcmeUrl,
        payload: Option<&Value>,
        accept: Option<&'static str>,
    ) -> Result<HttpResponse> {
        self.send_signed(Signed {
            what,
            key,
            key_id: *key_id,
            url,
            payload,
            accept,
            max_response: MAX_JSON,
        })
        .await
    }

    /// Signs and sends one request, retrying `badNonce`. Returns the answer
    /// whatever its status, except 3xx.
    ///
    /// The debug log names the kind of request and never its URL: a server
    /// is free to put a challenge token in a URL.
    async fn send_signed(&mut self, request: Signed<'_>) -> Result<HttpResponse> {
        let Signed {
            what,
            key,
            key_id,
            url,
            payload,
            accept,
            max_response,
        } = request;
        if !url.same_origin(&self.server) {
            return Err(off_origin());
        }
        let mut attempt = 0;
        loop {
            let nonce = match self.nonce.take() {
                Some(nonce) => nonce,
                None => self.fresh_nonce().await?,
            };
            let body = jws::sign(key, &key_id, &nonce, url.as_str(), payload)?;
            let response = self
                .http
                .send(HttpRequest {
                    method: Method::POST,
                    url,
                    content_type: Some(JOSE),
                    accept,
                    body,
                    max_response,
                })
                .await?;
            self.nonce = nonce_from(&response.headers);
            tracing::debug!(
                request = what,
                status = response.status.as_u16(),
                "ACME request"
            );
            if response.status.is_redirection() {
                return Err(Error::Protocol(format!(
                    "the server answered with a redirect ({}); certark does not follow redirects",
                    response.status.as_u16()
                )));
            }
            if response.status.as_u16() == 400
                && attempt < BAD_NONCE_RETRIES
                && problem_kind(&response).as_deref() == Some("badNonce")
            {
                attempt += 1;
                tracing::debug!(
                    request = what,
                    attempt,
                    "the server refused the nonce; retrying"
                );
                continue;
            }
            return Ok(response);
        }
    }

    async fn fresh_nonce(&mut self) -> Result<String> {
        let url = self.directory.new_nonce.clone();
        let response = self
            .http
            .send(HttpRequest {
                method: Method::HEAD,
                url: &url,
                content_type: None,
                accept: None,
                body: Vec::new(),
                max_response: MAX_JSON,
            })
            .await?;
        // Kept as the server's answer, so that a caller can tell a busy
        // server from one that breaks the protocol.
        if response.status.is_server_error() {
            return Err(self.problem(&response));
        }
        nonce_from(&response.headers).ok_or_else(|| {
            Error::Protocol(format!(
                "the server gave no usable nonce (status {})",
                response.status.as_u16()
            ))
        })
    }

    fn success(&self, response: HttpResponse) -> Result<HttpResponse> {
        if response.status.is_success() {
            Ok(response)
        } else {
            Err(self.problem(&response))
        }
    }

    /// Turns a non-2xx answer into an error. Server text is scrubbed.
    fn problem(&self, response: &HttpResponse) -> Error {
        let problem: Problem = serde_json::from_slice(&response.body).unwrap_or_default();
        let kind = problem.kind.as_deref().unwrap_or("unknown");
        let kind = kind.strip_prefix(ERROR_PREFIX).unwrap_or(kind);
        Error::Acme {
            status: response.status.as_u16(),
            kind: error_kind(kind, &self.redactor),
            detail: self
                .redactor
                .scrub(problem.detail.as_deref().unwrap_or("no detail")),
        }
    }

    /// Describes an `error` member of an order, authorization or challenge.
    #[must_use]
    pub fn describe_problem(&self, problem: Option<&Value>) -> String {
        let Some(problem) = problem else {
            return "no reason given".into();
        };
        let kind = problem
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let kind = kind.strip_prefix(ERROR_PREFIX).unwrap_or(kind);
        let detail = problem
            .get("detail")
            .and_then(Value::as_str)
            .unwrap_or("no detail");
        format!(
            "{}: {}",
            self.redactor.scrub(kind),
            self.redactor.scrub(detail)
        )
    }

    fn location(&self, response: &HttpResponse) -> Result<AcmeUrl> {
        let raw = response
            .headers
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| Error::Protocol("the server sent no Location header".into()))?;
        self.check_url(raw)
    }
}

impl std::fmt::Debug for AcmeClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeClient")
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

/// An account object must say `valid` (RFC 8555 §7.1.2). A deactivated or
/// revoked account is not one certark can use.
fn require_valid_account(response: &HttpResponse) -> Result<()> {
    let body: Value = parse_json(response)?;
    match body.get("status").and_then(Value::as_str) {
        Some("valid") => Ok(()),
        Some(status) => Err(Error::Protocol(format!(
            "the account is {}, not valid",
            crate::secret::status_word(status)
        ))),
        None => Err(Error::Protocol("the account has no status".into())),
    }
}

/// Checks that an order object is for the requested names and profile.
/// Applied to every copy of the order the server sends (RFC 8555 §7.1.3).
///
/// # Errors
/// Fails if the identifiers or the echoed profile differ.
pub(crate) fn check_order(order: &Order, names: &[String], profile: &str) -> Result<()> {
    if let Some(echoed) = &order.profile
        && echoed != profile
    {
        // The echoed name is not shown: it is the server's text.
        let _ = echoed;
        return Err(Error::Protocol(format!(
            "the server applied another profile, not `{profile}`"
        )));
    }
    let recorded: BTreeSet<String> = order
        .identifiers
        .iter()
        .filter(|identifier| identifier.kind == "dns")
        .map(|identifier| identifier.value.to_ascii_lowercase())
        .collect();
    let requested: BTreeSet<String> = names.iter().cloned().collect();
    if recorded != requested || recorded.len() != order.identifiers.len() {
        return Err(Error::Protocol(
            "the order does not have the requested identifiers".into(),
        ));
    }
    Ok(())
}

fn off_origin() -> Error {
    Error::Protocol(
        "the server returned a URL on another origin; certark only talks to the origin of --server"
            .into(),
    )
}

/// The `newAccount` payload. A contact is a `mailto:` URI (RFC 8555 §7.3).
pub(crate) fn new_account_payload(agree_tos: bool, contact: Option<&str>) -> Value {
    let mut payload = serde_json::Map::new();
    if agree_tos {
        payload.insert("termsOfServiceAgreed".into(), Value::Bool(true));
    }
    if let Some(address) = contact {
        let address = address.strip_prefix("mailto:").unwrap_or(address);
        payload.insert("contact".into(), json!([format!("mailto:{address}")]));
    }
    Value::Object(payload)
}

/// The `newOrder` payload. `profile` is always present.
pub(crate) fn new_order_payload(names: &[String], profile: &str) -> Value {
    let identifiers: Vec<Value> = names
        .iter()
        .map(|name| json!({ "type": "dns", "value": name }))
        .collect();
    json!({ "identifiers": identifiers, "profile": profile })
}

fn parse_json<T: DeserializeOwned>(response: &HttpResponse) -> Result<T> {
    serde_json::from_slice(&response.body)
        .map_err(|_| Error::Protocol("the server's answer is not the expected JSON".into()))
}

/// The kind of a problem, for [`Error::Acme`]. What certark does next
/// depends on it, so a registered error type is kept as it is whatever the
/// redactor holds. Anything else is the server's text and is only shown:
/// it is marked, so that no cleaning of it can turn it into a registered
/// type.
fn error_kind(kind: &str, redactor: &Redactor) -> String {
    match ERROR_TYPES.into_iter().find(|known| *known == kind) {
        Some(known) => known.to_owned(),
        None => format!("unregistered type ({})", redactor.scrub(kind)),
    }
}

fn problem_kind(response: &HttpResponse) -> Option<String> {
    let problem: Problem = serde_json::from_slice(&response.body).ok()?;
    let kind = problem.kind?;
    Some(kind.strip_prefix(ERROR_PREFIX).unwrap_or(&kind).to_owned())
}

/// A `Replay-Nonce` value, if it is base64url (RFC 8555 §6.5.1: a client
/// MUST ignore invalid nonce values).
fn nonce_from(headers: &HeaderMap) -> Option<String> {
    let value = headers.get("replay-nonce")?.to_str().ok()?;
    // The same decoder as for every other base64url value: no padding, and
    // no stray bits at the end.
    let valid = !value.is_empty() && value.len() <= 512 && URL_SAFE_NO_PAD.decode(value).is_ok();
    valid.then(|| value.to_owned())
}

fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    let value = headers.get(RETRY_AFTER)?.to_str().ok()?;
    parse_retry_after(value, SystemTime::now())
}

/// `Retry-After`: delay seconds or an HTTP-date (RFC 9110 §10.2.3).
pub(crate) fn parse_retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let at = parse_http_date(value)?;
    let now = now.duration_since(UNIX_EPOCH).ok()?;
    Some(at.saturating_sub(now))
}

/// IMF-fixdate, for example `Sun, 06 Nov 1994 08:49:37 GMT`.
fn parse_http_date(value: &str) -> Option<Duration> {
    let mut parts = value.split_ascii_whitespace();
    let _weekday = parts.next()?;
    let day: u8 = parts.next()?.parse().ok()?;
    let month = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: u16 = parts.next()?.parse().ok()?;
    let mut clock = parts.next()?.split(':');
    let hour: u8 = clock.next()?.parse().ok()?;
    let minute: u8 = clock.next()?.parse().ok()?;
    let second: u8 = clock.next()?.parse().ok()?;
    if clock.next().is_some() || parts.next()? != "GMT" || parts.next().is_some() {
        return None;
    }
    der::DateTime::new(year, month, day, hour, minute, second)
        .ok()
        .map(|date| date.unix_duration())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::time::{Duration, UNIX_EPOCH};

    use http::HeaderMap;
    use serde_json::json;

    use super::{
        error_kind, new_account_payload, new_order_payload, nonce_from, parse_retry_after,
    };
    use crate::secret::Redactor;

    #[test]
    fn contact_is_sent_as_one_mailto_uri() {
        assert_eq!(
            new_account_payload(true, Some("ops@example.net")),
            json!({ "termsOfServiceAgreed": true, "contact": ["mailto:ops@example.net"] })
        );
        assert_eq!(
            new_account_payload(true, Some("mailto:ops@example.net")),
            json!({ "termsOfServiceAgreed": true, "contact": ["mailto:ops@example.net"] })
        );
        assert_eq!(new_account_payload(false, None), json!({}));
    }

    #[test]
    fn new_order_always_names_the_profile() {
        let payload = new_order_payload(&["a.example.test".into(), "b.example.test".into()], "mtc");
        assert_eq!(
            payload,
            json!({
                "identifiers": [
                    { "type": "dns", "value": "a.example.test" },
                    { "type": "dns", "value": "b.example.test" }
                ],
                "profile": "mtc"
            })
        );
    }

    #[test]
    fn retry_after_takes_seconds_or_an_http_date() {
        let now = UNIX_EPOCH + Duration::from_secs(784_111_777);
        assert_eq!(parse_retry_after("7", now), Some(Duration::from_secs(7)));
        assert_eq!(parse_retry_after(" 0 ", now), Some(Duration::ZERO));
        // 784111777 is Sun, 06 Nov 1994 08:49:37 GMT.
        assert_eq!(
            parse_retry_after("Sun, 06 Nov 1994 08:49:47 GMT", now),
            Some(Duration::from_secs(10))
        );
        assert_eq!(
            parse_retry_after("Sun, 06 Nov 1994 08:00:00 GMT", now),
            Some(Duration::ZERO),
            "a date in the past means now"
        );
        for bad in [
            "",
            "soon",
            "-1",
            "Sun, 06 Nov 1994 08:49:37 PST",
            "06 Nov 1994",
        ] {
            assert_eq!(parse_retry_after(bad, now), None, "{bad}");
        }
    }

    /// Hiding the server's text must not change what certark does next.
    #[test]
    fn a_known_error_type_survives_a_full_redactor() {
        let redactor = Redactor::default();
        for n in 0..300 {
            redactor.add(&format!("token-{n}"));
        }
        redactor.add("orderNotReady");
        assert_eq!(error_kind("orderNotReady", &redactor), "orderNotReady");
        assert_eq!(error_kind("badNonce", &redactor), "badNonce");
        let other = error_kind("token-1", &redactor);
        assert!(!other.contains("token-1"), "{other}");

        // Text that only becomes a registered type once it is cleaned for
        // display is not that type.
        let plain = Redactor::default();
        assert_ne!(error_kind("orderNotReady\u{7}", &plain), "orderNotReady");
        assert_ne!(error_kind("badNonce\r\n", &plain), "badNonce");
        assert!(error_kind("vendorSpecific", &plain).contains("vendorSpecific"));
    }

    #[test]
    fn invalid_nonces_are_ignored() {
        let mut headers = HeaderMap::new();
        assert_eq!(nonce_from(&headers), None);
        headers.insert("replay-nonce", "abc-DEF_120".parse().unwrap());
        assert_eq!(nonce_from(&headers).as_deref(), Some("abc-DEF_120"));
        for bad in ["a b", "a=", "a.b", "a/b", "abcde", "a", "abc-DEF_123"] {
            headers.insert("replay-nonce", bad.parse().unwrap());
            assert_eq!(nonce_from(&headers), None, "{bad}");
        }
    }
}
