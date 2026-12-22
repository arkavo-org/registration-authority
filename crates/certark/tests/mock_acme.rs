//! certark against a scripted ACME server, for behaviour `arkavo-ra` does
//! not show on demand: refused nonces, authorizations that are already
//! valid, HTTP-date `Retry-After`, redirects, URLs on another origin, and
//! problem documents that repeat secrets.
//!
//! The mock does not verify signatures and does not fetch the challenge
//! over HTTP; it reads the webroot file directly. `tests/e2e.rs` covers
//! both against the real server.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use certark::keys::{AccountKey, AccountKeyType};
use certark::store::{CHAIN_FILE, KEY_FILE};
use certark::{CertonlyOptions, Error, Http01Method, certonly};
use common::{CertSpec, Pki, csr_key_algorithm, csr_spki, find_files};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const NAME: &str = "svc.example.test";
const FOREIGN: &str = "https://127.0.0.1:1";

/// What the mock does differently from a plain successful issuance.
#[derive(Clone, Default)]
struct Script {
    profiles: Vec<&'static str>,
    no_terms: bool,
    /// Echo this profile in the order instead of the requested one.
    echo_profile: Option<&'static str>,
    /// Refuse this many signed requests with `badNonce`.
    bad_nonces: usize,
    /// Answer `onlyReturnExisting` with the account.
    account_exists: bool,
    authorizations_valid: bool,
    /// Answer the challenge response with `503` this many times.
    challenge_unavailable: usize,
    /// Fail validation with a problem that repeats the token and the key
    /// authorization.
    challenge_repeats_secrets: bool,
    /// Answer finalize with `500` this many times.
    finalize_failures: usize,
    /// Answer this many order polls with `processing`.
    processing_polls: usize,
    /// Send `Retry-After` as an HTTP-date instead of seconds.
    retry_after_date: bool,
    /// Answer requests for this path with a redirect.
    redirect: Option<&'static str>,
    /// Put this URL on another origin: `account`, `order`, `authz`,
    /// `challenge`, `finalize` or `certificate`.
    foreign: Option<&'static str>,
    /// Use `http` for that URL instead of another host.
    foreign_is_http: bool,
    /// Never answer the challenge response.
    challenge_hangs: bool,
    /// Wait this long before answering each request.
    delay: Duration,
    /// The certificate's validity starts this many seconds from now.
    starts_in: u64,
    /// The certificate's validity lasts this many seconds.
    valid_for: Option<u64>,
    /// Once the challenge is answered, send the token as the status of
    /// the authorization.
    status_is_the_token: bool,
    /// The authorization is `invalid` the first time it is read, with an
    /// error that repeats the token.
    invalid_from_the_start: bool,
    /// Refuse the challenge response with an HTTP problem that repeats the
    /// token and the key authorization.
    challenge_refused_with_secrets: bool,
    /// The status of the account that `onlyReturnExisting` finds.
    account_status: Option<&'static str>,
    /// Answer finalize with `orderNotReady` this many times.
    finalize_not_ready: usize,
    /// Name another identifier in every copy of the order after the first.
    order_changes: bool,
    /// Answer requests for this path with `503` this many times once the
    /// CSR has arrived. As from a proxy, the answer carries no nonce.
    busy_after_finalize: Option<(&'static str, usize)>,
    /// Answer requests for a nonce with `503` this many times once the CSR
    /// has arrived.
    busy_nonces_after_finalize: usize,
    /// Drop this many connections before the TLS handshake once the CSR has
    /// arrived.
    drops_after_finalize: usize,
}

#[derive(Clone, Debug)]
struct Recorded {
    method: Method,
    path: String,
    content_type: Option<String>,
    user_agent: Option<String>,
    accept: Option<String>,
    protected: Value,
    /// `None` for the empty payload of POST-as-GET.
    payload: Option<Value>,
    /// The nonce the server's previous response carried.
    previous_nonce: String,
}

#[derive(Default)]
struct State {
    script: Script,
    nonces: HashSet<String>,
    counter: u64,
    requests: Vec<Recorded>,
    names: Vec<String>,
    profile: String,
    valid: Vec<bool>,
    failed: Vec<Option<String>>,
    csr: Option<Vec<u8>>,
    /// What the webroot file held when the challenge response arrived.
    key_authorizations: Vec<String>,
    /// Redirects answered.
    redirects: usize,
    last_nonce: String,
    orders_sent: usize,
    /// Requests for a fresh nonce.
    nonce_requests: usize,
}

struct Mock {
    base: String,
    webroot: PathBuf,
    state: Mutex<State>,
}

fn token(index: usize) -> String {
    format!("mock-token_{index}-AbCdEfGhIjKlMnOp")
}

impl Mock {
    fn url(&self, state: &State, kind: &str, path: &str) -> String {
        if state.script.foreign == Some(kind) {
            if state.script.foreign_is_http {
                format!("{}{path}", self.base.replacen("https", "http", 1))
            } else {
                format!("{FOREIGN}{path}")
            }
        } else {
            format!("{}{path}", self.base)
        }
    }

    fn nonce(state: &mut State) -> String {
        state.counter += 1;
        let nonce = format!("n{:07}", state.counter);
        state.nonces.insert(nonce.clone());
        state.last_nonce.clone_from(&nonce);
        nonce
    }

    fn order(&self, state: &State, polling: bool) -> Value {
        let authorized = state.valid.iter().all(|valid| *valid);
        let failed = state.failed.iter().any(Option::is_some);
        let status = if failed && !state.script.invalid_from_the_start {
            "invalid"
        } else if state.csr.is_some() {
            if polling { "valid" } else { "processing" }
        } else if authorized {
            "ready"
        } else {
            "pending"
        };
        let changed = state.script.order_changes && state.orders_sent > 0;
        let names: Vec<&str> = if changed {
            vec!["other.example.test"]
        } else {
            state.names.iter().map(String::as_str).collect()
        };
        let mut order = json!({
            "status": status,
            "identifiers": names.iter().map(|n| json!({"type": "dns", "value": n})).collect::<Vec<_>>(),
            "authorizations": (0..state.names.len())
                .map(|i| self.url(state, "authz", &format!("/authz/{i}")))
                .collect::<Vec<_>>(),
            "finalize": self.url(state, "finalize", "/finalize/1"),
            "profile": state.script.echo_profile.unwrap_or(&state.profile),
        });
        if status == "valid" {
            order["certificate"] = json!(self.url(state, "certificate", "/cert/1"));
        }
        order
    }

    fn authorization(&self, state: &State, index: usize) -> Value {
        let status = if state.failed[index].is_some() {
            "invalid"
        } else if state.valid[index] {
            "valid"
        } else {
            "pending"
        };
        let mut challenge = json!({
            "type": "http-01",
            "url": self.url(state, "challenge", &format!("/chall/{index}")),
            "token": token(index),
            "status": status,
        });
        if let Some(detail) = &state.failed[index] {
            challenge["error"] = json!({
                "type": "urn:ietf:params:acme:error:unauthorized",
                "detail": detail,
            });
        }
        let token = token(index);
        let status = if state.script.status_is_the_token && state.valid[index] {
            token.as_str()
        } else {
            status
        };
        json!({
            "status": status,
            "identifier": {"type": "dns", "value": state.names[index]},
            "challenges": [
                {"type": "dns-01", "url": format!("{}/dns/{index}", self.base), "token": "unused", "status": "pending"},
                challenge,
            ],
        })
    }

    async fn handle(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
        let (parts, body) = request.into_parts();
        let body = body.collect().await.unwrap().to_bytes();
        if self.leaves_unanswered(&parts) {
            return std::future::pending().await;
        }
        let delay = self.state.lock().unwrap().script.delay;
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        self.respond(&parts, &body)
    }

    fn leaves_unanswered(&self, parts: &http::request::Parts) -> bool {
        self.state.lock().unwrap().script.challenge_hangs && parts.uri.path().starts_with("/chall/")
    }

    fn respond(&self, parts: &http::request::Parts, body: &[u8]) -> Response<Full<Bytes>> {
        let path = parts.uri.path().to_owned();
        let header = |name: &str| {
            parts
                .headers
                .get(name)
                .map(|value| value.to_str().unwrap().to_owned())
        };
        let mut state = self.state.lock().unwrap();
        let previous_nonce = state.last_nonce.clone();
        let nonce = Self::nonce(&mut state);
        let reply = |status: StatusCode, content_type: &str, body: Vec<u8>| {
            Response::builder()
                .status(status)
                .header("Replay-Nonce", nonce.as_str())
                .header("Content-Type", content_type)
                .body(Full::new(Bytes::from(body)))
                .unwrap()
        };
        let json_reply = |status: StatusCode, body: &Value| {
            reply(
                status,
                "application/json",
                serde_json::to_vec(body).unwrap(),
            )
        };
        let problem = |status: StatusCode, kind: &str, detail: &str| {
            reply(
                status,
                "application/problem+json",
                serde_json::to_vec(&json!({
                    "type": format!("urn:ietf:params:acme:error:{kind}"),
                    "detail": detail,
                }))
                .unwrap(),
            )
        };

        if state.script.redirect == Some(path.as_str()) {
            state.redirects += 1;
            let mut response = reply(StatusCode::TEMPORARY_REDIRECT, "text/plain", Vec::new());
            response
                .headers_mut()
                .insert("Location", format!("{FOREIGN}/elsewhere").parse().unwrap());
            return response;
        }
        if parts.method == Method::GET && path == "/directory" {
            let mut meta = serde_json::Map::new();
            if !state.script.no_terms {
                meta.insert(
                    "termsOfService".into(),
                    json!("https://ra.example.test/terms.pdf"),
                );
            }
            let profiles: serde_json::Map<String, Value> = state
                .script
                .profiles
                .iter()
                .map(|name| {
                    (
                        (*name).to_owned(),
                        json!(format!("https://ra.example.test/{name}")),
                    )
                })
                .collect();
            meta.insert("profiles".into(), Value::Object(profiles));
            return json_reply(
                StatusCode::OK,
                &json!({
                    "newNonce": format!("{}/nonce", self.base),
                    "newAccount": format!("{}/new-acct", self.base),
                    "newOrder": format!("{}/new-order", self.base),
                    "meta": meta,
                }),
            );
        }
        if parts.method == Method::HEAD && path == "/nonce" {
            state.nonce_requests += 1;
            if state.csr.is_some() && state.script.busy_nonces_after_finalize > 0 {
                state.script.busy_nonces_after_finalize -= 1;
                let mut response = reply(StatusCode::SERVICE_UNAVAILABLE, "text/html", Vec::new());
                response.headers_mut().remove("Replay-Nonce");
                return response;
            }
            return reply(StatusCode::OK, "text/plain", Vec::new());
        }
        if parts.method != Method::POST {
            return problem(StatusCode::METHOD_NOT_ALLOWED, "malformed", "POST only");
        }

        // A signed request. The signature is not checked here.
        let jws: Value = serde_json::from_slice(body).unwrap();
        let decode = |member: &str| {
            URL_SAFE_NO_PAD
                .decode(jws[member].as_str().unwrap())
                .unwrap()
        };
        let protected: Value = serde_json::from_slice(&decode("protected")).unwrap();
        let payload_bytes = decode("payload");
        let payload: Option<Value> = if payload_bytes.is_empty() {
            None
        } else {
            Some(serde_json::from_slice(&payload_bytes).unwrap())
        };
        state.requests.push(Recorded {
            method: parts.method.clone(),
            path: path.clone(),
            content_type: header("content-type"),
            user_agent: header("user-agent"),
            accept: header("accept"),
            protected: protected.clone(),
            payload: payload.clone(),
            previous_nonce,
        });
        let sent_nonce = protected["nonce"].as_str().unwrap_or_default().to_owned();
        if !state.nonces.remove(&sent_nonce) || sent_nonce == nonce {
            return problem(StatusCode::BAD_REQUEST, "badNonce", "unknown nonce");
        }
        if state.script.bad_nonces > 0 {
            state.script.bad_nonces -= 1;
            return problem(StatusCode::BAD_REQUEST, "badNonce", "try another nonce");
        }
        if protected["url"] != json!(format!("{}{path}", self.base)) {
            return problem(StatusCode::BAD_REQUEST, "malformed", "url does not match");
        }

        if state.csr.is_some()
            && let Some((busy, left)) = &mut state.script.busy_after_finalize
            && *busy == path
            && *left > 0
        {
            *left -= 1;
            let mut response = problem(StatusCode::SERVICE_UNAVAILABLE, "serverInternal", "busy");
            response.headers_mut().remove("Replay-Nonce");
            return response;
        }

        let account_url = self.url(&state, "account", "/acct/1");
        match path.as_str() {
            "/new-acct" => {
                let lookup = payload.as_ref().and_then(|p| p.get("onlyReturnExisting"))
                    == Some(&json!(true));
                if lookup && !state.script.account_exists {
                    return problem(StatusCode::BAD_REQUEST, "accountDoesNotExist", "no account");
                }
                let status = if lookup {
                    StatusCode::OK
                } else {
                    StatusCode::CREATED
                };
                let account_status = match (lookup, state.script.account_status) {
                    (true, Some(status)) => status,
                    _ => "valid",
                };
                let mut response = json_reply(status, &json!({"status": account_status}));
                response
                    .headers_mut()
                    .insert("Location", account_url.parse().unwrap());
                response
            }
            "/new-order" => {
                let payload = payload.unwrap();
                state.names = payload["identifiers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|identifier| identifier["value"].as_str().unwrap().to_owned())
                    .collect();
                state.profile = payload["profile"].as_str().unwrap_or("absent").to_owned();
                state.valid = vec![state.script.authorizations_valid; state.names.len()];
                state.failed = vec![None; state.names.len()];
                state.csr = None;
                state.orders_sent = 0;
                if state.script.invalid_from_the_start {
                    for index in 0..state.names.len() {
                        state.failed[index] = Some(format!(
                            "fetching /.well-known/acme-challenge/{}: timeout",
                            token(index)
                        ));
                    }
                }
                let order_url = self.url(&state, "order", "/order/1");
                let mut response = json_reply(StatusCode::CREATED, &self.order(&state, false));
                state.orders_sent += 1;
                response
                    .headers_mut()
                    .insert("Location", order_url.parse().unwrap());
                response
            }
            "/order/1" => {
                let processing = state.csr.is_some() && state.script.processing_polls > 0;
                if processing {
                    state.script.processing_polls -= 1;
                }
                let mut response = json_reply(StatusCode::OK, &self.order(&state, !processing));
                state.orders_sent += 1;
                if processing {
                    let value = if state.script.retry_after_date {
                        http_date(SystemTime::now() + Duration::from_secs(1))
                    } else {
                        "0".to_owned()
                    };
                    response
                        .headers_mut()
                        .insert("Retry-After", value.parse().unwrap());
                }
                response
            }
            "/finalize/1" => {
                let csr = payload.unwrap()["csr"].as_str().unwrap().to_owned();
                if state.script.finalize_failures > 0 {
                    state.script.finalize_failures -= 1;
                    return problem(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "serverInternal",
                        "try again",
                    );
                }
                if state.script.finalize_not_ready > 0 {
                    state.script.finalize_not_ready -= 1;
                    return problem(StatusCode::FORBIDDEN, "orderNotReady", "not ready");
                }
                state.csr = Some(URL_SAFE_NO_PAD.decode(csr).unwrap());
                let done = state.script.processing_polls == 0;
                json_reply(StatusCode::OK, &self.order(&state, done))
            }
            "/cert/1" => {
                let spki = csr_spki(state.csr.as_ref().unwrap());
                reply(StatusCode::OK, "application/pem-certificate-chain", {
                    let mut spec = CertSpec::mtc(&spki, &state.names);
                    if state.script.starts_in > 0 {
                        spec.not_before = common::unix_now() + state.script.starts_in;
                    }
                    if let Some(valid_for) = state.script.valid_for {
                        spec.not_after = spec.not_before + valid_for;
                    }
                    spec.pem().into_bytes()
                })
            }
            _ => {
                let index = |prefix: &str| -> Option<usize> {
                    path.strip_prefix(prefix).and_then(|rest| rest.parse().ok())
                };
                if let Some(index) = index("/authz/") {
                    return json_reply(StatusCode::OK, &self.authorization(&state, index));
                }
                let Some(index) = index("/chall/") else {
                    return problem(StatusCode::NOT_FOUND, "malformed", "no such resource");
                };
                if state.script.challenge_unavailable > 0 {
                    state.script.challenge_unavailable -= 1;
                    let mut response =
                        problem(StatusCode::SERVICE_UNAVAILABLE, "serverInternal", "busy");
                    response
                        .headers_mut()
                        .insert("Retry-After", "0".parse().unwrap());
                    return response;
                }
                // The response must already be in place.
                let file = self
                    .webroot
                    .join(".well-known/acme-challenge")
                    .join(token(index));
                let served = std::fs::read_to_string(&file).unwrap_or_default();
                state.key_authorizations.push(served.clone());
                if state.script.challenge_refused_with_secrets {
                    return problem(
                        StatusCode::FORBIDDEN,
                        "unauthorized",
                        &format!("token {} answered \"{served}\"", token(index)),
                    );
                }
                if state.script.challenge_repeats_secrets {
                    state.failed[index] = Some(format!(
                        "fetched /.well-known/acme-challenge/{} and got \"{served}\"\u{1b}[31m",
                        token(index)
                    ));
                } else if served.is_empty() {
                    state.failed[index] = Some("the challenge file is missing".into());
                } else {
                    state.valid[index] = true;
                }
                json_reply(
                    StatusCode::OK,
                    &self.authorization(&state, index)["challenges"][1],
                )
            }
        }
    }
}

/// IMF-fixdate (RFC 9110 §5.6.7).
fn http_date(time: SystemTime) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let since = time.duration_since(SystemTime::UNIX_EPOCH).unwrap();
    let date = der::DateTime::from_unix_duration(Duration::from_secs(since.as_secs())).unwrap();
    let weekday = DAYS[usize::try_from((since.as_secs() / 86_400) % 7).unwrap()];
    format!(
        "{weekday}, {:02} {} {} {:02}:{:02}:{:02} GMT",
        date.day(),
        MONTHS[usize::from(date.month()) - 1],
        date.year(),
        date.hour(),
        date.minutes(),
        date.seconds()
    )
}

/// One scripted server with its own webroot and configuration directory.
struct Run {
    mock: Arc<Mock>,
    root: PathBuf,
    webroot: tempfile::TempDir,
    config: tempfile::TempDir,
    task: tokio::task::JoinHandle<()>,
    _scratch: tempfile::TempDir,
}

impl Drop for Run {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Run {
    async fn start(mut script: Script) -> Self {
        if script.profiles.is_empty() {
            script.profiles = vec!["mtc"];
        }
        let scratch = common::private_tempdir();
        let webroot = common::private_tempdir();
        let pki = Pki::post_quantum();
        let root = pki.write_root(scratch.path());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mock = Arc::new(Mock {
            base: format!("https://127.0.0.1:{port}"),
            webroot: webroot.path().to_owned(),
            state: Mutex::new(State {
                script,
                ..State::default()
            }),
        });
        let acceptor = TlsAcceptor::from(pki.pq_server_config());
        let task = tokio::spawn({
            let mock = Arc::clone(&mock);
            async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    {
                        let mut state = mock.state.lock().unwrap();
                        if state.csr.is_some() && state.script.drops_after_finalize > 0 {
                            state.script.drops_after_finalize -= 1;
                            continue;
                        }
                    }
                    let (acceptor, mock) = (acceptor.clone(), Arc::clone(&mock));
                    tokio::spawn(async move {
                        let Ok(stream) = acceptor.accept(stream).await else {
                            return;
                        };
                        let service = service_fn(move |request| {
                            let mock = Arc::clone(&mock);
                            async move { Ok::<_, std::convert::Infallible>(mock.handle(request).await) }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        });
        Self {
            mock,
            root,
            webroot,
            config: common::private_tempdir(),
            task,
            _scratch: scratch,
        }
    }

    fn options(&self, names: &[&str]) -> CertonlyOptions {
        let mut options = common::options(
            &format!("{}/directory", self.mock.base),
            &self.root,
            self.config.path(),
            names,
        );
        options.method = Http01Method::Webroot {
            path: self.webroot.path().to_owned(),
        };
        options
    }

    fn requests(&self) -> Vec<Recorded> {
        self.mock.state.lock().unwrap().requests.clone()
    }

    fn posts_to(&self, path: &str) -> Vec<Recorded> {
        self.requests()
            .into_iter()
            .filter(|request| request.path == path)
            .collect()
    }

    fn challenge_files(&self) -> usize {
        std::fs::read_dir(self.webroot.path().join(".well-known/acme-challenge"))
            .map(Iterator::count)
            .unwrap_or(0)
    }

    fn assert_nothing_installed(&self) {
        assert!(
            find_files(self.config.path(), KEY_FILE).is_empty(),
            "a key was left"
        );
        assert!(
            find_files(self.config.path(), CHAIN_FILE).is_empty(),
            "a chain was left"
        );
        assert_eq!(self.challenge_files(), 0, "a challenge file was left");
    }
}

fn installed(config: &Path, name: &str) -> bool {
    config.join("live").join(name).join(KEY_FILE).is_file()
        && config.join("live").join(name).join(CHAIN_FILE).is_file()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_follow_rfc_8555() {
    let run = Run::start(Script {
        processing_polls: 2,
        retry_after_date: true,
        ..Script::default()
    })
    .await;
    let names = ["a.example.test", "b.example.test"];
    let mut options = run.options(&names);
    options.email = Some("ops@example.test".into());

    certonly(&options).await.unwrap();
    assert!(installed(run.config.path(), "a.example.test"));

    let requests = run.requests();
    let account_url = format!("{}/acct/1", run.mock.base);
    let mut nonces = HashSet::new();
    for request in &requests {
        assert_eq!(request.method, Method::POST);
        assert_eq!(
            request.content_type.as_deref(),
            Some("application/jose+json")
        );
        assert_eq!(
            request.user_agent.as_deref(),
            Some(concat!("certark/", env!("CARGO_PKG_VERSION")))
        );
        assert_eq!(request.protected["alg"], "ES256");
        assert_eq!(
            request.protected["url"],
            json!(format!("{}{}", run.mock.base, request.path)),
            "the protected url is the request URL"
        );
        assert!(
            nonces.insert(request.protected["nonce"].as_str().unwrap().to_owned()),
            "a nonce was reused"
        );
        if request.path == "/new-acct" {
            assert!(request.protected.get("kid").is_none());
            assert_eq!(request.protected["jwk"]["kty"], "EC");
        } else {
            assert!(request.protected.get("jwk").is_none());
            assert_eq!(request.protected["kid"], json!(account_url));
        }
    }

    // One account, with agreement and one mailto contact.
    let accounts = run.posts_to("/new-acct");
    assert_eq!(accounts.len(), 1);
    assert_eq!(
        accounts[0].payload,
        Some(json!({"termsOfServiceAgreed": true, "contact": ["mailto:ops@example.test"]}))
    );

    // The profile is always named.
    let orders = run.posts_to("/new-order");
    assert_eq!(orders.len(), 1);
    assert_eq!(
        orders[0].payload,
        Some(json!({
            "identifiers": [
                {"type": "dns", "value": "a.example.test"},
                {"type": "dns", "value": "b.example.test"}
            ],
            "profile": "mtc"
        }))
    );

    // POST-as-GET has an empty payload; a challenge response is `{}`.
    for request in &requests {
        let read = request.path.starts_with("/authz/")
            || request.path == "/order/1"
            || request.path == "/cert/1";
        if read {
            assert_eq!(request.payload, None, "{} is POST-as-GET", request.path);
        }
        if request.path.starts_with("/chall/") {
            assert_eq!(request.payload, Some(json!({})));
        }
    }
    assert_eq!(
        run.posts_to("/cert/1")[0].accept.as_deref(),
        Some("application/pem-certificate-chain")
    );
    assert!(
        run.posts_to("/order/1").len() >= 3,
        "the order was polled while processing"
    );

    // Each response was in place before the server was told to look, was
    // exactly the key authorization, and is gone now.
    let key_pem =
        std::fs::read_to_string(find_files(run.config.path(), "account_key.pem").remove(0))
            .unwrap();
    let thumbprint = AccountKey::from_pkcs8_pem(AccountKeyType::Es256, &key_pem)
        .unwrap()
        .thumbprint();
    let served = run.mock.state.lock().unwrap().key_authorizations.clone();
    assert_eq!(
        served,
        [
            format!("{}.{thumbprint}", token(0)),
            format!("{}.{thumbprint}", token(1))
        ]
    );
    assert_eq!(run.challenge_files(), 0);

    // The CSR was for a new ML-DSA-65 key, not the account key.
    let csr = run.mock.state.lock().unwrap().csr.clone().unwrap();
    assert_eq!(
        csr_key_algorithm(&csr).to_string(),
        "2.16.840.1.101.3.4.3.18"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_nonce_is_retried_three_times() {
    let run = Run::start(Script {
        bad_nonces: 3,
        ..Script::default()
    })
    .await;
    certonly(&run.options(&[NAME])).await.unwrap();
    let accounts = run.posts_to("/new-acct");
    assert_eq!(
        accounts.len(),
        4,
        "three refusals and the request that worked"
    );
    let nonces: HashSet<_> = accounts
        .iter()
        .map(|request| request.protected["nonce"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(nonces.len(), 4, "no nonce was used twice");
    // No nonce was fetched between the attempts, so the nonce the previous
    // answer carried is the one the refusal carried.
    assert_eq!(
        run.mock.state.lock().unwrap().nonce_requests,
        1,
        "one fresh nonce, at the start"
    );
    for request in &accounts[1..] {
        assert_eq!(
            request.protected["nonce"],
            json!(request.previous_nonce),
            "each retry used the nonce the refusal carried"
        );
    }

    let run = Run::start(Script {
        bad_nonces: 4,
        ..Script::default()
    })
    .await;
    let err = certonly(&run.options(&[NAME])).await.unwrap_err();
    assert_eq!(err.acme_kind(), Some("badNonce"), "{err}");
    assert_eq!(run.posts_to("/new-acct").len(), 4, "no fifth attempt");
    run.assert_nothing_installed();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_key_without_a_record_is_looked_up() {
    // The first run stops after the key is written and before the account
    // is recorded.
    let run = Run::start(Script {
        bad_nonces: 4,
        ..Script::default()
    })
    .await;
    certonly(&run.options(&[NAME])).await.unwrap_err();
    let key_file = find_files(run.config.path(), "account_key.pem").remove(0);
    let key_before = std::fs::read(&key_file).unwrap();
    assert!(find_files(run.config.path(), "account.json").is_empty());

    // The next run asks for the account of that key, finds none, and
    // registers the same key.
    certonly(&run.options(&[NAME])).await.unwrap();
    assert_eq!(
        std::fs::read(&key_file).unwrap(),
        key_before,
        "the key was kept"
    );
    let accounts = run.posts_to("/new-acct");
    let last_two: Vec<_> = accounts[accounts.len() - 2..]
        .iter()
        .map(|request| request.payload.clone().unwrap())
        .collect();
    assert_eq!(
        last_two,
        [
            json!({"onlyReturnExisting": true}),
            json!({"termsOfServiceAgreed": true})
        ]
    );

    // If the server knows the key, the record is restored without a new
    // registration, and without --agree-tos.
    std::fs::remove_file(find_files(run.config.path(), "account.json").remove(0)).unwrap();
    run.mock.state.lock().unwrap().script.account_exists = true;
    let before = run.posts_to("/new-acct").len();
    let mut options = run.options(&[NAME]);
    options.agree_tos = false;
    certonly(&options).await.unwrap();
    let accounts = run.posts_to("/new-acct");
    assert_eq!(accounts.len(), before + 1);
    assert_eq!(
        accounts[before].payload,
        Some(json!({"onlyReturnExisting": true}))
    );
    assert_eq!(find_files(run.config.path(), "account.json").len(), 1);

    // After that the account is used without asking again.
    certonly(&run.options(&[NAME])).await.unwrap();
    assert_eq!(run.posts_to("/new-acct").len(), before + 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_valid_authorization_needs_no_challenge() {
    let run = Run::start(Script {
        authorizations_valid: true,
        ..Script::default()
    })
    .await;
    certonly(&run.options(&[NAME])).await.unwrap();
    assert!(installed(run.config.path(), NAME));
    assert!(
        run.posts_to("/chall/0").is_empty(),
        "no challenge response was sent"
    );
    assert!(run.mock.state.lock().unwrap().key_authorizations.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_busy_validator_and_a_failed_finalize_are_retried() {
    let run = Run::start(Script {
        challenge_unavailable: 2,
        finalize_failures: 1,
        ..Script::default()
    })
    .await;
    certonly(&run.options(&[NAME])).await.unwrap();
    assert!(installed(run.config.path(), NAME));
    assert_eq!(
        run.posts_to("/chall/0").len(),
        3,
        "two 503 answers, then accepted"
    );
    let finalizes = run.posts_to("/finalize/1");
    assert_eq!(finalizes.len(), 2);
    assert_eq!(
        finalizes[0].payload, finalizes[1].payload,
        "the retry sent the same CSR"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_redirect_is_an_error() {
    for path in [
        "/directory",
        "/new-acct",
        "/new-order",
        "/authz/0",
        "/order/1",
    ] {
        let run = Run::start(Script {
            redirect: Some(path),
            ..Script::default()
        })
        .await;
        let err = certonly(&run.options(&[NAME])).await.unwrap_err();
        assert!(matches!(err, Error::Protocol(_)), "{path}: {err}");
        if path != "/directory" {
            assert!(err.to_string().contains("redirect"), "{path}: {err}");
        }
        assert_eq!(
            run.mock.state.lock().unwrap().redirects,
            1,
            "{path}: the request was not repeated"
        );
        run.assert_nothing_installed();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn urls_on_another_origin_are_refused() {
    for kind in [
        "account",
        "order",
        "authz",
        "challenge",
        "finalize",
        "certificate",
    ] {
        for http in [false, true] {
            let run = Run::start(Script {
                foreign: Some(kind),
                foreign_is_http: http,
                ..Script::default()
            })
            .await;
            let err = certonly(&run.options(&[NAME])).await.unwrap_err();
            assert!(
                matches!(err, Error::Protocol(_)),
                "{kind} http={http}: {err}"
            );
            let expected = if http { "only https" } else { "another origin" };
            assert!(
                err.to_string().contains(expected),
                "{kind} http={http}: {err}"
            );
            run.assert_nothing_installed();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secrets_in_a_problem_document_are_not_shown() {
    // Once as the `error` member of a failed challenge, once as the body
    // of an HTTP error answer: the two are handled by different code.
    for embedded in [true, false] {
        let run = Run::start(Script {
            challenge_repeats_secrets: embedded,
            challenge_refused_with_secrets: !embedded,
            ..Script::default()
        })
        .await;
        let err = certonly(&run.options(&[NAME])).await.unwrap_err();
        let text = format!("{err}\n{err:?}");
        let served = run.mock.state.lock().unwrap().key_authorizations.clone();
        assert_eq!(served.len(), 1);
        assert!(
            served[0].starts_with(&token(0)),
            "the server saw the response"
        );
        assert!(
            !text.contains(&served[0]),
            "the key authorization is shown: {text}"
        );
        assert!(!text.contains(&token(0)), "the token is shown: {text}");
        assert!(text.contains("[redacted]"), "{text}");
        assert!(
            !text.contains('\u{1b}'),
            "a control character is shown: {text:?}"
        );
        if embedded {
            assert!(text.contains(NAME), "{text}");
        } else {
            assert_eq!(err.acme_kind(), Some("unauthorized"), "{text}");
        }
        run.assert_nothing_installed();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_profile_and_key_type_follow_the_directory() {
    // Let's Encrypt staging's list: one MTC profile certark knows.
    let lets_encrypt = ["classic", "mtcshortlived", "shortlived", "tlsserver"];
    let run = Run::start(Script {
        profiles: lets_encrypt.to_vec(),
        ..Script::default()
    })
    .await;
    certonly(&run.options(&[NAME])).await.unwrap();
    assert_eq!(
        run.posts_to("/new-order")[0].payload.as_ref().unwrap()["profile"],
        "mtcshortlived"
    );
    let csr = run.mock.state.lock().unwrap().csr.clone().unwrap();
    assert_eq!(
        csr_key_algorithm(&csr).to_string(),
        "2.16.840.1.101.3.4.3.17",
        "ML-DSA-44"
    );

    // Two MTC profiles: certark does not guess.
    let run = Run::start(Script {
        profiles: vec!["mtc", "mtcshortlived"],
        ..Script::default()
    })
    .await;
    let err = certonly(&run.options(&[NAME])).await.unwrap_err();
    assert!(matches!(err, Error::Usage(_)), "{err}");
    assert!(err.to_string().contains("--profile"), "{err}");
    assert!(
        run.requests().is_empty(),
        "nothing was sent after the directory was read"
    );
    assert!(find_files(run.config.path(), "account_key.pem").is_empty());
    let mut options = run.options(&[NAME]);
    options.profile = Some("mtc".into());
    certonly(&options).await.unwrap();
    assert_eq!(
        run.posts_to("/new-order")[0].payload.as_ref().unwrap()["profile"],
        "mtc"
    );

    // No MTC profile at all.
    let run = Run::start(Script {
        profiles: vec!["classic", "tlsserver"],
        ..Script::default()
    })
    .await;
    let err = certonly(&run.options(&[NAME])).await.unwrap_err();
    assert!(matches!(err, Error::Usage(_)), "{err}");
    assert!(run.requests().is_empty());

    // A server that applies another profile than the one asked for.
    let run = Run::start(Script {
        echo_profile: Some("classic"),
        ..Script::default()
    })
    .await;
    let err = certonly(&run.options(&[NAME])).await.unwrap_err();
    assert!(err.to_string().contains("applied another profile"), "{err}");
    assert!(
        !err.to_string().contains("classic"),
        "the server's text is shown: {err}"
    );
    run.assert_nothing_installed();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_terms_means_no_agreement_is_needed_or_sent() {
    let run = Run::start(Script {
        no_terms: true,
        ..Script::default()
    })
    .await;
    let mut options = run.options(&[NAME]);
    options.agree_tos = false;
    certonly(&options).await.unwrap();
    assert_eq!(run.posts_to("/new-acct")[0].payload, Some(json!({})));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_order_that_never_finishes_times_out() {
    let run = Run::start(Script {
        processing_polls: usize::MAX,
        ..Script::default()
    })
    .await;
    let mut options = run.options(&[NAME]);
    options.timing.deadline = Duration::from_secs(1);
    let err = certonly(&options).await.unwrap_err();
    assert!(matches!(err, Error::Timeout(_)), "{err}");
    run.assert_nothing_installed();
}

/// `SIGINT` and `SIGTERM` stop a run: the challenge file is removed, no key
/// is left, and the lock is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signal_stops_the_run_and_cleans_up() {
    use rustix::process::{Pid, Signal, kill_process};

    for signal in [Signal::INT, Signal::TERM] {
        let run = Run::start(Script {
            challenge_hangs: true,
            ..Script::default()
        })
        .await;
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_certark"))
            .arg("--config-dir")
            .arg(run.config.path())
            .args([
                "certonly",
                "--server",
                &format!("{}/directory", run.mock.base),
            ])
            .arg("--ca-root")
            .arg(&run.root)
            .arg("--webroot")
            .arg("-w")
            .arg(run.webroot.path())
            .args(["-d", NAME, "--agree-tos"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();

        // Wait until the challenge response is in place and the run is
        // waiting for the server.
        let started = std::time::Instant::now();
        while run.challenge_files() == 0 {
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "no challenge file appeared"
            );
            assert!(child.try_wait().unwrap().is_none(), "certark exited early");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        kill_process(Pid::from_child(&child), signal).unwrap();
        let output = tokio::task::spawn_blocking(move || child.wait_with_output())
            .await
            .unwrap()
            .unwrap();

        assert_eq!(output.status.code(), Some(1), "{signal:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("certark: interrupted"),
            "{signal:?}: {stderr}"
        );
        run.assert_nothing_installed();
        certark::store::ConfigDir::open_locked(run.config.path()).unwrap();
    }
}

/// The deadline covers the whole run, not only the waits between polls.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_answers_run_into_the_deadline() {
    let run = Run::start(Script {
        delay: Duration::from_millis(300),
        ..Script::default()
    })
    .await;
    let mut options = run.options(&[NAME]);
    options.timing.deadline = Duration::from_secs(1);
    let started = std::time::Instant::now();
    let err = certonly(&options).await.unwrap_err();
    assert!(matches!(err, Error::Timeout(_)), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    run.assert_nothing_installed();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deactivated_account_is_not_recovered() {
    // A key on disk without a record, and a server that knows the key but
    // has the account deactivated.
    let run = Run::start(Script {
        bad_nonces: 4,
        ..Script::default()
    })
    .await;
    certonly(&run.options(&[NAME])).await.unwrap_err();
    {
        let mut state = run.mock.state.lock().unwrap();
        state.script.account_exists = true;
        state.script.account_status = Some("deactivated");
    }
    let err = certonly(&run.options(&[NAME])).await.unwrap_err();
    assert!(err.to_string().contains("is deactivated"), "{err}");
    assert!(
        find_files(run.config.path(), "account.json").is_empty(),
        "nothing was recorded"
    );
    assert!(run.posts_to("/new-order").is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn order_not_ready_means_look_at_the_order_again() {
    let run = Run::start(Script {
        finalize_not_ready: 1,
        ..Script::default()
    })
    .await;
    certonly(&run.options(&[NAME])).await.unwrap();
    assert!(installed(run.config.path(), NAME));
    let paths: Vec<String> = run
        .requests()
        .into_iter()
        .map(|request| request.path)
        .collect();
    let finalizes: Vec<usize> = paths
        .iter()
        .enumerate()
        .filter_map(|(index, path)| (path == "/finalize/1").then_some(index))
        .collect();
    assert_eq!(finalizes.len(), 2);
    assert!(
        paths[finalizes[0] + 1..finalizes[1]]
            .iter()
            .any(|path| path == "/order/1"),
        "the order was read between the two finalize requests: {paths:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_order_that_changes_is_refused() {
    let run = Run::start(Script {
        order_changes: true,
        ..Script::default()
    })
    .await;
    let err = certonly(&run.options(&[NAME])).await.unwrap_err();
    assert!(matches!(err, Error::Protocol(_)), "{err}");
    assert!(err.to_string().contains("requested identifiers"), "{err}");
    assert!(
        run.posts_to("/finalize/1").is_empty(),
        "no CSR was sent for the changed order"
    );
    run.assert_nothing_installed();
}

/// A status is the server's text too. A token sent as one is not shown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_sent_as_a_status_is_not_shown() {
    let run = Run::start(Script {
        status_is_the_token: true,
        ..Script::default()
    })
    .await;
    let err = certonly(&run.options(&[NAME])).await.unwrap_err();
    let text = format!("{err}\n{err:?}");
    assert!(!text.contains(&token(0)), "the token is shown: {text}");
    assert!(text.contains("a status certark does not know"), "{text}");
    run.assert_nothing_installed();
}

/// A token is kept out of the message from the first time it is seen, not
/// only once certark has answered the challenge.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_in_an_authorization_that_starts_invalid_is_not_shown() {
    let run = Run::start(Script {
        invalid_from_the_start: true,
        ..Script::default()
    })
    .await;
    let err = certonly(&run.options(&[NAME])).await.unwrap_err();
    let text = format!("{err}\n{err:?}");
    assert!(text.contains("is invalid"), "{text}");
    assert!(text.contains("[redacted]"), "{text}");
    assert!(!text.contains(&token(0)), "the token is shown: {text}");
    assert!(
        run.mock.state.lock().unwrap().key_authorizations.is_empty(),
        "no challenge was answered"
    );
    run.assert_nothing_installed();
}

/// The deadline is for obtaining the certificate. One that is already
/// downloaded and checked is not thrown away while certark waits for its
/// validity to start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_deadline_does_not_discard_an_obtained_certificate() {
    let run = Run::start(Script {
        starts_in: 4,
        ..Script::default()
    })
    .await;
    let mut options = run.options(&[NAME]);
    options.timing.deadline = Duration::from_secs(2);
    let started = std::time::Instant::now();
    certonly(&options).await.unwrap();
    assert!(
        started.elapsed() > Duration::from_secs(2),
        "the deadline passed during the wait"
    );
    assert!(installed(run.config.path(), NAME));
    assert_eq!(run.posts_to("/new-order").len(), 1);
}

/// The chain is checked against the clock again after the wait. A
/// certificate that has ended by the time it could be installed is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_certificate_that_ends_during_the_wait_is_not_installed() {
    let run = Run::start(Script {
        starts_in: 2,
        valid_for: Some(1),
        ..Script::default()
    })
    .await;
    let err = certonly(&run.options(&[NAME])).await.unwrap_err();
    assert!(matches!(err, Error::Certificate(_)), "{err}");
    assert!(err.to_string().contains("expired"), "{err}");
    run.assert_nothing_installed();
}

/// Once the CSR is accepted the CA may have issued, and the key is only in
/// memory: a server that is busy for a moment must not cost the certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_busy_server_after_finalize_does_not_lose_the_certificate() {
    for path in ["/order/1", "/cert/1"] {
        let run = Run::start(Script {
            processing_polls: 1,
            busy_after_finalize: Some((path, 2)),
            busy_nonces_after_finalize: 2,
            drops_after_finalize: 2,
            ..Script::default()
        })
        .await;
        certonly(&run.options(&[NAME])).await.unwrap();
        assert!(installed(run.config.path(), NAME), "{path}");
        assert_eq!(run.posts_to("/new-order").len(), 1, "{path}");
        assert_eq!(run.posts_to("/finalize/1").len(), 1, "{path}");
        assert!(run.posts_to(path).len() >= 3, "{path}");
    }
}

/// A server that stays busy ends the run at the deadline, with the server's
/// answer as the reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_stays_busy_is_reported() {
    let run = Run::start(Script {
        busy_after_finalize: Some(("/cert/1", usize::MAX)),
        ..Script::default()
    })
    .await;
    let mut options = run.options(&[NAME]);
    options.timing.deadline = Duration::from_secs(2);
    let err = certonly(&options).await.unwrap_err();
    assert!(
        matches!(err, Error::Acme { status: 503, .. } | Error::Timeout(_)),
        "{err}"
    );
    assert!(run.posts_to("/cert/1").len() > 1, "the read was repeated");
    run.assert_nothing_installed();
}

/// A killed run cannot remove its challenge file. The server may offer the
/// same token again, and the next run must get past that file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_challenge_file_of_a_killed_run_does_not_block_the_next() {
    let run = Run::start(Script {
        challenge_hangs: true,
        ..Script::default()
    })
    .await;
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_certark"))
        .arg("--config-dir")
        .arg(run.config.path())
        .args(["certonly", "--server"])
        .arg(format!("{}/directory", run.mock.base))
        .arg("--ca-root")
        .arg(&run.root)
        .args(["--webroot", "-w"])
        .arg(run.webroot.path())
        .args(["-d", NAME, "--agree-tos"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let file = run
        .webroot
        .path()
        .join(".well-known/acme-challenge")
        .join(token(0));
    let started = std::time::Instant::now();
    while !std::fs::read(&file).is_ok_and(|held| held.len() > token(0).len()) {
        assert!(started.elapsed() < Duration::from_secs(30), "no file");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(run.challenge_files(), 1, "the killed run left its file");

    run.mock.state.lock().unwrap().script.challenge_hangs = false;
    certonly(&run.options(&[NAME])).await.unwrap();
    assert!(installed(run.config.path(), NAME));
    assert_eq!(run.challenge_files(), 0);
}

/// Only certark's own response is replaced: a file with other content, or a
/// symlink, at the token's name stays, and the run stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_foreign_file_at_the_token_is_not_replaced() {
    for link in [false, true] {
        let run = Run::start(Script::default()).await;
        let directory = run.webroot.path().join(".well-known/acme-challenge");
        std::fs::create_dir_all(&directory).unwrap();
        let file = directory.join(token(0));
        if link {
            let target = run.webroot.path().join("target");
            std::fs::write(&target, "").unwrap();
            std::os::unix::fs::symlink(&target, &file).unwrap();
        } else {
            std::fs::write(&file, "something else").unwrap();
        }
        let err = certonly(&run.options(&[NAME])).await.unwrap_err();
        assert!(matches!(err, Error::Io { .. }), "{err}");
        assert!(!err.to_string().contains(&token(0)), "{err}");
        assert!(file.symlink_metadata().is_ok(), "the file is still there");
        assert!(run.posts_to("/chall/0").is_empty());
    }
}

/// The certificate is installed before the summary is printed, so a full or
/// closed stdout is no failure of the run.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_stdout_does_not_fail_an_installed_certificate() {
    let run = Run::start(Script::default()).await;
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_certark"));
    command
        .arg("--config-dir")
        .arg(run.config.path())
        .args(["certonly", "--server"])
        .arg(format!("{}/directory", run.mock.base))
        .arg("--ca-root")
        .arg(&run.root)
        .args(["--webroot", "-w"])
        .arg(run.webroot.path())
        .args(["-d", NAME, "--agree-tos"])
        .stdout(full);
    let output = tokio::task::spawn_blocking(move || command.output())
        .await
        .unwrap()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("could not be written"), "{stderr}");
    assert!(installed(run.config.path(), NAME));
}
