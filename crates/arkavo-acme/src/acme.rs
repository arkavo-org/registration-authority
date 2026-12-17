//! The ACME conversation (RFC 8555).
//!
//! This is the only module that uses `instant-acme`, which signs account
//! requests with ES256 and nothing else. Nothing of it appears in this crate's
//! public types, errors or account file, so an in-crate signer for RFC 9964
//! ML-DSA account keys can take its place here.

use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use instant_acme::{
    Account, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType, HttpClient,
    Identifier, NewAccount, NewOrder, Order, OrderStatus,
};
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::time::Instant;

use crate::account::StoredAccount;
use crate::cli::KeyType;
use crate::csr;
use crate::error::{AcmeProblem, AcmeSubproblem, Error};
use crate::files;
use crate::http::HttpsClient;
use crate::http01::Solver;

/// First wait between two polls of an order.
const POLL_INITIAL: Duration = Duration::from_millis(500);
/// Longest wait between two polls: the backoff doubles up to this and stays.
const POLL_MAX: Duration = Duration::from_secs(5);

struct Transport(HttpsClient);

impl HttpClient for Transport {
    fn request(
        &self,
        request: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let client = self.0.clone();
        Box::pin(async move {
            let (parts, body) = request.into_parts();
            let body = body
                .collect()
                .await
                .unwrap_or_else(|never| match never {})
                .to_bytes();
            let response = client
                .send(http::Request::from_parts(parts, body))
                .await
                .map_err(|err| instant_acme::Error::Other(Box::new(std::io::Error::other(err))))?;
            Ok(BytesResponse::from(response.map(Full::new)))
        })
    }
}

fn problem(problem: &instant_acme::Problem) -> AcmeProblem {
    AcmeProblem {
        problem_type: problem.r#type.clone(),
        detail: problem.detail.clone(),
        status: problem.status,
        subproblems: problem
            .subproblems
            .iter()
            .map(|sub| AcmeSubproblem {
                identifier: sub
                    .identifier
                    .as_ref()
                    .map(|identifier| identifier.authorized(false).to_string()),
                problem_type: sub.r#type.clone(),
                detail: sub.detail.clone(),
            })
            .collect(),
    }
}

fn failure(context: &'static str, err: instant_acme::Error) -> Error {
    match err {
        instant_acme::Error::Api(document) => Error::Problem {
            context,
            problem: problem(&document),
        },
        other => Error::Protocol {
            context,
            message: other.to_string(),
        },
    }
}

/// An account at one ACME server.
pub(crate) struct Session {
    account: Account,
    /// Whether this run created the account.
    pub(crate) created: bool,
}

/// Options for a new account.
pub(crate) struct Registration<'a> {
    pub(crate) contacts: &'a [String],
    pub(crate) agree_tos: bool,
}

impl Session {
    /// Reuses the account in `account_file`, or creates one and stores it there.
    pub(crate) async fn open(
        http: HttpsClient,
        directory: &str,
        account_file: &Path,
        registration: &Registration<'_>,
    ) -> Result<Self, Error> {
        let builder = Account::builder_with_http(Box::new(Transport(http)));
        if let Some(stored) = StoredAccount::load(account_file, directory)? {
            let key = stored.key_pkcs8_der(account_file)?;
            let account = builder
                .from_parts(
                    stored.account_url,
                    PrivatePkcs8KeyDer::from(key),
                    directory.to_owned(),
                )
                .await
                .map_err(|err| failure("reading the directory", err))?;
            return Ok(Self {
                account,
                created: false,
            });
        }
        // Find out that the file cannot be stored before an account exists:
        // a run that registers and then fails to save would register again.
        files::check_target(account_file)?;
        files::create_parent(account_file)?;
        let contacts: Vec<&str> = registration.contacts.iter().map(String::as_str).collect();
        let (account, credentials) = builder
            .create(
                &NewAccount {
                    contact: &contacts,
                    terms_of_service_agreed: registration.agree_tos,
                    only_return_existing: false,
                },
                directory.to_owned(),
                None,
            )
            .await
            .map_err(|err| failure("creating the account", err))?;
        StoredAccount::new(
            directory,
            account.id(),
            credentials.private_key().secret_pkcs8_der(),
        )
        .save(account_file)?;
        Ok(Self {
            account,
            created: true,
        })
    }

    /// Account URL.
    pub(crate) fn account_url(&self) -> &str {
        self.account.id()
    }

    /// Profile names the directory lists in `meta.profiles`, sorted.
    pub(crate) fn profiles(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .account
            .profiles()
            .map(|profile| profile.name.to_owned())
            .collect();
        names.sort();
        names
    }

    /// Orders `names`, answers `http-01`, finalizes with a new subscriber key.
    /// Every wait ends at `deadline`.
    pub(crate) async fn obtain(
        &self,
        names: &[String],
        profile: Option<&str>,
        key_type: KeyType,
        solver: &mut Solver,
        deadline: Deadline,
    ) -> Result<Obtained, Error> {
        let identifiers: Vec<Identifier> = names.iter().cloned().map(Identifier::Dns).collect();
        let mut request = NewOrder::new(&identifiers);
        if let Some(profile) = profile {
            request = request.profile(profile);
        }
        let mut order = self
            .account
            .new_order(&request)
            .await
            .map_err(|err| failure("creating the order", err))?;
        let order_url = order.url().to_owned();
        let order_profile = order.state().profile.clone();

        answer_challenges(&mut order, solver).await?;
        let status = poll(&mut order, deadline, "waiting for validation", |status| {
            !matches!(status, OrderStatus::Pending)
        })
        .await?;
        if status == OrderStatus::Invalid {
            return Err(authorization_failure(&mut order).await);
        }

        if status != OrderStatus::Ready {
            return Err(Error::Protocol {
                context: "finalizing the order",
                message: "the order was already finalized with another key".into(),
            });
        }
        // The key stays in memory until the certificate for it has arrived.
        let subscriber = csr::generate(names, key_type)?;
        order
            .finalize_csr(&subscriber.csr_der)
            .await
            .map_err(|err| failure("finalizing the order", err))?;
        let status = poll(
            &mut order,
            deadline,
            "waiting for the certificate",
            |status| matches!(status, OrderStatus::Valid | OrderStatus::Invalid),
        )
        .await?;
        if status == OrderStatus::Invalid {
            return Err(match order.state().error.as_ref() {
                Some(document) => Error::Problem {
                    context: "waiting for the certificate",
                    problem: problem(document),
                },
                None => Error::Protocol {
                    context: "waiting for the certificate",
                    message: "the order became invalid and the server gave no reason".into(),
                },
            });
        }
        let chain_pem = order
            .certificate()
            .await
            .map_err(|err| failure("downloading the certificate", err))?
            .ok_or_else(|| Error::Protocol {
                context: "downloading the certificate",
                message: "the order is valid but has no certificate URL".into(),
            })?;
        if !chain_pem.contains("-----BEGIN CERTIFICATE-----") {
            return Err(Error::Protocol {
                context: "downloading the certificate",
                message: "the response holds no PEM certificate".into(),
            });
        }
        Ok(Obtained {
            key_pem: subscriber.key_pem,
            chain_pem,
            order_url,
            profile: order_profile,
        })
    }
}

/// What an order produced.
pub(crate) struct Obtained {
    pub(crate) key_pem: String,
    pub(crate) chain_pem: String,
    pub(crate) order_url: String,
    pub(crate) profile: Option<String>,
}

/// The moment every wait of a run ends, and the `--timeout` it came from.
#[derive(Clone, Copy)]
pub(crate) struct Deadline {
    pub(crate) at: Instant,
    pub(crate) seconds: u64,
}

fn challenge_name(kind: &ChallengeType) -> String {
    match kind {
        ChallengeType::Http01 => "http-01".into(),
        ChallengeType::Dns01 => "dns-01".into(),
        ChallengeType::TlsAlpn01 => "tls-alpn-01".into(),
        ChallengeType::Unknown(name) => name.clone(),
        other => format!("{other:?}"),
    }
}

async fn answer_challenges(order: &mut Order, solver: &mut Solver) -> Result<(), Error> {
    let mut authorizations = order.authorizations();
    while let Some(result) = authorizations.next().await {
        let mut authorization = result.map_err(|err| failure("reading an authorization", err))?;
        let identifier = authorization.identifier().to_string();
        match authorization.status {
            AuthorizationStatus::Valid => continue,
            AuthorizationStatus::Pending => {}
            _ => {
                return Err(Error::Authorization {
                    problem: first_challenge_problem(&authorization.challenges),
                    identifier,
                });
            }
        }
        let offered: Vec<String> = authorization
            .challenges
            .iter()
            .map(|challenge| challenge_name(&challenge.r#type))
            .collect();
        let Some(mut challenge) = authorization.challenge(ChallengeType::Http01) else {
            return Err(Error::Protocol {
                context: "reading an authorization",
                message: format!(
                    "{identifier}: the server offers no http-01 challenge (offered: {})",
                    offered.join(", ")
                ),
            });
        };
        solver.present(&challenge.token, challenge.key_authorization().as_str())?;
        challenge.set_ready().await.map_err(|err| match err {
            // A server that validates before it answers reports the failure here.
            instant_acme::Error::Api(document) => Error::Authorization {
                identifier: identifier.clone(),
                problem: Some(problem(&document)),
            },
            other => failure("answering the challenge", other),
        })?;
    }
    Ok(())
}

fn first_challenge_problem(challenges: &[instant_acme::Challenge]) -> Option<AcmeProblem> {
    challenges
        .iter()
        .find_map(|challenge| challenge.error.as_ref())
        .map(problem)
}

/// Names the authorization that made the order invalid, with the problem on its challenge.
async fn authorization_failure(order: &mut Order) -> Error {
    let order_problem = order.state().error.as_ref().map(problem);
    let mut authorizations = order.authorizations();
    while let Some(result) = authorizations.next().await {
        let Ok(authorization) = result else { break };
        if authorization.status == AuthorizationStatus::Valid {
            continue;
        }
        return Error::Authorization {
            identifier: authorization.identifier().to_string(),
            problem: first_challenge_problem(&authorization.challenges),
        };
    }
    match order_problem {
        Some(problem) => Error::Problem {
            context: "waiting for validation",
            problem,
        },
        None => Error::Protocol {
            context: "waiting for validation",
            message: "the order became invalid and the server gave no reason".into(),
        },
    }
}

/// Next wait: double the last one, up to [`POLL_MAX`].
fn next_delay(delay: Duration) -> Duration {
    delay.saturating_mul(2).min(POLL_MAX)
}

/// Refreshes the order until `done` accepts its status, waiting between polls
/// with a bounded backoff and giving up at the deadline.
async fn poll(
    order: &mut Order,
    deadline: Deadline,
    waiting_for: &'static str,
    done: impl Fn(OrderStatus) -> bool,
) -> Result<OrderStatus, Error> {
    let mut delay = POLL_INITIAL;
    loop {
        let state = order
            .refresh()
            .await
            .map_err(|err| failure(waiting_for, err))?;
        // An invalid order is reported by the caller, which knows what failed.
        if let Some(document) = &state.error
            && state.status != OrderStatus::Invalid
        {
            return Err(Error::Problem {
                context: waiting_for,
                problem: problem(document),
            });
        }
        if done(state.status) {
            return Ok(state.status);
        }
        if Instant::now() + delay >= deadline.at {
            return Err(Error::Timeout {
                seconds: deadline.seconds,
                waiting_for,
            });
        }
        tokio::time::sleep(delay).await;
        delay = next_delay(delay);
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::time::Duration;

    use super::{POLL_INITIAL, POLL_MAX, challenge_name, failure, next_delay};
    use crate::error::Error;

    #[test]
    fn backoff_doubles_and_is_bounded() {
        let mut delay = POLL_INITIAL;
        let mut seen = Vec::new();
        for _ in 0..6 {
            seen.push(delay.as_millis());
            delay = next_delay(delay);
        }
        assert_eq!(seen, [500, 1000, 2000, 4000, 5000, 5000]);
        assert_eq!(next_delay(Duration::MAX), POLL_MAX);
    }

    #[test]
    fn problem_documents_keep_type_detail_and_subproblems() {
        let document: instant_acme::Problem = serde_json::from_value(serde_json::json!({
            "type": "urn:ietf:params:acme:error:rejectedIdentifier",
            "detail": "not allowed",
            "status": 400,
            "subproblems": [{
                "type": "urn:ietf:params:acme:error:malformed",
                "detail": "wildcard",
                "identifier": {"type": "dns", "value": "x.example.test"},
            }],
        }))
        .expect("problem");
        match failure("creating the order", instant_acme::Error::Api(document)) {
            Error::Problem { context, problem } => {
                assert_eq!(context, "creating the order");
                assert_eq!(
                    problem.problem_type.as_deref(),
                    Some("urn:ietf:params:acme:error:rejectedIdentifier")
                );
                assert_eq!(problem.detail.as_deref(), Some("not allowed"));
                assert_eq!(problem.status, Some(400));
                assert_eq!(
                    problem.subproblems[0].identifier.as_deref(),
                    Some("x.example.test")
                );
                assert_eq!(problem.subproblems[0].detail.as_deref(), Some("wildcard"));
            }
            other => panic!("unexpected {other}"),
        }
        assert!(matches!(
            failure("x", instant_acme::Error::Str("boom")),
            Error::Protocol { context: "x", .. }
        ));
    }

    #[test]
    fn challenge_names_are_the_wire_names() {
        use instant_acme::ChallengeType;
        assert_eq!(challenge_name(&ChallengeType::Http01), "http-01");
        assert_eq!(challenge_name(&ChallengeType::Dns01), "dns-01");
        assert_eq!(challenge_name(&ChallengeType::TlsAlpn01), "tls-alpn-01");
        assert_eq!(
            challenge_name(&ChallengeType::Unknown("x-01".into())),
            "x-01"
        );
    }
}
