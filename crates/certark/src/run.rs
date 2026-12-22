//! `certark certonly`: obtain one certificate and install the key and chain.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::time::Instant;

use crate::acme::types::{Authorization, Order};
use crate::acme::{Account, AcmeClient, ChallengeAnswer};
use crate::chain;
use crate::error::{Error, Result};
use crate::http::HttpClient;
use crate::http01::{Responder, Standalone, Webroot};
use crate::keys::{AccountKey, AccountKeyType, SubscriberKey, SubscriberKeyType};
use crate::names::{normalize_names, validate_cert_name};
use crate::profile::{resolve_key_type, resolve_profile};
use crate::secret::{KeyAuthorization, Redactor, Token};
use crate::store::{AccountDir, CHAIN_FILE, ConfigDir, KEY_FILE, Lineage, LineageMeta};
use crate::tls;
use crate::url::AcmeUrl;

const FINALIZE_ATTEMPTS: usize = 3;

/// How `http-01` is answered.
#[derive(Clone, Debug)]
pub enum Http01Method {
    /// certark listens itself.
    Standalone {
        /// Address to bind. `None` binds `[::]` and `0.0.0.0`.
        address: Option<IpAddr>,
        /// Port to bind.
        port: u16,
    },
    /// certark writes files under a web server's document root.
    Webroot {
        /// The document root.
        path: PathBuf,
    },
}

/// Deadlines and polling intervals.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// Longest time one run may take to obtain a certificate, from start
    /// to the downloaded and checked chain.
    pub deadline: Duration,
    /// Wait between polls when the server names none.
    pub default_poll: Duration,
    /// Shortest wait between polls, whatever the server says.
    pub min_poll: Duration,
    /// Longest wait between polls, whatever the server says.
    pub max_poll: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            deadline: Duration::from_secs(10 * 60),
            default_poll: Duration::from_secs(2),
            min_poll: Duration::from_millis(500),
            max_poll: Duration::from_secs(30),
        }
    }
}

/// What `certonly` needs to know.
#[derive(Clone, Debug)]
pub struct CertonlyOptions {
    /// The configuration directory.
    pub config_dir: PathBuf,
    /// ACME directory URL.
    pub server: String,
    /// Root for a private issuer. Selects post-quantum-only TLS.
    pub ca_root: Option<PathBuf>,
    /// The names for the certificate.
    pub domains: Vec<String>,
    /// How `http-01` is answered.
    pub method: Http01Method,
    /// ACME profile, if not the server's one MTC profile.
    pub profile: Option<String>,
    /// Subscriber key type, if not the profile's default.
    pub key_type: Option<SubscriberKeyType>,
    /// Account key type, if not the existing account's or ES256.
    pub account_key_type: Option<AccountKeyType>,
    /// The user agrees to the terms of service.
    pub agree_tos: bool,
    /// Contact address for a new account.
    pub email: Option<String>,
    /// Certificate name on disk, if not the first name.
    pub cert_name: Option<String>,
    /// Deadlines and polling intervals.
    pub timing: Timing,
}

/// The result of a successful run.
#[derive(Clone, Debug)]
pub struct Issued {
    /// The certificate name on disk.
    pub cert_name: String,
    /// The names in the certificate.
    pub names: Vec<String>,
    /// The leaf's `notAfter`, as time since the Unix epoch.
    pub not_after: Duration,
    /// The version directory that is now live, for example `0002`.
    pub version: String,
    /// Stable path of the chain.
    pub chain_path: PathBuf,
    /// Stable path of the private key.
    pub key_path: PathBuf,
}

/// Obtains a Merkle Tree Certificate and installs the key and chain as one
/// pair. Running it again reuses the account, creates a new subscriber key
/// and replaces the pair.
///
/// `SIGINT`, `SIGTERM` or the deadline stops the run: challenge files this
/// run created are removed and no partial pair is left. The deadline is
/// for obtaining the certificate; once the chain has been checked, only a
/// signal stops the wait for its validity to start, and the install itself
/// runs to the end.
///
/// # Errors
/// Fails without changing the installed pair if any step fails.
pub async fn certonly(options: &CertonlyOptions) -> Result<Issued> {
    // Set once the certificate is downloaded and checked. What is left is
    // bounded (a wait of at most the allowed clock difference, then the
    // install), and the deadline must not throw away a good certificate.
    let obtained = AtomicBool::new(false);
    let mut run = std::pin::pin!(run(options, &obtained));
    let mut signal = std::pin::pin!(interrupted());
    let mut deadline = std::pin::pin!(tokio::time::sleep(options.timing.deadline));
    let mut timed = true;
    loop {
        // In this order every time: a signal or a passed deadline that is
        // already there when the run could go on wins over the run.
        tokio::select! {
            biased;
            () = &mut signal => return Err(Error::Interrupted),
            () = &mut deadline, if timed => {
                if !obtained.load(Ordering::Relaxed) {
                    return Err(Error::Timeout("before the certificate was obtained".into()));
                }
                timed = false;
            }
            outcome = &mut run => return outcome,
        }
    }
    // On a signal or at the deadline `run` is dropped: the webroot
    // responder removes its files and an unpublished staging directory is
    // deleted, both in `Drop`. The last step, from writing the new version
    // to switching the link, has no await and so is never cut short.
}

/// How much validity a certificate must have left when it is installed.
/// One with less would replace a working certificate only to expire.
const INSTALL_MARGIN: Duration = Duration::from_secs(60);

/// The longest certark waits for a certificate's validity to start: the
/// clock difference the chain check allows, and a margin.
const MAX_VALIDITY_WAIT: Duration = Duration::from_secs(6 * 60);

async fn interrupted() {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut interrupt), Ok(mut terminate)) = (
        signal(SignalKind::interrupt()),
        signal(SignalKind::terminate()),
    ) else {
        return std::future::pending().await;
    };
    tokio::select! {
        _ = interrupt.recv() => {}
        _ = terminate.recv() => {}
    }
}

async fn run(options: &CertonlyOptions, obtained: &AtomicBool) -> Result<Issued> {
    let pace = Pace {
        timing: options.timing,
        deadline: Instant::now() + options.timing.deadline,
    };
    let names = normalize_names(&options.domains)?;
    let cert_name = match &options.cert_name {
        Some(name) => name.clone(),
        None => names.first().cloned().unwrap_or_default(),
    };
    validate_cert_name(&cert_name)?;
    if let Some(email) = &options.email {
        check_email(email)?;
    }
    let server = AcmeUrl::parse(&options.server)?;
    let tls = match &options.ca_root {
        Some(root) => tls::pq_config(root)?,
        None => tls::public_config()?,
    };

    let config = ConfigDir::open_locked(&options.config_dir)?;
    let lineage = config.lineage(&cert_name)?;
    check_same_lineage(&lineage, &cert_name, &server, &names)?;

    let redactor = Redactor::default();
    let mut client =
        AcmeClient::connect(HttpClient::new(tls), server.clone(), redactor.clone()).await?;
    let profile = resolve_profile(&client.directory().profiles, options.profile.as_deref())?;
    let key_type = resolve_key_type(&profile, options.key_type)?;
    tracing::info!(server = %server.canonical(), profile = %profile, key_type = key_type.as_str(), "requesting a certificate");

    let account = account(&mut client, &config.accounts(&server)?, options).await?;

    // RFC 8555 §11.1: the certificate key is never the account key.
    let subscriber = SubscriberKey::generate(key_type)?;
    if account.key.has_public_key(subscriber.public_key()) {
        return Err(Error::Key(
            "the new certificate key equals the account key".into(),
        ));
    }
    let csr = subscriber.csr_der(&names)?;

    // Opened before the order so that a port in use costs no order.
    let mut responder = match &options.method {
        Http01Method::Standalone { address, port } => {
            Responder::Standalone(Standalone::bind(*address, *port)?)
        }
        Http01Method::Webroot { path } => Responder::Webroot(Webroot::open(path)?),
    };

    let (order_url, order) = client.new_order(&account, &names, &profile).await?;
    let authorized = authorize(
        &mut client,
        &account,
        &order,
        &names,
        &mut responder,
        &redactor,
        &pace,
    )
    .await;
    responder.cleanup();
    drop(responder);
    authorized?;

    let certificate_url = finalize(
        &mut client,
        &account,
        &order_url,
        &csr,
        (&names, &profile),
        &pace,
    )
    .await?;
    // The certificate exists now and its key only in memory: a read that
    // fails for a moment must not throw both away.
    let pem = pace
        .read("downloading the certificate", async || {
            client.certificate(&account, &certificate_url).await
        })
        .await?;
    chain::validate(&pem, subscriber.public_key(), &names, SystemTime::now())?;
    if Instant::now() >= pace.deadline {
        return Err(Error::Timeout("before the certificate was obtained".into()));
    }
    obtained.store(true, Ordering::Relaxed);

    // A certificate whose validity starts a little ahead of this host's
    // clock is installed when it starts, not before: until then it would
    // replace a working certificate with one that clients refuse. The
    // chain is checked again against the clock after every wait, so the
    // certificate that is installed is valid at that moment, whatever the
    // clock did and however short its validity is.
    // The whole wait is bounded too, in case the clock keeps moving back.
    let give_up = Instant::now() + MAX_VALIDITY_WAIT;
    let leaf = loop {
        let now = SystemTime::now();
        let leaf = chain::validate(&pem, subscriber.public_key(), &names, now)?;
        let now = now.duration_since(UNIX_EPOCH).unwrap_or_default();
        if leaf.not_before <= now {
            break leaf;
        }
        if Instant::now() >= give_up {
            return Err(Error::Certificate(
                "the certificate's validity has still not started".into(),
            ));
        }
        // Never past the bound, whatever the clock says is left.
        let wait = (leaf.not_before.saturating_sub(now) + Duration::from_secs(1))
            .min(give_up.saturating_duration_since(Instant::now()));
        tracing::info!(
            seconds = wait.as_secs(),
            "the certificate is not valid yet; waiting before installing it"
        );
        tokio::time::sleep(wait).await;
    };

    let meta = LineageMeta {
        directory: server.canonical(),
        profile,
        key_type: key_type.as_str().to_owned(),
        names: names.clone(),
        not_after: chain::format_time(leaf.not_after),
    };
    let previous = lineage.current_version()?;
    let staging = lineage.stage(&subscriber.to_pkcs8_pem()?)?;
    staging.write_chain(&pem, &meta)?;
    let published = staging.publish(&lineage)?;
    // Writing and syncing the version took time, and the clock may have
    // moved. It is read once more: the certificate must have started and
    // must have `INSTALL_MARGIN` left, which covers the switch that follows
    // (a new link and one rename).
    if let Err(err) = chain::validate_for_install(
        &pem,
        subscriber.public_key(),
        &names,
        SystemTime::now(),
        INSTALL_MARGIN,
    ) {
        if let Err(discard) = lineage.discard(published) {
            tracing::warn!(error = %discard, "the unused version could not be removed");
        }
        return Err(err);
    }
    lineage.switch(&published)?;
    let mut keep = vec![published.version()];
    if let Some(previous) = &previous {
        keep.push(previous);
    }
    if let Err(err) = lineage.prune(&keep) {
        tracing::warn!(error = %err, "the certificate is installed, but an old version could not be removed");
    }

    let live = config.live_path(&cert_name);
    Ok(Issued {
        cert_name,
        names,
        not_after: leaf.not_after,
        version: published.version().to_owned(),
        chain_path: live.join(CHAIN_FILE),
        key_path: live.join(KEY_FILE),
    })
}

fn check_email(email: &str) -> Result<()> {
    let address = email.strip_prefix("mailto:").unwrap_or(email);
    // Only characters that need no percent-encoding in a `mailto:` URI
    // (RFC 6068 §2), so the address goes into the URI as it is.
    let plain = |part: &str, extra: &[u8]| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
    };
    let valid = address.len() <= 254
        && matches!(
            address.split_once('@'),
            Some((local, domain)) if plain(local, b"._+-") && plain(domain, b".-")
        );
    if valid {
        Ok(())
    } else {
        Err(Error::Usage("--email is not one email address".into()))
    }
}

/// A certificate name keeps its issuer and its names. Replacing either
/// under the same name would hand a deployed service a certificate it was
/// not configured for.
fn check_same_lineage(
    lineage: &Lineage,
    cert_name: &str,
    server: &AcmeUrl,
    names: &[String],
) -> Result<()> {
    let Some(existing) = lineage.current_meta()? else {
        return Ok(());
    };
    if existing.directory != server.canonical() {
        return Err(Error::Usage(format!(
            "certificate `{cert_name}` was issued by {}; use another --cert-name for this server",
            existing.directory
        )));
    }
    let mut old = existing.names.clone();
    let mut new = names.to_vec();
    old.sort();
    new.sort();
    if old != new {
        return Err(Error::Usage(format!(
            "certificate `{cert_name}` is for {}; use another --cert-name for a different set of names",
            existing.names.join(", ")
        )));
    }
    Ok(())
}

/// Loads the account for this issuer or registers one.
///
/// The key is written before the server is asked, so a crash between the
/// two never loses a registered key; a key without a record is looked up
/// with `onlyReturnExisting` on the next run.
async fn account(
    client: &mut AcmeClient,
    accounts: &AccountDir,
    options: &CertonlyOptions,
) -> Result<Account> {
    // Without the flag: the registered account if there is exactly one.
    // A key the server never accepted does not count as an account.
    let key_type = match options.account_key_type {
        Some(key_type) => key_type,
        None => match accounts.registered_key_types()?.as_slice() {
            [] => AccountKeyType::Es256,
            [only] => *only,
            several => {
                let list: Vec<&str> = several.iter().map(|t| t.as_str()).collect();
                return Err(Error::Usage(format!(
                    "this server has accounts with several key types ({}); choose one with --account-key-type",
                    list.join(", ")
                )));
            }
        },
    };
    let existing_key = match accounts.existing_key_types()?.contains(&key_type) {
        true => accounts.slot(key_type)?.load_key()?,
        false => None,
    };
    if let Some(key) = existing_key {
        let slot = accounts.slot(key_type)?;
        if let Some(meta) = slot.load_meta()? {
            let url = client.check_url(&meta.account_url)?;
            tracing::debug!(key_type = key_type.as_str(), "using the existing account");
            return Ok(Account { key, url });
        }
        if let Some(url) = client.find_account(&key).await? {
            slot.save_meta(&url)?;
            tracing::info!("recovered the account for the existing account key");
            return Ok(Account { key, url });
        }
        require_agreement(client, options)?;
        let url = client
            .create_account(&key, options.agree_tos, options.email.as_deref())
            .await?;
        slot.save_meta(&url)?;
        return Ok(Account { key, url });
    }
    require_agreement(client, options)?;
    let slot = accounts.slot(key_type)?;
    let key = AccountKey::generate(key_type)?;
    slot.save_key(&key)?;
    let url = client
        .create_account(&key, options.agree_tos, options.email.as_deref())
        .await?;
    slot.save_meta(&url)?;
    tracing::info!(key_type = key_type.as_str(), "registered a new account");
    Ok(Account { key, url })
}

/// certark never prompts. Where the server publishes terms of service, a
/// new account needs `--agree-tos`.
fn require_agreement(client: &AcmeClient, options: &CertonlyOptions) -> Result<()> {
    match (&client.directory().terms_of_service, options.agree_tos) {
        (Some(terms), false) => Err(Error::Usage(format!(
            "registering an account means agreeing to the terms of service at {terms}; read them and run again with --agree-tos"
        ))),
        _ => Ok(()),
    }
}

struct Pace {
    timing: Timing,
    deadline: Instant,
}

impl Pace {
    /// Waits before the next poll: what the server asked for, kept within
    /// the configured bounds, and never past the deadline.
    async fn wait(&self, retry_after: Option<Duration>, doing: &str) -> Result<()> {
        let wait = retry_after.unwrap_or(self.timing.default_poll).clamp(
            self.timing.min_poll,
            self.timing.max_poll.max(self.timing.min_poll),
        );
        if Instant::now() + wait >= self.deadline {
            return Err(Error::Timeout(format!("while {doing}")));
        }
        tokio::time::sleep(wait).await;
        Ok(())
    }

    /// Repeats a read (POST-as-GET, which changes nothing on the server)
    /// that failed for a reason that can pass: a transport error or a `5xx`
    /// answer. Other failures, and the last one before the deadline, are
    /// returned as they are.
    async fn read<T>(&self, doing: &str, mut read: impl AsyncFnMut() -> Result<T>) -> Result<T> {
        loop {
            match read().await {
                Err(err) if is_transient(&err) => {
                    tracing::warn!(error = %err, "failed while {doing}; trying again");
                    if self.wait(None, doing).await.is_err() {
                        return Err(err);
                    }
                }
                outcome => return outcome,
            }
        }
    }
}

/// Answers `http-01` for every authorization that is not already valid.
async fn authorize(
    client: &mut AcmeClient,
    account: &Account,
    order: &Order,
    names: &[String],
    responder: &mut Responder,
    redactor: &Redactor,
    pace: &Pace,
) -> Result<()> {
    if order.status == "invalid" {
        return Err(Error::Protocol(format!(
            "the new order is invalid: {}",
            client.describe_problem(order.error.as_ref())
        )));
    }
    let thumbprint = account.key.thumbprint();
    for raw in &order.authorizations {
        let url = client.check_url(raw)?;
        let (authorization, _) = pace
            .read("reading the authorization", async || {
                client.authorization(account, &url).await
            })
            .await?;
        let name = authorization.identifier.value.to_ascii_lowercase();
        if authorization.identifier.kind != "dns" || !names.contains(&name) {
            return Err(Error::Protocol(
                "the server asked to authorize a name that was not requested".into(),
            ));
        }
        match authorization.status.as_str() {
            "valid" => {
                tracing::debug!(name = %name, "already authorized");
                continue;
            }
            "pending" => {}
            _ => return Err(authorization_failed(client, &name, &authorization)),
        }
        let challenge = authorization
            .challenges
            .iter()
            .find(|challenge| challenge.kind == "http-01")
            .ok_or_else(|| {
                Error::Protocol(format!("the server offers no http-01 challenge for {name}"))
            })?;
        let token = Token::parse(challenge.token.as_deref().unwrap_or_default())?;
        let key_authorization = KeyAuthorization::new(&token, &thumbprint);
        redactor.add(token.as_str());
        redactor.add(key_authorization.as_str());
        let challenge_url = client.check_url(&challenge.url)?;

        // The response is in place before the server is told to look.
        responder.provision(&token, &key_authorization)?;
        tracing::info!(name = %name, "answering the http-01 challenge");
        loop {
            match client.respond_to_challenge(account, &challenge_url).await? {
                ChallengeAnswer::Accepted => break,
                ChallengeAnswer::RetryAfter(retry_after) => {
                    tracing::info!(name = %name, "the server could not validate yet; retrying");
                    pace.wait(retry_after, "waiting for the server to validate")
                        .await?;
                }
            }
        }
        loop {
            let (authorization, retry_after) = pace
                .read("waiting for the authorization", async || {
                    client.authorization(account, &url).await
                })
                .await?;
            match authorization.status.as_str() {
                "valid" => break,
                "pending" | "processing" => {
                    pace.wait(retry_after, "waiting for the authorization")
                        .await?;
                }
                _ => return Err(authorization_failed(client, &name, &authorization)),
            }
        }
        tracing::info!(name = %name, "authorized");
    }
    Ok(())
}

fn authorization_failed(client: &AcmeClient, name: &str, authorization: &Authorization) -> Error {
    let reason = authorization
        .challenges
        .iter()
        .find_map(|challenge| challenge.error.as_ref());
    Error::Protocol(format!(
        "authorization of {name} is {}: {}",
        crate::secret::status_word(&authorization.status),
        client.describe_problem(reason)
    ))
}

/// Sends the CSR and waits for the certificate URL. A retry sends the same
/// CSR bytes.
async fn finalize(
    client: &mut AcmeClient,
    account: &Account,
    order_url: &AcmeUrl,
    csr: &[u8],
    (names, profile): (&[String], &str),
    pace: &Pace,
) -> Result<AcmeUrl> {
    let mut attempts = 0;
    let mut answer: Option<(Order, Option<Duration>)> = None;
    loop {
        let (order, retry_after) = match answer.take() {
            Some(answer) => answer,
            None => {
                pace.read("waiting for the certificate", async || {
                    client.order(account, order_url).await
                })
                .await?
            }
        };
        // Every copy of the order must still be the order that was placed.
        crate::acme::check_order(&order, names, profile)?;
        match order.status.as_str() {
            "valid" => {
                let raw = order.certificate.as_deref().ok_or_else(|| {
                    Error::Protocol("the order is valid but names no certificate".into())
                })?;
                return client.check_url(raw);
            }
            "ready" => {
                if attempts == FINALIZE_ATTEMPTS {
                    return Err(Error::Protocol(
                        "the order went back to `ready` after finalize too many times".into(),
                    ));
                }
                attempts += 1;
                let raw = order
                    .finalize
                    .as_deref()
                    .ok_or_else(|| Error::Protocol("the order has no finalize URL".into()))?;
                let finalize_url = client.check_url(raw)?;
                tracing::info!("sending the certificate request");
                match client.finalize(account, &finalize_url, csr).await {
                    Ok(next) => answer = Some(next),
                    // The request may have arrived. The order says whether
                    // to send the same CSR again.
                    Err(err) if is_transient(&err) => {
                        tracing::warn!(error = %err, "finalize failed; checking the order");
                        pace.wait(None, "waiting to retry finalize").await?;
                    }
                    Err(err) => return Err(err),
                }
            }
            "pending" | "processing" => {
                pace.wait(retry_after, "waiting for the certificate")
                    .await?;
            }
            _ => {
                return Err(Error::Protocol(format!(
                    "the order is {}: {}",
                    crate::secret::status_word(&order.status),
                    client.describe_problem(order.error.as_ref())
                )));
            }
        }
    }
}

/// Failures after which the order itself says what to do next. That
/// includes `orderNotReady`: the order may have moved to `processing`
/// between the read and the finalize request.
fn is_transient(err: &Error) -> bool {
    match err {
        Error::Http(_) | Error::Timeout(_) | Error::Io { .. } => true,
        Error::Acme { status, kind, .. } => *status >= 500 || kind == "orderNotReady",
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::check_email;

    #[test]
    fn email_is_one_address() {
        for good in [
            "ops@example.net",
            "mailto:ops@example.net",
            "a.b+c@sub.example.net",
        ] {
            assert!(check_email(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "ops#east@example.net",
            "ops%40x@example.net",
            "ops&cc=x@example.net",
            "ops",
            "@example.net",
            "ops@",
            "a@b@c",
            "ops@example.net,other@example.net",
            "ops@example.net?subject=x",
            "ops @example.net",
            "ops@example.net\n",
        ] {
            assert!(check_email(bad).is_err(), "{bad:?}");
        }
    }
}
