//! `arkavo-acme`: an ACME client for Merkle Tree Certificates.
//!
//! One run of [`issue`] creates or reuses an account, orders DNS names under a
//! certificate profile, answers `http-01`, makes a new ML-DSA subscriber key
//! and PKCS#10 request, and writes the key and the certificate chain.

mod account;
mod acme;
pub mod cli;
mod csr;
pub mod error;
mod files;
mod http;
mod http01;
mod tls;

use std::path::PathBuf;
use std::time::Duration;

use tokio::time::Instant;

pub use cli::{Cli, Command, IssueArgs, KeyType};
pub use error::{AcmeProblem, AcmeSubproblem, Error};

/// File name of the subscriber private key in `--out-dir`.
pub const KEY_FILE: &str = "privkey.pem";
/// File name of the certificate chain in `--out-dir`.
pub const CHAIN_FILE: &str = "fullchain.pem";

/// What a successful [`issue`] run produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    /// Subscriber private key (PKCS#8 PEM, mode 0600).
    pub key_path: PathBuf,
    /// Certificate chain as the server sent it (PEM).
    pub chain_path: PathBuf,
    /// Account URL.
    pub account_url: String,
    /// Whether this run created the account.
    pub account_created: bool,
    /// Order URL.
    pub order_url: String,
    /// Profile the server reports for the order, when it reports one.
    pub profile: Option<String>,
}

/// Checks `requested` against the profiles the directory lists in `meta.profiles`.
///
/// Without a request no profile is sent and the server applies its default, so
/// a server without profiles works. A requested profile must be listed.
///
/// # Errors
/// Returns [`Error::Usage`] when the profile is not one the server lists.
pub fn select_profile(
    requested: Option<&str>,
    advertised: &[String],
) -> Result<Option<String>, Error> {
    let Some(requested) = requested else {
        return Ok(None);
    };
    if advertised.iter().any(|name| name == requested) {
        return Ok(Some(requested.to_owned()));
    }
    Err(Error::Usage(if advertised.is_empty() {
        format!("--profile {requested}: the server lists no profiles; leave --profile out")
    } else {
        format!(
            "--profile {requested}: not offered by the server (offered: {})",
            advertised.join(", ")
        )
    }))
}

/// Lower-cases the names and drops repeats, keeping the order given.
fn normalize_names(domains: &[String]) -> Result<Vec<String>, Error> {
    let mut names: Vec<String> = Vec::new();
    for domain in domains {
        let name = domain.trim().to_ascii_lowercase();
        if name.is_empty() || name.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(Error::Usage(format!("--domain {domain:?}: not a DNS name")));
        }
        if !names.contains(&name) {
            names.push(name);
        }
    }
    Ok(names)
}

/// Runs a parsed command line.
///
/// # Errors
/// See [`issue`].
pub async fn run(cli: Cli) -> Result<Issued, Error> {
    match cli.command {
        Command::Issue(args) => issue(&args).await,
    }
}

/// Obtains a certificate as `arkavo-acme issue` does.
///
/// # Errors
/// Fails on a rejected flag, an unusable file, a TLS or connection failure, an
/// ACME problem document, a failed authorization, or when `--timeout` passes.
/// Nothing is written to `--out-dir` unless the certificate was downloaded.
pub async fn issue(args: &IssueArgs) -> Result<Issued, Error> {
    let deadline = acme::Deadline {
        at: Instant::now() + Duration::from_secs(args.timeout),
        seconds: args.timeout,
    };
    match tokio::time::timeout_at(deadline.at, issue_before(args, deadline)).await {
        Ok(result) => result,
        Err(_) => Err(Error::Timeout {
            seconds: args.timeout,
            waiting_for: "talking to the server",
        }),
    }
}

async fn issue_before(args: &IssueArgs, deadline: acme::Deadline) -> Result<Issued, Error> {
    if !args.server.starts_with("https://") {
        return Err(Error::Usage(format!(
            "--server {}: must be an https URL",
            args.server
        )));
    }
    let names = normalize_names(&args.domains)?;
    let key_path = args.out_dir.join(KEY_FILE);
    let chain_path = args.out_dir.join(CHAIN_FILE);
    std::fs::create_dir_all(&args.out_dir).map_err(|err| Error::io(&args.out_dir, err))?;
    files::check_target(&key_path)?;
    files::check_target(&chain_path)?;

    let tls = tls::client_config(args.server_root.as_deref())?;
    let http = http::HttpsClient::new(tls);

    let mut solver = match &args.webroot {
        Some(root) => http01::Solver::Webroot(http01::Webroot::new(root)?),
        None => http01::Solver::Standalone(
            http01::Standalone::bind(args.http01_listen.unwrap_or(cli::DEFAULT_HTTP01_LISTEN))
                .await?,
        ),
    };
    let result = order(args, &names, http, &mut solver, deadline).await;
    // Whatever happened, the listener is closed or the challenge files are
    // removed before anything else. When the deadline cuts this function
    // short instead, dropping the solver does the same.
    solver.shutdown().await;
    let (session, profile, obtained) = result?;

    // Each file is replaced in one step, the pair is not. Key first, so the
    // new chain is never on disk without its key.
    files::write_atomic(&key_path, obtained.key_pem.as_bytes(), files::PRIVATE_MODE)?;
    files::write_atomic(
        &chain_path,
        obtained.chain_pem.as_bytes(),
        files::PUBLIC_MODE,
    )?;
    Ok(Issued {
        key_path,
        chain_path,
        account_url: session.account_url().to_owned(),
        account_created: session.created,
        order_url: obtained.order_url,
        profile: obtained.profile.or(profile),
    })
}

async fn order(
    args: &IssueArgs,
    names: &[String],
    http: http::HttpsClient,
    solver: &mut http01::Solver,
    deadline: acme::Deadline,
) -> Result<(acme::Session, Option<String>, acme::Obtained), Error> {
    let registration = acme::Registration {
        contacts: &args.contact,
        agree_tos: args.agree_tos,
    };
    let session =
        acme::Session::open(http, &args.server, &args.account_file, &registration).await?;
    let profile = select_profile(args.profile.as_deref(), &session.profiles())?;
    let obtained = session
        .obtain(names, profile.as_deref(), args.key_type, solver, deadline)
        .await?;
    Ok((session, profile, obtained))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::{Error, normalize_names, select_profile};

    fn usage(result: Result<Option<String>, Error>) -> String {
        match result {
            Err(Error::Usage(text)) => text,
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn no_request_sends_no_profile() {
        assert_eq!(select_profile(None, &[]).expect("none"), None);
        assert_eq!(select_profile(None, &["mtc".into()]).expect("none"), None);
    }

    #[test]
    fn a_listed_profile_is_selected() {
        let offered = ["mtc".to_owned(), "mtcshortlived".to_owned()];
        assert_eq!(
            select_profile(Some("mtcshortlived"), &offered).expect("listed"),
            Some("mtcshortlived".to_owned())
        );
    }

    #[test]
    fn an_unlisted_profile_is_refused_with_the_offered_ones() {
        let offered = ["mtc".to_owned(), "mtcshortlived".to_owned()];
        assert_eq!(
            usage(select_profile(Some("classic"), &offered)),
            "--profile classic: not offered by the server (offered: mtc, mtcshortlived)"
        );
        // Names are compared exactly.
        assert!(select_profile(Some("MTC"), &offered).is_err());
        assert!(select_profile(Some(""), &offered).is_err());
    }

    #[test]
    fn a_profile_for_a_server_without_profiles_is_refused() {
        assert_eq!(
            usage(select_profile(Some("mtc"), &[])),
            "--profile mtc: the server lists no profiles; leave --profile out"
        );
    }

    #[test]
    fn names_are_lower_cased_and_deduplicated() {
        let names = normalize_names(&[
            "A.Example.Test".into(),
            "b.example.test".into(),
            "a.example.test".into(),
        ])
        .expect("names");
        assert_eq!(names, ["a.example.test", "b.example.test"]);
        for bad in ["", " ", "a b.example.test", "a\n.example.test"] {
            assert!(
                matches!(normalize_names(&[bad.into()]), Err(Error::Usage(_))),
                "{bad:?}"
            );
        }
    }
}
