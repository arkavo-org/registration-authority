//! Command line of `arkavo-acme`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// Address the standalone `http-01` listener binds when `--http01-listen` is not given.
pub const DEFAULT_HTTP01_LISTEN: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 80);
/// Default overall deadline of one `issue` run, in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 300;

/// ACME client for Merkle Tree Certificates.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "arkavo-acme",
    version,
    about = "ACME client for Merkle Tree Certificates"
)]
pub struct Cli {
    /// What to do.
    #[command(subcommand)]
    pub command: Command,
}

/// Subcommands.
#[derive(Debug, Clone, Subcommand)]
pub enum Command {
    /// Obtain a certificate: account, order, http-01, ML-DSA key and CSR, download.
    Issue(IssueArgs),
}

/// ML-DSA parameter set of the subscriber key (FIPS 204).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum KeyType {
    /// ML-DSA-44.
    #[value(name = "ml-dsa-44")]
    MlDsa44,
    /// ML-DSA-65.
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    /// ML-DSA-87.
    #[value(name = "ml-dsa-87")]
    MlDsa87,
}

/// Flags of `arkavo-acme issue`.
#[derive(Debug, Clone, Args)]
pub struct IssueArgs {
    /// ACME directory URL (https).
    #[arg(long, value_name = "URL")]
    pub server: String,
    /// PEM root certificate(s) to trust for the ACME server's own TLS, instead
    /// of the platform trust store. For a server under a private root.
    #[arg(long, value_name = "PEM")]
    pub server_root: Option<PathBuf>,
    /// DNS name to put in the certificate. Repeat for more names.
    #[arg(long = "domain", short = 'd', value_name = "NAME", required = true)]
    pub domains: Vec<String>,
    /// Certificate profile to order. Must be one the directory lists in
    /// `meta.profiles`. Without it the server picks its default.
    #[arg(long, value_name = "NAME")]
    pub profile: Option<String>,
    /// ML-DSA parameter set of the subscriber key.
    #[arg(long, value_enum, default_value = "ml-dsa-65", value_name = "TYPE")]
    pub key_type: KeyType,
    /// Account credentials file. Created (mode 0600) with a new account when
    /// missing, reused otherwise. Holds the account private key.
    #[arg(long, value_name = "FILE")]
    pub account_file: PathBuf,
    /// Contact URL for a new account, e.g. `mailto:ops@example.com`. Repeatable.
    #[arg(long, value_name = "URL")]
    pub contact: Vec<String>,
    /// Agree to the server's terms of service when creating an account.
    #[arg(long)]
    pub agree_tos: bool,
    /// Address the standalone http-01 listener binds (default: 0.0.0.0:80).
    #[arg(long, value_name = "ADDR", conflicts_with = "webroot")]
    pub http01_listen: Option<SocketAddr>,
    /// Serve http-01 from this web root instead of listening: the response is
    /// written to `<DIR>/.well-known/acme-challenge/<token>` and removed afterwards.
    #[arg(long, value_name = "DIR")]
    pub webroot: Option<PathBuf>,
    /// Directory that receives `privkey.pem` (mode 0600) and `fullchain.pem`.
    #[arg(long, value_name = "DIR")]
    pub out_dir: PathBuf,
    /// Overall deadline for the run, in seconds.
    #[arg(
        long,
        value_name = "SECS",
        default_value_t = DEFAULT_TIMEOUT_SECS,
        value_parser = clap::value_parser!(u64).range(5..=3600)
    )]
    pub timeout: u64,
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::path::Path;

    use clap::{CommandFactory as _, Parser as _};

    use super::{Cli, Command, DEFAULT_HTTP01_LISTEN, IssueArgs, KeyType};

    const REQUIRED: [&str; 10] = [
        "arkavo-acme",
        "issue",
        "--server",
        "https://ra.example.test/acme/directory",
        "--account-file",
        "account.json",
        "--out-dir",
        "out",
        "-d",
        "a.example.test",
    ];

    fn parse(extra: &[&str]) -> Result<IssueArgs, clap::Error> {
        let args = REQUIRED.iter().chain(extra.iter());
        Cli::try_parse_from(args).map(|cli| match cli.command {
            Command::Issue(args) => args,
        })
    }

    #[test]
    fn command_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn defaults() {
        let args = parse(&[]).expect("parse");
        assert_eq!(args.server, "https://ra.example.test/acme/directory");
        assert_eq!(args.domains, ["a.example.test"]);
        assert_eq!(args.key_type, KeyType::MlDsa65);
        assert_eq!(args.timeout, 300);
        assert_eq!(args.account_file, Path::new("account.json"));
        assert_eq!(args.out_dir, Path::new("out"));
        assert!(args.profile.is_none());
        assert!(args.server_root.is_none());
        assert!(args.http01_listen.is_none());
        assert!(args.webroot.is_none());
        assert!(args.contact.is_empty());
        assert!(!args.agree_tos);
        assert_eq!(DEFAULT_HTTP01_LISTEN.to_string(), "0.0.0.0:80");
    }

    #[test]
    fn every_flag() {
        let args = parse(&[
            "--domain",
            "b.example.test",
            "--profile",
            "mtc",
            "--key-type",
            "ml-dsa-87",
            "--server-root",
            "root.pem",
            "--contact",
            "mailto:ops@example.test",
            "--agree-tos",
            "--http01-listen",
            "127.0.0.1:8080",
            "--timeout",
            "60",
        ])
        .expect("parse");
        assert_eq!(args.domains, ["a.example.test", "b.example.test"]);
        assert_eq!(args.profile.as_deref(), Some("mtc"));
        assert_eq!(args.key_type, KeyType::MlDsa87);
        assert_eq!(args.server_root.as_deref(), Some(Path::new("root.pem")));
        assert_eq!(args.contact, ["mailto:ops@example.test"]);
        assert!(args.agree_tos);
        assert_eq!(
            args.http01_listen.map(|addr| addr.to_string()).as_deref(),
            Some("127.0.0.1:8080")
        );
        assert_eq!(args.timeout, 60);
        assert_eq!(
            parse(&["--key-type", "ml-dsa-44"]).expect("44").key_type,
            KeyType::MlDsa44
        );
    }

    #[test]
    fn rejects_bad_values() {
        for extra in [
            &["--key-type", "ecdsa-p256"][..],
            &["--key-type", "ml-dsa-66"],
            &["--timeout", "0"],
            &["--timeout", "3601"],
            &["--http01-listen", "localhost"],
            &["--http01-listen", "127.0.0.1:80", "--webroot", "/srv/www"],
            &["--no-such-flag"],
        ] {
            assert!(parse(extra).is_err(), "{extra:?}");
        }
    }

    #[test]
    fn requires_server_account_file_out_dir_and_a_domain() {
        for missing in ["--server", "--account-file", "--out-dir", "-d"] {
            let mut args: Vec<&str> = REQUIRED.to_vec();
            let at = args.iter().position(|a| *a == missing).expect("present");
            args.drain(at..at + 2);
            assert!(Cli::try_parse_from(&args).is_err(), "{missing}");
        }
        assert!(Cli::try_parse_from(["arkavo-acme"]).is_err());
    }

    #[test]
    fn webroot_alone_is_accepted() {
        let args = parse(&["--webroot", "/srv/www"]).expect("parse");
        assert_eq!(args.webroot.as_deref(), Some(Path::new("/srv/www")));
    }
}
