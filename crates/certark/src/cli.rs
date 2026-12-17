//! Command line. The command and flag names are certbot's where the
//! behaviour matches.

use std::net::IpAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::error::{Error, Result};
use crate::keys::{AccountKeyType, SubscriberKeyType};
use crate::run::{CertonlyOptions, Http01Method, Timing};

/// Default configuration directory.
pub const DEFAULT_CONFIG_DIR: &str = "/etc/certark";
/// Environment variable that overrides the default configuration directory.
pub const CONFIG_DIR_ENV: &str = "CERTARK_CONFIG_DIR";

/// `certark` command line.
#[derive(Debug, Parser)]
#[command(
    name = "certark",
    version,
    about = "ACME client for Merkle Tree Certificates"
)]
pub struct Cli {
    /// Directory for accounts, keys and certificates
    /// [default: $CERTARK_CONFIG_DIR, or /etc/certark].
    #[arg(long, global = true, value_name = "DIR")]
    pub config_dir: Option<PathBuf>,
    /// Print debug output.
    #[arg(short, long, global = true, conflicts_with = "quiet")]
    pub verbose: bool,
    /// Print warnings and errors only.
    #[arg(short, long, global = true)]
    pub quiet: bool,
    /// What to do.
    #[command(subcommand)]
    pub command: Command,
}

/// A certark command.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Obtain a Merkle Tree Certificate and install the key and chain.
    Certonly(Box<CertonlyArgs>),
    /// List the certificates certark manages and when they expire.
    Certificates(CertificatesArgs),
}

/// Flags of `certark certonly`.
#[derive(Debug, Args)]
pub struct CertonlyArgs {
    /// ACME directory URL (https).
    #[arg(long, value_name = "URL")]
    pub server: String,
    /// PEM root for a private issuer. Selects post-quantum-only TLS
    /// (arkavo-ra). Without it certark uses the operating system's roots.
    #[arg(long, value_name = "PATH")]
    pub ca_root: Option<PathBuf>,
    /// DNS name for the certificate. Repeat for more names.
    #[arg(short = 'd', long = "domain", value_name = "NAME", required = true)]
    pub domains: Vec<String>,
    /// Answer http-01 with certark's own listener.
    #[arg(long, conflicts_with_all = ["webroot", "webroot_path"])]
    pub standalone: bool,
    /// Answer http-01 by writing files under --webroot-path.
    #[arg(long, requires = "webroot_path")]
    pub webroot: bool,
    /// Address for the standalone listener [default: both [::] and 0.0.0.0].
    #[arg(long = "http-01-address", value_name = "ADDR", requires = "standalone")]
    pub http_01_address: Option<IpAddr>,
    /// Port for the standalone listener. The server always connects to
    /// port 80, so another port needs forwarding.
    #[arg(
        long = "http-01-port",
        value_name = "PORT",
        default_value_t = 80,
        requires = "standalone"
    )]
    pub http_01_port: u16,
    /// Document root of the web server that serves the names.
    #[arg(short = 'w', long, value_name = "DIR", requires = "webroot")]
    pub webroot_path: Option<PathBuf>,
    /// ACME profile [default: the MTC profile the server advertises].
    #[arg(long, value_name = "NAME")]
    pub profile: Option<String>,
    /// Certificate key type: ml-dsa-44, ml-dsa-65 or ml-dsa-87
    /// [default: ml-dsa-65 for mtc, ml-dsa-44 for mtcshortlived].
    #[arg(long, value_name = "TYPE")]
    pub key_type: Option<SubscriberKeyType>,
    /// Account key type: es256, ml-dsa-44, ml-dsa-65 or ml-dsa-87
    /// [default: the existing account, or es256].
    #[arg(long, value_name = "TYPE")]
    pub account_key_type: Option<AccountKeyType>,
    /// Agree to the server's terms of service when registering.
    #[arg(long)]
    pub agree_tos: bool,
    /// Contact email address for a new account.
    #[arg(short = 'm', long, value_name = "ADDR")]
    pub email: Option<String>,
    /// Name of the certificate on disk [default: the first --domain].
    #[arg(long, value_name = "NAME")]
    pub cert_name: Option<String>,
}

/// Flags of `certark certificates`.
#[derive(Debug, Args)]
pub struct CertificatesArgs {
    /// Show only this certificate.
    #[arg(long, value_name = "NAME")]
    pub cert_name: Option<String>,
}

impl Cli {
    /// The configuration directory: `--config-dir`, else
    /// `CERTARK_CONFIG_DIR`, else `/etc/certark`.
    #[must_use]
    pub fn config_dir(&self) -> PathBuf {
        self.config_dir
            .clone()
            .or_else(|| {
                std::env::var_os(CONFIG_DIR_ENV)
                    .filter(|value| !value.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_DIR))
    }
}

impl CertonlyArgs {
    /// Turns the flags into options for [`crate::certonly`].
    ///
    /// # Errors
    /// Fails unless exactly one of `--standalone` and `--webroot` is given.
    pub fn into_options(self, config_dir: PathBuf) -> Result<CertonlyOptions> {
        let method = match (self.standalone, self.webroot, self.webroot_path) {
            (true, false, None) => Http01Method::Standalone {
                address: self.http_01_address,
                port: self.http_01_port,
            },
            (false, true, Some(path)) => Http01Method::Webroot { path },
            _ => {
                return Err(Error::Usage(
                    "choose one of --standalone, or --webroot with --webroot-path".into(),
                ));
            }
        };
        Ok(CertonlyOptions {
            config_dir,
            server: self.server,
            ca_root: self.ca_root,
            domains: self.domains,
            method,
            profile: self.profile,
            key_type: self.key_type,
            account_key_type: self.account_key_type,
            agree_tos: self.agree_tos,
            email: self.email,
            cert_name: self.cert_name,
            timing: Timing::default(),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use clap::{CommandFactory, Parser};

    use super::{Cli, Command};
    use crate::keys::{AccountKeyType, SubscriberKeyType};
    use crate::run::Http01Method;

    fn certonly(args: &[&str]) -> Result<crate::run::CertonlyOptions, String> {
        let mut full = vec!["certark", "certonly"];
        full.extend_from_slice(args);
        let cli = Cli::try_parse_from(full).map_err(|e| e.to_string())?;
        let dir = cli.config_dir();
        match cli.command {
            Command::Certonly(args) => args.into_options(dir).map_err(|e| e.to_string()),
            Command::Certificates(_) => Err("wrong command".into()),
        }
    }

    #[test]
    fn command_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn arkavo_example_parses() {
        let options = certonly(&[
            "--config-dir",
            "/tmp/c",
            "--server",
            "https://ra.example.net/acme/directory",
            "--ca-root",
            "/etc/arkavo/ra-root.pem",
            "--standalone",
            "-d",
            "svc.example.net",
            "--key-type",
            "ml-dsa-87",
            "--account-key-type",
            "ml-dsa-65",
            "--agree-tos",
            "-m",
            "ops@example.net",
        ])
        .unwrap();
        assert_eq!(options.key_type, Some(SubscriberKeyType::MlDsa87));
        assert_eq!(options.account_key_type, Some(AccountKeyType::MlDsa65));
        assert!(options.agree_tos);
        assert!(matches!(
            options.method,
            Http01Method::Standalone {
                address: None,
                port: 80
            }
        ));
    }

    #[test]
    fn lets_encrypt_example_parses() {
        let options = certonly(&[
            "--server",
            "https://acme-staging-v02.api.letsencrypt.org/directory",
            "--webroot",
            "-w",
            "/var/www/html",
            "-d",
            "www.example.com",
            "-d",
            "example.com",
            "--agree-tos",
        ])
        .unwrap();
        assert!(options.ca_root.is_none());
        assert_eq!(options.domains.len(), 2);
        assert!(matches!(options.method, Http01Method::Webroot { .. }));
    }

    #[test]
    fn exactly_one_http01_method_is_required() {
        let base = ["--server", "https://a.example/d", "-d", "a.example.test"];
        assert!(certonly(&base).is_err());
        let mut both = base.to_vec();
        both.extend_from_slice(&["--standalone", "--webroot", "-w", "/x"]);
        assert!(certonly(&both).is_err());
        let mut webroot_without_path = base.to_vec();
        webroot_without_path.push("--webroot");
        assert!(certonly(&webroot_without_path).is_err());
        let mut bad_key = base.to_vec();
        bad_key.extend_from_slice(&["--standalone", "--key-type", "rsa2048"]);
        assert!(certonly(&bad_key).is_err());
    }
}
