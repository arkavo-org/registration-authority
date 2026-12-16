//! Process flags and optional TOML configuration for `arkavo-ra`.
//!
//! Configuration may be supplied via `--config <PATH>` (strict TOML with
//! unknown fields rejected) and overridden selectively via CLI flags.

use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use clap::Parser;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::ca::{DEFAULT_CLIENT_KID, derive_ca_audience, validate_ca_audience, validate_client_kid};
use crate::error::RaError;
use crate::http01::IpCidr;
use crate::serve::{DEFAULT_LANDMARK_RETRY_AFTER, MAX_LANDMARK_RETRY_AFTER};

/// Default ACME listener bind address.
pub const DEFAULT_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8444);
/// Default external ACME base URL.
pub const DEFAULT_EXTERNAL_BASE: &str = "https://127.0.0.1:8444";
/// Default MTC CA Trust Anchor ID (dotted `RELATIVE-OID`).
pub const DEFAULT_CA_TRUST_ANCHOR_ID: &str = "32473.1001";
/// Default graceful shutdown drain timeout in seconds (exceeds 20 s CA/vantage timeouts).
pub const DEFAULT_SHUTDOWN_TIMEOUT_SECS: u64 = 30;
/// Maximum permitted graceful shutdown drain timeout in seconds.
pub const MAX_SHUTDOWN_TIMEOUT_SECS: u64 = 300;
const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

/// Arkavo ACME registration authority.
#[derive(Debug, Clone, Default, Parser)]
#[command(name = "arkavo-ra", about = "Arkavo ACME registration authority")]
pub struct Cli {
    /// Optional TOML configuration file path (unknown fields rejected; CLI flags override TOML).
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Address the ACME listener binds (default: 127.0.0.1:8444).
    #[arg(long)]
    pub listen: Option<SocketAddr>,
    /// External base URL, scheme host and port, used in directory URLs (default: https://127.0.0.1:8444).
    #[arg(long)]
    pub external_base: Option<String>,
    /// SQLite database path.
    #[arg(long)]
    pub sqlite: Option<PathBuf>,
    /// CA restricted API base URL.
    #[arg(long)]
    pub ca_base: Option<String>,
    /// RA ML-DSA-87 COSE service key PEM.
    #[arg(long)]
    pub cose_key: Option<PathBuf>,
    /// RA TLS certificate chain PEM.
    #[arg(long)]
    pub server_cert: Option<PathBuf>,
    /// RA TLS private key PEM.
    #[arg(long)]
    pub server_key: Option<PathBuf>,
    /// CA TLS server root certificate PEM.
    #[arg(long)]
    pub ca_server_root: Option<PathBuf>,
    /// RA client certificate PEM for mTLS to the CA.
    #[arg(long)]
    pub client_cert: Option<PathBuf>,
    /// RA client private key PEM for mTLS to the CA.
    #[arg(long)]
    pub client_key: Option<PathBuf>,
    /// RA COSE client identifier (`iss`) sent to arkavo-ca (default: "ra-1").
    #[arg(long)]
    pub client_kid: Option<String>,
    /// Explicit CA COSE audience (`aud`) override; defaults to `oid/1.3.6.1.4.1.<ca_trust_anchor_id>`.
    #[arg(long)]
    pub ca_audience: Option<String>,
    /// http-01 and tls-alpn-01 address override, host=ip. Repeatable. Applies only to DCV TCP connections.
    #[arg(long = "resolve", value_name = "HOST=IP")]
    pub resolve: Vec<String>,
    /// Public MTC CA Trust Anchor ID (dotted RELATIVE-OID) for CertificatePropertyList, ARI, and COSE aud (default: 32473.1001).
    #[arg(long)]
    pub ca_trust_anchor_id: Option<String>,
    /// Optional JSON file describing ARI immediate-renewal serial ranges and explanation URLs.
    #[arg(long)]
    pub ari_notices: Option<PathBuf>,
    /// Reject classical ES256 account JWS and require RFC 9964 ML-DSA (AKP) account keys.
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub require_pq_account_jws: Option<bool>,
    /// Upstream DNS resolver socket address for dns-01, http-01 and tls-alpn-01 lookups. Repeatable; defaults to /etc/resolv.conf.
    #[arg(long = "dns-resolver", value_name = "ADDR")]
    pub dns_resolver: Vec<SocketAddr>,
    /// Require the DNSSEC Authenticated Data (AD) flag on dns-01, http-01 and tls-alpn-01 lookups.
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub require_dnssec_ad: Option<bool>,
    /// Remote MPIC vantage-point https:// base URL (authenticated over PQ mTLS). Repeatable.
    #[arg(long = "mpic-vantage", value_name = "URL")]
    pub mpic_vantage: Vec<String>,
    /// Minimum number of agreeing MPIC vantage points required for corroboration.
    #[arg(long)]
    pub mpic_quorum: Option<usize>,
    /// Optional PEM trust root for MPIC vantage-point PQ mTLS; required whenever --mpic-vantage is set.
    #[arg(long)]
    pub mpic_root: Option<PathBuf>,
    /// Optional dedicated client certificate PEM for PQ mTLS to MPIC vantages (requires --mpic-client-key).
    #[arg(long)]
    pub mpic_client_cert: Option<PathBuf>,
    /// Optional dedicated client private key PEM for PQ mTLS to MPIC vantages (requires --mpic-client-cert).
    #[arg(long)]
    pub mpic_client_key: Option<PathBuf>,
    /// Advertise Link: rel="acme-optional-alternate" and serve POST /acme/cert/{id}/landmark.
    /// Enable only when arkavo-ca has landmark allocation enabled.
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub enable_landmark_alternate: Option<bool>,
    /// Bounded Retry-After seconds returned on 202 Accepted while awaiting landmark allocation (1..=3600, default: 60).
    #[arg(long)]
    pub landmark_retry_after: Option<u64>,
    /// Optional loopback/admin HTTP listener exposing /healthz, /readyz, and /metrics (default: disabled).
    #[arg(long)]
    pub admin_listen: Option<SocketAddr>,
    /// Explicitly permit binding --admin-listen to a non-loopback address (unauthenticated HTTP; default: false).
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub allow_non_loopback_admin: Option<bool>,
    /// Require the CA to be reachable for GET /readyz to return 200 OK (default: false; CA reachability is reported via ca_reachable and ra_ca_reachable).
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub readyz_require_ca: Option<bool>,
    /// Additional IPv4/IPv6 CIDR to block for http-01 and tls-alpn-01 DCV connections (e.g. cluster/service/node CIDRs). Repeatable; combined with TOML `blocked_cidrs`.
    #[arg(long = "block-cidr", value_name = "CIDR")]
    pub block_cidr: Vec<String>,
    /// Bounded graceful shutdown drain timeout in seconds (1..=300, default: 30).
    #[arg(long)]
    pub shutdown_timeout: Option<u64>,
}

/// Strict TOML configuration schema for `arkavo-ra`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    pub listen: Option<SocketAddr>,
    pub external_base: Option<String>,
    pub sqlite: Option<PathBuf>,
    pub ca_base: Option<String>,
    pub cose_key: Option<PathBuf>,
    pub server_cert: Option<PathBuf>,
    pub server_key: Option<PathBuf>,
    pub ca_server_root: Option<PathBuf>,
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
    pub client_kid: Option<String>,
    pub ca_audience: Option<String>,
    #[serde(default)]
    pub resolve: Vec<String>,
    pub ca_trust_anchor_id: Option<String>,
    pub ari_notices: Option<PathBuf>,
    pub require_pq_account_jws: Option<bool>,
    #[serde(default)]
    pub dns_resolver: Vec<SocketAddr>,
    pub require_dnssec_ad: Option<bool>,
    #[serde(default)]
    pub mpic_vantage: Vec<String>,
    pub mpic_quorum: Option<usize>,
    pub mpic_root: Option<PathBuf>,
    pub mpic_client_cert: Option<PathBuf>,
    pub mpic_client_key: Option<PathBuf>,
    pub enable_landmark_alternate: Option<bool>,
    pub landmark_retry_after: Option<u64>,
    pub admin_listen: Option<SocketAddr>,
    pub allow_non_loopback_admin: Option<bool>,
    pub readyz_require_ca: Option<bool>,
    #[serde(default)]
    pub blocked_cidrs: Vec<String>,
    pub shutdown_timeout: Option<u64>,
}

/// Fully merged and validated `arkavo-ra` runtime configuration.
#[derive(Debug, Clone)]
pub struct ResolvedConfig {
    pub listen: SocketAddr,
    pub external_base: String,
    pub sqlite: PathBuf,
    pub ca_base: String,
    pub cose_key: PathBuf,
    pub server_cert: PathBuf,
    pub server_key: PathBuf,
    pub ca_server_root: PathBuf,
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
    pub client_kid: String,
    pub ca_audience: String,
    pub resolve: Vec<String>,
    pub ca_trust_anchor_id: String,
    pub ari_notices: Option<PathBuf>,
    pub require_pq_account_jws: bool,
    pub dns_resolver: Vec<SocketAddr>,
    pub require_dnssec_ad: bool,
    pub mpic_vantage: Vec<String>,
    pub mpic_quorum: Option<usize>,
    pub mpic_root: Option<PathBuf>,
    pub mpic_client_cert: Option<PathBuf>,
    pub mpic_client_key: Option<PathBuf>,
    pub enable_landmark_alternate: bool,
    pub landmark_retry_after: u64,
    pub admin_listen: Option<SocketAddr>,
    pub allow_non_loopback_admin: bool,
    pub readyz_require_ca: bool,
    pub blocked_cidrs: Vec<IpCidr>,
    pub shutdown_timeout: u64,
}

impl ResolvedConfig {
    /// Loads optional `--config` TOML, merges CLI overrides, applies defaults,
    /// and validates configuration fields.
    ///
    /// # Errors
    /// Returns [`RaError::Config`] when the TOML file is unreadable/malformed,
    /// contains unknown fields, is missing required options, or fails validation.
    pub fn from_cli(cli: Cli) -> Result<Self, RaError> {
        let file = match &cli.config {
            Some(path) => read_toml_file::<ConfigFile>(path)?,
            None => ConfigFile::default(),
        };

        let listen = cli.listen.or(file.listen).unwrap_or(DEFAULT_LISTEN);
        let external_base = cli
            .external_base
            .or(file.external_base)
            .unwrap_or_else(|| DEFAULT_EXTERNAL_BASE.to_owned());
        let sqlite = require_opt(cli.sqlite.or(file.sqlite), "sqlite")?;
        let ca_base = require_opt(cli.ca_base.or(file.ca_base), "ca_base")?;
        let cose_key = require_opt(cli.cose_key.or(file.cose_key), "cose_key")?;
        let server_cert = require_opt(cli.server_cert.or(file.server_cert), "server_cert")?;
        let server_key = require_opt(cli.server_key.or(file.server_key), "server_key")?;
        let ca_server_root =
            require_opt(cli.ca_server_root.or(file.ca_server_root), "ca_server_root")?;
        let client_cert = require_opt(cli.client_cert.or(file.client_cert), "client_cert")?;
        let client_key = require_opt(cli.client_key.or(file.client_key), "client_key")?;

        let ca_trust_anchor_id = cli
            .ca_trust_anchor_id
            .or(file.ca_trust_anchor_id)
            .unwrap_or_else(|| DEFAULT_CA_TRUST_ANCHOR_ID.to_owned());

        let client_kid = cli
            .client_kid
            .or(file.client_kid)
            .unwrap_or_else(|| DEFAULT_CLIENT_KID.to_owned());
        validate_client_kid(&client_kid)?;

        let ca_audience = match cli.ca_audience.or(file.ca_audience) {
            Some(explicit) => {
                validate_ca_audience(&explicit)?;
                explicit
            }
            None => derive_ca_audience(&ca_trust_anchor_id)?,
        };

        let resolve = if cli.resolve.is_empty() {
            file.resolve
        } else {
            cli.resolve
        };
        for entry in &resolve {
            let Some((host, _)) = entry.split_once('=') else {
                return Err(RaError::Config(format!("resolve: {entry}")));
            };
            let normalized = host.to_ascii_lowercase();
            if !crate::mpic::is_test_domain(&normalized) {
                return Err(RaError::Config(format!(
                    "resolve override is restricted to .test domains: {host}"
                )));
            }
        }
        let dns_resolver = if cli.dns_resolver.is_empty() {
            file.dns_resolver
        } else {
            cli.dns_resolver
        };
        let mpic_vantage = if cli.mpic_vantage.is_empty() {
            file.mpic_vantage
        } else {
            cli.mpic_vantage
        };

        let ari_notices = cli.ari_notices.or(file.ari_notices);
        let require_pq_account_jws = cli
            .require_pq_account_jws
            .or(file.require_pq_account_jws)
            .unwrap_or(false);
        let require_dnssec_ad = cli
            .require_dnssec_ad
            .or(file.require_dnssec_ad)
            .unwrap_or(false);
        if require_dnssec_ad
            && dns_resolver
                .iter()
                .any(|addr| !addr.ip().is_loopback())
        {
            return Err(RaError::Config(
                "require_dnssec_ad requires loopback --dns-resolver addresses (plain UDP/TCP AD bit cannot be trusted over a remote network)".into(),
            ));
        }
        let mpic_quorum = cli.mpic_quorum.or(file.mpic_quorum);
        let mpic_root = cli.mpic_root.or(file.mpic_root);
        if !mpic_vantage.is_empty() && mpic_root.is_none() {
            return Err(RaError::Config(
                "mpic_vantage requires --mpic-root (dedicated vantage trust root)".into(),
            ));
        }
        let mpic_client_cert = cli.mpic_client_cert.or(file.mpic_client_cert);
        let mpic_client_key = cli.mpic_client_key.or(file.mpic_client_key);
        if mpic_client_cert.is_some() != mpic_client_key.is_some() {
            return Err(RaError::Config(
                "mpic_client_cert and mpic_client_key must be configured together".into(),
            ));
        }
        let enable_landmark_alternate = cli
            .enable_landmark_alternate
            .or(file.enable_landmark_alternate)
            .unwrap_or(false);
        let landmark_retry_after = cli
            .landmark_retry_after
            .or(file.landmark_retry_after)
            .unwrap_or(DEFAULT_LANDMARK_RETRY_AFTER);
        if !(1..=MAX_LANDMARK_RETRY_AFTER).contains(&landmark_retry_after) {
            return Err(RaError::Config(format!(
                "landmark_retry_after must be between 1 and {MAX_LANDMARK_RETRY_AFTER} seconds"
            )));
        }

        let admin_listen = cli.admin_listen.or(file.admin_listen);
        let allow_non_loopback_admin = cli
            .allow_non_loopback_admin
            .or(file.allow_non_loopback_admin)
            .unwrap_or(false);
        if let Some(admin_addr) = admin_listen
            && !admin_addr.ip().is_loopback()
            && !allow_non_loopback_admin
        {
            return Err(RaError::Config(format!(
                "admin_listen {admin_addr} is non-loopback; pass --allow-non-loopback-admin (or `allow_non_loopback_admin = true`) to expose unauthenticated admin endpoints"
            )));
        }
        let readyz_require_ca = cli
            .readyz_require_ca
            .or(file.readyz_require_ca)
            .unwrap_or(false);
        let blocked_cidrs = parse_blocked_cidrs(&file.blocked_cidrs, &cli.block_cidr)?;
        let shutdown_timeout = cli
            .shutdown_timeout
            .or(file.shutdown_timeout)
            .unwrap_or(DEFAULT_SHUTDOWN_TIMEOUT_SECS);
        if !(1..=MAX_SHUTDOWN_TIMEOUT_SECS).contains(&shutdown_timeout) {
            return Err(RaError::Config(format!(
                "shutdown_timeout must be between 1 and {MAX_SHUTDOWN_TIMEOUT_SECS} seconds"
            )));
        }

        Ok(Self {
            listen,
            external_base,
            sqlite,
            ca_base,
            cose_key,
            server_cert,
            server_key,
            ca_server_root,
            client_cert,
            client_key,
            client_kid,
            ca_audience,
            resolve,
            ca_trust_anchor_id,
            ari_notices,
            require_pq_account_jws,
            dns_resolver,
            require_dnssec_ad,
            mpic_vantage,
            mpic_quorum,
            mpic_root,
            mpic_client_cert,
            mpic_client_key,
            enable_landmark_alternate,
            landmark_retry_after,
            admin_listen,
            allow_non_loopback_admin,
            readyz_require_ca,
            blocked_cidrs,
            shutdown_timeout,
        })
    }
}

const MAX_BLOCKED_CIDRS: usize = 1024;

/// Parses and combines TOML and CLI CIDR entries (union semantics).
pub(crate) fn parse_cidrs(
    from_file: &[String],
    file_label: &str,
    from_cli: &[String],
    cli_label: &str,
) -> Result<Vec<IpCidr>, RaError> {
    let mut parsed = Vec::with_capacity(from_file.len().saturating_add(from_cli.len()));
    for (source, raw) in from_file
        .iter()
        .map(|s| (file_label, s))
        .chain(from_cli.iter().map(|s| (cli_label, s)))
    {
        let cidr = IpCidr::parse(raw)
            .map_err(|reason| RaError::Config(format!("invalid {source} `{raw}`: {reason}")))?;
        if !parsed.contains(&cidr) {
            if parsed.len() >= MAX_BLOCKED_CIDRS {
                return Err(RaError::Config(format!(
                    "{file_label} exceeds maximum of {MAX_BLOCKED_CIDRS} entries"
                )));
            }
            parsed.push(cidr);
        }
    }
    Ok(parsed)
}

/// Parses and combines TOML `blocked_cidrs` and CLI `--block-cidr` entries
/// (union semantics so CLI flags never drop TOML SSRF blocks).
pub(crate) fn parse_blocked_cidrs(
    from_file: &[String],
    from_cli: &[String],
) -> Result<Vec<IpCidr>, RaError> {
    parse_cidrs(from_file, "blocked_cidrs", from_cli, "--block-cidr")
}

pub(crate) fn require_opt<T>(value: Option<T>, field: &str) -> Result<T, RaError> {
    value.ok_or_else(|| {
        let flag = field.replace('_', "-");
        RaError::Config(format!(
            "missing required option --{flag} (or `{field}` in config file)"
        ))
    })
}

/// Reads and deserializes a bounded TOML config file (max 1 MiB).
///
/// On Unix, rejects group- or world-writable config files (`mode & 0o022 != 0`)
/// so unprivileged users cannot inject DCV or CA overrides.
pub(crate) fn read_toml_file<T: DeserializeOwned>(path: &Path) -> Result<T, RaError> {
    let file = std::fs::File::open(path).map_err(|err| {
        RaError::Config(format!("failed to read config {}: {err}", path.display()))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = file.metadata().map_err(|err| {
            RaError::Config(format!("failed to stat config {}: {err}", path.display()))
        })?;
        if meta.permissions().mode() & 0o022 != 0 {
            return Err(RaError::Config(format!(
                "config {} must not be group- or world-writable",
                path.display()
            )));
        }
    }
    let mut text = String::new();
    let read_bytes = file
        .take(MAX_CONFIG_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|err| {
            RaError::Config(format!("failed to read config {}: {err}", path.display()))
        })?;
    if read_bytes as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(RaError::Config(format!(
            "config {} exceeds {} bytes",
            path.display(),
            MAX_CONFIG_FILE_BYTES
        )));
    }
    toml::from_str(&text)
        .map_err(|err| RaError::Config(format!("invalid TOML config {}: {err}", path.display())))
}
