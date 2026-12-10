//! Process flags for the listener, the RA COSE service key, and TLS material.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Parser;

/// Arkavo ACME registration authority.
#[derive(Debug, Clone, Parser)]
#[command(name = "arkavo-ra", about = "Arkavo ACME registration authority")]
pub struct Cli {
    /// Address the ACME listener binds.
    #[arg(long, default_value = "127.0.0.1:8444")]
    pub listen: SocketAddr,
    /// External base URL, scheme host and port, used in directory URLs.
    #[arg(long, default_value = "https://127.0.0.1:8444")]
    pub external_base: String,
    /// SQLite database path.
    #[arg(long)]
    pub sqlite: PathBuf,
    /// CA restricted API base URL.
    #[arg(long)]
    pub ca_base: String,
    /// RA ML-DSA-87 COSE service key PEM.
    #[arg(long)]
    pub cose_key: PathBuf,
    /// RA TLS certificate chain PEM.
    #[arg(long)]
    pub server_cert: PathBuf,
    /// RA TLS private key PEM.
    #[arg(long)]
    pub server_key: PathBuf,
    /// CA TLS server root certificate PEM.
    #[arg(long)]
    pub ca_server_root: PathBuf,
    /// RA client certificate PEM for mTLS to the CA.
    #[arg(long)]
    pub client_cert: PathBuf,
    /// RA client private key PEM for mTLS to the CA.
    #[arg(long)]
    pub client_key: PathBuf,
    /// http-01 and tls-alpn-01 address override, host=ip. Repeatable. Applies only to DCV TCP connections.
    #[arg(long = "resolve", value_name = "HOST=IP")]
    pub resolve: Vec<String>,
    /// Public MTC CA Trust Anchor ID (dotted RELATIVE-OID) for CertificatePropertyList and ARI metadata.
    #[arg(long, default_value = "32473.1001")]
    pub ca_trust_anchor_id: String,
    /// Optional JSON file describing ARI immediate-renewal serial ranges and explanation URLs.
    #[arg(long)]
    pub ari_notices: Option<PathBuf>,
    /// Reject classical ES256 account JWS and require RFC 9964 ML-DSA (AKP) account keys.
    #[arg(long, default_value_t = false)]
    pub require_pq_account_jws: bool,
    /// Upstream DNS resolver socket address for dns-01 TXT queries. Repeatable; defaults to /etc/resolv.conf.
    #[arg(long = "dns-resolver", value_name = "ADDR")]
    pub dns_resolver: Vec<SocketAddr>,
    /// Require the DNSSEC Authenticated Data (AD) flag on dns-01 TXT responses.
    #[arg(long, default_value_t = false)]
    pub require_dnssec_ad: bool,
    /// Remote MPIC vantage-point https:// base URL (authenticated over PQ mTLS). Repeatable.
    #[arg(long = "mpic-vantage", value_name = "URL")]
    pub mpic_vantage: Vec<String>,
    /// Minimum number of agreeing MPIC vantage points required for corroboration.
    #[arg(long)]
    pub mpic_quorum: Option<usize>,
    /// Optional PEM trust root for MPIC vantage-point PQ mTLS; defaults to --ca-server-root.
    #[arg(long)]
    pub mpic_root: Option<PathBuf>,
    /// Advertise Link: rel="acme-optional-alternate" and serve POST /acme/cert/{id}/landmark.
    /// Enable only when arkavo-ca has landmark allocation enabled.
    #[arg(long, default_value_t = false)]
    pub enable_landmark_alternate: bool,
    /// Bounded Retry-After seconds returned on 202 Accepted while awaiting landmark allocation (1..=3600).
    #[arg(long, default_value_t = 60)]
    pub landmark_retry_after: u64,
}
