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
    /// http-01 address override, host=ip. Repeatable. Applies only to the challenge TCP connection.
    #[arg(long = "resolve", value_name = "HOST=IP")]
    pub resolve: Vec<String>,
}
