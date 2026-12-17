//! certark: an ACME client for Merkle Tree Certificates (MTCs).
//!
//! It works like `certbot certonly`, for MTCs only: it registers an account,
//! proves control of the names with `http-01`, creates an ML-DSA key and
//! installs the key and the certificate chain as one pair. It does not edit
//! web server configuration and does not request classical certificates.
//!
//! The command line is in [`cli`]; [`certonly`] and [`certificates`] are the
//! two commands.

pub mod acme;
pub mod chain;
mod error;
mod fsx;
pub mod http;
pub mod http01;
pub mod keys;
pub mod names;
pub mod profile;
pub mod secret;
pub mod store;
pub mod tls;
pub mod url;

pub use error::{Error, Result};
