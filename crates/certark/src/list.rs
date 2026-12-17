//! `certark certificates`: what is installed and when it expires.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::chain;
use crate::error::{Error, Result};
use crate::secret::printable;
use crate::store::{CHAIN_FILE, KEY_FILE, LINEAGE_FILE, LineageMeta};

const MAX_CHAIN_FILE: u64 = 1024 * 1024;
const DAY: u64 = 24 * 60 * 60;

/// One managed certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateSummary {
    /// The certificate name (`live/<name>`).
    pub name: String,
    /// The names in the certificate.
    pub names: Vec<String>,
    /// The leaf's `notAfter`, read from the installed chain.
    pub not_after: Option<Duration>,
    /// The issuer's directory URL, from the lineage record.
    pub directory: Option<String>,
    /// The ACME profile, from the lineage record.
    pub profile: Option<String>,
    /// The key type, from the lineage record.
    pub key_type: Option<String>,
    /// Stable path of the chain.
    pub chain_path: PathBuf,
    /// Stable path of the private key.
    pub key_path: PathBuf,
    /// Why the certificate could not be read, if it could not.
    pub problem: Option<String>,
}

/// Lists the certificates under `config_dir`, by name. Takes no lock and
/// changes nothing.
///
/// # Errors
/// Fails if `live/` exists and cannot be read, or if the directory is not
/// this user's own private one, or is reached through one that another
/// user could change.
pub fn certificates(config_dir: &Path, only: Option<&str>) -> Result<Vec<CertificateSummary>> {
    if let Some(name) = only {
        crate::names::validate_cert_name(name)?;
    }
    // The same rule as for `certonly`: nothing is read from a directory
    // that another user could have put in this path's way. Once the path
    // has passed, nobody else can change where it leads.
    let what = format!("the configuration directory {}", config_dir.display());
    let Some(root) = crate::fsx::find_trusted_dir(config_dir, &what)? else {
        return Ok(Vec::new());
    };
    // And the directory itself, as `certonly` requires it: this user's,
    // and not writable by group or others. Then everything below it is
    // this user's doing.
    crate::fsx::check_private_dir(&root, &what)?;
    let live = config_dir.join("live");
    let entries = match std::fs::read_dir(&live) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(Error::io(format!("cannot read {}", live.display()), err)),
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry =
            entry.map_err(|err| Error::io(format!("cannot read {}", live.display()), err))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || only.is_some_and(|wanted| wanted != name) {
            continue;
        }
        names.push(name);
    }
    names.sort();
    Ok(names
        .into_iter()
        .map(|name| summarize(&live, name))
        .collect())
}

fn summarize(live: &Path, name: String) -> CertificateSummary {
    let dir = live.join(&name);
    // The link is resolved once and both files are read from that version,
    // so a switch between the two reads cannot mix two versions.
    let version = std::fs::canonicalize(&dir);
    let mut summary = CertificateSummary {
        chain_path: dir.join(CHAIN_FILE),
        key_path: dir.join(KEY_FILE),
        name,
        names: Vec::new(),
        not_after: None,
        directory: None,
        profile: None,
        key_type: None,
        problem: None,
    };
    let version = match version {
        Ok(version) => version,
        Err(err) => {
            // Without one resolved version the two files are not read at
            // all: read through the link they could come from two.
            summary.problem = Some(format!("cannot resolve the certificate's directory: {err}"));
            return summary;
        }
    };
    if let Ok(text) = read_bounded(&version.join(LINEAGE_FILE))
        && let Ok(meta) = serde_json::from_str::<LineageMeta>(&text)
    {
        summary.directory = Some(meta.directory);
        summary.profile = Some(meta.profile);
        summary.key_type = Some(meta.key_type);
    }
    match read_bounded(&version.join(CHAIN_FILE))
        .map_err(|err| err.to_string())
        .and_then(|pem| chain::parse_chain(&pem).map_err(|err| err.to_string()))
        .and_then(|certificates| {
            let first = certificates.first().ok_or("no certificate")?;
            chain::inspect(first).map_err(|err| err.to_string())
        }) {
        Ok(leaf) => {
            summary.names = leaf.names.into_iter().collect();
            summary.not_after = Some(leaf.not_after);
        }
        Err(problem) => summary.problem = Some(problem),
    }
    summary
}

fn read_bounded(path: &Path) -> std::io::Result<String> {
    use std::io::Read as _;
    let mut text = String::new();
    std::fs::File::open(path)?
        .take(MAX_CHAIN_FILE)
        .read_to_string(&mut text)?;
    Ok(text)
}

/// Formats the list for the terminal.
#[must_use]
pub fn render_certificates(summaries: &[CertificateSummary], now: SystemTime) -> String {
    if summaries.is_empty() {
        return "No certificates found.\n".to_owned();
    }
    let now = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let mut out = String::new();
    for summary in summaries {
        let _ = writeln!(out, "Certificate Name: {}", printable(&summary.name));
        if let Some(problem) = &summary.problem {
            let _ = writeln!(out, "  Unreadable: {}", printable(problem));
        }
        if !summary.names.is_empty() {
            // Names come from a certificate, which may hold any IA5 text.
            let names: Vec<String> = summary.names.iter().map(|n| printable(n)).collect();
            let _ = writeln!(out, "  Domains: {}", names.join(" "));
        }
        if let Some(not_after) = summary.not_after {
            let state = if not_after <= now {
                "EXPIRED".to_owned()
            } else {
                let left = not_after.saturating_sub(now).as_secs();
                if left >= DAY {
                    format!("VALID: {} days", left / DAY)
                } else {
                    format!("VALID: {} hours", left / 3600)
                }
            };
            let _ = writeln!(
                out,
                "  Expiry Date: {} ({state})",
                chain::format_time(not_after)
            );
        }
        if let Some(directory) = &summary.directory {
            let _ = writeln!(out, "  Server: {}", printable(directory));
        }
        if let (Some(profile), Some(key_type)) = (&summary.profile, &summary.key_type) {
            let _ = writeln!(
                out,
                "  Profile: {}  Key Type: {}",
                printable(profile),
                printable(key_type)
            );
        }
        let _ = writeln!(out, "  Certificate Path: {}", summary.chain_path.display());
        let _ = writeln!(out, "  Private Key Path: {}", summary.key_path.display());
    }
    out
}
