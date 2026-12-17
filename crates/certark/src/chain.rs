//! Checks on the downloaded certificate chain, before anything is installed.
//!
//! The response must be PEM `CERTIFICATE` blocks and nothing else
//! (RFC 8555 §11.4 names a private key smuggled into the chain as the
//! attack). The leaf must carry the new subscriber key, exactly the ordered
//! names, a validity period that has not ended, and `id-alg-mtcProof` as its
//! signature algorithm. certark does not verify the Merkle tree proof: it
//! has no trust anchors.

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkavo_ca_api::MlDsaPublicKey;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use der::oid::{AssociatedOid, ObjectIdentifier};
use der::{Decode, Encode};
use x509_cert::Certificate;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;

use crate::error::{Error, Result};

/// `id-alg-mtcProof` (draft-ietf-plants-merkle-tree-certs-09 §6.2).
pub const ID_ALG_MTC_PROOF: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.67");

const BEGIN: &str = "-----BEGIN ";
const END: &str = "-----END ";
const DASHES: &str = "-----";
const LABEL: &str = "CERTIFICATE";
const MAX_CERTIFICATES: usize = 16;
/// How far ahead of this host's clock `notBefore` may be.
const CLOCK_SKEW: Duration = Duration::from_secs(5 * 60);

/// What certark reads from a leaf certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leaf {
    /// Lowercase dNSNames from `subjectAltName`.
    pub names: BTreeSet<String>,
    /// `notBefore`, as time since the Unix epoch.
    pub not_before: Duration,
    /// `notAfter`, as time since the Unix epoch.
    pub not_after: Duration,
    /// DER `SubjectPublicKeyInfo`.
    pub spki_der: Vec<u8>,
    /// Whether both signature algorithm fields are `id-alg-mtcProof` with
    /// no parameters.
    pub is_mtc: bool,
}

/// Splits a PEM chain into DER certificates.
///
/// # Errors
/// Fails if the text has anything but `CERTIFICATE` blocks, has none, or has
/// more than 16.
pub fn parse_chain(pem: &str) -> Result<Vec<Vec<u8>>> {
    let bad = |why: &str| Error::Certificate(format!("the chain is not acceptable: {why}"));
    let mut certificates = Vec::new();
    let mut body: Option<String> = None;
    for line in pem.lines() {
        let line = line.trim_end_matches('\r');
        match &mut body {
            None => {
                if line.trim().is_empty() {
                    continue;
                }
                let label = line
                    .strip_prefix(BEGIN)
                    .and_then(|rest| rest.strip_suffix(DASHES))
                    .ok_or_else(|| bad("text outside a PEM block"))?;
                if label != LABEL {
                    return Err(bad("a PEM block that is not a certificate"));
                }
                body = Some(String::new());
            }
            Some(collected) => {
                if let Some(rest) = line.strip_prefix(END) {
                    if rest.strip_suffix(DASHES) != Some(LABEL) {
                        return Err(bad("mismatched PEM block end"));
                    }
                    let der = STANDARD
                        .decode(collected.as_bytes())
                        .map_err(|_| bad("invalid base64"))?;
                    if der.is_empty() {
                        return Err(bad("an empty certificate"));
                    }
                    if certificates.len() == MAX_CERTIFICATES {
                        return Err(bad("too many certificates"));
                    }
                    certificates.push(der);
                    body = None;
                } else if line.starts_with(DASHES) {
                    return Err(bad("a PEM block inside another"));
                } else {
                    collected.push_str(line.trim());
                }
            }
        }
    }
    if body.is_some() {
        return Err(bad("an unterminated PEM block"));
    }
    if certificates.is_empty() {
        return Err(bad("no certificate"));
    }
    Ok(certificates)
}

/// Reads the fields certark needs from one DER certificate.
///
/// # Errors
/// Fails if the certificate does not parse, has no single `subjectAltName`,
/// or has a name that is not a dNSName.
pub fn inspect(der: &[u8]) -> Result<Leaf> {
    let bad = |why: &str| Error::Certificate(format!("the certificate is not acceptable: {why}"));
    let certificate = Certificate::from_der(der).map_err(|_| bad("it is not valid X.509"))?;
    let tbs = certificate.tbs_certificate();
    let mut names = BTreeSet::new();
    let mut saw_san = false;
    for extension in tbs.extensions().map(Vec::as_slice).unwrap_or_default() {
        if extension.extn_id != SubjectAltName::OID {
            continue;
        }
        if saw_san {
            return Err(bad("more than one subjectAltName"));
        }
        saw_san = true;
        let san = SubjectAltName::from_der(extension.extn_value.as_bytes())
            .map_err(|_| bad("invalid subjectAltName"))?;
        for name in san.0 {
            match name {
                GeneralName::DnsName(dns) => {
                    names.insert(dns.as_str().to_ascii_lowercase());
                }
                _ => return Err(bad("a name that is not a DNS name")),
            }
        }
    }
    if !saw_san {
        return Err(bad("no subjectAltName"));
    }
    let outer = certificate.signature_algorithm();
    let inner = tbs.signature();
    let is_mtc = outer.oid == ID_ALG_MTC_PROOF
        && inner.oid == ID_ALG_MTC_PROOF
        && outer.parameters.is_none()
        && inner.parameters.is_none();
    Ok(Leaf {
        names,
        not_before: tbs.validity().not_before.to_unix_duration(),
        not_after: tbs.validity().not_after.to_unix_duration(),
        spki_der: tbs
            .subject_public_key_info()
            .to_der()
            .map_err(|_| bad("invalid public key"))?,
        is_mtc,
    })
}

/// Checks a downloaded chain against the order that produced it and returns
/// the leaf.
///
/// # Errors
/// Fails if the chain is not only certificates, or the leaf has another key,
/// other names, an ended validity period, or is not a Merkle Tree
/// Certificate.
pub fn validate(
    pem: &str,
    subscriber: &MlDsaPublicKey,
    names: &[String],
    now: SystemTime,
) -> Result<Leaf> {
    let certificates = parse_chain(pem)?;
    for extra in certificates.iter().skip(1) {
        Certificate::from_der(extra).map_err(|_| {
            Error::Certificate("the chain has a certificate that is not valid X.509".into())
        })?;
    }
    let first = certificates
        .first()
        .ok_or_else(|| Error::Certificate("the chain has no certificate".into()))?;
    let leaf = inspect(first)?;
    if leaf.spki_der != subscriber.spki_der() {
        return Err(Error::Certificate(
            "the certificate is for a different key than the one certark created".into(),
        ));
    }
    let requested: BTreeSet<String> = names.iter().cloned().collect();
    if leaf.names != requested {
        return Err(Error::Certificate(
            "the certificate does not have exactly the requested names".into(),
        ));
    }
    if !leaf.is_mtc {
        return Err(Error::Certificate(
            "the certificate is not a Merkle Tree Certificate (its signature algorithm is not id-alg-mtcProof)"
                .into(),
        ));
    }
    let now = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    if leaf.not_after <= leaf.not_before {
        return Err(Error::Certificate("the validity period is empty".into()));
    }
    if leaf.not_after <= now {
        return Err(Error::Certificate(
            "the certificate has already expired".into(),
        ));
    }
    if leaf.not_before > now + CLOCK_SKEW {
        return Err(Error::Certificate(
            "the certificate is not valid yet".into(),
        ));
    }
    Ok(leaf)
}

/// [`validate`], and in addition the certificate must be usable from this
/// moment: its validity has started, with no allowance for clock
/// difference, and it has at least `margin` left.
///
/// # Errors
/// As [`validate`], and if the validity has not started or ends within
/// `margin`.
pub fn validate_for_install(
    pem: &str,
    subscriber: &MlDsaPublicKey,
    names: &[String],
    now: SystemTime,
    margin: Duration,
) -> Result<Leaf> {
    let leaf = validate(pem, subscriber, names, now)?;
    let now = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    if leaf.not_before > now {
        return Err(Error::Certificate(
            "the certificate is not valid yet".into(),
        ));
    }
    if leaf.not_after <= now + margin {
        return Err(Error::Certificate(
            "the certificate expires too soon to be installed".into(),
        ));
    }
    Ok(leaf)
}

/// RFC 3339 UTC text for a time since the Unix epoch.
#[must_use]
pub fn format_time(since_epoch: Duration) -> String {
    der::DateTime::from_unix_duration(Duration::from_secs(since_epoch.as_secs()))
        .map_or_else(|_| "unknown".to_owned(), |date| date.to_string())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::time::Duration;

    use super::{format_time, parse_chain};

    const CERT: &str = "-----BEGIN CERTIFICATE-----\nAAEC\n-----END CERTIFICATE-----\n";

    #[test]
    fn only_certificate_blocks_are_accepted() {
        assert_eq!(parse_chain(CERT).unwrap(), vec![vec![0u8, 1, 2]]);
        assert_eq!(parse_chain(&format!("{CERT}\n\n{CERT}")).unwrap().len(), 2);
        assert_eq!(parse_chain(&CERT.replace('\n', "\r\n")).unwrap().len(), 1);
        let private = "-----BEGIN PRIVATE KEY-----\nAAEC\n-----END PRIVATE KEY-----\n";
        for bad in [
            String::new(),
            "\n\n".to_owned(),
            private.to_owned(),
            format!("{CERT}{private}"),
            format!("{private}{CERT}"),
            format!("note\n{CERT}"),
            format!("{CERT}trailing\n"),
            "-----BEGIN CERTIFICATE-----\nAAEC\n".to_owned(),
            "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n".to_owned(),
            "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n".to_owned(),
            "-----BEGIN CERTIFICATE-----\nAAEC\n-----END PRIVATE KEY-----\n".to_owned(),
            format!("-----BEGIN CERTIFICATE-----\n{private}-----END CERTIFICATE-----\n"),
            "-----BEGIN CERTIFICATE PROPERTIES-----\nAAEC\n-----END CERTIFICATE PROPERTIES-----\n"
                .to_owned(),
            CERT.repeat(17),
        ] {
            assert!(parse_chain(&bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn times_print_as_rfc_3339() {
        assert_eq!(
            format_time(Duration::from_secs(784_111_777)),
            "1994-11-06T08:49:37Z"
        );
    }
}
