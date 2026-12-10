//! ACME Renewal Information (`RFC 9773`) `certID` parsing, DER serial handling,
//! and suggested renewal window policy.
//!
//! Certificates are indexed strictly by `(AKI.keyIdentifier, DER_value_octets(serialNumber))`
//! — never by full outer `Certificate` DER (`PLANTS-09` §12.6 `MTCProof` malleability).

use std::fs::OpenOptions;
use std::io::Read as _;
use std::path::Path;

use arkavo_ca_api::keys::pem_decode;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use der::oid::AssociatedOid;
use der::{Decode, Encode};
use serde::Deserialize;
use x509_cert::Certificate;
use x509_cert::ext::pkix::AuthorityKeyIdentifier;

use crate::error::RaError;
use crate::util::{b64url, parse_https_base_url, rfc3339};

/// Default ARI `Retry-After` interval in seconds (1 hour, within RFC 9773 §4.3.2 bounds).
pub(crate) const DEFAULT_RETRY_AFTER_SECS: u64 = 3600;
/// Faster ARI `Retry-After` interval in seconds when an incident notice matches.
pub(crate) const INCIDENT_RETRY_AFTER_SECS: u64 = 300;

const MAX_AKI_BYTES: usize = 64;
const MAX_SERIAL_DER_BYTES: usize = 32;
const MAX_NOTICES_FILE_BYTES: u64 = 1024 * 1024;

/// Why an ARI `certID` failed strict `RFC 9773` §4.1 syntax validation.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum AriIdError {
    /// Segment count, characters, or padding are invalid.
    #[error("malformed certID")]
    Malformed,
}

/// Parsed `RFC 9773` §4.1 certificate identifier.
///
/// Wire form: `base64url_nopad(AKI.keyIdentifier) "." base64url_nopad(DER_value_octets(serialNumber))`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AriCertId {
    /// Raw `AuthorityKeyIdentifier.keyIdentifier` octets.
    pub aki: Vec<u8>,
    /// Minimal positive DER `INTEGER` value octets of `serialNumber` (no tag or length).
    pub serial_der: Vec<u8>,
}

impl AriCertId {
    /// Constructs a validated [`AriCertId`] from raw AKI and DER integer value octets.
    ///
    /// # Errors
    /// Fails if `aki` is empty/oversized or `serial_der` is not a minimal positive DER `INTEGER`.
    pub(crate) fn from_parts(aki: Vec<u8>, serial_der: Vec<u8>) -> Result<Self, AriIdError> {
        if aki.is_empty() || aki.len() > MAX_AKI_BYTES {
            return Err(AriIdError::Malformed);
        }
        if !is_minimal_positive_der_int(&serial_der) {
            return Err(AriIdError::Malformed);
        }
        Ok(Self { aki, serial_der })
    }

    /// Parses `base64url_nopad(aki) "." base64url_nopad(serial_der)` strictly.
    ///
    /// Rejects padding (`=`), wrong segment counts, non-base64url characters,
    /// non-canonical base64 trailing bits, negative DER integers, and non-minimal
    /// leading `0x00` sign bytes.
    pub(crate) fn parse(raw: &str) -> Result<Self, AriIdError> {
        if raw.is_empty() || raw.len() > 256 {
            return Err(AriIdError::Malformed);
        }
        let Some((aki_part, rest)) = raw.split_once('.') else {
            return Err(AriIdError::Malformed);
        };
        if rest.contains('.') {
            return Err(AriIdError::Malformed);
        }
        let aki = decode_strict_b64url_nopad(aki_part)?;
        let serial_der = decode_strict_b64url_nopad(rest)?;
        Self::from_parts(aki, serial_der)
    }

    /// Formats the canonical `RFC 9773` §4.1 `certID` string.
    #[must_use]
    pub fn encode(&self) -> String {
        format!("{}.{}", b64url(&self.aki), b64url(&self.serial_der))
    }

    /// Decodes the positive DER `INTEGER` value octets as `u128`, if it fits.
    #[must_use]
    pub fn serial_u128(&self) -> Option<u128> {
        der_positive_int_to_u128(&self.serial_der)
    }
}

/// Validates minimal positive DER `INTEGER` value octets (`X.690` §8.3.2, `RFC 5280` §4.1.2.2).
///
/// - Non-empty and at most `MAX_SERIAL_DER_BYTES` bytes.
/// - Non-negative: MSB of first octet MUST be `0`.
/// - Minimal: if length > 1 and first octet is `0x00`, second octet MUST have MSB `1`.
/// - Positive: not `[0x00]`.
pub(crate) fn is_minimal_positive_der_int(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_SERIAL_DER_BYTES {
        return false;
    }
    let first = bytes[0];
    if first & 0x80 != 0 {
        return false;
    }
    if bytes.len() == 1 {
        return first != 0;
    }
    if first == 0x00 {
        return bytes[1] & 0x80 != 0;
    }
    true
}

/// Encodes a positive `u64` serial number into minimal DER `INTEGER` value octets
/// (no tag `0x02`, no length), prepending `0x00` when the MSB of the highest
/// non-zero byte is set (`RFC 9773` §4.1, `implementation-guidance.md` §7).
#[must_use]
pub(crate) fn u64_to_der_int_value(serial: u64) -> Option<Vec<u8>> {
    if serial == 0 {
        return None;
    }
    let be = serial.to_be_bytes();
    let first = be.iter().position(|&b| b != 0)?;
    let slice = &be[first..];
    let mut out = Vec::with_capacity(slice.len() + 1);
    if slice[0] & 0x80 != 0 {
        out.push(0x00);
    }
    out.extend_from_slice(slice);
    Some(out)
}

/// Converts minimal positive DER `INTEGER` value octets to `u128` if `<= 16` magnitude bytes.
#[must_use]
pub(crate) fn der_positive_int_to_u128(bytes: &[u8]) -> Option<u128> {
    if !is_minimal_positive_der_int(bytes) {
        return None;
    }
    let magnitude = if bytes.len() > 1 && bytes[0] == 0x00 {
        &bytes[1..]
    } else {
        bytes
    };
    if magnitude.len() > 16 {
        return None;
    }
    let mut value = 0u128;
    for &b in magnitude {
        value = (value << 8) | u128::from(b);
    }
    Some(value)
}

/// Extracts `(AKI.keyIdentifier, DER_value_octets(serialNumber))` from an issued
/// certificate PEM, falling back to `(fallback_aki, parse_serial(fallback_serial))`
/// only when the PEM is a synthetic non-X.509 test fixture.
pub(crate) fn extract_cert_ari_id(
    pem: &str,
    fallback_aki: &[u8],
    fallback_serial: &str,
) -> Option<AriCertId> {
    if let Ok(der) = pem_decode(pem, "CERTIFICATE")
        && let Ok(cert) = Certificate::from_der(&der)
        && let Some(id) = ari_id_from_x509(&cert)
    {
        return Some(id);
    }
    let serial = arkavo_ca_api::parse_serial(fallback_serial)?;
    let serial_der = u64_to_der_int_value(serial)?;
    AriCertId::from_parts(fallback_aki.to_vec(), serial_der).ok()
}

/// Extracts `(AKI.keyIdentifier, DER_value_octets(serialNumber))` from a parsed X.509 certificate.
pub(crate) fn ari_id_from_x509(cert: &Certificate) -> Option<AriCertId> {
    let serial_tlv = cert.tbs_certificate().serial_number().to_der().ok()?;
    let serial_der = strip_der_integer_tlv(&serial_tlv)?.to_vec();
    let exts = cert.tbs_certificate().extensions()?;
    let mut aki_bytes = None;
    for ext in exts {
        if ext.extn_id == AuthorityKeyIdentifier::OID {
            if aki_bytes.is_some() {
                return None;
            }
            let aki = AuthorityKeyIdentifier::from_der(ext.extn_value.as_bytes()).ok()?;
            aki_bytes = aki.key_identifier.map(|octets| octets.as_bytes().to_vec());
        }
    }
    AriCertId::from_parts(aki_bytes?, serial_der).ok()
}

fn strip_der_integer_tlv(tlv: &[u8]) -> Option<&[u8]> {
    if tlv.first() != Some(&0x02) {
        return None;
    }
    let len_byte = *tlv.get(1)?;
    let (header, len) = if len_byte < 0x80 {
        (2usize, usize::from(len_byte))
    } else if len_byte == 0x81 {
        let len = usize::from(*tlv.get(2)?);
        if len < 0x80 {
            return None;
        }
        (3usize, len)
    } else {
        return None;
    };
    if tlv.len() != header.checked_add(len)? {
        return None;
    }
    tlv.get(header..header + len)
}

fn decode_strict_b64url_nopad(part: &str) -> Result<Vec<u8>, AriIdError> {
    if part.is_empty()
        || !part
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
    {
        return Err(AriIdError::Malformed);
    }
    URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|_| AriIdError::Malformed)
}

/// Incident or revoked serial-range notice triggering immediate ARI renewal.
///
/// Serial ranges follow `PLANTS-09` §7.5 half-open `[serial_start, serial_end)` semantics
/// with `u128` bounds so `2^64` does not overflow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AriNotice {
    /// Inclusive start serial.
    pub serial_start: u128,
    /// Exclusive end serial (`serial_start < serial_end`).
    pub serial_end: u128,
    /// Optional issuer AKI filter (`None` matches any AKI).
    pub issuer_aki: Option<Vec<u8>>,
    /// Optional `https://` explanation URL (`RFC 9773` §4.2).
    pub explanation_url: Option<String>,
}

impl AriNotice {
    /// Whether this notice covers `(aki, serial_der)`.
    #[must_use]
    pub fn matches(&self, aki: &[u8], serial_der: &[u8]) -> bool {
        if let Some(expected_aki) = &self.issuer_aki
            && expected_aki.as_slice() != aki
        {
            return false;
        }
        let Some(serial) = der_positive_int_to_u128(serial_der) else {
            return false;
        };
        serial >= self.serial_start && serial < self.serial_end
    }
}

/// Configured ARI policy (normal renewal windows + optional incident/revoked ranges).
#[derive(Clone, Debug)]
pub struct AriPolicy {
    /// Active incident / revoked serial-range notices.
    pub notices: Vec<AriNotice>,
    /// Optional default explanation URL included on normal responses.
    pub default_explanation_url: Option<String>,
    /// `Retry-After` seconds for normal responses.
    pub retry_after_secs: u64,
    /// `Retry-After` seconds when an incident notice matches.
    pub incident_retry_after_secs: u64,
}

impl Default for AriPolicy {
    fn default() -> Self {
        Self {
            notices: Vec::new(),
            default_explanation_url: None,
            retry_after_secs: DEFAULT_RETRY_AFTER_SECS,
            incident_retry_after_secs: INCIDENT_RETRY_AFTER_SECS,
        }
    }
}

/// Computed `RFC 9773` §4.2 renewal response ready for HTTP serialization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RenewalInfoResponse {
    pub(crate) start_unix: i64,
    pub(crate) end_unix: i64,
    pub(crate) explanation_url: Option<String>,
    pub(crate) retry_after_secs: u64,
}

impl RenewalInfoResponse {
    pub(crate) fn to_json(&self) -> serde_json::Value {
        let mut obj = serde_json::Map::new();
        obj.insert(
            "suggestedWindow".to_string(),
            serde_json::json!({
                "start": rfc3339(self.start_unix),
                "end": rfc3339(self.end_unix),
            }),
        );
        if let Some(url) = &self.explanation_url {
            obj.insert(
                "explanationURL".to_string(),
                serde_json::Value::String(url.clone()),
            );
        }
        serde_json::Value::Object(obj)
    }
}

impl AriPolicy {
    /// Loads incident / serial-range notices from a JSON file.
    ///
    /// Expected format:
    /// ```json
    /// [
    ///   {
    ///     "start": "281474976710656",
    ///     "end": "281474976710657",
    ///     "issuer_aki_hex": "81fd598769",
    ///     "explanation_url": "https://ca.example.test/incidents/2026-01"
    ///   }
    /// ]
    /// ```
    ///
    /// # Errors
    /// Fails if the file cannot be read, exceeds 1 MiB, or contains invalid ranges or URLs.
    pub fn from_json_file(path: &Path) -> Result<Self, RaError> {
        let file = OpenOptions::new().read(true).open(path)?;
        let mut raw = Vec::new();
        file.take(MAX_NOTICES_FILE_BYTES + 1)
            .read_to_end(&mut raw)?;
        if raw.len() as u64 > MAX_NOTICES_FILE_BYTES {
            return Err(RaError::Config("ari_notices file exceeds 1 MiB".into()));
        }
        Self::from_json_bytes(&raw)
    }

    /// Parses ARI notices from JSON bytes.
    ///
    /// # Errors
    /// Fails on invalid JSON, empty/inverted serial ranges, bad hex AKI, or non-`https://` URLs.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, RaError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawNotice {
            start: String,
            end: String,
            #[serde(default)]
            issuer_aki_hex: Option<String>,
            #[serde(default)]
            explanation_url: Option<String>,
        }

        let items: Vec<RawNotice> = serde_json::from_slice(bytes)
            .map_err(|_| RaError::Config("invalid ari_notices JSON".into()))?;
        let mut notices = Vec::with_capacity(items.len());
        for item in items {
            let serial_start = parse_u128_bound(&item.start)
                .ok_or_else(|| RaError::Config("invalid ari_notices start serial".into()))?;
            let serial_end = parse_u128_bound(&item.end)
                .ok_or_else(|| RaError::Config("invalid ari_notices end serial".into()))?;
            if serial_start >= serial_end {
                return Err(RaError::Config(
                    "ari_notices range must satisfy start < end".into(),
                ));
            }
            let issuer_aki = match item.issuer_aki_hex {
                Some(hex) => {
                    let bytes = decode_hex(&hex).ok_or_else(|| {
                        RaError::Config("invalid ari_notices issuer_aki_hex".into())
                    })?;
                    if bytes.is_empty() || bytes.len() > MAX_AKI_BYTES {
                        return Err(RaError::Config(
                            "invalid ari_notices issuer_aki_hex length".into(),
                        ));
                    }
                    Some(bytes)
                }
                None => None,
            };
            let explanation_url = match item.explanation_url {
                Some(url) => Some(validate_explanation_url(&url)?),
                None => None,
            };
            notices.push(AriNotice {
                serial_start,
                serial_end,
                issuer_aki,
                explanation_url,
            });
        }
        Ok(Self {
            notices,
            ..Self::default()
        })
    }

    /// Computes a `suggestedWindow` (`start < end` always, per `RFC 9773` §4.2).
    ///
    /// If any configured notice covers `(aki, serial_der)`, returns a window wholly
    /// in the past so compliant clients renew immediately (`RFC 9773` §4.2 step 3).
    /// Otherwise schedules renewal between 2/3 and 3/4 of the certificate lifetime
    /// (`PLANTS-09` §10.4).
    #[must_use]
    pub(crate) fn evaluate(
        &self,
        aki: &[u8],
        serial_der: &[u8],
        not_before: i64,
        not_after: i64,
        now: i64,
    ) -> RenewalInfoResponse {
        if let Some(notice) = self.notices.iter().find(|n| n.matches(aki, serial_der)) {
            let (start_unix, end_unix) = if now >= 61 {
                (now - 60, now - 1)
            } else {
                (0, 1)
            };
            return RenewalInfoResponse {
                start_unix,
                end_unix,
                explanation_url: notice
                    .explanation_url
                    .clone()
                    .or_else(|| self.default_explanation_url.clone()),
                retry_after_secs: self.incident_retry_after_secs.max(60),
            };
        }

        let lifetime = not_after.saturating_sub(not_before);
        let (start_unix, end_unix) = if lifetime <= 1 {
            (not_before, not_before.saturating_add(1))
        } else {
            let start = not_before.saturating_add(lifetime.saturating_mul(2) / 3);
            let raw_end = not_before.saturating_add(lifetime.saturating_mul(3) / 4);
            let end = if raw_end > start {
                raw_end
            } else {
                start.saturating_add(1)
            };
            (start, end)
        };
        RenewalInfoResponse {
            start_unix,
            end_unix,
            explanation_url: self.default_explanation_url.clone(),
            retry_after_secs: self.retry_after_secs.max(60),
        }
    }
}

fn validate_explanation_url(raw: &str) -> Result<String, RaError> {
    parse_https_base_url(raw, "explanation_url").map(|u| u.normalized)
}

fn parse_u128_bound(text: &str) -> Option<u128> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u128::from_str_radix(hex, 16).ok()
    } else {
        if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        trimmed.parse::<u128>().ok()
    }
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if hex.is_empty() || !hex.len().is_multiple_of(2) {
        return None;
    }
    let (pairs, rem) = hex.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AriCertId, AriNotice, AriPolicy, der_positive_int_to_u128, is_minimal_positive_der_int,
        u64_to_der_int_value,
    };
    use crate::util::b64url;

    #[test]
    fn parses_rfc9773_section_4_1_example_vector() -> Result<(), String> {
        // RFC 9773 §4.1: AKI = 69:88:5B:6B:87:46:40:41:E1:B3:7B:84:7B:A0:AE:2C:DE:01:C8:D4
        // Serial DER value = 00:87:65:43:21 (leading 0x00 sign byte because 0x87 has MSB set)
        let cert_id = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE";
        let parsed = AriCertId::parse(cert_id).map_err(|e| e.to_string())?;
        assert_eq!(
            parsed.aki,
            vec![
                0x69, 0x88, 0x5b, 0x6b, 0x87, 0x46, 0x40, 0x41, 0xe1, 0xb3, 0x7b, 0x84, 0x7b, 0xa0,
                0xae, 0x2c, 0xde, 0x01, 0xc8, 0xd4
            ]
        );
        assert_eq!(parsed.serial_der, vec![0x00, 0x87, 0x65, 0x43, 0x21]);
        assert_eq!(parsed.serial_u128(), Some(0x8765_4321));
        assert_eq!(parsed.encode(), cert_id);
        assert_eq!(
            u64_to_der_int_value(0x8765_4321),
            Some(vec![0x00, 0x87, 0x65, 0x43, 0x21])
        );
        Ok(())
    }

    #[test]
    fn handles_log1_seven_byte_serial_and_high_bit_zero_prefixed_serials() -> Result<(), String> {
        let ca_aki = vec![0x81, 0xfd, 0x59, 0x87, 0x69];

        // Log 1, index 0: 1 << 48 = 0x0001_0000_0000_0000 -> 7 DER value octets (MSB 0).
        let log1_serial = u64_to_der_int_value(1u64 << 48).ok_or("log1 serial")?;
        assert_eq!(log1_serial, vec![0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(der_positive_int_to_u128(&log1_serial), Some(1u128 << 48));
        let id1 = AriCertId::from_parts(ca_aki.clone(), log1_serial).map_err(|e| e.to_string())?;
        assert_eq!(AriCertId::parse(&id1.encode()), Ok(id1));

        // High-bit 64-bit serial (log 32768, index 5): 0x8000_0000_0000_0005 -> 9 bytes with 0x00 prefix.
        let high_u64 = (32_768u64 << 48) | 5;
        let high_serial = u64_to_der_int_value(high_u64).ok_or("high serial")?;
        assert_eq!(
            high_serial,
            vec![0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05]
        );
        assert_eq!(
            der_positive_int_to_u128(&high_serial),
            Some(u128::from(high_u64))
        );
        let id2 = AriCertId::from_parts(ca_aki, high_serial).map_err(|e| e.to_string())?;
        assert_eq!(AriCertId::parse(&id2.encode()), Ok(id2));
        Ok(())
    }

    #[test]
    fn rejects_malformed_cert_ids_and_non_minimal_der_integers() {
        let valid_aki = b64url(&[0x81, 0xfd, 0x59, 0x87, 0x69]);
        assert!(!is_minimal_positive_der_int(&[0x00, 0x01]));
        assert!(!is_minimal_positive_der_int(&[0x00, 0x7f]));
        assert!(!is_minimal_positive_der_int(&[0x80]));
        assert!(!is_minimal_positive_der_int(&[0x87, 0x65, 0x43, 0x21]));
        assert!(!is_minimal_positive_der_int(&[]));
        assert!(!is_minimal_positive_der_int(&[0x00]));

        let bad_cases = [
            String::new(),
            "onlyonepart".to_string(),
            format!("{valid_aki}."),
            format!(".{}", b64url(&[0x01])),
            format!("{valid_aki}.{}.extra", b64url(&[0x01])),
            format!("{valid_aki}=.=AQ=="),
            "aYhba4dGQEHhs3uEe6CuLN4ByNQ=.AIdlQyE=".to_string(),
            format!("{valid_aki}.{}", b64url(&[0x00, 0x01])),
            format!("{valid_aki}.{}", b64url(&[0x87, 0x65, 0x43, 0x21])),
            format!("{valid_aki}.{}", b64url(&[0x00])),
            format!("{valid_aki}.+++/"),
        ];
        for bad in bad_cases {
            assert!(AriCertId::parse(&bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn evaluates_normal_and_incident_windows() -> Result<(), String> {
        let aki = vec![0x81, 0xfd, 0x59, 0x87, 0x69];
        let serial = u64_to_der_int_value((1u64 << 48) | 7).ok_or("serial")?;
        let not_before = 1_797_000_000i64;
        let not_after = not_before + 604_799;
        let now = not_before + 1000;

        let normal = AriPolicy::default().evaluate(&aki, &serial, not_before, not_after, now);
        assert!(normal.start_unix < normal.end_unix);
        assert!(normal.start_unix > not_before);
        assert!(normal.end_unix < not_after);
        assert!(normal.explanation_url.is_none());

        let policy = AriPolicy {
            notices: vec![AriNotice {
                serial_start: 1u128 << 48,
                serial_end: (1u128 << 48) + 100,
                issuer_aki: Some(aki.clone()),
                explanation_url: Some("https://ca.example.test/incident".into()),
            }],
            ..AriPolicy::default()
        };
        let immediate = policy.evaluate(&aki, &serial, not_before, not_after, now);
        assert!(immediate.start_unix < immediate.end_unix);
        assert!(immediate.end_unix < now);
        assert_eq!(
            immediate.explanation_url.as_deref(),
            Some("https://ca.example.test/incident")
        );
        Ok(())
    }
}
