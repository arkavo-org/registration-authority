//! TLS Trust Anchor Identifiers (`draft-ietf-tls-trust-anchor-ids-08`, `TAI-08`)
//! and MTC ACME Certificate Properties (`draft-ietf-plants-merkle-tree-certs-09` §9.2).
//!
//! Encodes and validates `CertificatePropertyList` structures, trust anchor ID
//! patterns, strict `RFC 7468` `application/pem-certificate-chain-with-properties`
//! documents, and `RFC 9110` §12.5.1 `Accept` content negotiation.

use arkavo_ca_api::keys::{pem_decode_all, pem_encode};
use der::oid::ObjectIdentifier;
use der::{Decode, Tagged};
use http::HeaderMap;
use x509_cert::Certificate;
use x509_cert::ext::pkix::AuthorityKeyIdentifier;

/// Conventional ACME PEM chain media type (`RFC 8555` §7.4.2).
pub(crate) const MEDIA_PEM_CHAIN: &str = "application/pem-certificate-chain";
/// ACME PEM chain with `CertificatePropertyList` media type (`TAI-08` §§7.3–7.4).
pub(crate) const MEDIA_PEM_CHAIN_WITH_PROPERTIES: &str =
    "application/pem-certificate-chain-with-properties";

/// `TAI-08` §7 `CertificatePropertyType::trust_anchor_id(0)`.
pub const PROP_TRUST_ANCHOR_ID: u16 = 0;
/// `TAI-08` §7 `CertificatePropertyType::trust_anchor_groups(1)`.
pub const PROP_TRUST_ANCHOR_GROUPS: u16 = 1;
/// `TAI-08` §7 reserved/removed property type `2` (MUST NOT be emitted).
pub const PROP_RESERVED_2: u16 = 2;

/// `id-rdna-trustAnchorID` (`1.3.6.1.5.5.7.25.3`, `TAI-08` §4.1 / Appendix A).
const OID_RDNA_TRUST_ANCHOR_ID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.25.3");
/// `id-ce-authorityKeyIdentifier` (`2.5.29.35`, `RFC 5280` §4.2.1.1).
const OID_CE_AUTHORITY_KEY_IDENTIFIER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.35");

const MAX_TRUST_ANCHOR_ID_BYTES: usize = 32;
const MAX_PATTERN_BYTES: usize = 255;
const INFINITY_BYTE: u8 = 0x80;

/// Failure encoding, decoding, or validating `TAI-08` structures.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum TaiError {
    /// Invalid trust anchor ID syntax or length (`TAI-08` §4).
    #[error("invalid trust anchor ID")]
    InvalidTrustAnchorId,
    /// Invalid trust anchor ID pattern syntax or length (`TAI-08` §5.3.1).
    #[error("invalid trust anchor pattern")]
    InvalidPattern,
    /// Invalid `CertificatePropertyList` ordering, duplicate type, reserved type, or framing.
    #[error("invalid certificate property list")]
    InvalidPropertyList,
    /// Input PEM did not contain valid certificate blocks.
    #[error("invalid certificate PEM")]
    InvalidPem,
}

/// Binary `RELATIVE-OID` contents of a TLS Trust Anchor ID (`1..=32` bytes, `TAI-08` §4).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TrustAnchorId {
    bytes: Vec<u8>,
}

impl TrustAnchorId {
    /// Default Arkavo MTC CA Trust Anchor ID (`32473.1001`, binary `81 fd 59 87 69`).
    #[must_use]
    pub(crate) fn arkavo_default() -> Self {
        Self {
            bytes: vec![0x81, 0xfd, 0x59, 0x87, 0x69],
        }
    }

    /// Parses a dotted-decimal Trust Anchor ID (e.g. `"32473.1001"`).
    ///
    /// # Errors
    /// Fails on empty/malformed arcs, leading zeros (e.g. `"01"`), or encoded length > 32 bytes.
    pub fn from_dotted(dotted: &str) -> Result<Self, TaiError> {
        if dotted.is_empty() {
            return Err(TaiError::InvalidTrustAnchorId);
        }
        let mut out = Vec::new();
        for part in dotted.split('.') {
            let arc = parse_decimal_arc(part)?;
            encode_base128_u128(arc, &mut out);
        }
        Self::from_bytes(&out)
    }

    /// Validates canonical base-128 `RELATIVE-OID` contents (`1..=32` bytes).
    ///
    /// Supports arbitrarily large OID components without integer overflow (`TAI-08` §8).
    ///
    /// # Errors
    /// Fails if empty, > 32 bytes, non-minimal (leading `0x80`), or truncated.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TaiError> {
        if bytes.is_empty() || bytes.len() > MAX_TRUST_ANCHOR_ID_BYTES {
            return Err(TaiError::InvalidTrustAnchorId);
        }
        validate_relative_oid_bytes(bytes)?;
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    /// Raw binary `RELATIVE-OID` contents octets (no DER tag/length, no 1-byte TLS length prefix).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Splits the binary `RELATIVE-OID` into individual canonical base-128 components.
    #[must_use]
    pub fn components(&self) -> Vec<&[u8]> {
        let mut parts = Vec::new();
        let mut rest = self.bytes.as_slice();
        while let Some((comp, next)) = take_base128_component(rest) {
            parts.push(comp);
            rest = next;
        }
        parts
    }

    /// Builds the standalone MTC landmark-group pattern `{caID}.2.{0-}.{0-}` (`PLANTS-09` §8.2.1).
    ///
    /// # Errors
    /// Fails if the resulting pattern exceeds 255 bytes.
    pub fn standalone_group_pattern(&self) -> Result<TrustAnchorIdPattern, TaiError> {
        let mut bytes = Vec::with_capacity(self.bytes.len() * 2 + 6);
        for comp in self.components() {
            bytes.extend_from_slice(comp);
            bytes.extend_from_slice(comp);
        }
        // landmarkGroups(2)
        bytes.push(0x02);
        bytes.push(0x02);
        // log number: {0-}
        bytes.push(0x00);
        bytes.push(INFINITY_BYTE);
        // landmark number: {0-}
        bytes.push(0x00);
        bytes.push(INFINITY_BYTE);
        TrustAnchorIdPattern::from_bytes(&bytes)
    }

    /// Builds the landmark-relative Trust Anchor ID `{caID}.1.{N}.{L}` (`PLANTS-09` §8.2).
    ///
    /// # Errors
    /// Fails if the resulting Trust Anchor ID exceeds 32 bytes.
    pub fn landmark_id(&self, log_number: u64, landmark_number: u64) -> Result<Self, TaiError> {
        let mut bytes = Vec::with_capacity(self.bytes.len() + 16);
        bytes.extend_from_slice(&self.bytes);
        // landmarks(1)
        bytes.push(0x01);
        encode_base128_u128(u128::from(log_number), &mut bytes);
        encode_base128_u128(u128::from(landmark_number), &mut bytes);
        Self::from_bytes(&bytes)
    }

    /// Builds the landmark-relative single-log group pattern `{caID}.2.{N}.{L-}` (`PLANTS-09` §8.2.1).
    ///
    /// # Errors
    /// Fails if the resulting pattern exceeds 255 bytes.
    pub fn landmark_group_pattern(
        &self,
        log_number: u64,
        landmark_number: u64,
    ) -> Result<TrustAnchorIdPattern, TaiError> {
        let mut log_enc = Vec::new();
        encode_base128_u128(u128::from(log_number), &mut log_enc);
        let mut lm_enc = Vec::new();
        encode_base128_u128(u128::from(landmark_number), &mut lm_enc);
        let mut bytes =
            Vec::with_capacity(self.bytes.len() * 2 + log_enc.len() * 2 + lm_enc.len() + 3);
        for comp in self.components() {
            bytes.extend_from_slice(comp);
            bytes.extend_from_slice(comp);
        }
        // landmarkGroups(2)
        bytes.push(0x02);
        bytes.push(0x02);
        // exact log number N
        bytes.extend_from_slice(&log_enc);
        bytes.extend_from_slice(&log_enc);
        // landmark range {L-}
        bytes.extend_from_slice(&lm_enc);
        bytes.push(INFINITY_BYTE);
        TrustAnchorIdPattern::from_bytes(&bytes)
    }

    /// Extracts the issuing CA Trust Anchor ID from a PEM certificate's `issuer` DN
    /// (`id-rdna-trustAnchorID`, `TAI-08` §4.1), falling back to `AKI.keyIdentifier`
    /// when valid.
    #[must_use]
    pub fn from_cert_pem(pem: &str) -> Option<Self> {
        let certs = pem_decode_all(pem, "CERTIFICATE").ok()?;
        let leaf_der = certs.first()?;
        let cert = Certificate::from_der(leaf_der).ok()?;
        // 1. Check issuer DN for id-rdna-trustAnchorID (RELATIVE-OID tag 0x0d).
        let issuer = cert.tbs_certificate().issuer();
        for rdn in issuer.iter_rdn() {
            for atv in rdn.iter() {
                if atv.oid == OID_RDNA_TRUST_ANCHOR_ID
                    && atv.value.tag() == der::Tag::RelativeOid
                    && let Ok(id) = Self::from_bytes(atv.value.value())
                {
                    return Some(id);
                }
            }
        }
        // 2. Fallback to AKI keyIdentifier if it is a valid TrustAnchorId.
        if let Some(exts) = cert.tbs_certificate().extensions() {
            for ext in exts {
                if ext.extn_id == OID_CE_AUTHORITY_KEY_IDENTIFIER
                    && let Ok(aki) = AuthorityKeyIdentifier::from_der(ext.extn_value.as_bytes())
                    && let Some(key_id) = aki.key_identifier
                    && let Ok(id) = Self::from_bytes(key_id.as_bytes())
                {
                    return Some(id);
                }
            }
        }
        None
    }
}

/// Binary Trust Anchor ID pattern (`TAI-08` §5.3.1, `opaque TrustAnchorIDPattern<0..2^8-1>`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TrustAnchorIdPattern {
    bytes: Vec<u8>,
}

impl TrustAnchorIdPattern {
    /// Validates a binary pattern (`TAI-08` §5.3.1).
    ///
    /// Every pair must have a valid canonical base-128 `min` (never `0x80` infinity),
    /// followed by either `0x80` (infinity) or a valid canonical base-128 `max >= min`.
    ///
    /// # Errors
    /// Fails if the pattern exceeds 255 bytes, has truncated/non-canonical components,
    /// odd component count, infinity as `min`, or `max < min`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TaiError> {
        if bytes.len() > MAX_PATTERN_BYTES {
            return Err(TaiError::InvalidPattern);
        }
        let mut rest = bytes;
        while !rest.is_empty() {
            let (min, after_min) = take_base128_component(rest).ok_or(TaiError::InvalidPattern)?;
            if after_min.first() == Some(&INFINITY_BYTE) {
                rest = &after_min[1..];
            } else {
                let (max, after_max) =
                    take_base128_component(after_min).ok_or(TaiError::InvalidPattern)?;
                if cmp_base128(max, min).is_lt() {
                    return Err(TaiError::InvalidPattern);
                }
                rest = after_max;
            }
        }
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    /// Parses a textual Trust Anchor ID pattern (e.g. `"32473.{123-456}.{789-}"`).
    ///
    /// # Errors
    /// Fails on malformed syntax, invalid ranges (`max < min`), or encoded length > 255 bytes.
    pub fn from_text(text: &str) -> Result<Self, TaiError> {
        if text.is_empty() {
            return Self::from_bytes(&[]);
        }
        let mut out = Vec::new();
        for part in text.split('.') {
            if let Some(inner) = part.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                let Some((min_str, max_str)) = inner.split_once('-') else {
                    return Err(TaiError::InvalidPattern);
                };
                let min_val = parse_decimal_arc(min_str).map_err(|_| TaiError::InvalidPattern)?;
                encode_base128_u128(min_val, &mut out);
                if max_str.is_empty() {
                    out.push(INFINITY_BYTE);
                } else {
                    let max_val =
                        parse_decimal_arc(max_str).map_err(|_| TaiError::InvalidPattern)?;
                    if max_val < min_val {
                        return Err(TaiError::InvalidPattern);
                    }
                    encode_base128_u128(max_val, &mut out);
                }
            } else {
                let val = parse_decimal_arc(part).map_err(|_| TaiError::InvalidPattern)?;
                encode_base128_u128(val, &mut out);
                encode_base128_u128(val, &mut out);
            }
        }
        Self::from_bytes(&out)
    }

    /// Raw binary pattern octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Evaluates `TAI-08` §5.3.1 pattern containment directly on raw byte slices,
    /// handling arbitrarily large OID components without integer overflow.
    #[must_use]
    pub fn contains_bytes(pattern: &[u8], id: &[u8]) -> bool {
        let mut id_rest = id;
        let mut pat_rest = pattern;
        while !id_rest.is_empty() {
            let Some((v, next_id)) = take_base128_component(id_rest) else {
                return false;
            };
            let Some((min, after_min)) = take_base128_component(pat_rest) else {
                return false;
            };
            if cmp_base128(v, min).is_lt() {
                return false;
            }
            if after_min.first() == Some(&INFINITY_BYTE) {
                pat_rest = &after_min[1..];
            } else {
                let Some((max, after_max)) = take_base128_component(after_min) else {
                    return false;
                };
                if cmp_base128(max, v).is_lt() {
                    return false;
                }
                pat_rest = after_max;
            }
            id_rest = next_id;
        }
        pat_rest.is_empty()
    }

    /// Whether `id` (raw binary RELATIVE-OID contents) is contained in this pattern.
    #[must_use]
    pub fn contains(&self, id: &[u8]) -> bool {
        Self::contains_bytes(&self.bytes, id)
    }
}

/// One `CertificateProperty` entry (`TAI-08` §7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateProperty {
    /// 16-bit `CertificatePropertyType`.
    pub prop_type: u16,
    /// Opaque property payload (`opaque data<0..2^16-1>`).
    pub data: Vec<u8>,
}

/// Ordered `CertificatePropertyList` (`TAI-08` §7).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertificatePropertyList {
    /// Entries sorted in strictly ascending unique `prop_type` order.
    pub properties: Vec<CertificateProperty>,
}

impl CertificatePropertyList {
    /// Builds the empty `CertificatePropertyList` (`AAA=` in PEM, `TAI-08` §7.3).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            properties: Vec::new(),
        }
    }

    /// Builds a `CertificatePropertyList` for a standalone MTC issued by `ca_id`
    /// (`PLANTS-09` §§8.2.1 & 9.2, `TAI-08` §§7.1–7.2):
    /// - `type = 0` (`trust_anchor_id`): raw binary `ca_id` (no inner length prefix).
    /// - `type = 1` (`trust_anchor_groups`): `[{ca_id}.2.{0-}.{0-}]`.
    /// - Never emits reserved `type = 2`.
    ///
    /// # Errors
    /// Fails if pattern encoding exceeds `TAI-08` length bounds.
    pub fn for_standalone_mtc(ca_id: &TrustAnchorId) -> Result<Self, TaiError> {
        let pattern = ca_id.standalone_group_pattern()?;
        Self::from_id_and_groups(ca_id, &[pattern])
    }

    /// Builds a `CertificatePropertyList` for a landmark-relative MTC issued by `ca_id`
    /// in log `log_number` covered by landmark `landmark_number` (`PLANTS-09` §§8.2, 8.2.1, 9.2):
    /// - `type = 0` (`trust_anchor_id`): `{ca_id}.1.{N}.{L}` (raw binary, no inner length prefix).
    /// - `type = 1` (`trust_anchor_groups`): `[{ca_id}.2.{N}.{L-}]`.
    /// - Never emits reserved `type = 2`.
    ///
    /// # Errors
    /// Fails if Trust Anchor ID or pattern encoding exceeds `TAI-08` length bounds.
    pub fn for_landmark_mtc(
        ca_id: &TrustAnchorId,
        log_number: u64,
        landmark_number: u64,
    ) -> Result<Self, TaiError> {
        let lm_id = ca_id.landmark_id(log_number, landmark_number)?;
        let pattern = ca_id.landmark_group_pattern(log_number, landmark_number)?;
        Self::from_id_and_groups(&lm_id, &[pattern])
    }

    /// Builds a `CertificatePropertyList` with `trust_anchor_id` (0) and
    /// `trust_anchor_groups` (1).
    ///
    /// # Errors
    /// Fails if `groups` is empty or exceeds `TrustAnchorIDPatternList<1..2^16-1>`.
    pub fn from_id_and_groups(
        trust_anchor_id: &TrustAnchorId,
        groups: &[TrustAnchorIdPattern],
    ) -> Result<Self, TaiError> {
        let mut properties = vec![CertificateProperty {
            prop_type: PROP_TRUST_ANCHOR_ID,
            data: trust_anchor_id.as_bytes().to_vec(),
        }];
        if !groups.is_empty() {
            let group_data = encode_pattern_list(groups)?;
            properties.push(CertificateProperty {
                prop_type: PROP_TRUST_ANCHOR_GROUPS,
                data: group_data,
            });
        }
        Ok(Self { properties })
    }

    /// Encodes the `CertificatePropertyList` in TLS presentation wire format (`TAI-08` §7).
    ///
    /// Enforces strictly ascending unique `prop_type` order, forbids reserved `type = 2`,
    /// and enforces `u16` length bounds.
    ///
    /// # Errors
    /// Fails if properties are unsorted, duplicated, contain reserved `type = 2`, or exceed 65535 bytes.
    pub fn encode(&self) -> Result<Vec<u8>, TaiError> {
        let mut body = Vec::new();
        let mut prev_type: Option<u16> = None;
        for prop in &self.properties {
            if prop.prop_type == PROP_RESERVED_2 {
                return Err(TaiError::InvalidPropertyList);
            }
            if let Some(prev) = prev_type
                && prop.prop_type <= prev
            {
                return Err(TaiError::InvalidPropertyList);
            }
            prev_type = Some(prop.prop_type);
            let data_len =
                u16::try_from(prop.data.len()).map_err(|_| TaiError::InvalidPropertyList)?;
            body.extend_from_slice(&prop.prop_type.to_be_bytes());
            body.extend_from_slice(&data_len.to_be_bytes());
            body.extend_from_slice(&prop.data);
        }
        let total_len = u16::try_from(body.len()).map_err(|_| TaiError::InvalidPropertyList)?;
        let mut out = Vec::with_capacity(2 + body.len());
        out.extend_from_slice(&total_len.to_be_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Decodes a `CertificatePropertyList`, strictly enforcing ascending unique `type` order
    /// and exact length framing (`TAI-08` §7).
    ///
    /// # Errors
    /// Fails on truncated input, trailing bytes, duplicate or unsorted types, or invalid framing.
    pub fn decode(bytes: &[u8]) -> Result<Self, TaiError> {
        if bytes.len() < 2 {
            return Err(TaiError::InvalidPropertyList);
        }
        let total_len = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
        if bytes.len() != 2 + total_len {
            return Err(TaiError::InvalidPropertyList);
        }
        let mut rest = &bytes[2..];
        let mut properties = Vec::new();
        let mut prev_type: Option<u16> = None;
        while !rest.is_empty() {
            if rest.len() < 4 {
                return Err(TaiError::InvalidPropertyList);
            }
            let prop_type = u16::from_be_bytes([rest[0], rest[1]]);
            let data_len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
            if let Some(prev) = prev_type
                && prop_type <= prev
            {
                return Err(TaiError::InvalidPropertyList);
            }
            prev_type = Some(prop_type);
            let after_hdr = &rest[4..];
            if after_hdr.len() < data_len {
                return Err(TaiError::InvalidPropertyList);
            }
            properties.push(CertificateProperty {
                prop_type,
                data: after_hdr[..data_len].to_vec(),
            });
            rest = &after_hdr[data_len..];
        }
        Ok(Self { properties })
    }

    /// Strict `RFC 7468` PEM block with label `CERTIFICATE PROPERTIES` and no explanatory text.
    ///
    /// # Errors
    /// Fails if encoding fails.
    pub fn to_pem(&self) -> Result<String, TaiError> {
        let encoded = self.encode()?;
        Ok(pem_encode("CERTIFICATE PROPERTIES", &encoded))
    }
}

/// Encodes `TrustAnchorIDPatternList<1..2^16-1>` (`TAI-08` §7.2).
pub(crate) fn encode_pattern_list(groups: &[TrustAnchorIdPattern]) -> Result<Vec<u8>, TaiError> {
    if groups.is_empty() {
        return Err(TaiError::InvalidPropertyList);
    }
    let mut inner = Vec::new();
    for pattern in groups {
        let len = u8::try_from(pattern.as_bytes().len()).map_err(|_| TaiError::InvalidPattern)?;
        inner.push(len);
        inner.extend_from_slice(pattern.as_bytes());
    }
    let total = u16::try_from(inner.len()).map_err(|_| TaiError::InvalidPropertyList)?;
    let mut out = Vec::with_capacity(2 + inner.len());
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&inner);
    Ok(out)
}

/// Encodes strict `application/pem-certificate-chain-with-properties` (`TAI-08` §7.3):
/// `-----BEGIN CERTIFICATE PROPERTIES-----` FIRST, followed immediately by strict
/// `RFC 7468` `-----BEGIN CERTIFICATE-----` block(s) with no explanatory text.
///
/// # Errors
/// Fails if properties cannot be encoded or `cert_pem` does not contain at least one PEM certificate.
pub(crate) fn encode_pem_chain_with_properties(
    props: &CertificatePropertyList,
    cert_pem: &str,
) -> Result<String, TaiError> {
    let certs = pem_decode_all(cert_pem, "CERTIFICATE").map_err(|_| TaiError::InvalidPem)?;
    if certs.is_empty() {
        return Err(TaiError::InvalidPem);
    }
    let mut out = props.to_pem()?;
    for der in certs {
        out.push_str(&pem_encode("CERTIFICATE", &der));
    }
    Ok(out)
}

/// Negotiates whether an `RFC 9110` §12.5.1 `Accept` header requests
/// `application/pem-certificate-chain-with-properties`.
///
/// Only explicit opt-in (`application/pem-certificate-chain-with-properties` with `q > 0`
/// and `q >= q(application/pem-certificate-chain)`) returns `true`. Absent `Accept` or
/// wildcards (`*/*`, `application/*`) continue serving `application/pem-certificate-chain`.
#[must_use]
pub(crate) fn accepts_certificate_properties(headers: &HeaderMap) -> bool {
    let mut q_props: Option<u16> = None;
    let mut q_chain: Option<u16> = None;
    for value in headers.get_all(http::header::ACCEPT) {
        let Ok(text) = value.to_str() else {
            continue;
        };
        for item in text.split(',') {
            let mut segments = item.split(';');
            let Some(media_type) = segments.next().map(str::trim) else {
                continue;
            };
            if media_type.is_empty() {
                continue;
            }
            let mut q = 1000u16;
            let mut invalid_param = false;
            for param in segments {
                let param = param.trim();
                if param.is_empty() {
                    continue;
                }
                if let Some((k, v)) = param.split_once('=')
                    && k.trim().eq_ignore_ascii_case("q")
                {
                    match parse_qvalue(v.trim()) {
                        Some(parsed) => q = parsed,
                        None => {
                            invalid_param = true;
                            break;
                        }
                    }
                }
            }
            if invalid_param {
                continue;
            }
            if media_type.eq_ignore_ascii_case(MEDIA_PEM_CHAIN_WITH_PROPERTIES) {
                q_props = Some(q_props.map_or(q, |prev| prev.max(q)));
            } else if media_type.eq_ignore_ascii_case(MEDIA_PEM_CHAIN) {
                q_chain = Some(q_chain.map_or(q, |prev| prev.max(q)));
            }
        }
    }
    match q_props {
        Some(qp) if qp > 0 => qp >= q_chain.unwrap_or(0),
        _ => false,
    }
}

/// Parses RFC 9110 §12.4.2 `qvalue` (`0`..`1` with up to 3 decimal digits) into `0..=1000`.
fn parse_qvalue(text: &str) -> Option<u16> {
    if text == "1" {
        return Some(1000);
    }
    if text == "0" {
        return Some(0);
    }
    if let Some(frac) = text.strip_prefix("1.") {
        if frac.len() <= 3 && frac.bytes().all(|b| b == b'0') {
            return Some(1000);
        }
        return None;
    }
    if let Some(frac) = text.strip_prefix("0.") {
        if frac.is_empty() || frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let mut val = 0u16;
        for b in frac.bytes() {
            val = val * 10 + u16::from(b - b'0');
        }
        for _ in frac.len()..3 {
            val *= 10;
        }
        return Some(val);
    }
    None
}

fn validate_relative_oid_bytes(bytes: &[u8]) -> Result<(), TaiError> {
    let mut rest = bytes;
    while !rest.is_empty() {
        let (_, next) = take_base128_component(rest).ok_or(TaiError::InvalidTrustAnchorId)?;
        rest = next;
    }
    Ok(())
}

/// `TAI-08` §5.3.1: removes one canonical base-128 integer from `input`.
fn take_base128_component(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let first = *input.first()?;
    if first == INFINITY_BYTE {
        return None;
    }
    let end = input.iter().position(|&b| b & 0x80 == 0)?;
    Some((&input[..=end], &input[end + 1..]))
}

/// `TAI-08` §5.3.1: compares two canonical base-128 integers (length first, then bytewise).
fn cmp_base128(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn parse_decimal_arc(part: &str) -> Result<u128, TaiError> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TaiError::InvalidTrustAnchorId);
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(TaiError::InvalidTrustAnchorId);
    }
    part.parse::<u128>()
        .map_err(|_| TaiError::InvalidTrustAnchorId)
}

fn encode_base128_u128(value: u128, out: &mut Vec<u8>) {
    let mut buf = [0u8; 19];
    let mut idx = 0usize;
    let mut v = value;
    loop {
        buf[idx] = (v & 0x7f) as u8;
        idx += 1;
        v >>= 7;
        if v == 0 {
            break;
        }
    }
    for i in (0..idx).rev() {
        let mut byte = buf[i];
        if i != 0 {
            byte |= 0x80;
        }
        out.push(byte);
    }
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue};

    use super::{
        CertificateProperty, CertificatePropertyList, PROP_RESERVED_2, PROP_TRUST_ANCHOR_GROUPS,
        PROP_TRUST_ANCHOR_ID, TrustAnchorId, TrustAnchorIdPattern, accepts_certificate_properties,
        encode_pem_chain_with_properties,
    };

    fn hex(s: &str) -> Vec<u8> {
        let (pairs, _) = s.as_bytes().as_chunks::<2>();
        let mut out = Vec::with_capacity(pairs.len());
        for pair in pairs {
            let hi =
                u8::from_str_radix(std::str::from_utf8(&pair[..1]).unwrap_or("0"), 16).unwrap_or(0);
            let lo =
                u8::from_str_radix(std::str::from_utf8(&pair[1..]).unwrap_or("0"), 16).unwrap_or(0);
            out.push((hi << 4) | lo);
        }
        out
    }

    #[test]
    fn matches_tai08_section_7_3_pem_vectors_byte_for_byte() -> Result<(), String> {
        let empty = CertificatePropertyList::empty();
        assert_eq!(empty.encode().map_err(|e| e.to_string())?, vec![0x00, 0x00]);
        assert_eq!(
            empty.to_pem().map_err(|e| e.to_string())?,
            "-----BEGIN CERTIFICATE PROPERTIES-----\nAAA=\n-----END CERTIFICATE PROPERTIES-----\n"
        );
        assert_eq!(
            CertificatePropertyList::decode(&[0x00, 0x00]).map_err(|e| e.to_string())?,
            empty
        );

        let id = TrustAnchorId::from_dotted("32473.1").map_err(|e| e.to_string())?;
        assert_eq!(id.as_bytes(), &[0x81, 0xfd, 0x59, 0x01]);
        let g1 = TrustAnchorIdPattern::from_text("2187.2.{100-200}").map_err(|e| e.to_string())?;
        let g2 = TrustAnchorIdPattern::from_text("32473.3.{42-}.{100-200}")
            .map_err(|e| e.to_string())?;
        let list = CertificatePropertyList::from_id_and_groups(&id, &[g1, g2])
            .map_err(|e| e.to_string())?;
        let expected_pem = "-----BEGIN CERTIFICATE PROPERTIES-----\n\
            ACYAAAAEgf1ZAQABABoAGAmRC5ELAgJkgUgNgf1Zgf1ZAwMqgGSBSA==\n\
            -----END CERTIFICATE PROPERTIES-----\n";
        assert_eq!(list.to_pem().map_err(|e| e.to_string())?, expected_pem);

        let wire = list.encode().map_err(|e| e.to_string())?;
        let decoded = CertificatePropertyList::decode(&wire).map_err(|e| e.to_string())?;
        assert_eq!(decoded, list);
        assert_eq!(decoded.properties[0].prop_type, PROP_TRUST_ANCHOR_ID);
        assert_eq!(decoded.properties[0].data, vec![0x81, 0xfd, 0x59, 0x01]);
        assert_eq!(decoded.properties[1].prop_type, PROP_TRUST_ANCHOR_GROUPS);
        Ok(())
    }

    #[test]
    fn matches_tai08_appendix_b_pattern_vectors() -> Result<(), String> {
        let pat1 =
            TrustAnchorIdPattern::from_text("32473.{123-456}.{789-}").map_err(|e| e.to_string())?;
        assert_eq!(pat1.as_bytes(), hex("81fd5981fd597b8348861580"));

        for contained in [
            "81fd597b8615",
            "81fd59822c8704",
            "81fd598348868d1f",
            "81fd59834881ffffffffffffffff7f",
            "81fd59834882808080808080808000",
        ] {
            assert!(
                pat1.contains(&hex(contained)),
                "expected match: {contained}"
            );
        }
        for rejected in [
            "81fd597b",
            "81fd597b861500",
            "81fd5a7b8615",
            "81fd5983748615",
            "81fd597b853c",
            "8081fd597b8615",
            "81fd597b8695",
        ] {
            assert!(
                !pat1.contains(&hex(rejected)),
                "expected reject: {rejected}"
            );
        }

        let pat2_bytes = hex("81fd5981fd598280808080808080800182808080808080808003");
        let pat2 = TrustAnchorIdPattern::from_bytes(&pat2_bytes).map_err(|e| e.to_string())?;
        for contained in [
            "81fd5982808080808080808001",
            "81fd5982808080808080808002",
            "81fd5982808080808080808003",
        ] {
            assert!(
                pat2.contains(&hex(contained)),
                "expected match: {contained}"
            );
        }
        for rejected in [
            "81fd5902",
            "81fd5982808080808080808000",
            "81fd5982808080808080808004",
        ] {
            assert!(
                !pat2.contains(&hex(rejected)),
                "expected reject: {rejected}"
            );
        }

        for (pat_hex, id_hex) in [
            ("81fd59", "81fd59"),
            ("81fd", "81fd59"),
            ("81fd5981ffff", "81fd59"),
            ("8042", "00"),
        ] {
            assert!(TrustAnchorIdPattern::from_bytes(&hex(pat_hex)).is_err());
            assert!(!TrustAnchorIdPattern::contains_bytes(
                &hex(pat_hex),
                &hex(id_hex)
            ));
        }
        Ok(())
    }

    #[test]
    fn builds_standalone_mtc_properties_and_enforces_invariants() -> Result<(), String> {
        let ca_id = TrustAnchorId::from_dotted("32473.1001").map_err(|e| e.to_string())?;
        assert_eq!(ca_id.as_bytes(), &[0x81, 0xfd, 0x59, 0x87, 0x69]);
        let pat = ca_id
            .standalone_group_pattern()
            .map_err(|e| e.to_string())?;
        assert_eq!(
            pat.as_bytes(),
            &[
                0x81, 0xfd, 0x59, 0x81, 0xfd, 0x59, 0x87, 0x69, 0x87, 0x69, 0x02, 0x02, 0x00, 0x80,
                0x00, 0x80,
            ]
        );
        let grp = TrustAnchorId::from_dotted("32473.1001.2.1.42").map_err(|e| e.to_string())?;
        assert!(pat.contains(grp.as_bytes()));
        let wrong_ca =
            TrustAnchorId::from_dotted("32473.1002.2.1.42").map_err(|e| e.to_string())?;
        assert!(!pat.contains(wrong_ca.as_bytes()));
        let landmark_id =
            TrustAnchorId::from_dotted("32473.1001.1.1.42").map_err(|e| e.to_string())?;
        assert!(!pat.contains(landmark_id.as_bytes()));

        let props =
            CertificatePropertyList::for_standalone_mtc(&ca_id).map_err(|e| e.to_string())?;
        assert_eq!(props.properties.len(), 2);
        assert_eq!(props.properties[0].prop_type, PROP_TRUST_ANCHOR_ID);
        assert_eq!(props.properties[0].data, ca_id.as_bytes());
        assert_eq!(props.properties[1].prop_type, PROP_TRUST_ANCHOR_GROUPS);
        assert!(
            props
                .properties
                .iter()
                .all(|p| p.prop_type != PROP_RESERVED_2)
        );

        let with_reserved = CertificatePropertyList {
            properties: vec![CertificateProperty {
                prop_type: PROP_RESERVED_2,
                data: Vec::new(),
            }],
        };
        assert!(with_reserved.encode().is_err());

        let dup = CertificatePropertyList {
            properties: vec![
                CertificateProperty {
                    prop_type: 0,
                    data: vec![1],
                },
                CertificateProperty {
                    prop_type: 0,
                    data: vec![2],
                },
            ],
        };
        assert!(dup.encode().is_err());

        let unsorted = CertificatePropertyList {
            properties: vec![
                CertificateProperty {
                    prop_type: 1,
                    data: vec![1],
                },
                CertificateProperty {
                    prop_type: 0,
                    data: vec![2],
                },
            ],
        };
        assert!(unsorted.encode().is_err());

        let bad_wire = [
            0x00, 0x0a, 0x00, 0x01, 0x00, 0x01, 0xaa, 0x00, 0x00, 0x00, 0x01, 0xbb,
        ];
        assert!(CertificatePropertyList::decode(&bad_wire).is_err());

        let dummy_cert =
            arkavo_ca_api::keys::pem_encode("CERTIFICATE", &[0x30, 0x03, 0x02, 0x01, 0x01]);
        let combined =
            encode_pem_chain_with_properties(&props, &dummy_cert).map_err(|e| e.to_string())?;
        assert!(combined.starts_with("-----BEGIN CERTIFICATE PROPERTIES-----\n"));
        let prop_end = combined
            .find("-----END CERTIFICATE PROPERTIES-----\n")
            .ok_or("prop end")?;
        let cert_start = combined
            .find("-----BEGIN CERTIFICATE-----\n")
            .ok_or("cert start")?;
        assert_eq!(
            prop_end + "-----END CERTIFICATE PROPERTIES-----\n".len(),
            cert_start
        );
        Ok(())
    }

    #[test]
    fn negotiates_accept_header_correctly() {
        let mut headers = HeaderMap::new();
        assert!(!accepts_certificate_properties(&headers));

        for (value, expect) in [
            ("*/*", false),
            ("application/*", false),
            ("application/pem-certificate-chain", false),
            ("application/pem-certificate-chain-with-properties", true),
            ("APPLICATION/PEM-CERTIFICATE-CHAIN-WITH-PROPERTIES", true),
            (
                "application/pem-certificate-chain-with-properties; q=1.0",
                true,
            ),
            (
                "application/pem-certificate-chain-with-properties; q=0",
                false,
            ),
            (
                "application/pem-certificate-chain-with-properties; q=0.000",
                false,
            ),
            (
                "application/pem-certificate-chain, application/pem-certificate-chain-with-properties",
                true,
            ),
            (
                "application/pem-certificate-chain;q=1.0, application/pem-certificate-chain-with-properties;q=0.5",
                false,
            ),
            (
                "application/pem-certificate-chain;q=0.5, application/pem-certificate-chain-with-properties;q=0.9",
                true,
            ),
            (
                "application/pem-certificate-chain-with-properties;q=abc",
                false,
            ),
        ] {
            headers.clear();
            headers.insert(http::header::ACCEPT, HeaderValue::from_static(value));
            assert_eq!(
                accepts_certificate_properties(&headers),
                expect,
                "Accept: {value}"
            );
        }
    }

    #[test]
    fn builds_landmark_mtc_properties_matching_plants09_section_8_2() -> Result<(), String> {
        // PLANTS-09 §8.2 & §8.2.1 example: CA 32473.100, log 8, landmark 42
        // -> trust_anchor_id = 32473.100.1.8.42
        // -> trust_anchor_groups = [32473.100.2.8.{42-}]
        let ca_id = TrustAnchorId::from_dotted("32473.100").map_err(|e| e.to_string())?;
        let expected_id =
            TrustAnchorId::from_dotted("32473.100.1.8.42").map_err(|e| e.to_string())?;
        let props =
            CertificatePropertyList::for_landmark_mtc(&ca_id, 8, 42).map_err(|e| e.to_string())?;
        assert_eq!(props.properties.len(), 2);
        assert_eq!(props.properties[0].prop_type, PROP_TRUST_ANCHOR_ID);
        assert_eq!(props.properties[0].data, expected_id.as_bytes());
        assert_eq!(props.properties[1].prop_type, PROP_TRUST_ANCHOR_GROUPS);
        assert!(
            props
                .properties
                .iter()
                .all(|p| p.prop_type != PROP_RESERVED_2)
        );

        let pat = ca_id
            .landmark_group_pattern(8, 42)
            .map_err(|e| e.to_string())?;
        let expected_pat =
            TrustAnchorIdPattern::from_text("32473.100.2.8.{42-}").map_err(|e| e.to_string())?;
        assert_eq!(pat, expected_pat);

        assert!(
            pat.contains(
                TrustAnchorId::from_dotted("32473.100.2.8.42")
                    .map_err(|e| e.to_string())?
                    .as_bytes()
            )
        );
        assert!(
            pat.contains(
                TrustAnchorId::from_dotted("32473.100.2.8.99")
                    .map_err(|e| e.to_string())?
                    .as_bytes()
            )
        );
        assert!(
            !pat.contains(
                TrustAnchorId::from_dotted("32473.100.2.8.41")
                    .map_err(|e| e.to_string())?
                    .as_bytes()
            )
        );
        assert!(
            !pat.contains(
                TrustAnchorId::from_dotted("32473.100.2.9.42")
                    .map_err(|e| e.to_string())?
                    .as_bytes()
            )
        );

        let wire = props.encode().map_err(|e| e.to_string())?;
        let decoded = CertificatePropertyList::decode(&wire).map_err(|e| e.to_string())?;
        assert_eq!(decoded, props);
        Ok(())
    }
}
