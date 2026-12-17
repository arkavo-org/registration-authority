//! Account keys (ES256 or RFC 9964 ML-DSA), subscriber keys (ML-DSA only)
//! and the PKCS#10 request.
//!
//! The two roles are separate types, so an account key cannot be passed
//! where a subscriber key is expected. ML-DSA private keys are PKCS#8 in the
//! RFC 9881 seed form, as `arkavo_ca_api::MlDsaKey` writes them.

use std::fmt;
use std::str::FromStr;

use arkavo_ca_api::{MlDsaKey, MlDsaLevel, MlDsaPublicKey};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use der::asn1::{Any, BitString, Ia5String, OctetString, SetOfVec};
use der::oid::AssociatedOid;
use der::{Decode, Encode};
use serde_json::{Value, json};
use x509_cert::attr::{Attribute, Attributes};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::name::Name;
use x509_cert::request::{CertReq, CertReqInfo, ExtensionReq, Version};
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

const PEM_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const PEM_END: &str = "-----END PRIVATE KEY-----";

/// ML-DSA parameter set of a subscriber key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubscriberKeyType {
    /// ML-DSA-44.
    MlDsa44,
    /// ML-DSA-65.
    MlDsa65,
    /// ML-DSA-87.
    MlDsa87,
}

impl SubscriberKeyType {
    /// The flag value, for example `ml-dsa-65`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ml-dsa-44",
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }

    fn level(self) -> MlDsaLevel {
        match self {
            Self::MlDsa44 => MlDsaLevel::L44,
            Self::MlDsa65 => MlDsaLevel::L65,
            Self::MlDsa87 => MlDsaLevel::L87,
        }
    }
}

impl FromStr for SubscriberKeyType {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "ml-dsa-44" => Ok(Self::MlDsa44),
            "ml-dsa-65" => Ok(Self::MlDsa65),
            "ml-dsa-87" => Ok(Self::MlDsa87),
            _ => Err("expected ml-dsa-44, ml-dsa-65 or ml-dsa-87".into()),
        }
    }
}

impl fmt::Display for SubscriberKeyType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Algorithm of an account key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AccountKeyType {
    /// ECDSA P-256 with SHA-256 (JWS `ES256`).
    Es256,
    /// RFC 9964 `ML-DSA-44`.
    MlDsa44,
    /// RFC 9964 `ML-DSA-65`.
    MlDsa65,
    /// RFC 9964 `ML-DSA-87`.
    MlDsa87,
}

impl AccountKeyType {
    /// Every account key type, in the order certark lists them.
    pub const ALL: [Self; 4] = [Self::Es256, Self::MlDsa44, Self::MlDsa65, Self::MlDsa87];

    /// The flag value and directory name, for example `es256`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "es256",
            Self::MlDsa44 => "ml-dsa-44",
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }

    fn level(self) -> Option<MlDsaLevel> {
        match self {
            Self::Es256 => None,
            Self::MlDsa44 => Some(MlDsaLevel::L44),
            Self::MlDsa65 => Some(MlDsaLevel::L65),
            Self::MlDsa87 => Some(MlDsaLevel::L87),
        }
    }
}

impl FromStr for AccountKeyType {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|t| t.as_str() == s)
            .ok_or_else(|| "expected es256, ml-dsa-44, ml-dsa-65 or ml-dsa-87".into())
    }
}

impl fmt::Display for AccountKeyType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

enum AccountInner {
    Es256 {
        pair: EcdsaKeyPair,
        pkcs8: Zeroizing<Vec<u8>>,
    },
    MlDsa(MlDsaKey),
}

/// The key that signs ACME requests. It never signs a CSR.
pub struct AccountKey {
    key_type: AccountKeyType,
    inner: AccountInner,
}

impl AccountKey {
    /// Generates a new account key.
    ///
    /// # Errors
    /// Fails if the cryptographic module fails.
    pub fn generate(key_type: AccountKeyType) -> Result<Self> {
        let inner = match key_type.level() {
            None => {
                let rng = SystemRandom::new();
                let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                    .map_err(|_| Error::Key("cannot generate an ES256 key".into()))?;
                let pkcs8 = Zeroizing::new(document.as_ref().to_vec());
                es256_from_pkcs8(pkcs8)?
            }
            Some(level) => AccountInner::MlDsa(
                MlDsaKey::generate(level)
                    .map_err(|_| Error::Key("cannot generate an ML-DSA key".into()))?,
            ),
        };
        Ok(Self { key_type, inner })
    }

    /// Parses a PEM `PRIVATE KEY` (PKCS#8) of the given type.
    ///
    /// # Errors
    /// Fails if the text is not one PKCS#8 key of that type.
    pub fn from_pkcs8_pem(key_type: AccountKeyType, pem: &str) -> Result<Self> {
        let der = pem_decode_private(pem)?;
        let inner = match key_type.level() {
            None => es256_from_pkcs8(der)?,
            Some(level) => AccountInner::MlDsa(
                MlDsaKey::from_pkcs8_der(level, &der)
                    .map_err(|_| Error::Key(format!("the account key is not a {key_type} key")))?,
            ),
        };
        Ok(Self { key_type, inner })
    }

    /// PKCS#8 PEM, wiped on drop.
    ///
    /// # Errors
    /// Fails if the key cannot be serialized.
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>> {
        match &self.inner {
            AccountInner::Es256 { pkcs8, .. } => Ok(pem_encode_private(pkcs8)),
            AccountInner::MlDsa(key) => key
                .to_pkcs8_pem()
                .map_err(|_| Error::Key("cannot serialize the account key".into())),
        }
    }

    /// The key's algorithm.
    #[must_use]
    pub fn key_type(&self) -> AccountKeyType {
        self.key_type
    }

    /// JWS `alg`: `ES256`, or the RFC 9964 name such as `ML-DSA-65`.
    #[must_use]
    pub fn alg(&self) -> &'static str {
        match &self.inner {
            AccountInner::Es256 { .. } => "ES256",
            AccountInner::MlDsa(key) => key.level().name(),
        }
    }

    /// The public JWK. It has only the members the RFC 7638 / RFC 9964
    /// thumbprint covers, and never a private member.
    #[must_use]
    pub fn jwk(&self) -> Value {
        match &self.inner {
            AccountInner::Es256 { pair, .. } => {
                let (x, y) = es256_coordinates(pair);
                json!({ "crv": "P-256", "kty": "EC", "x": x, "y": y })
            }
            AccountInner::MlDsa(key) => json!({
                "alg": key.level().name(),
                "kty": "AKP",
                "pub": URL_SAFE_NO_PAD.encode(key.public_key().raw()),
            }),
        }
    }

    /// RFC 7638 thumbprint (SHA-256, base64url) over the required members in
    /// lexicographic order with no whitespace.
    #[must_use]
    pub fn thumbprint(&self) -> String {
        let canonical = match &self.inner {
            AccountInner::Es256 { pair, .. } => {
                let (x, y) = es256_coordinates(pair);
                format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#)
            }
            AccountInner::MlDsa(key) => format!(
                r#"{{"alg":"{}","kty":"AKP","pub":"{}"}}"#,
                key.level().name(),
                URL_SAFE_NO_PAD.encode(key.public_key().raw())
            ),
        };
        URL_SAFE_NO_PAD.encode(digest(&SHA256, canonical.as_bytes()).as_ref())
    }

    /// Signs a JWS signing input. ES256 gives the 64-byte `R || S` form;
    /// ML-DSA is pure ML-DSA with an empty context.
    ///
    /// # Errors
    /// Fails if the cryptographic module fails.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        match &self.inner {
            AccountInner::Es256 { pair, .. } => pair
                .sign(&SystemRandom::new(), message)
                .map(|signature| signature.as_ref().to_vec())
                .map_err(|_| Error::Key("ES256 signing failed".into())),
            AccountInner::MlDsa(key) => key
                .sign(message)
                .map_err(|_| Error::Key("ML-DSA signing failed".into())),
        }
    }

    /// Whether this account key is the given ML-DSA public key. An ES256
    /// account key never is.
    #[must_use]
    pub fn has_public_key(&self, other: &MlDsaPublicKey) -> bool {
        match &self.inner {
            AccountInner::Es256 { .. } => false,
            AccountInner::MlDsa(key) => {
                key.public_key().level() == other.level() && key.public_key().raw() == other.raw()
            }
        }
    }
}

impl fmt::Debug for AccountKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountKey")
            .field("key_type", &self.key_type)
            .field("thumbprint", &self.thumbprint())
            .finish_non_exhaustive()
    }
}

fn es256_from_pkcs8(pkcs8: Zeroizing<Vec<u8>>) -> Result<AccountInner> {
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8)
        .map_err(|_| Error::Key("the account key is not an ES256 key".into()))?;
    Ok(AccountInner::Es256 { pair, pkcs8 })
}

fn es256_coordinates(pair: &EcdsaKeyPair) -> (String, String) {
    // Uncompressed SEC1 point: 0x04 || X (32) || Y (32).
    let point = pair.public_key().as_ref();
    let x = point.get(1..33).unwrap_or_default();
    let y = point.get(33..65).unwrap_or_default();
    (URL_SAFE_NO_PAD.encode(x), URL_SAFE_NO_PAD.encode(y))
}

/// The certificate's key. It signs the CSR and nothing else.
pub struct SubscriberKey {
    key_type: SubscriberKeyType,
    key: MlDsaKey,
}

impl SubscriberKey {
    /// Generates a new subscriber key.
    ///
    /// # Errors
    /// Fails if the cryptographic module fails.
    pub fn generate(key_type: SubscriberKeyType) -> Result<Self> {
        let key = MlDsaKey::generate(key_type.level())
            .map_err(|_| Error::Key("cannot generate an ML-DSA key".into()))?;
        Ok(Self { key_type, key })
    }

    /// The parameter set.
    #[must_use]
    pub fn key_type(&self) -> SubscriberKeyType {
        self.key_type
    }

    /// PKCS#8 PEM in the RFC 9881 seed form, wiped on drop.
    ///
    /// # Errors
    /// Fails if the key cannot be serialized.
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>> {
        self.key
            .to_pkcs8_pem()
            .map_err(|_| Error::Key("cannot serialize the subscriber key".into()))
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> &MlDsaPublicKey {
        self.key.public_key()
    }

    /// Builds a PKCS#10 request for `names`: empty subject, one
    /// `subjectAltName` extension, RFC 9881 algorithm identifier.
    ///
    /// # Errors
    /// Fails if a name is not IA5 or encoding fails.
    pub fn csr_der(&self, names: &[String]) -> Result<Vec<u8>> {
        let encode = |_| Error::Key("cannot encode the certificate request".into());
        let level = self.key.level();
        let spki = SubjectPublicKeyInfoOwned::from_der(&self.key.public_key().spki_der())
            .map_err(encode)?;
        let algorithm = AlgorithmIdentifierOwned::from_der(&level.algorithm_identifier_der())
            .map_err(encode)?;
        let mut general_names = Vec::with_capacity(names.len());
        for name in names {
            general_names.push(GeneralName::DnsName(Ia5String::new(name).map_err(encode)?));
        }
        let san = SubjectAltName(general_names);
        let extension = Extension {
            extn_id: SubjectAltName::OID,
            critical: false,
            extn_value: OctetString::new(san.to_der().map_err(encode)?).map_err(encode)?,
        };
        let request = ExtensionReq(vec![extension]);
        let request_any = Any::from_der(&request.to_der().map_err(encode)?).map_err(encode)?;
        let mut values = SetOfVec::new();
        values.insert(request_any).map_err(encode)?;
        let mut attributes = Attributes::new();
        attributes
            .insert(Attribute {
                oid: ExtensionReq::OID,
                values,
            })
            .map_err(encode)?;
        let info = CertReqInfo {
            version: Version::V1,
            subject: Name::default(),
            public_key: spki,
            attributes,
        };
        let info_der = info.to_der().map_err(encode)?;
        let signature = self
            .key
            .sign(&info_der)
            .map_err(|_| Error::Key("cannot sign the certificate request".into()))?;
        CertReq {
            info,
            algorithm,
            signature: BitString::from_bytes(&signature).map_err(encode)?,
        }
        .to_der()
        .map_err(encode)
    }
}

impl fmt::Debug for SubscriberKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubscriberKey")
            .field("key_type", &self.key_type)
            .finish_non_exhaustive()
    }
}

fn pem_encode_private(der: &[u8]) -> Zeroizing<String> {
    let encoded = Zeroizing::new(STANDARD.encode(der));
    let mut out = Zeroizing::new(String::with_capacity(encoded.len() + 64));
    out.push_str(PEM_BEGIN);
    out.push('\n');
    let mut rest = encoded.as_str();
    while !rest.is_empty() {
        let (line, tail) = rest.split_at(rest.len().min(64));
        out.push_str(line);
        out.push('\n');
        rest = tail;
    }
    out.push_str(PEM_END);
    out.push('\n');
    out
}

/// Decodes exactly one PEM `PRIVATE KEY` block. Text before, after or
/// between is refused.
pub(crate) fn pem_decode_private(text: &str) -> Result<Zeroizing<Vec<u8>>> {
    let bad = || Error::Key("the file is not one PEM `PRIVATE KEY` block".into());
    let mut lines = text.lines().map(str::trim_end);
    if lines.next() != Some(PEM_BEGIN) {
        return Err(bad());
    }
    let mut body = Zeroizing::new(String::new());
    let mut closed = false;
    for line in lines.by_ref() {
        if line == PEM_END {
            closed = true;
            break;
        }
        body.push_str(line);
    }
    if !closed || lines.any(|line| !line.is_empty()) {
        return Err(bad());
    }
    STANDARD
        .decode(body.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| bad())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::collections::BTreeSet;

    use arkavo_ca_api::MlDsaPublicKey;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use der::oid::AssociatedOid;
    use der::{Decode, Encode};
    use x509_cert::ext::pkix::SubjectAltName;
    use x509_cert::ext::pkix::name::GeneralName;
    use x509_cert::request::{CertReq, ExtensionReq};

    use super::{AccountKey, AccountKeyType, SubscriberKey, SubscriberKeyType, pem_decode_private};

    const SUBSCRIBER_TYPES: [SubscriberKeyType; 3] = [
        SubscriberKeyType::MlDsa44,
        SubscriberKeyType::MlDsa65,
        SubscriberKeyType::MlDsa87,
    ];

    /// One DER TLV: (tag, content, rest).
    fn tlv(input: &[u8]) -> (u8, &[u8], &[u8]) {
        let tag = input[0];
        let (len, header) = if input[1] < 0x80 {
            (usize::from(input[1]), 2)
        } else {
            let n = usize::from(input[1] & 0x7f);
            let mut len = 0usize;
            for byte in &input[2..2 + n] {
                len = (len << 8) | usize::from(*byte);
            }
            (len, 2 + n)
        };
        (tag, &input[header..header + len], &input[header + len..])
    }

    /// The RFC 9881 private-key CHOICE arm inside a PKCS#8 `privateKey`.
    #[derive(Debug, PartialEq, Eq)]
    enum Arm {
        Seed,
        Expanded,
        Both,
    }

    fn private_key_arm(pkcs8_der: &[u8]) -> Arm {
        // OneAsymmetricKey ::= SEQUENCE { version, algorithm, privateKey OCTET STRING, ... }
        let (tag, body, rest) = tlv(pkcs8_der);
        assert_eq!(tag, 0x30);
        assert!(rest.is_empty());
        let (tag, _version, body) = tlv(body);
        assert_eq!(tag, 0x02);
        let (tag, _algorithm, body) = tlv(body);
        assert_eq!(tag, 0x30);
        let (tag, private_key, _) = tlv(body);
        assert_eq!(tag, 0x04);
        // ML-DSA-PrivateKey ::= CHOICE { seed [0] OCTET STRING (SIZE 32),
        //   expandedKey OCTET STRING, both SEQUENCE { seed, expandedKey } }
        let (tag, content, rest) = tlv(private_key);
        assert!(rest.is_empty());
        match tag {
            0x80 => {
                assert_eq!(content.len(), 32, "seed must be 32 bytes");
                Arm::Seed
            }
            0x04 => Arm::Expanded,
            0x30 => {
                let (seed_tag, seed, _) = tlv(content);
                assert_eq!(seed_tag, 0x04);
                assert_eq!(seed.len(), 32, "seed must be 32 bytes");
                Arm::Both
            }
            other => panic!("unexpected private key tag {other:#x}"),
        }
    }

    #[test]
    fn subscriber_key_file_carries_the_seed() {
        for key_type in SUBSCRIBER_TYPES {
            let key = SubscriberKey::generate(key_type).unwrap();
            let pem = key.to_pkcs8_pem().unwrap();
            let der = pem_decode_private(&pem).unwrap();
            let arm = private_key_arm(&der);
            assert!(
                matches!(arm, Arm::Seed | Arm::Both),
                "{key_type}: expanded-only PKCS#8 is refused by the consumer"
            );
        }
    }

    #[test]
    fn mldsa_account_key_file_carries_the_seed() {
        for key_type in [
            AccountKeyType::MlDsa44,
            AccountKeyType::MlDsa65,
            AccountKeyType::MlDsa87,
        ] {
            let key = AccountKey::generate(key_type).unwrap();
            let der = pem_decode_private(&key.to_pkcs8_pem().unwrap()).unwrap();
            assert!(matches!(private_key_arm(&der), Arm::Seed | Arm::Both));
        }
    }

    #[test]
    fn seed_form_matches_what_rcgen_writes() {
        // The consumer was checked against the form rcgen 0.14.12 writes.
        let rcgen_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).unwrap();
        let rcgen_arm = private_key_arm(&rcgen_key.serialize_der());
        let ours = SubscriberKey::generate(SubscriberKeyType::MlDsa87).unwrap();
        let our_arm = private_key_arm(&pem_decode_private(&ours.to_pkcs8_pem().unwrap()).unwrap());
        assert_eq!(our_arm, rcgen_arm);
    }

    #[test]
    fn account_keys_round_trip_and_keep_their_thumbprint() {
        for key_type in AccountKeyType::ALL {
            let key = AccountKey::generate(key_type).unwrap();
            let pem = key.to_pkcs8_pem().unwrap();
            let loaded = AccountKey::from_pkcs8_pem(key_type, &pem).unwrap();
            assert_eq!(loaded.thumbprint(), key.thumbprint());
            assert_eq!(loaded.jwk(), key.jwk());
            for other in AccountKeyType::ALL {
                if other != key_type {
                    assert!(AccountKey::from_pkcs8_pem(other, &pem).is_err());
                }
            }
        }
    }

    #[test]
    fn pem_decoder_refuses_extra_text() {
        let key = AccountKey::generate(AccountKeyType::Es256).unwrap();
        let pem = key.to_pkcs8_pem().unwrap();
        assert!(pem_decode_private(&pem).is_ok());
        assert!(pem_decode_private(&format!("junk\n{}", pem.as_str())).is_err());
        assert!(pem_decode_private(&format!("{}junk\n", pem.as_str())).is_err());
        assert!(pem_decode_private(&format!("{0}{0}", pem.as_str())).is_err());
        assert!(pem_decode_private("").is_err());
    }

    #[test]
    fn es256_jwk_and_signature_verify_independently() {
        let key = AccountKey::generate(AccountKeyType::Es256).unwrap();
        assert_eq!(key.alg(), "ES256");
        let jwk = key.jwk();
        let object = jwk.as_object().unwrap();
        let members: BTreeSet<&str> = object.keys().map(String::as_str).collect();
        assert_eq!(members, BTreeSet::from(["crv", "kty", "x", "y"]));
        let x = URL_SAFE_NO_PAD.decode(jwk["x"].as_str().unwrap()).unwrap();
        let y = URL_SAFE_NO_PAD.decode(jwk["y"].as_str().unwrap()).unwrap();
        assert_eq!(
            (x.len(), y.len()),
            (32, 32),
            "coordinates keep leading zeros"
        );
        let signature = key.sign(b"signing input").unwrap();
        assert_eq!(signature.len(), 64);
        let mut point = vec![0x04];
        point.extend_from_slice(&x);
        point.extend_from_slice(&y);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point)
            .verify(b"signing input", &signature)
            .unwrap();
    }

    #[test]
    fn es256_thumbprint_matches_the_rfc_7638_construction() {
        let key = AccountKey::generate(AccountKeyType::Es256).unwrap();
        let jwk = key.jwk();
        let canonical = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            jwk["x"].as_str().unwrap(),
            jwk["y"].as_str().unwrap()
        );
        let expected = URL_SAFE_NO_PAD.encode(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, canonical.as_bytes()).as_ref(),
        );
        assert_eq!(key.thumbprint(), expected);
        // serde_json's own serialization of the JWK is the same canonical text.
        assert_eq!(serde_json::to_string(&jwk).unwrap(), canonical);
    }

    #[test]
    fn mldsa_jwk_is_public_only_and_signature_verifies() {
        for key_type in [
            AccountKeyType::MlDsa44,
            AccountKeyType::MlDsa65,
            AccountKeyType::MlDsa87,
        ] {
            let key = AccountKey::generate(key_type).unwrap();
            let jwk = key.jwk();
            let object = jwk.as_object().unwrap();
            let members: BTreeSet<&str> = object.keys().map(String::as_str).collect();
            assert_eq!(members, BTreeSet::from(["alg", "kty", "pub"]));
            assert_eq!(jwk["kty"], "AKP");
            assert_eq!(jwk["alg"], key.alg());
            let raw = URL_SAFE_NO_PAD
                .decode(jwk["pub"].as_str().unwrap())
                .unwrap();
            let level = arkavo_ca_api::MlDsaLevel::from_name(key.alg()).unwrap();
            let public = MlDsaPublicKey::from_raw(level, &raw).unwrap();
            let signature = key.sign(b"signing input").unwrap();
            public.verify(b"signing input", &signature).unwrap();
            assert!(key.has_public_key(&public));
            let canonical = format!(
                r#"{{"alg":"{}","kty":"AKP","pub":"{}"}}"#,
                key.alg(),
                jwk["pub"].as_str().unwrap()
            );
            assert_eq!(serde_json::to_string(&jwk).unwrap(), canonical);
            let expected = URL_SAFE_NO_PAD.encode(
                aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, canonical.as_bytes())
                    .as_ref(),
            );
            assert_eq!(key.thumbprint(), expected);
        }
    }

    #[test]
    fn account_and_subscriber_keys_are_never_the_same_key() {
        let account = AccountKey::generate(AccountKeyType::MlDsa65).unwrap();
        let subscriber = SubscriberKey::generate(SubscriberKeyType::MlDsa65).unwrap();
        assert!(!account.has_public_key(subscriber.public_key()));
        let es256 = AccountKey::generate(AccountKeyType::Es256).unwrap();
        assert!(!es256.has_public_key(subscriber.public_key()));
    }

    #[test]
    fn csr_has_the_names_the_key_and_a_valid_signature() {
        for key_type in SUBSCRIBER_TYPES {
            let key = SubscriberKey::generate(key_type).unwrap();
            let names = vec!["a.example.test".to_owned(), "b.example.test".to_owned()];
            let der = key.csr_der(&names).unwrap();
            let request = CertReq::from_der(&der).unwrap();
            assert!(
                request.algorithm.parameters.is_none(),
                "RFC 9881: no parameters"
            );
            let spki = request.info.public_key.to_der().unwrap();
            assert_eq!(spki, key.public_key().spki_der());
            let public = MlDsaPublicKey::from_spki_der(&spki).unwrap();
            public
                .verify(
                    &request.info.to_der().unwrap(),
                    request.signature.as_bytes().unwrap(),
                )
                .unwrap();
            let mut found = Vec::new();
            for attribute in request.info.attributes.iter() {
                assert_eq!(attribute.oid, ExtensionReq::OID);
                for value in attribute.values.iter() {
                    let extensions = ExtensionReq::from_der(&value.to_der().unwrap()).unwrap();
                    assert_eq!(extensions.0.len(), 1);
                    let san =
                        SubjectAltName::from_der(extensions.0[0].extn_value.as_bytes()).unwrap();
                    for name in san.0 {
                        match name {
                            GeneralName::DnsName(dns) => found.push(dns.as_str().to_owned()),
                            other => panic!("unexpected name {other:?}"),
                        }
                    }
                }
            }
            assert_eq!(found, names);
        }
    }

    #[test]
    fn debug_output_has_no_key_material() {
        let account = AccountKey::generate(AccountKeyType::MlDsa44).unwrap();
        let subscriber = SubscriberKey::generate(SubscriberKeyType::MlDsa44).unwrap();
        let shown = format!("{account:?} {subscriber:?}");
        let account_pem = account.to_pkcs8_pem().unwrap();
        let subscriber_pem = subscriber.to_pkcs8_pem().unwrap();
        for pem in [account_pem.as_str(), subscriber_pem.as_str()] {
            for line in pem.lines().filter(|l| !l.starts_with("-----")) {
                assert!(!shown.contains(line));
            }
        }
    }
}
