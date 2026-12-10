//! Flattened ACME JWS (RFC 8555 §6.2) for ES256 and ML-DSA AKP keys (RFC 9964).
//!
//! The signing input is the ASCII of the `protected` and `payload` strings
//! already in the JSON. Thumbprints follow RFC 7638 / RFC 9964: four EC
//! members, or `alg`/`kty`/`pub` for an AKP key, in lexicographic order with
//! no whitespace.

use std::collections::BTreeMap;
use std::fmt;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use arkavo_ca_api::{MlDsaLevel, MlDsaPublicKey};

/// Private/secret JWK members that must never appear in a public JWK (RFC 8555 §6.2, RFC 9964).
const PRIVATE_JWK_MEMBERS: [&str; 9] = ["d", "priv", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// A parsed flattened JWS. The signature is not checked yet.
pub(crate) struct ParsedJws {
    pub protected_b64: String,
    pub payload_b64: String,
    pub signature: Vec<u8>,
    pub header: Header,
    pub payload: Vec<u8>,
}

/// Protected header fields the RA accepts.
pub(crate) struct Header {
    pub alg: String,
    pub nonce: Option<String>,
    pub url: String,
    pub kid: Option<String>,
    pub jwk: Option<Map<String, Value>>,
}

/// Why a JWS was rejected before it is mapped to an ACME problem.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum JwsError {
    /// The JSON envelope or protected header is not a valid flattened JWS.
    #[error("malformed jws")]
    Malformed,
    /// The JWS `alg` is not supported by this RA (`badSignatureAlgorithm`).
    #[error("unsupported signature algorithm")]
    BadAlg,
    /// The JWK is malformed, contains private key material, or does not match `alg`.
    #[error("bad public key")]
    BadKey,
    /// The signature does not match the key.
    #[error("bad signature")]
    BadSig,
}

/// Strict flattened JWS envelope rejecting unknown or duplicate fields (RFC 8555 §6.2).
struct OuterJws {
    protected: String,
    payload: String,
    signature: String,
}

impl<'de> de::Deserialize<'de> for OuterJws {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OuterVisitor;

        impl<'de> Visitor<'de> for OuterVisitor {
            type Value = OuterJws;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a flattened JWS object with only protected, payload, and signature")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut protected = None;
                let mut payload = None;
                let mut signature = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "protected" => {
                            if protected.is_some() {
                                return Err(de::Error::duplicate_field("protected"));
                            }
                            protected = Some(map.next_value::<String>()?);
                        }
                        "payload" => {
                            if payload.is_some() {
                                return Err(de::Error::duplicate_field("payload"));
                            }
                            payload = Some(map.next_value::<String>()?);
                        }
                        "signature" => {
                            if signature.is_some() {
                                return Err(de::Error::duplicate_field("signature"));
                            }
                            signature = Some(map.next_value::<String>()?);
                        }
                        _ => {
                            return Err(de::Error::unknown_field(
                                &key,
                                &["protected", "payload", "signature"],
                            ));
                        }
                    }
                }
                Ok(OuterJws {
                    protected: protected.ok_or_else(|| de::Error::missing_field("protected"))?,
                    payload: payload.ok_or_else(|| de::Error::missing_field("payload"))?,
                    signature: signature.ok_or_else(|| de::Error::missing_field("signature"))?,
                })
            }
        }

        deserializer.deserialize_map(OuterVisitor)
    }
}

/// JSON value deserialized with strict rejection of duplicate keys at every object level.
struct StrictJson(Value);

impl<'de> de::Deserialize<'de> for StrictJson {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictJson;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(StrictJson(Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(StrictJson(Value::Number(v.into())))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(StrictJson(Value::Number(v.into())))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let num = Number::from_f64(v).ok_or_else(|| E::custom("non-finite number"))?;
                Ok(StrictJson(Value::Number(num)))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictJson(Value::String(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(StrictJson(Value::String(v)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJson(Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJson(Value::Null))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut out = Vec::new();
                while let Some(elem) = seq.next_element::<StrictJson>()? {
                    out.push(elem.0);
                }
                Ok(StrictJson(Value::Array(out)))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut out = Map::new();
                while let Some((key, val)) = map.next_entry::<String, StrictJson>()? {
                    if out.contains_key(&key) {
                        return Err(de::Error::custom("duplicate object key"));
                    }
                    out.insert(key, val.0);
                }
                Ok(StrictJson(Value::Object(out)))
            }
        }

        deserializer.deserialize_any(StrictVisitor)
    }
}

/// Parses a flattened JWS object. Does not check the nonce, URL, or signature.
pub(crate) fn parse(body: &[u8]) -> Result<ParsedJws, JwsError> {
    let outer: OuterJws = serde_json::from_slice(body).map_err(|_| JwsError::Malformed)?;
    if outer.protected.is_empty() || outer.signature.is_empty() {
        return Err(JwsError::Malformed);
    }
    let protected = URL_SAFE_NO_PAD
        .decode(&outer.protected)
        .map_err(|_| JwsError::Malformed)?;
    let payload = URL_SAFE_NO_PAD
        .decode(&outer.payload)
        .map_err(|_| JwsError::Malformed)?;
    let signature = URL_SAFE_NO_PAD
        .decode(&outer.signature)
        .map_err(|_| JwsError::Malformed)?;
    let header_value: StrictJson =
        serde_json::from_slice(&protected).map_err(|_| JwsError::Malformed)?;
    let header = parse_header(&header_value.0)?;
    Ok(ParsedJws {
        protected_b64: outer.protected,
        payload_b64: outer.payload,
        signature,
        header,
        payload,
    })
}

fn parse_header(value: &Value) -> Result<Header, JwsError> {
    let obj = value.as_object().ok_or(JwsError::Malformed)?;
    // RFC 7515 §4.1.11: reject any JWS with unsupported critical extensions.
    if obj.contains_key("crit") {
        return Err(JwsError::Malformed);
    }
    let alg = required_string(obj, "alg")?;
    let url = required_string(obj, "url")?;
    let nonce = optional_string(obj, "nonce")?;
    let kid = optional_string(obj, "kid")?;
    let jwk = match obj.get("jwk") {
        None => None,
        Some(Value::Object(map)) => Some(map.clone()),
        Some(_) => return Err(JwsError::Malformed),
    };
    match (&kid, &jwk) {
        (Some(_), None) | (None, Some(_)) => {}
        _ => return Err(JwsError::Malformed),
    }
    Ok(Header {
        alg,
        url,
        nonce,
        kid,
        jwk,
    })
}

fn required_string(obj: &Map<String, Value>, key: &str) -> Result<String, JwsError> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .ok_or(JwsError::Malformed)
}

fn optional_string(obj: &Map<String, Value>, key: &str) -> Result<Option<String>, JwsError> {
    match obj.get(key) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(JwsError::Malformed),
    }
}

fn reject_private_members(jwk: &Map<String, Value>) -> Result<(), JwsError> {
    for member in PRIVATE_JWK_MEMBERS {
        if jwk.contains_key(member) {
            return Err(JwsError::BadKey);
        }
    }
    Ok(())
}

/// Verifies `parsed` with `jwk` and returns the RFC 7638 / RFC 9964 thumbprint (base64url).
#[cfg(test)]
pub(crate) fn verify(parsed: &ParsedJws, jwk: &Map<String, Value>) -> Result<String, JwsError> {
    verify_with_policy(parsed, jwk, false)
}

/// Verifies `parsed` with `jwk` under the configured algorithm policy.
///
/// When `require_pq` is `true`, classical `ES256` is rejected with [`JwsError::BadAlg`]
/// and only `RFC 9964` `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` (`kty: "AKP"`) are accepted.
pub(crate) fn verify_with_policy(
    parsed: &ParsedJws,
    jwk: &Map<String, Value>,
    require_pq: bool,
) -> Result<String, JwsError> {
    let input = format!("{}.{}", parsed.protected_b64, parsed.payload_b64);
    match parsed.header.alg.as_str() {
        "ES256" if !require_pq => verify_es256(input.as_bytes(), &parsed.signature, jwk),
        "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" => {
            verify_mldsa(&parsed.header.alg, input.as_bytes(), &parsed.signature, jwk)
        }
        _ => Err(JwsError::BadAlg),
    }
}

struct EcP256Key<'a> {
    x: &'a str,
    y: &'a str,
    x_bytes: Vec<u8>,
    y_bytes: Vec<u8>,
}

fn parse_ec_p256(jwk: &Map<String, Value>) -> Result<EcP256Key<'_>, JwsError> {
    reject_private_members(jwk)?;
    if jwk.get("kty").and_then(Value::as_str) != Some("EC")
        || jwk.get("crv").and_then(Value::as_str) != Some("P-256")
    {
        return Err(JwsError::BadKey);
    }
    if let Some(alg_val) = jwk.get("alg")
        && alg_val.as_str() != Some("ES256")
    {
        return Err(JwsError::BadKey);
    }
    let x = jwk
        .get("x")
        .and_then(Value::as_str)
        .ok_or(JwsError::BadKey)?;
    let y = jwk
        .get("y")
        .and_then(Value::as_str)
        .ok_or(JwsError::BadKey)?;
    let x_bytes = coord(x)?;
    let y_bytes = coord(y)?;
    Ok(EcP256Key {
        x,
        y,
        x_bytes,
        y_bytes,
    })
}

fn parse_akp(jwk: &Map<String, Value>) -> Result<(MlDsaLevel, &str, MlDsaPublicKey), JwsError> {
    reject_private_members(jwk)?;
    if jwk.get("kty").and_then(Value::as_str) != Some("AKP") {
        return Err(JwsError::BadKey);
    }
    let alg = jwk
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(JwsError::BadKey)?;
    let level = MlDsaLevel::from_name(alg).ok_or(JwsError::BadKey)?;
    let public = jwk
        .get("pub")
        .and_then(Value::as_str)
        .ok_or(JwsError::BadKey)?;
    if !is_b64url(public) {
        return Err(JwsError::BadKey);
    }
    let raw = URL_SAFE_NO_PAD
        .decode(public)
        .map_err(|_| JwsError::BadKey)?;
    let key = MlDsaPublicKey::from_raw(level, &raw).map_err(|_| JwsError::BadKey)?;
    Ok((level, public, key))
}

fn verify_es256(
    input: &[u8],
    signature: &[u8],
    jwk: &Map<String, Value>,
) -> Result<String, JwsError> {
    let ec = parse_ec_p256(jwk)?;
    if signature.len() != 64 {
        return Err(JwsError::BadSig);
    }
    let mut point = Vec::with_capacity(65);
    point.push(0x04);
    point.extend_from_slice(&ec.x_bytes);
    point.extend_from_slice(&ec.y_bytes);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point)
        .verify(input, signature)
        .map_err(|_| JwsError::BadSig)?;
    Ok(es256_thumb_validated(ec.x, ec.y))
}

fn verify_mldsa(
    alg: &str,
    input: &[u8],
    signature: &[u8],
    jwk: &Map<String, Value>,
) -> Result<String, JwsError> {
    let expected_level = MlDsaLevel::from_name(alg).ok_or(JwsError::BadAlg)?;
    let (level, public, key) = parse_akp(jwk)?;
    if level != expected_level {
        return Err(JwsError::BadKey);
    }
    if signature.len() != level.signature_len() {
        return Err(JwsError::BadSig);
    }
    key.verify(input, signature).map_err(|_| JwsError::BadSig)?;
    Ok(akp_thumb_validated(level, public))
}

/// Thumbprint of a validated ES256 or RFC 9964 AKP JWK object.
pub(crate) fn thumbprint(jwk: &Map<String, Value>) -> Result<String, JwsError> {
    reject_private_members(jwk)?;
    let kty = jwk
        .get("kty")
        .and_then(Value::as_str)
        .ok_or(JwsError::BadKey)?;
    if kty == "EC" {
        let ec = parse_ec_p256(jwk)?;
        return Ok(es256_thumb_validated(ec.x, ec.y));
    }
    if kty == "AKP" {
        let (level, public, _) = parse_akp(jwk)?;
        return Ok(akp_thumb_validated(level, public));
    }
    Err(JwsError::BadKey)
}

fn es256_thumb_validated(x: &str, y: &str) -> String {
    let json = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    URL_SAFE_NO_PAD.encode(digest(&SHA256, json.as_bytes()).as_ref())
}

fn akp_thumb_validated(level: MlDsaLevel, public: &str) -> String {
    let alg = level.name();
    let json = format!(r#"{{"alg":"{alg}","kty":"AKP","pub":"{public}"}}"#);
    URL_SAFE_NO_PAD.encode(digest(&SHA256, json.as_bytes()).as_ref())
}

fn coord(text: &str) -> Result<Vec<u8>, JwsError> {
    if !is_b64url(text) {
        return Err(JwsError::BadKey);
    }
    let bytes = URL_SAFE_NO_PAD.decode(text).map_err(|_| JwsError::BadKey)?;
    if bytes.len() != 32 {
        return Err(JwsError::BadKey);
    }
    Ok(bytes)
}

fn is_b64url(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
}

/// Canonical JSON of the validated public JWK members, stored with the account.
pub(crate) fn stored_jwk(jwk: &Map<String, Value>) -> Result<String, JwsError> {
    reject_private_members(jwk)?;
    let mut kept = BTreeMap::new();
    let kty = jwk
        .get("kty")
        .and_then(Value::as_str)
        .ok_or(JwsError::BadKey)?;
    if kty == "EC" {
        let ec = parse_ec_p256(jwk)?;
        kept.insert("crv", "P-256");
        kept.insert("kty", "EC");
        kept.insert("x", ec.x);
        kept.insert("y", ec.y);
    } else if kty == "AKP" {
        let (level, public, _) = parse_akp(jwk)?;
        kept.insert("alg", level.name());
        kept.insert("kty", "AKP");
        kept.insert("pub", public);
    } else {
        return Err(JwsError::BadKey);
    }
    serde_json::to_string(&kept).map_err(|_| JwsError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::{JwsError, es256_thumb_validated, parse, stored_jwk, thumbprint, verify};
    use arkavo_ca_api::{MlDsaKey, MlDsaLevel};
    use aws_lc_rs::digest::{SHA256, digest};
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    #[test]
    fn es256_thumbprint_matches_rfc7638_json() -> Result<(), String> {
        let x = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
        let y = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";
        let literal = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        let expect = URL_SAFE_NO_PAD.encode(digest(&SHA256, literal.as_bytes()).as_ref());
        let thumb = es256_thumb_validated(x, y);
        assert_eq!(thumb, expect);
        let jwk =
            serde_json::json!({"alg":"ES256","crv":"P-256","kty":"EC","use":"sig","x":x,"y":y});
        let map = jwk.as_object().ok_or("object")?;
        assert_eq!(thumbprint(map).map_err(|e| e.to_string())?, expect);
        Ok(())
    }

    #[test]
    fn es256_signature_round_trip() -> Result<(), String> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| "pkcs8")?;
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
            .map_err(|_| "key")?;
        let public = key.public_key().as_ref();
        if public.len() != 65 || public[0] != 0x04 {
            return Err("point".into());
        }
        let x = URL_SAFE_NO_PAD.encode(&public[1..33]);
        let y = URL_SAFE_NO_PAD.encode(&public[33..65]);
        let protected = serde_json::json!({
            "alg": "ES256",
            "jwk": {"alg":"ES256","crv":"P-256","kty":"EC","use":"sig","x":x,"y":y},
            "nonce": "nonce",
            "url": "https://example.test/acme/new-account"
        });
        let protected_b64 =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&protected).map_err(|e| e.to_string())?);
        let payload_b64 = URL_SAFE_NO_PAD.encode(b"{}");
        let input = format!("{protected_b64}.{payload_b64}");
        let signature = key.sign(&rng, input.as_bytes()).map_err(|_| "sign")?;
        let body = serde_json::json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": URL_SAFE_NO_PAD.encode(signature.as_ref()),
        });
        let raw = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
        let parsed = parse(&raw).map_err(|e| e.to_string())?;
        let jwk = parsed.header.jwk.clone().ok_or("jwk")?;
        verify(&parsed, &jwk).map_err(|e| e.to_string())?;
        Ok(())
    }

    #[test]
    fn mldsa_akp_round_trip_and_length_validation() -> Result<(), String> {
        for level in MlDsaLevel::ALL {
            let key = MlDsaKey::generate(level).map_err(|e| e.to_string())?;
            let pub_b64 = URL_SAFE_NO_PAD.encode(key.public_key().raw());
            let jwk = serde_json::json!({
                "kty": "AKP",
                "alg": level.name(),
                "pub": pub_b64,
            });
            let map = jwk.as_object().ok_or("jwk")?;
            let expected_thumb = URL_SAFE_NO_PAD.encode(
                digest(
                    &SHA256,
                    format!(
                        r#"{{"alg":"{}","kty":"AKP","pub":"{}"}}"#,
                        level.name(),
                        pub_b64
                    )
                    .as_bytes(),
                )
                .as_ref(),
            );
            assert_eq!(thumbprint(map).map_err(|e| e.to_string())?, expected_thumb);
            let stored = stored_jwk(map).map_err(|e| e.to_string())?;
            assert!(stored.contains(level.name()));

            let protected = serde_json::json!({
                "alg": level.name(),
                "jwk": jwk,
                "nonce": "nonce",
                "url": "https://example.test/acme/new-account"
            });
            let protected_b64 =
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(&protected).map_err(|e| e.to_string())?);
            let payload_b64 = URL_SAFE_NO_PAD.encode(b"{}");
            let input = format!("{protected_b64}.{payload_b64}");
            let sig = key.sign(input.as_bytes()).map_err(|e| e.to_string())?;
            let body = serde_json::json!({
                "protected": protected_b64,
                "payload": payload_b64,
                "signature": URL_SAFE_NO_PAD.encode(&sig),
            });
            let parsed = parse(&serde_json::to_vec(&body).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            let hdr_jwk = parsed.header.jwk.clone().ok_or("jwk")?;
            let verified_thumb = verify(&parsed, &hdr_jwk).map_err(|e| e.to_string())?;
            assert_eq!(verified_thumb, expected_thumb);
        }

        // Truncated raw ML-DSA key must fail in thumbprint and stored_jwk.
        let bad_akp = serde_json::json!({
            "kty": "AKP",
            "alg": "ML-DSA-65",
            "pub": URL_SAFE_NO_PAD.encode(b"too-short"),
        });
        let map = bad_akp.as_object().ok_or("bad akp")?;
        assert_eq!(thumbprint(map), Err(JwsError::BadKey));
        assert_eq!(stored_jwk(map), Err(JwsError::BadKey));
        Ok(())
    }

    #[test]
    fn rejects_unsupported_alg_private_jwk_and_bad_outer_jws() -> Result<(), String> {
        // Unsupported alg returns BadAlg.
        let protected = serde_json::json!({
            "alg": "EdDSA",
            "jwk": {"kty": "OKP", "crv": "Ed25519", "x": "AAAA"},
            "nonce": "n",
            "url": "https://example.test/acme/new-account"
        });
        let protected_b64 =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&protected).map_err(|e| e.to_string())?);
        let body = serde_json::json!({
            "protected": protected_b64,
            "payload": "",
            "signature": "AAAA"
        });
        let parsed = parse(&serde_json::to_vec(&body).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        let jwk = parsed.header.jwk.clone().ok_or("jwk")?;
        assert_eq!(verify(&parsed, &jwk), Err(JwsError::BadAlg));

        // Private JWK members ("d", "priv") rejected.
        let x = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
        let y = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";
        let ec_with_d =
            serde_json::json!({"kty": "EC", "crv": "P-256", "x": x, "y": y, "d": "secret"});
        assert_eq!(
            thumbprint(ec_with_d.as_object().ok_or("ec")?),
            Err(JwsError::BadKey)
        );
        assert_eq!(
            stored_jwk(ec_with_d.as_object().ok_or("ec")?),
            Err(JwsError::BadKey)
        );

        let key = MlDsaKey::generate(MlDsaLevel::L44).map_err(|e| e.to_string())?;
        let akp_with_priv = serde_json::json!({
            "kty": "AKP",
            "alg": "ML-DSA-44",
            "pub": URL_SAFE_NO_PAD.encode(key.public_key().raw()),
            "priv": "secret",
        });
        assert_eq!(
            thumbprint(akp_with_priv.as_object().ok_or("akp")?),
            Err(JwsError::BadKey)
        );
        assert_eq!(
            stored_jwk(akp_with_priv.as_object().ok_or("akp")?),
            Err(JwsError::BadKey)
        );

        // Unknown outer field (unprotected "header") rejected.
        let with_unknown = serde_json::json!({
            "protected": protected_b64,
            "header": {"kid": "evil"},
            "payload": "",
            "signature": "AAAA",
        });
        assert!(parse(&serde_json::to_vec(&with_unknown).map_err(|e| e.to_string())?).is_err());

        // Duplicate outer field rejected.
        let dup_outer = format!(
            r#"{{"protected":"{protected_b64}","protected":"{protected_b64}","payload":"","signature":"AAAA"}}"#
        );
        assert!(parse(dup_outer.as_bytes()).is_err());

        // Duplicate key inside protected header rejected.
        let dup_hdr = URL_SAFE_NO_PAD
            .encode(br#"{"alg":"ES256","alg":"EdDSA","url":"https://a","kid":"https://a/acct/1"}"#);
        let dup_hdr_body =
            format!(r#"{{"protected":"{dup_hdr}","payload":"","signature":"AAAA"}}"#);
        assert!(parse(dup_hdr_body.as_bytes()).is_err());

        Ok(())
    }
}
