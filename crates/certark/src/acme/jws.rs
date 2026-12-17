//! Flattened JWS for ACME requests (RFC 8555 §6.2): unpadded base64url, a
//! protected header with `alg`, `nonce`, `url` and exactly one of `jwk` and
//! `kid`, and nothing else.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

use crate::error::{Error, Result};
use crate::keys::AccountKey;

/// How the request names its key.
#[derive(Clone, Copy)]
pub(crate) enum KeyId<'a> {
    /// `newAccount`: the public key itself.
    Jwk,
    /// Every other request: the account URL, exactly as the server gave it.
    Kid(&'a str),
}

/// Signs a request body. `payload` is `None` for POST-as-GET, which signs
/// the empty string (RFC 8555 §6.3).
pub(crate) fn sign(
    key: &AccountKey,
    key_id: &KeyId<'_>,
    nonce: &str,
    url: &str,
    payload: Option<&Value>,
) -> Result<Vec<u8>> {
    let encode = |_| Error::Protocol("cannot encode the request".into());
    let mut protected = json!({ "alg": key.alg(), "nonce": nonce, "url": url });
    let (member, value) = match key_id {
        KeyId::Jwk => ("jwk", key.jwk()),
        KeyId::Kid(kid) => ("kid", Value::String((*kid).to_owned())),
    };
    if let Some(object) = protected.as_object_mut() {
        object.insert(member.to_owned(), value);
    }
    let protected_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&protected).map_err(encode)?);
    let payload_b64 = match payload {
        Some(value) => URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).map_err(encode)?),
        None => String::new(),
    };
    let signature = key.sign(format!("{protected_b64}.{payload_b64}").as_bytes())?;
    serde_json::to_vec(&json!({
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": URL_SAFE_NO_PAD.encode(signature),
    }))
    .map_err(encode)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::collections::BTreeSet;

    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::{Value, json};

    use super::{KeyId, sign};
    use crate::keys::{AccountKey, AccountKeyType};

    fn decode(body: &[u8]) -> (Value, Value, String) {
        let outer: Value = serde_json::from_slice(body).unwrap();
        let members: BTreeSet<&str> = outer
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            members,
            BTreeSet::from(["payload", "protected", "signature"])
        );
        let protected_b64 = outer["protected"].as_str().unwrap();
        let payload_b64 = outer["payload"].as_str().unwrap().to_owned();
        for part in [
            protected_b64,
            &payload_b64,
            outer["signature"].as_str().unwrap(),
        ] {
            assert!(!part.contains('='), "base64url must be unpadded");
        }
        let protected: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(protected_b64).unwrap()).unwrap();
        (outer.clone(), protected, payload_b64)
    }

    #[test]
    fn new_account_request_carries_jwk_and_no_kid() {
        for key_type in AccountKeyType::ALL {
            let key = AccountKey::generate(key_type).unwrap();
            let body = sign(
                &key,
                &KeyId::Jwk,
                "nonce-1",
                "https://ra.example.test/acme/new-account",
                Some(&json!({ "termsOfServiceAgreed": true })),
            )
            .unwrap();
            let (_, protected, payload) = decode(&body);
            let members: BTreeSet<&str> = protected
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(members, BTreeSet::from(["alg", "jwk", "nonce", "url"]));
            assert_eq!(protected["alg"], key.alg());
            assert_eq!(protected["jwk"], key.jwk());
            assert_eq!(protected["url"], "https://ra.example.test/acme/new-account");
            let decoded: Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
            assert_eq!(decoded, json!({ "termsOfServiceAgreed": true }));
        }
    }

    #[test]
    fn post_as_get_signs_the_empty_payload_with_kid() {
        let key = AccountKey::generate(AccountKeyType::Es256).unwrap();
        let kid = "https://ra.example.test/acme/acct/1";
        let body = sign(
            &key,
            &KeyId::Kid(kid),
            "n",
            "https://ra.example.test/acme/order/1",
            None,
        )
        .unwrap();
        let (outer, protected, payload) = decode(&body);
        assert_eq!(payload, "");
        assert_eq!(protected["kid"], kid);
        assert!(protected.get("jwk").is_none());
        let signature = URL_SAFE_NO_PAD
            .decode(outer["signature"].as_str().unwrap())
            .unwrap();
        assert_eq!(signature.len(), 64);
    }

    #[test]
    fn no_private_member_is_ever_sent() {
        for key_type in AccountKeyType::ALL {
            let key = AccountKey::generate(key_type).unwrap();
            let body = sign(&key, &KeyId::Jwk, "n", "https://a.example/x", None).unwrap();
            let (_, protected, _) = decode(&body);
            for member in ["d", "priv", "p", "q", "dp", "dq", "qi", "oth", "k"] {
                assert!(protected["jwk"].get(member).is_none(), "{member}");
            }
        }
    }
}
