//! ACME resources (RFC 8555 §7.1). Unknown members are ignored.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

use crate::secret::status_word;

/// The directory document.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DirectoryDocument {
    pub new_nonce: String,
    pub new_account: String,
    pub new_order: String,
    #[serde(default)]
    pub meta: DirectoryMeta,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DirectoryMeta {
    #[serde(default)]
    pub terms_of_service: Option<String>,
    /// Profile name to description (draft-ietf-acme-profiles). The values
    /// are for people; certark only uses the names.
    #[serde(default)]
    pub profiles: BTreeMap<String, Value>,
}

/// An order. `Debug` shows no text the server chose: a server can repeat
/// a challenge token in a URL, a status or an error.
#[derive(Clone, Deserialize)]
pub struct Order {
    /// `pending`, `ready`, `processing`, `valid` or `invalid`.
    pub status: String,
    /// The identifiers the server recorded.
    #[serde(default)]
    pub identifiers: Vec<Identifier>,
    /// Authorization URLs.
    #[serde(default)]
    pub authorizations: Vec<String>,
    /// Finalize URL.
    #[serde(default)]
    pub finalize: Option<String>,
    /// Certificate URL, once the order is `valid`.
    #[serde(default)]
    pub certificate: Option<String>,
    /// The profile the server applied, if it echoes one.
    #[serde(default)]
    pub profile: Option<String>,
    /// Why the order is `invalid`.
    #[serde(default)]
    pub error: Option<Value>,
}

impl std::fmt::Debug for Order {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Order")
            .field("status", &status_word(&self.status))
            .field("identifiers", &self.identifiers.len())
            .field("authorizations", &self.authorizations.len())
            .finish_non_exhaustive()
    }
}

/// An identifier.
#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct Identifier {
    /// `dns`.
    #[serde(rename = "type")]
    pub kind: String,
    /// The name.
    pub value: String,
}

impl std::fmt::Debug for Identifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identifier").finish_non_exhaustive()
    }
}

/// An authorization. `Debug` shows no text the server chose.
#[derive(Clone, Deserialize)]
pub struct Authorization {
    /// `pending`, `valid`, `invalid`, `deactivated`, `expired` or `revoked`.
    pub status: String,
    /// The name being authorized.
    pub identifier: Identifier,
    /// The challenges offered.
    #[serde(default)]
    pub challenges: Vec<Challenge>,
}

impl std::fmt::Debug for Authorization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authorization")
            .field("status", &status_word(&self.status))
            .field("challenges", &self.challenges.len())
            .finish_non_exhaustive()
    }
}

/// A challenge. The token is kept out of `Debug` output, and so is every
/// other text the server chose.
#[derive(Clone, Deserialize)]
pub struct Challenge {
    /// For example `http-01`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Challenge URL.
    pub url: String,
    /// `pending`, `processing`, `valid` or `invalid`.
    #[serde(default)]
    pub status: Option<String>,
    /// The token, unchecked.
    #[serde(default)]
    pub token: Option<String>,
    /// Why validation failed.
    #[serde(default)]
    pub error: Option<Value>,
}

impl std::fmt::Debug for Challenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Challenge")
            .field("http-01", &(self.kind == "http-01"))
            .field("status", &self.status.as_deref().map(status_word))
            .finish_non_exhaustive()
    }
}

/// A problem document (RFC 7807, RFC 8555 §6.7).
#[derive(Debug, Default, Deserialize)]
pub(crate) struct Problem {
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    #[serde(default)]
    pub detail: Option<String>,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// A server can repeat a token anywhere. None of it reaches `Debug`.
    #[test]
    fn debug_output_shows_nothing_the_server_chose() {
        let token = "kq3Vd0s9yQmT5fXw2uJrLhNcPzAeBgRiOvUxYtWbC7E";
        let order: Order = serde_json::from_value(serde_json::json!({
            "status": token,
            "identifiers": [{"type": token, "value": token}],
            "authorizations": [format!("https://ra.example.test/authz/{token}")],
            "finalize": format!("https://ra.example.test/finalize/{token}"),
            "certificate": format!("https://ra.example.test/cert/{token}"),
            "profile": token,
            "error": {"detail": token},
        }))
        .unwrap();
        let authorization: Authorization = serde_json::from_value(serde_json::json!({
            "status": token,
            "identifier": {"type": "dns", "value": token},
            "challenges": [{
                "type": token,
                "url": format!("https://ra.example.test/chall/{token}"),
                "status": token,
                "token": token,
                "error": {"detail": token},
            }],
        }))
        .unwrap();
        let text = format!(
            "{order:?} {order:#?} {authorization:?} {:?} {:?} {:?}",
            authorization.challenges, authorization.identifier, order.identifiers
        );
        assert!(!text.contains(token), "{text}");
        assert!(
            text.contains("Order") && text.contains("Authorization"),
            "{text}"
        );
    }
}
