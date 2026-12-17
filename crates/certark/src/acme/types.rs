//! ACME resources (RFC 8555 §7.1). Unknown members are ignored.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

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

/// An order.
#[derive(Clone, Debug, Deserialize)]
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

/// An identifier.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Identifier {
    /// `dns`.
    #[serde(rename = "type")]
    pub kind: String,
    /// The name.
    pub value: String,
}

/// An authorization.
#[derive(Clone, Debug, Deserialize)]
pub struct Authorization {
    /// `pending`, `valid`, `invalid`, `deactivated`, `expired` or `revoked`.
    pub status: String,
    /// The name being authorized.
    pub identifier: Identifier,
    /// The challenges offered.
    #[serde(default)]
    pub challenges: Vec<Challenge>,
}

/// A challenge. The token is kept out of `Debug` output.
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
            .field("kind", &self.kind)
            .field("status", &self.status)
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
