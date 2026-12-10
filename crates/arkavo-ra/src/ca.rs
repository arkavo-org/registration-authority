//! CA restricted API client.
//!
//! Handlers call [`CaClient`]. The production client signs `IssueRequest` and
//! `StatusRequest` with the RA ML-DSA-87 COSE key and POSTs the tagged
//! COSE_Sign1. It does not put ACME account, order, or challenge fields in
//! those bodies.

use std::future::Future;
use std::pin::Pin;
#[cfg(test)]
use std::sync::Mutex;
use std::time::Duration;

use arkavo_ca_api::envelope::sign_request;
use arkavo_ca_api::{
    COSE_SIGN1_MEDIA_TYPE, IssueRequest, IssueResponse, MlDsaKey, MlDsaLevel, Operation, Problem,
    StatusRequest, StatusResponse,
};
use rustls::ClientConfig;
use serde::de::DeserializeOwned;

use crate::error::RaError;
use crate::util::{sha256_hex, try_unix_now, validate_https_base_url};

/// Boxed send future used by [`CaClient`] so the trait is object-safe.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

const ISS: &str = "ra-1";
const AUD: &str = "oid/1.3.6.1.4.1.32473.1001";
const MAX_CA_RESPONSE_BYTES: usize = 1024 * 1024;

/// A CA call failed.
#[derive(Clone, Debug)]
pub struct CaError {
    /// HTTP status, or `0` when the CA was not reached.
    pub http_status: u16,
    /// Problem type URI.
    pub problem_type: String,
    /// Problem detail.
    pub detail: String,
}

impl CaError {
    /// Transport or local failure, with HTTP status 0.
    pub fn transport(detail: impl Into<String>) -> Self {
        Self {
            http_status: 0,
            problem_type: "urn:arkavo:ra:error:transport".into(),
            detail: detail.into(),
        }
    }

    fn from_problem(status: u16, problem: &Problem) -> Self {
        Self {
            http_status: status,
            problem_type: problem.kind.clone(),
            detail: problem.detail.clone().unwrap_or_default(),
        }
    }
}

impl std::fmt::Display for CaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CA HTTP {}: {} {}",
            self.http_status, self.problem_type, self.detail
        )
    }
}

/// Operations the ACME handlers may call.
pub trait CaClient: Send + Sync {
    /// `POST /v1/issue`.
    fn issue<'a>(&'a self, request: IssueRequest) -> BoxFuture<'a, Result<IssueResponse, CaError>>;
    /// `POST /v1/issue/status`.
    fn status<'a>(
        &'a self,
        request: StatusRequest,
    ) -> BoxFuture<'a, Result<StatusResponse, CaError>>;
}

/// JSON object that `sign_request` embeds for an issuance.
///
/// An empty `validity_hint` is removed so the CA applies its default lifetime.
pub fn issue_signing_body(request: &IssueRequest) -> Result<serde_json::Value, CaError> {
    let mut value = serde_json::to_value(request).map_err(|_| CaError::transport("issue json"))?;
    if let Some(obj) = value.as_object_mut() {
        let empty = obj
            .get("validity_hint")
            .and_then(serde_json::Value::as_object)
            .is_some_and(serde_json::Map::is_empty);
        if empty {
            obj.remove("validity_hint");
        }
    }
    Ok(value)
}

/// SHA-256 hex of the JSON body that would be signed, not of the COSE bytes.
pub fn body_sha256(body: &serde_json::Value) -> Result<String, CaError> {
    let bytes = serde_json::to_vec(body).map_err(|_| CaError::transport("json"))?;
    Ok(sha256_hex(&bytes))
}

/// HTTPS client for the CA restricted API.
pub struct HttpCa {
    base: String,
    key: MlDsaKey,
    http: reqwest::Client,
}

impl HttpCa {
    /// Builds a client that presents `tls` and signs with `key`.
    ///
    /// # Errors
    /// Returns an error when `base` is not a clean `https://` URL, `key` is not
    /// ML-DSA-87, or the HTTP client cannot be built.
    pub fn new(base: String, key: MlDsaKey, tls: ClientConfig) -> Result<Self, RaError> {
        let base = validate_https_base_url(&base, "ca_base")?;
        if key.level() != MlDsaLevel::L87 {
            return Err(RaError::Config("RA COSE key must be ML-DSA-87".into()));
        }
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .redirect(reqwest::redirect::Policy::none())
            .http1_only()
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|err| RaError::Http(err.to_string()))?;
        Ok(Self { base, key, http })
    }

    async fn post_value<T: DeserializeOwned>(
        &self,
        op: Operation,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<T, CaError> {
        let now = try_unix_now().ok_or_else(|| CaError::transport("system clock unavailable"))?;
        let cose = sign_request(&self.key, ISS, AUD, op, body, now)
            .map_err(|err| CaError::transport(err.to_string()))?;
        let url = format!("{}{path}", self.base);
        let mut response = self
            .http
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, COSE_SIGN1_MEDIA_TYPE)
            .body(cose)
            .send()
            .await
            .map_err(|err| CaError::transport(err.to_string()))?;
        let status = response.status().as_u16();
        let bytes = read_capped_body(&mut response, MAX_CA_RESPONSE_BYTES).await?;
        if status >= 400 {
            if let Ok(problem) = serde_json::from_slice::<Problem>(&bytes) {
                return Err(CaError::from_problem(status, &problem));
            }
            return Err(CaError {
                http_status: status,
                problem_type: "urn:arkavo:ra:error:ca".into(),
                detail: "CA error".into(),
            });
        }
        serde_json::from_slice(&bytes).map_err(|_| CaError::transport("CA response"))
    }
}

async fn read_capped_body(
    response: &mut reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, CaError> {
    if response
        .content_length()
        .is_some_and(|len| len > limit as u64)
    {
        return Err(CaError::transport("CA response too large"));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| CaError::transport(err.to_string()))?
    {
        if bytes.len().saturating_add(chunk.len()) > limit {
            return Err(CaError::transport("CA response too large"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

impl CaClient for HttpCa {
    fn issue<'a>(&'a self, request: IssueRequest) -> BoxFuture<'a, Result<IssueResponse, CaError>> {
        Box::pin(async move {
            let body = issue_signing_body(&request)?;
            self.post_value(Operation::Issue, "/v1/issue", &body).await
        })
    }

    fn status<'a>(
        &'a self,
        request: StatusRequest,
    ) -> BoxFuture<'a, Result<StatusResponse, CaError>> {
        Box::pin(async move {
            let body =
                serde_json::to_value(&request).map_err(|_| CaError::transport("status json"))?;
            self.post_value(Operation::IssueStatus, "/v1/issue/status", &body)
                .await
        })
    }
}

/// Test double: issue returns `logged`, status returns a fixed PEM and serial.
#[cfg(test)]
pub struct FakeCa {
    issues: Mutex<Vec<IssueRequest>>,
    pem: String,
}

#[cfg(test)]
impl FakeCa {
    /// Serial reported for every issued certificate.
    pub const SERIAL: &'static str = "0x1000000000000";

    /// Builds the fake with a fixed PEM certificate.
    pub fn new() -> Self {
        let pem = arkavo_ca_api::keys::pem_encode("CERTIFICATE", &[0x30, 0x03, 0x02, 0x01, 0x01]);
        Self {
            issues: Mutex::new(Vec::new()),
            pem,
        }
    }

    /// PEM returned from status.
    pub fn pem(&self) -> &str {
        &self.pem
    }

    /// Recorded issue calls.
    ///
    /// # Errors
    /// Returns an error when the record lock is poisoned.
    pub fn issues(&self) -> Result<Vec<IssueRequest>, CaError> {
        self.issues
            .lock()
            .map(|guard| guard.clone())
            .map_err(|_| CaError::transport("lock"))
    }
}

#[cfg(test)]
impl CaClient for FakeCa {
    fn issue<'a>(&'a self, request: IssueRequest) -> BoxFuture<'a, Result<IssueResponse, CaError>> {
        Box::pin(async move {
            self.issues
                .lock()
                .map_err(|_| CaError::transport("lock"))?
                .push(request.clone());
            Ok(IssueResponse {
                issuance_id: format!("iss-{}", request.request_id),
                state: arkavo_ca_api::IssuanceState::Logged,
                serial: Self::SERIAL.to_string(),
                log_number: Some(1),
                index: Some(0),
                retry_after: 0,
            })
        })
    }

    fn status<'a>(
        &'a self,
        request: StatusRequest,
    ) -> BoxFuture<'a, Result<StatusResponse, CaError>> {
        Box::pin(async move {
            let _ = request;
            Ok(StatusResponse {
                state: arkavo_ca_api::IssuanceState::Issued,
                serial: Self::SERIAL.to_string(),
                certificate_pem: Some(self.pem.clone()),
                landmark_certificate_pem: None,
                not_before: Some(1_700_000_000),
                not_after: Some(1_700_000_000 + 604_799),
                detail: None,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{HttpCa, issue_signing_body};
    use arkavo_ca_api::{IssueRequest, MlDsaKey, MlDsaLevel, Profile, ValidityHint, pqtls};
    use rustls::RootCertStore;

    #[test]
    fn issue_body_omits_empty_validity_hint() -> Result<(), super::CaError> {
        let request = IssueRequest {
            request_id: "order".into(),
            profile: Profile::MtcTlsServer,
            csr: "YQ".into(),
            identifiers: Vec::new(),
            validity_hint: ValidityHint::default(),
        };
        let value = issue_signing_body(&request)?;
        assert!(value.get("validity_hint").is_none());
        assert_eq!(
            value.get("profile").and_then(|p| p.as_str()),
            Some("mtc-tls-server")
        );
        Ok(())
    }

    #[test]
    fn http_ca_validates_https_url_and_key_level() -> Result<(), String> {
        let root_key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).map_err(|e| e.to_string())?;
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let root_cert = params.self_signed(&root_key).map_err(|e| e.to_string())?;
        let mut roots = RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(
                root_cert.der().as_ref().to_vec(),
            ))
            .map_err(|e| e.to_string())?;
        let tls = pqtls::client_config(roots, None).map_err(|e| e.to_string())?;
        let bad_level = MlDsaKey::generate(MlDsaLevel::L65).map_err(|e| e.to_string())?;
        assert!(HttpCa::new("https://127.0.0.1:8445".into(), bad_level, tls.clone()).is_err());

        for bad_url in [
            "http://127.0.0.1:8445",
            "https://user:pass@127.0.0.1:8445",
            "https://127.0.0.1:8445?a=1",
            "https://127.0.0.1:8445#frag",
            " https://127.0.0.1:8445",
        ] {
            let key = MlDsaKey::generate(MlDsaLevel::L87).map_err(|e| e.to_string())?;
            assert!(
                HttpCa::new(bad_url.into(), key, tls.clone()).is_err(),
                "{bad_url:?} should fail"
            );
        }

        let good_key = MlDsaKey::generate(MlDsaLevel::L87).map_err(|e| e.to_string())?;
        assert!(HttpCa::new("https://127.0.0.1:8445/".into(), good_key, tls).is_ok());
        Ok(())
    }
}
