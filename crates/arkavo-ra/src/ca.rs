//! CA restricted API client.
//!
//! Handlers call [`CaClient`]. The production client signs `IssueRequest` and
//! `StatusRequest` with the RA ML-DSA-87 COSE key and POSTs the tagged
//! COSE_Sign1. It does not put ACME account, order, or challenge fields in
//! those bodies.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
#[cfg(test)]
use std::sync::Mutex;
use std::time::Duration;

use arkavo_ca_api::envelope::sign_request;
use arkavo_ca_api::{
    COSE_SIGN1_MEDIA_TYPE, IssueRequest, IssueResponse, MlDsaKey, MlDsaLevel, Operation, Problem,
    StatusRequest, StatusResponse,
};
use bytes::Bytes;
use http::header::{CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use serde::de::DeserializeOwned;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::error::RaError;
use crate::util::{ValidatedHttpsUrl, parse_https_base_url, sha256_hex, try_unix_now};

/// Boxed send future used by [`CaClient`] so the trait is object-safe.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

const ISS: &str = "ra-1";
const AUD: &str = "oid/1.3.6.1.4.1.32473.1001";
const MAX_CA_RESPONSE_BYTES: usize = 1024 * 1024;
const CA_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const HTTP1_CLIENT_MAX_BUF_SIZE: usize = 64 * 1024;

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

/// HTTPS HTTP/1.1 client for the CA restricted API.
pub struct HttpCa {
    base: ValidatedHttpsUrl,
    key: MlDsaKey,
    tls: Arc<ClientConfig>,
}

impl HttpCa {
    /// Builds a client that presents `tls` and signs with `key`.
    ///
    /// # Errors
    /// Returns an error when `base` is not a clean `https://` URL or `key` is not
    /// ML-DSA-87.
    pub fn new(base: String, key: MlDsaKey, tls: ClientConfig) -> Result<Self, RaError> {
        let base = parse_https_base_url(&base, "ca_base")?;
        if key.level() != MlDsaLevel::L87 {
            return Err(RaError::Config("RA COSE key must be ML-DSA-87".into()));
        }
        Ok(Self {
            base,
            key,
            tls: Arc::new(tls),
        })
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
        let target = format!("{}{path}", self.base.base_path);
        let request = Request::builder()
            .method(Method::POST)
            .uri(&target)
            .header(HOST, &self.base.host_header)
            .header(CONNECTION, "close")
            .header(CONTENT_TYPE, COSE_SIGN1_MEDIA_TYPE)
            .header(CONTENT_LENGTH, cose.len())
            .body(Full::new(Bytes::from(cose)))
            .map_err(|err| CaError::transport(err.to_string()))?;

        let (status, bytes) = tokio::time::timeout(CA_REQUEST_TIMEOUT, async {
            let tcp = TcpStream::connect((self.base.connect_host.as_str(), self.base.port))
                .await
                .map_err(|err| CaError::transport(err.to_string()))?;
            let server_name = ServerName::try_from(self.base.connect_host.clone())
                .map_err(|err| CaError::transport(err.to_string()))?;
            let tls_stream = TlsConnector::from(Arc::clone(&self.tls))
                .connect(server_name, tcp)
                .await
                .map_err(|err| CaError::transport(err.to_string()))?;
            let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
                .max_buf_size(HTTP1_CLIENT_MAX_BUF_SIZE)
                .handshake(TokioIo::new(tls_stream))
                .await
                .map_err(|err| CaError::transport(err.to_string()))?;
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });
            let response = match sender.send_request(request).await {
                Ok(response) => response,
                Err(err) => {
                    conn_task.abort();
                    return Err(CaError::transport(err.to_string()));
                }
            };
            let status = response.status().as_u16();
            if let Some(len) = response
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<u64>().ok())
                && len > MAX_CA_RESPONSE_BYTES as u64
            {
                conn_task.abort();
                return Err(CaError::transport("CA response too large"));
            }
            let mut body = response.into_body();
            let mut bytes = Vec::new();
            while let Some(frame) = body.frame().await {
                let frame = match frame {
                    Ok(frame) => frame,
                    Err(err) => {
                        conn_task.abort();
                        return Err(CaError::transport(err.to_string()));
                    }
                };
                if let Ok(data) = frame.into_data() {
                    if bytes.len().saturating_add(data.len()) > MAX_CA_RESPONSE_BYTES {
                        conn_task.abort();
                        return Err(CaError::transport("CA response too large"));
                    }
                    bytes.extend_from_slice(&data);
                }
            }
            conn_task.abort();
            Ok((status, bytes))
        })
        .await
        .map_err(|_| CaError::transport("CA request timed out"))??;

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
