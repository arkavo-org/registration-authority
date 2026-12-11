//! Multi-Perspective Issuance Corroboration (MPIC) over PQ mTLS.
//!
//! Corroborates domain-control validation from independent remote vantage points
//! before marking challenges valid. Fails closed on quorum shortfall, timeout,
//! transport/TLS errors, or disagreement. Challenge tokens and digests are
//! redacted from `Debug` and never logged to `tracing`.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;

use crate::error::RaError;
use crate::util::{ValidatedHttpsUrl, parse_https_base_url};

/// Boxed send future used by [`Corroborator`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Minimum remote perspective quorum required for non-`.test` domains.
pub const MIN_PUBLIC_MPIC_QUORUM: usize = 2;

const MPIC_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_MPIC_RESPONSE_BYTES: usize = 16 * 1024;
const HTTP1_CLIENT_MAX_BUF_SIZE: usize = 32 * 1024;

/// Whether `domain` is in the local `.test` namespace (`*.test`).
#[must_use]
pub(crate) fn is_test_domain(domain: &str) -> bool {
    domain.ends_with(".test") && domain.len() > ".test".len()
}

/// Request sent to each remote MPIC vantage point (`POST /v1/corroborate`).
///
/// Custom [`fmt::Debug`] redacts `token`, `expected_sha256`, and `expected_txt`
/// so challenge secrets cannot leak into logs.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorroborationRequest {
    /// Challenge method (`http-01`, `dns-01`, or `tls-alpn-01`).
    pub method: String,
    /// Normalized lower-case DNS name.
    pub domain: String,
    /// `http-01` token (present only for `http-01`; omitted for `dns-01`/`tls-alpn-01`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Lower-case hex `SHA-256(keyAuthorization)` (`http-01` and `tls-alpn-01`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    /// Base64url-nopad `SHA-256(keyAuthorization)` (`dns-01` TXT value).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_txt: Option<String>,
}

/// Wire response returned by `POST /v1/corroborate`.
///
/// Deserialization intentionally ignores unknown fields so the RA remains
/// forward-compatible with vantages that add informational metadata during
/// rolling upgrades.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorroborationResponse {
    /// Whether this vantage independently observed the expected DCV proof.
    pub corroborated: bool,
}

impl fmt::Debug for CorroborationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CorroborationRequest")
            .field("method", &self.method)
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

/// Audit-safe corroboration summary (contains zero challenge secrets).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorroborationOutcome {
    /// `true` iff `agreed >= required` and `required > 0`.
    pub corroborated: bool,
    /// Number of vantage points that returned HTTP 200 with `corroborated: true`.
    pub agreed: usize,
    /// Total number of vantage points queried.
    pub attempted: usize,
    /// Configured quorum threshold.
    pub required: usize,
}

/// Detailed corroboration outcome separating active vantage disagreements from
/// transient transport/timeout/5xx unreachability so transient vantage outages
/// do not permanently invalidate ACME challenges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetailedCorroborationOutcome {
    /// Standard quorum decision summary.
    pub outcome: CorroborationOutcome,
    /// Number of queried vantages that were unreachable (connect/TLS/timeout/5xx).
    pub unreachable: usize,
}

impl DetailedCorroborationOutcome {
    /// Returns `true` when corroboration failed only because unreachable
    /// vantages prevented reaching quorum (i.e., `agreed + unreachable >= required`
    /// and `unreachable > 0`), so retrying later could still succeed.
    #[must_use]
    pub fn is_transient_shortfall(&self) -> bool {
        !self.outcome.corroborated
            && self.outcome.required > 0
            && self.unreachable > 0
            && self.outcome.agreed.saturating_add(self.unreachable) >= self.outcome.required
    }
}

/// Remote vantage-point corroborator for MPIC.
pub trait Corroborator: Send + Sync {
    /// Queries remote vantage points and returns a fail-closed quorum decision.
    fn corroborate<'a>(
        &'a self,
        request: &'a CorroborationRequest,
    ) -> BoxFuture<'a, CorroborationOutcome>;

    /// Queries remote vantage points and distinguishes unreachable vantages from
    /// active disagreements.
    fn corroborate_detailed<'a>(
        &'a self,
        request: &'a CorroborationRequest,
    ) -> BoxFuture<'a, DetailedCorroborationOutcome> {
        Box::pin(async move {
            let outcome = self.corroborate(request).await;
            DetailedCorroborationOutcome {
                outcome,
                unreachable: 0,
            }
        })
    }
}

/// PQ mTLS HTTP/1.1 multi-perspective corroborator (`POST /v1/corroborate`).
pub struct PqMtlsCorroborator {
    vantages: Vec<ValidatedHttpsUrl>,
    quorum: usize,
    tls: Arc<ClientConfig>,
    timeout: Duration,
}

impl PqMtlsCorroborator {
    /// Validates vantage-point `https://` URLs (distinct host:port) and quorum
    /// (`max(1, n - 1) <= quorum <= n`).
    ///
    /// # Errors
    /// Fails if any URL is invalid, `vantages` is empty, or `quorum` is out of range.
    pub fn new(urls: &[String], quorum: usize, tls: ClientConfig) -> Result<Self, RaError> {
        if urls.is_empty() {
            return Err(RaError::Config(
                "mpic requires at least one vantage URL".into(),
            ));
        }
        // At most one vantage may disagree or fail (CA/B Forum BR §3.2.2.9), so the
        // quorum must be at least n - 1 and at most n.
        let floor = urls.len().saturating_sub(1).max(1);
        if quorum < floor || quorum > urls.len() {
            return Err(RaError::Config(format!(
                "mpic quorum ({quorum}) must be between {floor} and vantage count ({})",
                urls.len()
            )));
        }
        let mut vantages: Vec<ValidatedHttpsUrl> = Vec::with_capacity(urls.len());
        for url in urls {
            let vantage = parse_https_base_url(url, "mpic_vantage")?;
            // Repeating one vantage must not count as independent corroboration.
            if vantages.iter().any(|seen| {
                seen.connect_host
                    .eq_ignore_ascii_case(&vantage.connect_host)
                    && seen.port == vantage.port
            }) {
                return Err(RaError::Config(format!(
                    "mpic vantage {} is listed more than once",
                    vantage.normalized
                )));
            }
            vantages.push(vantage);
        }
        Ok(Self {
            vantages,
            quorum,
            tls: Arc::new(tls),
            timeout: MPIC_REQUEST_TIMEOUT,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl Corroborator for PqMtlsCorroborator {
    fn corroborate<'a>(
        &'a self,
        request: &'a CorroborationRequest,
    ) -> BoxFuture<'a, CorroborationOutcome> {
        Box::pin(async move { self.corroborate_inner(request).await.outcome })
    }

    fn corroborate_detailed<'a>(
        &'a self,
        request: &'a CorroborationRequest,
    ) -> BoxFuture<'a, DetailedCorroborationOutcome> {
        Box::pin(async move { self.corroborate_inner(request).await })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VantageVote {
    Agreed,
    Disagreed,
    Unreachable,
}

impl PqMtlsCorroborator {
    async fn corroborate_inner(
        &self,
        request: &CorroborationRequest,
    ) -> DetailedCorroborationOutcome {
        let attempted = self.vantages.len();
        let required = self.quorum;
        if required == 0 || attempted < required {
            return DetailedCorroborationOutcome {
                outcome: CorroborationOutcome {
                    corroborated: false,
                    agreed: 0,
                    attempted,
                    required,
                },
                unreachable: 0,
            };
        }
        let Ok(payload) = serde_json::to_vec(request) else {
            return DetailedCorroborationOutcome {
                outcome: CorroborationOutcome {
                    corroborated: false,
                    agreed: 0,
                    attempted,
                    required,
                },
                unreachable: 0,
            };
        };
        let payload = Bytes::from(payload);
        let mut set = JoinSet::new();
        for vantage in &self.vantages {
            let vantage = vantage.clone();
            let tls = Arc::clone(&self.tls);
            let body = payload.clone();
            let limit = self.timeout;
            set.spawn(async move { query_vantage(&vantage, tls, body, limit).await });
        }
        let mut agreed = 0usize;
        let mut unreachable = 0usize;
        while let Some(res) = set.join_next().await {
            match res {
                Ok(VantageVote::Agreed) => agreed = agreed.saturating_add(1),
                Ok(VantageVote::Disagreed) => {}
                Ok(VantageVote::Unreachable) | Err(_) => {
                    unreachable = unreachable.saturating_add(1);
                }
            }
        }
        DetailedCorroborationOutcome {
            outcome: CorroborationOutcome {
                corroborated: agreed >= required,
                agreed,
                attempted,
                required,
            },
            unreachable,
        }
    }
}

async fn query_vantage(
    vantage: &ValidatedHttpsUrl,
    tls: Arc<ClientConfig>,
    body: Bytes,
    limit: Duration,
) -> VantageVote {
    let target = format!("{}/v1/corroborate", vantage.base_path);
    let Ok(request) = Request::builder()
        .method(Method::POST)
        .uri(&target)
        .header(HOST, &vantage.host_header)
        .header(CONNECTION, "close")
        .header(CONTENT_TYPE, "application/json")
        .header(CONTENT_LENGTH, body.len())
        .body(Full::new(body))
    else {
        return VantageVote::Disagreed;
    };

    let result = tokio::time::timeout(limit, async {
        let tcp = TcpStream::connect((vantage.connect_host.as_str(), vantage.port))
            .await
            .ok()?;
        let server_name = ServerName::try_from(vantage.connect_host.clone()).ok()?;
        let tls_stream = TlsConnector::from(tls)
            .connect(server_name, tcp)
            .await
            .ok()?;
        let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(HTTP1_CLIENT_MAX_BUF_SIZE)
            .handshake(TokioIo::new(tls_stream))
            .await
            .ok()?;
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let response = match sender.send_request(request).await {
            Ok(resp) => resp,
            Err(_) => {
                conn_task.abort();
                return None;
            }
        };
        let status = response.status();
        if status != http::StatusCode::OK {
            conn_task.abort();
            // 4xx (except 408/429) indicates a rejected/malformed request rather than
            // a transient outage; 5xx/408/429 indicate unreachable/overloaded vantage.
            return if status.is_client_error()
                && status != http::StatusCode::REQUEST_TIMEOUT
                && status != http::StatusCode::TOO_MANY_REQUESTS
            {
                Some(VantageVote::Disagreed)
            } else {
                None
            };
        }
        if let Some(len) = response
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            && len > MAX_MPIC_RESPONSE_BYTES as u64
        {
            conn_task.abort();
            return None;
        }
        let mut resp_body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(frame) = resp_body.frame().await {
            let Ok(frame) = frame else {
                conn_task.abort();
                return None;
            };
            if let Ok(data) = frame.into_data() {
                if bytes.len().saturating_add(data.len()) > MAX_MPIC_RESPONSE_BYTES {
                    conn_task.abort();
                    return None;
                }
                bytes.extend_from_slice(&data);
            }
        }
        conn_task.abort();
        let parsed: CorroborationResponse = serde_json::from_slice(&bytes).ok()?;
        Some(if parsed.corroborated {
            VantageVote::Agreed
        } else {
            VantageVote::Disagreed
        })
    })
    .await;

    match result {
        Ok(Some(vote)) => vote,
        Ok(None) | Err(_) => VantageVote::Unreachable,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use arkavo_ca_api::pqtls;
    use axum::Router;
    use axum::routing::post;
    use http::StatusCode;
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ML_DSA_65, PKCS_ML_DSA_87,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ClientConfig, RootCertStore, ServerConfig};

    use super::{CorroborationOutcome, CorroborationRequest, Corroborator, PqMtlsCorroborator};
    use crate::serve::serve_router;

    fn mtls_pair() -> Result<(Arc<ServerConfig>, ClientConfig), String> {
        let srv_root_key = KeyPair::generate_for(&PKCS_ML_DSA_87).map_err(|e| e.to_string())?;
        let mut srv_root_params = CertificateParams::default();
        srv_root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        srv_root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        srv_root_params
            .distinguished_name
            .push(DnType::CommonName, "mpic-srv-root");
        let srv_root = srv_root_params
            .self_signed(&srv_root_key)
            .map_err(|e| e.to_string())?;

        let cli_root_key = KeyPair::generate_for(&PKCS_ML_DSA_87).map_err(|e| e.to_string())?;
        let mut cli_root_params = CertificateParams::default();
        cli_root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        cli_root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        cli_root_params
            .distinguished_name
            .push(DnType::CommonName, "mpic-cli-root");
        let cli_root = cli_root_params
            .self_signed(&cli_root_key)
            .map_err(|e| e.to_string())?;

        let srv_issuer = Issuer::new(srv_root_params, srv_root_key);
        let srv_key = KeyPair::generate_for(&PKCS_ML_DSA_65).map_err(|e| e.to_string())?;
        let mut srv_params =
            CertificateParams::new(vec!["127.0.0.1".into()]).map_err(|e| e.to_string())?;
        srv_params.is_ca = IsCa::NoCa;
        srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        srv_params.distinguished_name = DistinguishedName::new();
        srv_params
            .distinguished_name
            .push(DnType::CommonName, "mpic-vantage");
        let srv_cert = srv_params
            .signed_by(&srv_key, &srv_issuer)
            .map_err(|e| e.to_string())?;

        let cli_issuer = Issuer::new(cli_root_params, cli_root_key);
        let cli_key = KeyPair::generate_for(&PKCS_ML_DSA_65).map_err(|e| e.to_string())?;
        let mut cli_params = CertificateParams::default();
        cli_params.is_ca = IsCa::NoCa;
        cli_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        cli_params
            .distinguished_name
            .push(DnType::CommonName, "mpic-ra-client");
        let cli_cert = cli_params
            .signed_by(&cli_key, &cli_issuer)
            .map_err(|e| e.to_string())?;

        let mut client_roots = RootCertStore::empty();
        client_roots
            .add(CertificateDer::from(cli_root.der().as_ref().to_vec()))
            .map_err(|e| e.to_string())?;
        let server_cfg = pqtls::server_config(
            vec![CertificateDer::from(srv_cert.der().as_ref().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der())),
            Some(client_roots),
        )
        .map_err(|e| e.to_string())?;

        let mut server_roots = RootCertStore::empty();
        server_roots
            .add(CertificateDer::from(srv_root.der().as_ref().to_vec()))
            .map_err(|e| e.to_string())?;
        let client_cfg = pqtls::client_config(
            server_roots,
            Some((
                vec![CertificateDer::from(cli_cert.der().as_ref().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cli_key.serialize_der())),
            )),
        )
        .map_err(|e| e.to_string())?;

        Ok((Arc::new(server_cfg), client_cfg))
    }

    async fn spawn_vantage(
        tls: Arc<ServerConfig>,
        corroborate: bool,
        delay: Duration,
    ) -> Result<(String, tokio::task::JoinHandle<()>), String> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let router = Router::new().route(
            "/v1/corroborate",
            post(move || async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                (
                    StatusCode::OK,
                    format!(r#"{{"corroborated":{corroborate}}}"#),
                )
            }),
        );
        let task = tokio::spawn(async move {
            let _ = serve_router(listener, tls, router).await;
        });
        Ok((format!("https://127.0.0.1:{port}"), task))
    }

    #[tokio::test]
    async fn pq_mtls_corroborator_enforces_quorum_and_fails_closed_on_timeout_or_disagreement()
    -> Result<(), String> {
        let (srv_tls, cli_tls) = mtls_pair()?;
        let (u1, t1) = spawn_vantage(Arc::clone(&srv_tls), true, Duration::ZERO).await?;
        let (u2, t2) = spawn_vantage(Arc::clone(&srv_tls), true, Duration::ZERO).await?;
        let (u3, t3) = spawn_vantage(Arc::clone(&srv_tls), false, Duration::ZERO).await?;
        let (u4, t4) = spawn_vantage(Arc::clone(&srv_tls), true, Duration::from_secs(5)).await?;
        tokio::time::sleep(Duration::from_millis(40)).await;

        let req = CorroborationRequest {
            method: "http-01".into(),
            domain: "mpic.example.test".into(),
            token: Some("secret-token-never-logged".into()),
            expected_sha256: Some("deadbeef".into()),
            expected_txt: None,
        };
        // Verify Debug redacts secrets.
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("secret-token-never-logged"));
        assert!(!dbg.contains("deadbeef"));

        // 2-of-3 quorum passes when two agree and one disagrees.
        let ok_corr =
            PqMtlsCorroborator::new(&[u1.clone(), u2.clone(), u3.clone()], 2, cli_tls.clone())
                .map_err(|e| e.to_string())?;
        assert_eq!(
            ok_corr.corroborate(&req).await,
            CorroborationOutcome {
                corroborated: true,
                agreed: 2,
                attempted: 3,
                required: 2,
            }
        );

        // 2-of-3 quorum fails closed when only 1 agrees, 1 disagrees, 1 times out.
        let fail_corr = PqMtlsCorroborator::new(&[u1, u3, u4], 2, cli_tls.clone())
            .map_err(|e| e.to_string())?
            .with_timeout(Duration::from_millis(200));
        assert_eq!(
            fail_corr.corroborate(&req).await,
            CorroborationOutcome {
                corroborated: false,
                agreed: 1,
                attempted: 3,
                required: 2,
            }
        );

        // Invalid quorum rejected at construction.
        assert!(PqMtlsCorroborator::new(&[], 1, cli_tls.clone()).is_err());
        assert!(PqMtlsCorroborator::new(std::slice::from_ref(&u2), 2, cli_tls.clone()).is_err());
        // Quorum below n - 1 lets two vantages disagree: rejected.
        assert!(
            PqMtlsCorroborator::new(
                &[
                    "https://a.example:443".to_owned(),
                    "https://b.example:443".to_owned(),
                    "https://c.example:443".to_owned(),
                    "https://d.example:443".to_owned(),
                ],
                2,
                cli_tls.clone()
            )
            .is_err()
        );
        // The same vantage listed twice is not independent corroboration.
        assert!(PqMtlsCorroborator::new(&[u2.clone(), u2], 2, cli_tls).is_err());

        t1.abort();
        t2.abort();
        t3.abort();
        t4.abort();
        Ok(())
    }
}
