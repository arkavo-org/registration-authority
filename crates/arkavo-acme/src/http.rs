//! HTTPS client for ACME requests: HTTP/1.1, one connection per request.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, Uri};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Longest one request may take, connection included.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest response body accepted. A certificate chain is a few tens of kilobytes.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Sends requests over TLS with a fixed client configuration.
#[derive(Clone)]
pub(crate) struct HttpsClient {
    tls: Arc<ClientConfig>,
}

impl HttpsClient {
    pub(crate) fn new(tls: ClientConfig) -> Self {
        Self { tls: Arc::new(tls) }
    }

    /// Sends `request`, whose URI must be an absolute `https` URL, and reads the whole response.
    pub(crate) async fn send(&self, request: Request<Bytes>) -> Result<Response<Bytes>, String> {
        let url = request.uri().to_string();
        match tokio::time::timeout(REQUEST_TIMEOUT, self.send_inner(request)).await {
            Ok(result) => result.map_err(|err| format!("{url}: {err}")),
            Err(_) => Err(format!(
                "{url}: no response within {} s",
                REQUEST_TIMEOUT.as_secs()
            )),
        }
    }

    async fn send_inner(&self, request: Request<Bytes>) -> Result<Response<Bytes>, String> {
        let (mut parts, body) = request.into_parts();
        let (host, port, authority) = target(&parts.uri)?;
        let path = parts
            .uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str)
            .parse::<Uri>()
            .map_err(|err| err.to_string())?;
        parts.uri = path;
        for name in [
            http::header::HOST,
            http::header::CONNECTION,
            http::header::CONTENT_LENGTH,
            http::header::TRANSFER_ENCODING,
        ] {
            parts.headers.remove(name);
        }
        let host_value = http::HeaderValue::from_str(&authority).map_err(|err| err.to_string())?;
        parts.headers.insert(http::header::HOST, host_value);
        parts.headers.insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("close"),
        );
        let request = Request::from_parts(parts, Full::new(body));

        let tcp = TcpStream::connect((host.as_str(), port))
            .await
            .map_err(|err| format!("connect: {err}"))?;
        let server_name = ServerName::try_from(host).map_err(|err| err.to_string())?;
        let stream = TlsConnector::from(Arc::clone(&self.tls))
            .connect(server_name, tcp)
            .await
            .map_err(|err| format!("TLS handshake: {err}"))?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|err| err.to_string())?;
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let result = async {
            let response = sender
                .send_request(request)
                .await
                .map_err(|err| err.to_string())?;
            let (parts, body) = response.into_parts();
            let body = Limited::new(body, MAX_RESPONSE_BYTES)
                .collect()
                .await
                .map_err(|err| format!("response body: {err}"))?
                .to_bytes();
            Ok(Response::from_parts(parts, body))
        }
        .await;
        driver.abort();
        result
    }
}

/// Host to connect to, port, and the `Host` header value.
fn target(uri: &Uri) -> Result<(String, u16, String), String> {
    if uri.scheme_str() != Some("https") {
        return Err("not an https URL".into());
    }
    let authority = uri.authority().ok_or("URL has no host")?;
    let raw_host = authority.host();
    let host = raw_host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(raw_host);
    if host.is_empty() {
        return Err("URL has no host".into());
    }
    Ok((
        host.to_owned(),
        authority.port_u16().unwrap_or(443),
        authority.as_str().to_owned(),
    ))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::target;

    fn parse(url: &str) -> Result<(String, u16, String), String> {
        target(&url.parse().expect("uri"))
    }

    #[test]
    fn target_host_port_and_host_header() {
        assert_eq!(
            parse("https://ra.example.test/acme/directory"),
            Ok(("ra.example.test".into(), 443, "ra.example.test".into()))
        );
        assert_eq!(
            parse("https://127.0.0.1:8444/x"),
            Ok(("127.0.0.1".into(), 8444, "127.0.0.1:8444".into()))
        );
        assert_eq!(
            parse("https://[::1]:8444/x"),
            Ok(("::1".into(), 8444, "[::1]:8444".into()))
        );
    }

    #[test]
    fn plain_http_is_refused() {
        assert_eq!(
            parse("http://ra.example.test/acme/directory"),
            Err("not an https URL".into())
        );
        assert!(target(&"/acme/directory".parse().expect("uri")).is_err());
    }
}
