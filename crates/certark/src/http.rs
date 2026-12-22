//! One HTTPS request per connection over HTTP/1.1. Redirects are never
//! followed: the caller sees the 3xx and treats it as an error. Bodies are
//! capped and every request runs under a deadline.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{ACCEPT, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, USER_AGENT};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::error::{Error, Result};
use crate::url::AcmeUrl;

/// `User-Agent` sent with every request (RFC 8555 §6.1).
pub const USER_AGENT_VALUE: &str = concat!("certark/", env!("CARGO_PKG_VERSION"));

const CONNECT_TIMEOUT_PER_ADDRESS: Duration = Duration::from_secs(5);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HEADER_BUFFER: usize = 64 * 1024;

/// An HTTPS client bound to one TLS configuration.
#[derive(Clone)]
pub struct HttpClient {
    tls: Arc<ClientConfig>,
    request_timeout: Duration,
}

/// A request to send.
pub(crate) struct HttpRequest<'a> {
    pub method: Method,
    pub url: &'a AcmeUrl,
    pub content_type: Option<&'static str>,
    pub accept: Option<&'static str>,
    pub body: Vec<u8>,
    pub max_response: usize,
}

/// A complete response.
#[derive(Debug)]
pub(crate) struct HttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl HttpClient {
    /// Creates a client that uses `tls` for every connection.
    #[must_use]
    pub fn new(tls: Arc<ClientConfig>) -> Self {
        Self {
            tls,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    }

    /// Fetches `url` with GET and returns the status and body. Used for the
    /// directory, and by the hand check of the public-roots configuration.
    ///
    /// # Errors
    /// Fails on connection, TLS or HTTP errors, or a body over `max_response`.
    pub async fn get(&self, url: &AcmeUrl, max_response: usize) -> Result<(u16, Vec<u8>)> {
        let response = self
            .send(HttpRequest {
                method: Method::GET,
                url,
                content_type: None,
                accept: None,
                body: Vec::new(),
                max_response,
            })
            .await?;
        Ok((response.status.as_u16(), response.body.to_vec()))
    }

    pub(crate) async fn send(&self, request: HttpRequest<'_>) -> Result<HttpResponse> {
        let host = request.url.host().to_owned();
        tokio::time::timeout(self.request_timeout, self.send_inner(request))
            .await
            .map_err(|_| Error::Timeout(format!("waiting for {host}")))?
    }

    async fn send_inner(&self, request: HttpRequest<'_>) -> Result<HttpResponse> {
        let url = request.url;
        let mut builder = Request::builder()
            .method(request.method)
            .uri(url.target())
            .header(HOST, url.host_header())
            .header(USER_AGENT, HeaderValue::from_static(USER_AGENT_VALUE))
            .header(CONNECTION, "close")
            .header(CONTENT_LENGTH, request.body.len());
        if let Some(content_type) = request.content_type {
            builder = builder.header(CONTENT_TYPE, content_type);
        }
        if let Some(accept) = request.accept {
            builder = builder.header(ACCEPT, accept);
        }
        let http_request = builder
            .body(Full::new(Bytes::from(request.body)))
            .map_err(|err| Error::Http(format!("cannot build the request: {err}")))?;

        let tcp = connect(url).await?;
        let server_name = ServerName::try_from(url.host().to_owned())
            .map_err(|_| Error::Tls(format!("`{}` is not a valid server name", url.host())))?;
        let tls = TlsConnector::from(Arc::clone(&self.tls))
            .connect(server_name, tcp)
            .await
            .map_err(|err| {
                let text = format!("handshake with {} failed: {err}", url.host());
                // A connection that broke off can work next time; a
                // certificate or protocol failure will not.
                if err
                    .get_ref()
                    .is_some_and(|source| source.is::<rustls::Error>())
                {
                    Error::Tls(text)
                } else {
                    Error::Http(format!("TLS {text}"))
                }
            })?;
        let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(MAX_HEADER_BUFFER)
            .handshake(TokioIo::new(tls))
            .await
            .map_err(|err| Error::Http(err.to_string()))?;
        let connection_task = tokio::spawn(async move {
            let _ = connection.await;
        });
        let result = read_response(&mut sender, http_request, request.max_response).await;
        connection_task.abort();
        result
    }
}

async fn read_response(
    sender: &mut hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    request: Request<Full<Bytes>>,
    max_response: usize,
) -> Result<HttpResponse> {
    let response = sender
        .send_request(request)
        .await
        .map_err(|err| Error::Http(err.to_string()))?;
    let (parts, mut body) = response.into_parts();
    let too_large = || Error::Http("the response is larger than certark accepts".into());
    if let Some(length) = parts
        .headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        && length > max_response as u64
    {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|err| Error::Http(err.to_string()))?;
        if let Ok(data) = frame.into_data() {
            if bytes.len().saturating_add(data.len()) > max_response {
                return Err(too_large());
            }
            bytes.extend_from_slice(&data);
        }
    }
    Ok(HttpResponse {
        status: parts.status,
        headers: parts.headers,
        body: Bytes::from(bytes),
    })
}

/// Tries each resolved address in turn, with a deadline per address, so a
/// dead IPv6 route does not use up the whole request deadline.
async fn connect(url: &AcmeUrl) -> Result<TcpStream> {
    let host = url.host();
    let addresses: Vec<_> = tokio::net::lookup_host((host, url.port()))
        .await
        .map_err(|err| Error::Http(format!("cannot resolve {host}: {err}")))?
        .collect();
    let mut last = String::from("no address");
    for address in addresses {
        match tokio::time::timeout(CONNECT_TIMEOUT_PER_ADDRESS, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(err)) => last = err.to_string(),
            Err(_) => last = String::from("timed out"),
        }
    }
    Err(Error::Http(format!("cannot connect to {host}: {last}")))
}
