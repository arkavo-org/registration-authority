//! `http-01` responders (RFC 8555 section 8.3): a standalone listener, or a
//! file under an existing web server's root.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};

use crate::error::Error;
use crate::files;

/// Path prefix of the challenge resource.
pub(crate) const CHALLENGE_PATH: &str = "/.well-known/acme-challenge/";
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONNECTIONS: usize = 64;
const MAX_TOKEN_LEN: usize = 256;

/// Whether `token` is base64url text (RFC 8555 section 8.1). Anything else is
/// never used as a file name or served.
pub(crate) fn is_valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_TOKEN_LEN
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn check_token(token: &str) -> Result<(), Error> {
    if is_valid_token(token) {
        Ok(())
    } else {
        Err(Error::Protocol {
            context: "http-01 challenge",
            message: "the server sent a token that is not base64url".into(),
        })
    }
}

/// Where the key authorization is served from. Dropping it stops the listener
/// or removes the files it wrote.
pub(crate) enum Solver {
    /// This process answers on a TCP port.
    Standalone(Standalone),
    /// Another web server serves a directory this process writes to.
    Webroot(Webroot),
}

impl Solver {
    /// Makes `key_authorization` available for `token`.
    pub(crate) fn present(&mut self, token: &str, key_authorization: &str) -> Result<(), Error> {
        check_token(token)?;
        match self {
            Self::Standalone(standalone) => standalone.present(token, key_authorization),
            Self::Webroot(webroot) => webroot.present(token, key_authorization),
        }
    }

    /// Stops the listener and waits until its port is closed, or removes the challenge files.
    pub(crate) async fn shutdown(self) {
        match self {
            Self::Standalone(mut standalone) => {
                standalone.task.abort();
                let _ = (&mut standalone.task).await;
            }
            Self::Webroot(webroot) => drop(webroot),
        }
    }
}

type Tokens = Arc<Mutex<HashMap<String, String>>>;

/// Standalone `http-01` listener.
pub(crate) struct Standalone {
    tokens: Tokens,
    task: JoinHandle<()>,
}

impl Standalone {
    /// Binds `addr` and starts answering. Unknown paths get 404.
    pub(crate) async fn bind(addr: SocketAddr) -> Result<Self, Error> {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|err| Error::Protocol {
                context: "http-01 listener",
                message: format!("cannot bind {addr}: {err}"),
            })?;
        let tokens = Tokens::default();
        let task = tokio::spawn(accept(listener, Arc::clone(&tokens)));
        Ok(Self { tokens, task })
    }

    fn present(&self, token: &str, key_authorization: &str) -> Result<(), Error> {
        let mut tokens = self.tokens.lock().map_err(|_| Error::Protocol {
            context: "http-01 listener",
            message: "listener state is unusable".into(),
        })?;
        tokens.insert(token.to_owned(), key_authorization.to_owned());
        Ok(())
    }
}

impl Drop for Standalone {
    fn drop(&mut self) {
        // Aborting the accept loop drops its connection tasks with it.
        self.task.abort();
    }
}

async fn accept(listener: TcpListener, tokens: Tokens) {
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut connections = JoinSet::new();
    loop {
        let Ok(permit) = Arc::clone(&limit).acquire_owned().await else {
            return;
        };
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(_) => {
                // Out of descriptors, or a connection reset before accept: keep listening.
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        while connections.try_join_next().is_some() {}
        let tokens = Arc::clone(&tokens);
        connections.spawn(async move {
            let service = hyper::service::service_fn(move |request| {
                let response = respond(&tokens, &request);
                async move { Ok::<_, Infallible>(response) }
            });
            let connection = hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(stream), service);
            let _ = tokio::time::timeout(CONNECTION_TIMEOUT, connection).await;
            drop(permit);
        });
    }
}

fn respond(tokens: &Tokens, request: &Request<hyper::body::Incoming>) -> Response<Full<Bytes>> {
    let found = if matches!(*request.method(), Method::GET | Method::HEAD) {
        request
            .uri()
            .path()
            .strip_prefix(CHALLENGE_PATH)
            .filter(|token| is_valid_token(token))
            .and_then(|token| tokens.lock().ok()?.get(token).cloned())
    } else {
        None
    };
    let (status, body) = match found {
        Some(key_authorization) => (StatusCode::OK, Bytes::from(key_authorization)),
        None => (StatusCode::NOT_FOUND, Bytes::from_static(b"not found\n")),
    };
    let mut response = Response::new(Full::new(body));
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/octet-stream"),
    );
    response
}

/// Writes challenge responses below an existing web root.
pub(crate) struct Webroot {
    challenge_dir: PathBuf,
    written: Vec<PathBuf>,
}

impl Webroot {
    /// `root` must be an existing directory.
    pub(crate) fn new(root: &Path) -> Result<Self, Error> {
        let meta = std::fs::metadata(root).map_err(|err| Error::io(root, err))?;
        if !meta.is_dir() {
            return Err(Error::Usage(format!(
                "--webroot {}: not a directory",
                root.display()
            )));
        }
        Ok(Self {
            challenge_dir: root.join(".well-known").join("acme-challenge"),
            written: Vec::new(),
        })
    }

    fn present(&mut self, token: &str, key_authorization: &str) -> Result<(), Error> {
        std::fs::create_dir_all(&self.challenge_dir)
            .map_err(|err| Error::io(&self.challenge_dir, err))?;
        let path = self.challenge_dir.join(token);
        // The web server must be able to read it; it is not a secret.
        files::write_atomic(&path, key_authorization.as_bytes(), files::PUBLIC_MODE)?;
        self.written.push(path);
        Ok(())
    }
}

impl Drop for Webroot {
    fn drop(&mut self) {
        for path in self.written.drain(..) {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::net::SocketAddr;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpStream;

    use super::{Solver, Standalone, Webroot, is_valid_token};
    use crate::error::Error;

    #[test]
    fn tokens_are_base64url_only() {
        assert!(is_valid_token(
            "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr_oA"
        ));
        for bad in ["", "..", "a/b", "a.b", "a b", "a\n", "tok%2e", "é"] {
            assert!(!is_valid_token(bad), "{bad:?}");
        }
        assert!(is_valid_token(&"a".repeat(256)));
        assert!(!is_valid_token(&"a".repeat(257)));
    }

    async fn get(addr: SocketAddr, method: &str, path: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let request = format!("{method} {path} HTTP/1.1\r\nHost: a.example.test\r\n\r\n");
        stream.write_all(request.as_bytes()).await.expect("write");
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.expect("read");
        String::from_utf8(raw).expect("utf-8")
    }

    async fn free_addr() -> SocketAddr {
        let probe = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        probe.local_addr().expect("addr")
    }

    #[tokio::test]
    async fn standalone_serves_only_presented_tokens_and_stops_when_dropped() {
        let addr = free_addr().await;
        let mut solver = Solver::Standalone(Standalone::bind(addr).await.expect("bind"));
        solver.present("tok_1", "tok_1.thumb").expect("present");

        let found = get(addr, "GET", "/.well-known/acme-challenge/tok_1").await;
        assert!(found.starts_with("HTTP/1.1 200 OK\r\n"), "{found}");
        assert!(found.ends_with("\r\n\r\ntok_1.thumb"), "{found}");
        for path in [
            "/.well-known/acme-challenge/other",
            "/.well-known/acme-challenge/",
            "/.well-known/acme-challenge/tok_1/x",
            "/",
        ] {
            let missing = get(addr, "GET", path).await;
            assert!(missing.starts_with("HTTP/1.1 404 "), "{path}: {missing}");
        }
        let post = get(addr, "POST", "/.well-known/acme-challenge/tok_1").await;
        assert!(post.starts_with("HTTP/1.1 404 "), "{post}");

        assert!(matches!(
            solver.present("../x", "y"),
            Err(Error::Protocol { .. })
        ));
        solver.shutdown().await;
        assert!(TcpStream::connect(addr).await.is_err());
    }

    #[tokio::test]
    async fn standalone_reports_a_port_in_use() {
        let taken = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = taken.local_addr().expect("addr");
        match Standalone::bind(addr).await {
            Err(Error::Protocol { context, message }) => {
                assert_eq!(context, "http-01 listener");
                assert!(message.starts_with(&format!("cannot bind {addr}: ")));
            }
            _ => panic!("expected a bind error"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn webroot_writes_a_readable_file_and_removes_it() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let mut solver = Solver::Webroot(Webroot::new(dir.path()).expect("webroot"));
        solver.present("tok_1", "tok_1.thumb").expect("present");
        let path = dir.path().join(".well-known/acme-challenge/tok_1");
        assert_eq!(std::fs::read(&path).expect("read"), b"tok_1.thumb");
        let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
        assert_eq!(mode & 0o7777, 0o644);
        assert!(matches!(
            solver.present("../../escape", "x"),
            Err(Error::Protocol { .. })
        ));
        assert!(!dir.path().join("escape").exists());
        drop(solver);
        assert!(!path.exists());
        assert!(dir.path().join(".well-known/acme-challenge").is_dir());
    }

    #[test]
    fn webroot_must_be_a_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").expect("write");
        assert!(matches!(Webroot::new(&file), Err(Error::Usage(_))));
        assert!(matches!(
            Webroot::new(&dir.path().join("missing")),
            Err(Error::Io { .. })
        ));
    }
}
