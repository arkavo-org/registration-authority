//! `http-01` responders (RFC 8555 §8.3): a standalone listener and a
//! webroot writer.
//!
//! The response body is the key authorization and nothing else: no trailing
//! newline, status 200, no redirect. Neither responder logs a request path
//! or a file name, because both contain the token.

use std::collections::HashMap;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rustix::fs::AtFlags;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};

use crate::error::{Error, Result};
use crate::fsx;
use crate::secret::{KeyAuthorization, Token, is_token};

const CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";
const MAX_REQUEST_HEAD: usize = 8 * 1024;
const CONNECTION_DEADLINE: Duration = Duration::from_secs(10);
const MAX_CONNECTIONS: usize = 64;
const LISTEN_BACKLOG: i32 = 128;

type Responses = Arc<Mutex<HashMap<String, KeyAuthorization>>>;

/// Where the challenge response is served from.
#[derive(Debug)]
pub enum Responder {
    /// certark's own listener.
    Standalone(Standalone),
    /// Files under a web server's document root.
    Webroot(Webroot),
}

impl Responder {
    /// Makes the response for `token` available. It must be in place before
    /// the server is told to validate.
    ///
    /// # Errors
    /// Fails if a webroot file cannot be created. The error does not name
    /// the file.
    pub fn provision(&mut self, token: &Token, authorization: &KeyAuthorization) -> Result<()> {
        match self {
            Self::Standalone(standalone) => {
                standalone.provision(token, authorization);
                Ok(())
            }
            Self::Webroot(webroot) => webroot.provision(token, authorization),
        }
    }

    /// Withdraws every response this run made available. Safe to call more
    /// than once.
    pub fn cleanup(&mut self) {
        match self {
            Self::Standalone(standalone) => standalone.cleanup(),
            Self::Webroot(webroot) => webroot.cleanup(),
        }
    }
}

/// A listener that answers `GET` and `HEAD` for provisioned tokens and
/// nothing else.
pub struct Standalone {
    responses: Responses,
    tasks: Vec<JoinHandle<()>>,
    addresses: Vec<SocketAddr>,
}

impl Standalone {
    /// Binds the listener. With no address it binds `[::]` (IPv6 only) and
    /// `0.0.0.0`, and needs at least one of the two to succeed, so a
    /// validator can reach it over either family.
    ///
    /// Must be called inside a Tokio runtime.
    ///
    /// # Errors
    /// Fails if no socket can be bound.
    pub fn bind(address: Option<IpAddr>, port: u16) -> Result<Self> {
        let wanted: Vec<IpAddr> = match address {
            Some(address) => vec![address],
            None => vec![
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            ],
        };
        let mut listeners = Vec::new();
        let mut last_error = None;
        for ip in wanted {
            match bind_one(SocketAddr::new(ip, port)) {
                Ok(listener) => listeners.push(listener),
                Err(err) => last_error = Some((ip, err)),
            }
        }
        // Not an error, because a host may have one family only. Said out
        // loud, because the validator may come over the other one.
        if let (false, Some((ip, err))) = (listeners.is_empty(), &last_error) {
            tracing::warn!(
                error = %err,
                "cannot listen on {} for http-01; the server's validation must arrive over the other address family",
                SocketAddr::new(*ip, port)
            );
        }
        if listeners.is_empty() {
            let (ip, err) = last_error.unwrap_or((
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                io::Error::other("no address to bind"),
            ));
            return Err(Error::io(
                format!("cannot listen on {} for http-01", SocketAddr::new(ip, port)),
                err,
            ));
        }
        let responses: Responses = Arc::default();
        let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let mut addresses = Vec::new();
        let mut tasks = Vec::new();
        for listener in listeners {
            if let Ok(address) = listener.local_addr() {
                addresses.push(address);
            }
            tasks.push(tokio::spawn(accept_loop(
                listener,
                Arc::clone(&responses),
                Arc::clone(&limit),
            )));
        }
        Ok(Self {
            responses,
            tasks,
            addresses,
        })
    }

    /// The addresses the listener is bound to.
    #[must_use]
    pub fn local_addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    fn provision(&self, token: &Token, authorization: &KeyAuthorization) {
        self.responses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(token.as_str().to_owned(), authorization.clone());
    }

    fn cleanup(&self) {
        self.responses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
}

/// The response map is keyed by token, so it stays out of `Debug` output.
impl std::fmt::Debug for Standalone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Standalone")
            .field("addresses", &self.addresses)
            .finish_non_exhaustive()
    }
}

impl Drop for Standalone {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        // Aborting an accept loop drops its connections with it, at their
        // next await. One that looks up its answer after this finds the map
        // empty and answers 404. One that had its answer in hand already
        // may still finish sending it: that cannot be taken back.
        self.cleanup();
    }
}

fn bind_one(address: SocketAddr) -> io::Result<TcpListener> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    if address.is_ipv6() {
        // Explicit, so the IPv4 wildcard can be bound beside it on every
        // system whatever `bindv6only` says.
        socket.set_only_v6(true)?;
    }
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(LISTEN_BACKLOG)?;
    TcpListener::from_std(socket.into())
}

async fn accept_loop(listener: TcpListener, responses: Responses, limit: Arc<Semaphore>) {
    let mut connections = JoinSet::new();
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        // Over the limit the connection is dropped at once.
        let Ok(permit) = Arc::clone(&limit).try_acquire_owned() else {
            continue;
        };
        let responses = Arc::clone(&responses);
        // Finished connections are forgotten; the rest belong to this loop
        // and stop when it is aborted.
        while connections.try_join_next().is_some() {}
        connections.spawn(async move {
            let _ = tokio::time::timeout(CONNECTION_DEADLINE, serve(stream, &responses)).await;
            drop(permit);
        });
    }
}

async fn serve(mut stream: TcpStream, responses: &Responses) -> io::Result<()> {
    let mut head = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    let complete = loop {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            break false;
        }
        head.extend_from_slice(&chunk[..read]);
        if head.windows(4).any(|window| window == b"\r\n\r\n") {
            break true;
        }
        if head.len() > MAX_REQUEST_HEAD {
            break false;
        }
    };
    let (status, body, head_only) = if complete {
        answer(&head, responses)
    } else {
        ("400 Bad Request", Vec::new(), false)
    };
    let mut response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    if !head_only {
        response.extend_from_slice(&body);
    }
    stream.write_all(&response).await?;
    stream.shutdown().await
}

/// Status line, body and whether the request was `HEAD`.
fn answer(head: &[u8], responses: &Responses) -> (&'static str, Vec<u8>, bool) {
    let line = head.split(|byte| *byte == b'\r').next().unwrap_or_default();
    let Ok(line) = std::str::from_utf8(line) else {
        return ("400 Bad Request", Vec::new(), false);
    };
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return ("400 Bad Request", Vec::new(), false);
    };
    if !version.starts_with("HTTP/1.") {
        return ("400 Bad Request", Vec::new(), false);
    }
    let head_only = method == "HEAD";
    if method != "GET" && !head_only {
        return ("405 Method Not Allowed", Vec::new(), false);
    }
    let found = target
        .strip_prefix(CHALLENGE_PREFIX)
        .filter(|token| is_token(token))
        .and_then(|token| {
            responses
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(token)
                .map(|authorization| authorization.as_bytes().to_vec())
        });
    match found {
        Some(body) => ("200 OK", body, head_only),
        None => ("404 Not Found", Vec::new(), head_only),
    }
}

/// Writes challenge files under `<webroot>/.well-known/acme-challenge/`.
///
/// The path to the webroot, the webroot itself and the two fixed
/// directories are held to the rule of the configuration directory: a name
/// is looked up or created only in a directory that belongs to root or to
/// the running user and is not writable by group or others (a sticky
/// directory may hold entries of root or of the running user). So nobody
/// else can decide where the challenge file lands. A webroot that the web
/// server's own user owns or may write to is refused unless certark runs
/// as that user.
///
/// The webroot may be a symlink, such as `current -> releases/7`; it is
/// followed under the same rule. The two fixed directories are never
/// followed as symlinks, and the file is created exclusively, so an
/// existing file is never written over. One exception: a run that was
/// killed leaves its response behind, and the server may offer the same
/// token again, so a regular file of the running user that holds this very
/// response, or the start of it, is removed first.
#[derive(Debug)]
pub struct Webroot {
    challenge_dir: OwnedFd,
    created: Vec<Token>,
}

impl Webroot {
    /// Opens the webroot and its challenge directory, creating
    /// `.well-known` and `acme-challenge` (mode 0755) if they are missing.
    /// The webroot itself is never created.
    ///
    /// # Errors
    /// Fails if the webroot does not exist, if a directory on the way to
    /// the challenge directory, or that directory, belongs to another user
    /// or is writable by group or others, or if one of the two fixed
    /// directories is a symlink.
    pub fn open(webroot: &Path) -> Result<Self> {
        const WELL_KNOWN: &str = "`.well-known` in the webroot";
        const CHALLENGES: &str = "`.well-known/acme-challenge` in the webroot";
        let root =
            fsx::find_trusted_dir_through_links(webroot, "the webroot")?.ok_or_else(|| {
                Error::Store(format!("the webroot {} does not exist", webroot.display()))
            })?;
        let well_known =
            fsx::ensure_trusted_dir_at(&root, ".well-known", 0o755, "the webroot", WELL_KNOWN)?;
        let challenge_dir = fsx::ensure_trusted_dir_at(
            &well_known,
            "acme-challenge",
            0o755,
            WELL_KNOWN,
            CHALLENGES,
        )?;
        // The challenge file is created in it. In a sticky directory the
        // file belongs to this user, and nobody else can replace it.
        fsx::check_trusted_dir(&challenge_dir, CHALLENGES)?;
        Ok(Self {
            challenge_dir,
            created: Vec::new(),
        })
    }

    fn provision(&mut self, token: &Token, authorization: &KeyAuthorization) -> Result<()> {
        // The file name is the token, so the error must not carry a path.
        let failed = |err: io::Error| {
            Error::io(
                "cannot create the challenge file in the webroot",
                io::Error::from(err.kind()),
            )
        };
        let create = || fsx::create_file_at(&self.challenge_dir, token.as_str(), 0o644);
        let mut file = match create() {
            Err(err)
                if err.kind() == io::ErrorKind::AlreadyExists
                    && fsx::remove_own_partial_file_at(
                        &self.challenge_dir,
                        token.as_str(),
                        authorization.as_bytes(),
                    )
                    .map_err(failed)? =>
            {
                tracing::info!("replacing the challenge file of an earlier run");
                create()
            }
            outcome => outcome,
        }
        .map_err(failed)?;
        self.created.push(token.clone());
        file.write_all(authorization.as_bytes()).map_err(failed)?;
        file.sync_all().map_err(failed)?;
        fsx::sync_dir(&self.challenge_dir).map_err(failed)
    }

    /// Removes the files this run created. A file that cannot be removed
    /// is reported without its name and stays on the list: after a normal
    /// run `Drop` tries once more; after a signal this is the only try.
    fn cleanup(&mut self) {
        let dir = &self.challenge_dir;
        self.created.retain(|token| {
            match rustix::fs::unlinkat(dir, token.as_str(), AtFlags::empty()) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => false,
                Err(err) => {
                    tracing::warn!(
                        error = %io::Error::from(err),
                        "a challenge file could not be removed from the webroot"
                    );
                    true
                }
            }
        });
    }
}

impl Drop for Webroot {
    fn drop(&mut self) {
        self.cleanup();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::collections::HashMap;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Mutex};

    use super::{Responder, Responses, Standalone, Webroot, answer};
    use crate::secret::{KeyAuthorization, Token};

    fn responses(token: &Token, authorization: &KeyAuthorization) -> Responses {
        let mut map = HashMap::new();
        map.insert(token.as_str().to_owned(), authorization.clone());
        Arc::new(Mutex::new(map))
    }

    #[test]
    fn listener_answers_only_the_provisioned_token() {
        let token = Token::parse("tok_123-ABC").unwrap();
        let authorization = KeyAuthorization::new(&token, "thumb");
        let responses = responses(&token, &authorization);
        let request =
            |line: &str| answer(format!("{line}\r\nHost: x\r\n\r\n").as_bytes(), &responses);

        let (status, body, head) = request("GET /.well-known/acme-challenge/tok_123-ABC HTTP/1.1");
        assert_eq!((status, head), ("200 OK", false));
        assert_eq!(body, b"tok_123-ABC.thumb", "no trailing newline");

        let (status, body, head) = request("HEAD /.well-known/acme-challenge/tok_123-ABC HTTP/1.1");
        assert_eq!((status, head), ("200 OK", true));
        assert_eq!(body.len(), "tok_123-ABC.thumb".len());

        for line in [
            "GET /.well-known/acme-challenge/other HTTP/1.1",
            "GET /.well-known/acme-challenge/ HTTP/1.1",
            "GET /.well-known/acme-challenge/tok_123-ABC/ HTTP/1.1",
            "GET /.well-known/acme-challenge/tok_123-ABC?x=1 HTTP/1.1",
            "GET /.well-known/acme-challenge/../../etc/passwd HTTP/1.1",
            "GET / HTTP/1.1",
        ] {
            assert_eq!(request(line).0, "404 Not Found", "{line}");
        }
        assert_eq!(
            request("POST /.well-known/acme-challenge/tok_123-ABC HTTP/1.1").0,
            "405 Method Not Allowed"
        );
        for line in ["GET", "GET /x", "GET /x HTTP/1.1 extra", "GET /x SPDY/3"] {
            assert_eq!(request(line).0, "400 Bad Request", "{line}");
        }
    }

    #[tokio::test]
    async fn debug_output_of_a_responder_has_no_token_or_key_authorization() {
        let token = Token::parse("debug-token_123").unwrap();
        let authorization = KeyAuthorization::new(&token, "thumbprint-xyz");
        let dir = private_tempdir();
        let localhost = Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        for mut responder in [
            Responder::Standalone(Standalone::bind(localhost, 0).unwrap()),
            Responder::Webroot(Webroot::open(dir.path()).unwrap()),
        ] {
            responder.provision(&token, &authorization).unwrap();
            let shown = format!("{responder:?} {responder:#?}");
            assert!(!shown.contains("debug-token_123"), "{shown}");
            assert!(!shown.contains("thumbprint-xyz"), "{shown}");
        }
    }

    #[tokio::test]
    async fn the_listener_serves_the_response_over_tcp() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let token = Token::parse("tcp-token").unwrap();
        let authorization = KeyAuthorization::new(&token, "thumb");
        let localhost = Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        let mut responder = Responder::Standalone(Standalone::bind(localhost, 0).unwrap());
        responder.provision(&token, &authorization).unwrap();
        let Responder::Standalone(standalone) = &responder else {
            unreachable!()
        };
        let address = standalone.local_addresses()[0];
        let fetch = |path: &'static str| async move {
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            stream
                .write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).await.unwrap();
            response
        };
        let found = fetch("/.well-known/acme-challenge/tcp-token").await;
        assert!(found.starts_with("HTTP/1.1 200 OK\r\n"), "{found}");
        assert!(found.ends_with("\r\n\r\ntcp-token.thumb"), "{found}");
        responder.cleanup();
        let gone = fetch("/.well-known/acme-challenge/tcp-token").await;
        assert!(gone.starts_with("HTTP/1.1 404 Not Found\r\n"), "{gone}");
    }

    /// A connection that was accepted before the responder was dropped
    /// gets no key authorization afterwards.
    #[tokio::test]
    async fn a_dropped_listener_serves_nothing_to_an_open_connection() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let token = Token::parse("drop-token").unwrap();
        let authorization = KeyAuthorization::new(&token, "thumb");
        let localhost = Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        let standalone = Standalone::bind(localhost, 0).unwrap();
        standalone.provision(&token, &authorization);
        let address = standalone.local_addresses()[0];

        // Connected and half a request sent, so the connection is being
        // served when the responder goes away.
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream
            .write_all(b"GET /.well-known/acme-challenge/drop-token HTTP/1.1\r\n")
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        drop(standalone);
        // The connection is closed with the responder, or at most answers
        // 404. Either way the rest of the request gets no key authorization.
        let _ = stream.write_all(b"Host: x\r\n\r\n").await;
        let mut response = Vec::new();
        let _ = stream.read_to_end(&mut response).await;
        let response = String::from_utf8_lossy(&response);
        assert!(
            response.is_empty() || response.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "{response}"
        );
        assert!(!response.contains("thumb"), "{response}");
    }

    #[test]
    fn webroot_file_is_exact_world_readable_and_removed() {
        let dir = private_tempdir();
        let token = Token::parse("webroot-token").unwrap();
        let authorization = KeyAuthorization::new(&token, "thumb");
        let mut responder = Responder::Webroot(Webroot::open(dir.path()).unwrap());
        responder.provision(&token, &authorization).unwrap();
        let path = dir.path().join(".well-known/acme-challenge/webroot-token");
        assert_eq!(std::fs::read(&path).unwrap(), b"webroot-token.thumb");
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o644);
        responder.cleanup();
        assert!(!path.exists());
        assert!(dir.path().join(".well-known/acme-challenge").is_dir());
    }

    #[test]
    fn webroot_never_replaces_an_existing_file_or_removes_it() {
        let dir = private_tempdir();
        let challenge_dir = dir.path().join(".well-known/acme-challenge");
        dir_with_mode(&dir.path().join(".well-known"), 0o755);
        dir_with_mode(&challenge_dir, 0o755);
        std::fs::write(challenge_dir.join("existing"), b"keep me").unwrap();
        let token = Token::parse("existing").unwrap();
        let authorization = KeyAuthorization::new(&token, "thumb");
        let mut webroot = Webroot::open(dir.path()).unwrap();
        let err = webroot
            .provision(&token, &authorization)
            .unwrap_err()
            .to_string();
        assert!(
            !err.contains("existing"),
            "the error names the token: {err}"
        );
        webroot.cleanup();
        assert_eq!(
            std::fs::read(challenge_dir.join("existing")).unwrap(),
            b"keep me"
        );
    }

    #[test]
    fn webroot_refuses_symlinked_challenge_directories() {
        let outside = private_tempdir();
        for link in [".well-known", ".well-known/acme-challenge"] {
            let dir = private_tempdir();
            if link.contains('/') {
                dir_with_mode(&dir.path().join(".well-known"), 0o755);
            }
            std::os::unix::fs::symlink(outside.path(), dir.path().join(link)).unwrap();
            assert!(
                Webroot::open(dir.path()).is_err(),
                "followed a symlink at {link}"
            );
        }
        assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
    }

    /// A temporary directory closed to group and others, whatever the
    /// umask: a webroot below one that others can write to is refused.
    fn private_tempdir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    /// A directory with exactly `mode`, whatever the umask.
    fn dir_with_mode(path: &std::path::Path, mode: u32) {
        std::fs::create_dir(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn webroot_reached_through_a_shared_directory_is_refused() {
        let dir = private_tempdir();
        let shared = dir.path().join("shared");
        dir_with_mode(&shared, 0o777);
        let webroot = shared.join("www");
        dir_with_mode(&webroot, 0o755);
        let err = Webroot::open(&webroot).unwrap_err().to_string();
        assert!(
            err.contains("on the way to the webroot, is writable by group or others"),
            "{err}"
        );
        assert_eq!(std::fs::read_dir(&webroot).unwrap().count(), 0);

        // A link to a good webroot is no better when the link is in a
        // directory others can change.
        let good = dir.path().join("good");
        dir_with_mode(&good, 0o755);
        std::os::unix::fs::symlink(&good, shared.join("link")).unwrap();
        let err = Webroot::open(&shared.join("link")).unwrap_err().to_string();
        assert!(err.contains("is writable by group or others"), "{err}");
        assert_eq!(std::fs::read_dir(&good).unwrap().count(), 0);

        // And a link in a good directory is followed under the rule: what
        // it leads through is checked, by an absolute and a relative target.
        std::os::unix::fs::symlink(&webroot, dir.path().join("absolute")).unwrap();
        std::os::unix::fs::symlink("shared/www", dir.path().join("relative")).unwrap();
        for link in ["absolute", "relative"] {
            let err = Webroot::open(&dir.path().join(link))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("on the way to the webroot, is writable by group or others"),
                "{link}: {err}"
            );
            assert_eq!(std::fs::read_dir(&webroot).unwrap().count(), 0, "{link}");
        }
    }

    #[test]
    fn webroot_that_others_can_write_to_is_refused_and_left_untouched() {
        for mode in [0o775, 0o757, 0o777] {
            let dir = private_tempdir();
            let webroot = dir.path().join("www");
            dir_with_mode(&webroot, mode);
            let err = Webroot::open(&webroot).unwrap_err().to_string();
            assert!(
                err.contains("the webroot is writable by group or others"),
                "{mode:o}: {err}"
            );
            assert_eq!(std::fs::read_dir(&webroot).unwrap().count(), 0, "{mode:o}");
        }
    }

    #[test]
    fn webroot_with_a_shared_challenge_directory_is_refused() {
        // `.well-known` is shared: nothing is created in it.
        let dir = private_tempdir();
        let well_known = dir.path().join(".well-known");
        dir_with_mode(&well_known, 0o775);
        let err = Webroot::open(dir.path()).unwrap_err().to_string();
        assert!(
            err.contains("`.well-known` in the webroot is writable by group or others"),
            "{err}"
        );
        assert_eq!(std::fs::read_dir(&well_known).unwrap().count(), 0);

        // `acme-challenge` is shared: no challenge file may be put in it.
        let dir = private_tempdir();
        dir_with_mode(&dir.path().join(".well-known"), 0o755);
        dir_with_mode(&dir.path().join(".well-known/acme-challenge"), 0o777);
        let err = Webroot::open(dir.path()).unwrap_err().to_string();
        assert!(
            err.contains(
                "`.well-known/acme-challenge` in the webroot is writable by group or others"
            ),
            "{err}"
        );
    }

    #[test]
    fn a_missing_webroot_is_an_error_and_is_not_created() {
        let dir = private_tempdir();
        // The last name is missing, then the one before it too.
        for missing in ["www", "typo/www"] {
            let err = Webroot::open(&dir.path().join(missing))
                .unwrap_err()
                .to_string();
            assert!(err.contains("does not exist"), "{missing}: {err}");
            assert_eq!(
                std::fs::read_dir(dir.path()).unwrap().count(),
                0,
                "{missing}"
            );
        }
    }

    #[test]
    fn webroot_may_be_a_symlink_in_a_directory_nobody_else_can_change() {
        let dir = private_tempdir();
        dir_with_mode(&dir.path().join("releases"), 0o755);
        dir_with_mode(&dir.path().join("releases/7"), 0o755);
        std::os::unix::fs::symlink("releases/7", dir.path().join("current")).unwrap();
        let token = Token::parse("linked-root").unwrap();
        let mut webroot = Webroot::open(&dir.path().join("current")).unwrap();
        webroot
            .provision(&token, &KeyAuthorization::new(&token, "thumb"))
            .unwrap();
        let file = dir
            .path()
            .join("releases/7/.well-known/acme-challenge/linked-root");
        assert_eq!(std::fs::read(&file).unwrap(), b"linked-root.thumb");
        drop(webroot);
        assert!(!file.exists());
    }

    #[test]
    fn in_a_sticky_webroot_certark_creates_and_reuses_its_own_directories() {
        // The rule's one exception, as for `/tmp` on the way to the
        // configuration directory: in a sticky directory nobody else can
        // replace an entry of this user, and certark creates its own.
        let dir = private_tempdir();
        let webroot = dir.path().join("www");
        dir_with_mode(&webroot, 0o1777);
        let token = Token::parse("sticky-root").unwrap();
        let mut opened = Webroot::open(&webroot).unwrap();
        opened
            .provision(&token, &KeyAuthorization::new(&token, "thumb"))
            .unwrap();
        drop(opened);
        let euid = rustix::process::geteuid().as_raw();
        for made in [".well-known", ".well-known/acme-challenge"] {
            let meta = std::fs::metadata(webroot.join(made)).unwrap();
            assert_eq!(meta.permissions().mode() & 0o7777, 0o755, "{made}");
            assert_eq!(std::os::unix::fs::MetadataExt::uid(&meta), euid, "{made}");
        }
        // A second run finds its directories there and uses them.
        let mut again = Webroot::open(&webroot).unwrap();
        again
            .provision(&token, &KeyAuthorization::new(&token, "thumb"))
            .unwrap();
        let file = webroot.join(".well-known/acme-challenge/sticky-root");
        assert_eq!(std::fs::read(file).unwrap(), b"sticky-root.thumb");
    }

    #[test]
    fn webroot_refuses_a_symlink_at_the_token_name() {
        let dir = private_tempdir();
        let outside = private_tempdir();
        let target = outside.path().join("target");
        let challenge_dir = dir.path().join(".well-known/acme-challenge");
        dir_with_mode(&dir.path().join(".well-known"), 0o755);
        dir_with_mode(&challenge_dir, 0o755);
        std::os::unix::fs::symlink(&target, challenge_dir.join("linked")).unwrap();
        let token = Token::parse("linked").unwrap();
        let mut webroot = Webroot::open(dir.path()).unwrap();
        assert!(
            webroot
                .provision(&token, &KeyAuthorization::new(&token, "thumb"))
                .is_err()
        );
        assert!(!target.exists());
    }
}
