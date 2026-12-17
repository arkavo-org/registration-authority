//! http-01 fetch on TCP port 80. Redirects are not followed.
//!
//! The token is placed in the request target and is not written to tracing.
//! `SystemResolver` blocks non-global IP addresses (SSRF protection) while
//! `OverrideResolver` allows explicit `--resolve HOST=IP` overrides for local
//! testbeds and can use the configured DNS resolver instead of the system one.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::dns01::{Dns01Error, UdpTcpDnsResolver};

/// Boxed send future used by [`Http01Client`] and [`ResolveName`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

const HTTP01_PORT: u16 = 80;
const BODY_LIMIT: usize = 64 * 1024;
const HEADER_LIMIT: usize = 8 * 1024;
const MAX_CHUNK_LINE: usize = 1024;
const MAX_WIRE_CHUNKED_BYTES: usize = BODY_LIMIT + HEADER_LIMIT * 2;
const OVERALL_TIMEOUT: Duration = Duration::from_secs(15);
const DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// Failure talking to the challenge host. Display text never includes the token.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Http01Error {
    /// The name did not resolve to an allowed address.
    #[error("name resolution failed")]
    Resolve,
    /// TCP connect failed.
    #[error("connection failed")]
    Connect,
    /// The peer did not answer in time.
    #[error("timed out")]
    Timeout,
    /// The request parameters or HTTP response were not usable.
    #[error("http response was not usable")]
    Protocol,
    /// The response exceeded the size cap.
    #[error("response too large")]
    TooLarge,
}

/// What the challenge server returned. A redirect is not fetched.
#[derive(Debug, PartialEq, Eq)]
pub enum Http01Outcome {
    /// A non-redirect response and its body.
    Body { status: u16, body: Vec<u8> },
    /// A 3xx response. The `Location` target was not requested.
    Redirect { status: u16 },
}

/// Returns `true` only for globally routable unicast IP addresses.
///
/// Rejects loopback, RFC 1918 private, CGNAT (`100.64.0.0/10`), link-local /
/// cloud metadata (`169.254.0.0/16`), documentation, benchmarking, multicast,
/// unspecified, broadcast/reserved, IPv6 ULA (`fc00::/7`), IPv6 link-local
/// (`fe80::/10`), NAT64, discard, deprecated site-local, and IPv4-mapped IPv6
/// addresses whose underlying IPv4 address is not global.
#[must_use]
pub(crate) fn is_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_global_ipv4(v4),
        IpAddr::V6(v6) => is_global_ipv6(v6),
    }
}

fn is_global_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    // 0.0.0.0/8 ("this network" / unspecified)
    if a == 0 {
        return false;
    }
    // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 (RFC 1918)
    if ip.is_private() {
        return false;
    }
    // 100.64.0.0/10 (RFC 6598 shared / CGNAT)
    if a == 100 && (b & 0xc0) == 64 {
        return false;
    }
    // 127.0.0.0/8 (loopback)
    if ip.is_loopback() {
        return false;
    }
    // 168.63.129.16/32 (Azure WireServer host metadata / DNS / health)
    if ip.octets() == [168, 63, 129, 16] {
        return false;
    }
    // 169.254.0.0/16 (RFC 3927 link-local & cloud metadata)
    if ip.is_link_local() {
        return false;
    }
    // 192.0.0.0/24 (RFC 6890 IETF protocol assignments & OCI metadata 192.0.0.192)
    if a == 192 && b == 0 && c == 0 {
        return false;
    }
    // 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (RFC 5737 documentation)
    if ip.is_documentation() {
        return false;
    }
    // 198.18.0.0/15 (RFC 2544 benchmarking)
    if a == 198 && (b & 0xfe) == 18 {
        return false;
    }
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved + 255.255.255.255 broadcast)
    if a >= 224 {
        return false;
    }
    true
}

fn is_global_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_global_ipv4(v4);
    }
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    let s = ip.segments();
    // Deprecated IPv4-compatible (::/96)
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return false;
    }
    // 64:ff9b::/96 and 64:ff9b:1::/48 (NAT64 / IPv4-IPv6 translation)
    if s[0] == 0x0064 && s[1] == 0xff9b {
        return false;
    }
    // 100::/64 (RFC 6666 discard-only)
    if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
        return false;
    }
    // 2001:db8::/32 (RFC 3849 documentation)
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return false;
    }
    // 2001::/23 (RFC 6890 IETF protocol assignments, Teredo, benchmarking)
    if s[0] == 0x2001 && (s[1] & 0xfe00) == 0 {
        return false;
    }
    // 2002::/16 (RFC 3056 / RFC 7526 deprecated 6to4, embeds arbitrary IPv4)
    if s[0] == 0x2002 {
        return false;
    }
    // fc00::/7 (RFC 4193 unique local)
    if (s[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // fe80::/10 (RFC 4291 link-local) and fec0::/10 (deprecated site-local)
    if (s[0] & 0xffc0) == 0xfe80 || (s[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    true
}

/// Parsed IPv4 or IPv6 CIDR prefix for operator-defined SSRF blocking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpCidr {
    network: IpAddr,
    prefix_len: u8,
}

impl IpCidr {
    /// Parses a strict `ADDR/PREFIX` CIDR string (e.g. `198.51.100.0/24` or
    /// `2001:db8::/32`).
    ///
    /// # Errors
    /// Returns an error if the syntax, IP address, or prefix length is invalid.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        if raw.is_empty() || raw != raw.trim() {
            return Err("invalid CIDR");
        }
        let Some((addr_str, prefix_str)) = raw.split_once('/') else {
            return Err("CIDR must be ADDR/PREFIX");
        };
        if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid CIDR prefix length");
        }
        let prefix_len: u8 = prefix_str
            .parse()
            .map_err(|_| "invalid CIDR prefix length")?;
        let addr: IpAddr = addr_str.parse().map_err(|_| "invalid CIDR IP address")?;
        match addr {
            IpAddr::V4(v4) => {
                if prefix_len > 32 {
                    return Err("IPv4 CIDR prefix length must be 0..=32");
                }
                let masked = mask_ipv4(v4, prefix_len);
                Ok(Self {
                    network: IpAddr::V4(masked),
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                if prefix_len > 128 {
                    return Err("IPv6 CIDR prefix length must be 0..=128");
                }
                if let Some(v4) = v6.to_ipv4_mapped() {
                    if prefix_len < 96 {
                        return Err("IPv4-mapped IPv6 CIDR prefix length must be 96..=128");
                    }
                    let v4_prefix = prefix_len - 96;
                    let masked = mask_ipv4(v4, v4_prefix);
                    return Ok(Self {
                        network: IpAddr::V4(masked),
                        prefix_len: v4_prefix,
                    });
                }
                let masked = mask_ipv6(v6, prefix_len);
                Ok(Self {
                    network: IpAddr::V6(masked),
                    prefix_len,
                })
            }
        }
    }

    /// Returns `true` if `ip` (including IPv4-mapped IPv6 equivalents for IPv4
    /// CIDRs) falls within this CIDR prefix.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(target)) => mask_ipv4(target, self.prefix_len) == net,
            (IpAddr::V4(net), IpAddr::V6(target)) => target
                .to_ipv4_mapped()
                .is_some_and(|v4| mask_ipv4(v4, self.prefix_len) == net),
            (IpAddr::V6(net), IpAddr::V6(target)) => mask_ipv6(target, self.prefix_len) == net,
            // IPv4-mapped IPv6 CIDRs are normalized to V4 in `parse`, so a pure
            // IPv6 CIDR (including `::/0`) never accidentally blocks IPv4 targets.
            (IpAddr::V6(_), IpAddr::V4(_)) => false,
        }
    }
}

impl FromStr for IpCidr {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

fn mask_ipv4(ip: Ipv4Addr, prefix_len: u8) -> Ipv4Addr {
    let mask = if prefix_len == 0 {
        0u32
    } else {
        !0u32 << (32 - u32::from(prefix_len))
    };
    Ipv4Addr::from(u32::from(ip) & mask)
}

fn mask_ipv6(ip: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    let mask = if prefix_len == 0 {
        0u128
    } else {
        !0u128 << (128 - u32::from(prefix_len))
    };
    Ipv6Addr::from(u128::from(ip) & mask)
}

/// Returns `true` if `ip` is globally routable and not matched by any operator
/// `blocked_cidrs`.
#[must_use]
pub(crate) fn is_allowed_ip(ip: IpAddr, blocked_cidrs: &[IpCidr]) -> bool {
    is_global_ip(ip) && !blocked_cidrs.iter().any(|cidr| cidr.contains(ip))
}

/// Looks up `name` with `dns`, or with the system resolver if there is none.
async fn resolve_with_blocklist(
    name: &str,
    blocked_cidrs: &[IpCidr],
    dns: Option<&UdpTcpDnsResolver>,
) -> Result<IpAddr, Http01Error> {
    if let Ok(ip) = name.parse::<IpAddr>() {
        return if is_allowed_ip(ip, blocked_cidrs) {
            Ok(ip)
        } else {
            Err(Http01Error::Resolve)
        };
    }
    let trimmed = name.trim_end_matches('.');
    // Reject single-label hostnames (e.g. `localhost`, cluster-local service
    // names) and resolve with a trailing dot so `/etc/resolv.conf` search lists
    // and `ndots` are never applied.
    if trimmed.is_empty() || !trimmed.contains('.') {
        return Err(Http01Error::Resolve);
    }
    let fqdn = format!("{trimmed}.");
    let addresses = match dns {
        Some(dns) => dns.lookup_addresses(&fqdn).await.map_err(|err| match err {
            Dns01Error::Timeout => Http01Error::Timeout,
            _ => Http01Error::Resolve,
        })?,
        None => lookup_system(fqdn).await?,
    };
    if addresses
        .iter()
        .any(|ip| !is_allowed_ip(*ip, blocked_cidrs))
    {
        return Err(Http01Error::Resolve);
    }
    addresses.first().copied().ok_or(Http01Error::Resolve)
}

async fn lookup_system(fqdn: String) -> Result<Vec<IpAddr>, Http01Error> {
    let found = tokio::task::spawn_blocking(move || {
        (fqdn.as_str(), HTTP01_PORT)
            .to_socket_addrs()
            .map(|addrs| addrs.map(|addr| addr.ip()).collect())
    })
    .await;
    match found {
        Ok(Ok(addresses)) => Ok(addresses),
        Ok(Err(_)) | Err(_) => Err(Http01Error::Resolve),
    }
}

/// Resolves the DNS name used as the URL host. The connection port is always 80.
pub trait ResolveName: Send + Sync {
    /// Returns one address for `name`.
    ///
    /// # Errors
    /// Returns an error when the name cannot be resolved to an allowed address.
    fn resolve<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<IpAddr, Http01Error>>;
}

/// Uses the system resolver, blocking all non-global IP addresses (SSRF protection).
/// The port in the lookup is 80; the caller still connects to port 80.
pub struct SystemResolver;

impl ResolveName for SystemResolver {
    fn resolve<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<IpAddr, Http01Error>> {
        Box::pin(resolve_with_blocklist(name, &[], None))
    }
}

/// Maps one DNS name to one address. Other names fail.
pub struct MapResolver {
    name: String,
    ip: IpAddr,
}

impl MapResolver {
    /// `name` is matched case-insensitively.
    pub fn new(name: impl Into<String>, ip: IpAddr) -> Self {
        Self {
            name: name.into().to_ascii_lowercase(),
            ip,
        }
    }
}

impl ResolveName for MapResolver {
    fn resolve<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<IpAddr, Http01Error>> {
        let found = if name.eq_ignore_ascii_case(&self.name) {
            Ok(self.ip)
        } else {
            Err(Http01Error::Resolve)
        };
        Box::pin(std::future::ready(found))
    }
}

/// Applies explicit `host=ip` overrides (allowing local testbed loopback), then
/// looks the name up, blocking all non-global IP addresses plus any
/// operator-configured [`IpCidr`] deny list. Uses the system resolver unless
/// [`with_dns`](Self::with_dns) sets another one.
pub struct OverrideResolver {
    overrides: HashMap<String, IpAddr>,
    blocked_cidrs: Vec<IpCidr>,
    dns: Option<Arc<UdpTcpDnsResolver>>,
}

impl OverrideResolver {
    /// `overrides` keys are matched case-insensitively. An empty map is the system resolver.
    #[must_use]
    pub fn new(overrides: HashMap<String, IpAddr>) -> Self {
        Self::with_blocked_cidrs(overrides, Vec::new())
    }

    /// Creates a resolver with explicit `host=ip` overrides and additional
    /// operator-defined SSRF [`IpCidr`] blocks.
    #[must_use]
    pub fn with_blocked_cidrs(
        overrides: HashMap<String, IpAddr>,
        blocked_cidrs: Vec<IpCidr>,
    ) -> Self {
        let overrides = overrides
            .into_iter()
            .map(|(host, ip)| (host.to_ascii_lowercase(), ip))
            .collect();
        Self {
            overrides,
            blocked_cidrs,
            dns: None,
        }
    }

    /// Looks names up with `dns`, including its DNSSEC requirement, instead of
    /// the system resolver. Overrides and blocked addresses still apply.
    #[must_use]
    pub fn with_dns(mut self, dns: Arc<UdpTcpDnsResolver>) -> Self {
        self.dns = Some(dns);
        self
    }

    async fn resolve_inner(&self, name: &str) -> Result<IpAddr, Http01Error> {
        let key = name.trim_end_matches('.').to_ascii_lowercase();
        if let Some(ip) = self.overrides.get(&key) {
            // Only `.test` testbed overrides may bypass the global-IP / blocked_cidrs
            // SSRF filters; any override for a non-`.test` domain must still satisfy
            // `is_allowed_ip`.
            if !crate::mpic::is_test_domain(&key) && !is_allowed_ip(*ip, &self.blocked_cidrs) {
                return Err(Http01Error::Resolve);
            }
            return Ok(*ip);
        }
        resolve_with_blocklist(name, &self.blocked_cidrs, self.dns.as_deref()).await
    }
}

impl ResolveName for OverrideResolver {
    fn resolve<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<IpAddr, Http01Error>> {
        Box::pin(self.resolve_inner(name))
    }
}

/// Fetches an http-01 key authorization.
pub trait Http01Client: Send + Sync {
    /// GETs `http://{name}/.well-known/acme-challenge/{token}` on port 80.
    fn fetch<'a>(
        &'a self,
        name: &'a str,
        token: &'a str,
    ) -> BoxFuture<'a, Result<Http01Outcome, Http01Error>>;
}

/// Tokio TCP implementation of [`Http01Client`]. Always connects to TCP port 80.
pub struct TcpHttp01<R> {
    resolver: Arc<R>,
    overall_timeout: Duration,
}

impl<R: ResolveName> TcpHttp01<R> {
    /// Uses `resolver` for the host and always connects to port 80.
    pub fn new(resolver: R) -> Self {
        Self {
            resolver: Arc::new(resolver),
            overall_timeout: OVERALL_TIMEOUT,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_timeout(mut self, overall_timeout: Duration) -> Self {
        self.overall_timeout = overall_timeout;
        self
    }
}

impl<R: ResolveName + 'static> Http01Client for TcpHttp01<R> {
    fn fetch<'a>(
        &'a self,
        name: &'a str,
        token: &'a str,
    ) -> BoxFuture<'a, Result<Http01Outcome, Http01Error>> {
        Box::pin(async move { self.fetch_inner(name, token).await })
    }
}

impl<R: ResolveName + 'static> TcpHttp01<R> {
    async fn fetch_inner(&self, name: &str, token: &str) -> Result<Http01Outcome, Http01Error> {
        let request = request_bytes(name, token)?;
        let overall = self.overall_timeout;
        let dns_limit = DNS_TIMEOUT.min(overall);
        timeout(overall, async {
            let ip = timeout(dns_limit, self.resolver.resolve(name))
                .await
                .map_err(|_| Http01Error::Timeout)??;
            let addr = SocketAddr::new(ip, HTTP01_PORT);
            fetch_connected(addr, &request).await
        })
        .await
        .map_err(|_| Http01Error::Timeout)?
    }
}

#[cfg(test)]
async fn fetch_connected_with_timeout(
    addr: SocketAddr,
    request: &[u8],
    overall: Duration,
) -> Result<Http01Outcome, Http01Error> {
    timeout(overall, fetch_connected(addr, request))
        .await
        .map_err(|_| Http01Error::Timeout)?
}

async fn fetch_connected(addr: SocketAddr, request: &[u8]) -> Result<Http01Outcome, Http01Error> {
    let mut stream = TcpStream::connect(addr)
        .await
        .map_err(|_| Http01Error::Connect)?;
    stream
        .write_all(request)
        .await
        .map_err(|_| Http01Error::Connect)?;
    read_response(&mut stream).await
}

fn validate_host(host: &str) -> Result<(), Http01Error> {
    if host.is_empty() || host.len() > 253 {
        return Err(Http01Error::Protocol);
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(Http01Error::Protocol);
    }
    Ok(())
}

fn validate_token(token: &str) -> Result<(), Http01Error> {
    if token.is_empty() || token.len() > 256 {
        return Err(Http01Error::Protocol);
    }
    if !token
        .bytes()
        .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
    {
        return Err(Http01Error::Protocol);
    }
    Ok(())
}

fn request_bytes(host: &str, token: &str) -> Result<Vec<u8>, Http01Error> {
    validate_host(host)?;
    validate_token(token)?;
    let mut out = Vec::new();
    out.extend_from_slice(b"GET /.well-known/acme-challenge/");
    out.extend_from_slice(token.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(b"\r\nUser-Agent: arkavo-ra\r\nAccept: */*\r\nConnection: close\r\n\r\n");
    Ok(out)
}

enum BodyFraming {
    ContentLength(usize),
    Chunked,
    UntilEof,
}

async fn read_response(stream: &mut TcpStream) -> Result<Http01Outcome, Http01Error> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if buf.len() > HEADER_LIMIT + BODY_LIMIT {
            return Err(Http01Error::TooLarge);
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|_| Http01Error::Connect)?;
        if n == 0 {
            return Err(Http01Error::Protocol);
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > HEADER_LIMIT {
            return Err(Http01Error::Protocol);
        }
    };
    let header_bytes = buf.get(..header_end).ok_or(Http01Error::Protocol)?;
    let header = std::str::from_utf8(header_bytes).map_err(|_| Http01Error::Protocol)?;
    let status = status_code(header).ok_or(Http01Error::Protocol)?;
    if (300..400).contains(&status) {
        return Ok(Http01Outcome::Redirect { status });
    }
    let framing = body_framing(header)?;
    let header_len = header_end + 4;
    let initial = buf.get(header_len..).unwrap_or_default();
    let body = match framing {
        BodyFraming::ContentLength(len) => read_fixed_body(stream, initial, len).await?,
        BodyFraming::Chunked => read_chunked_body(stream, initial).await?,
        BodyFraming::UntilEof => read_eof_body(stream, initial).await?,
    };
    Ok(Http01Outcome::Body { status, body })
}

async fn read_fixed_body(
    stream: &mut TcpStream,
    initial: &[u8],
    len: usize,
) -> Result<Vec<u8>, Http01Error> {
    if len > BODY_LIMIT {
        return Err(Http01Error::TooLarge);
    }
    let mut body = initial.to_vec();
    let mut tmp = [0u8; 1024];
    while body.len() < len {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|_| Http01Error::Connect)?;
        if n == 0 {
            return Err(Http01Error::Protocol);
        }
        body.extend_from_slice(&tmp[..n]);
        if body.len() > BODY_LIMIT {
            return Err(Http01Error::TooLarge);
        }
    }
    body.truncate(len);
    Ok(body)
}

async fn read_eof_body(stream: &mut TcpStream, initial: &[u8]) -> Result<Vec<u8>, Http01Error> {
    let mut body = initial.to_vec();
    let mut tmp = [0u8; 1024];
    loop {
        if body.len() > BODY_LIMIT {
            return Err(Http01Error::TooLarge);
        }
        match stream.read(&mut tmp).await {
            Ok(0) => return Ok(body),
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            Err(_) => return Err(Http01Error::Connect),
        }
    }
}

/// Decodes RFC 9112 §7.1 `Transfer-Encoding: chunked` within [`BODY_LIMIT`].
async fn read_chunked_body(stream: &mut TcpStream, initial: &[u8]) -> Result<Vec<u8>, Http01Error> {
    let mut reader = ChunkReader::new(initial);
    let mut decoded = Vec::new();
    loop {
        let line = reader.read_crlf_line(stream, MAX_CHUNK_LINE).await?;
        let size = parse_chunk_size(&line).ok_or(Http01Error::Protocol)?;
        if size == 0 {
            // Read optional trailer section terminated by an empty CRLF line.
            let mut trailer_bytes = 0usize;
            loop {
                let trailer = reader.read_crlf_line(stream, MAX_CHUNK_LINE).await?;
                if trailer.is_empty() {
                    return Ok(decoded);
                }
                trailer_bytes = trailer_bytes
                    .checked_add(trailer.len() + 2)
                    .ok_or(Http01Error::TooLarge)?;
                if trailer_bytes > HEADER_LIMIT {
                    return Err(Http01Error::TooLarge);
                }
            }
        }
        let next_len = decoded
            .len()
            .checked_add(size)
            .ok_or(Http01Error::TooLarge)?;
        if next_len > BODY_LIMIT {
            return Err(Http01Error::TooLarge);
        }
        reader.read_exact_into(stream, size, &mut decoded).await?;
        let mut crlf = Vec::with_capacity(2);
        reader.read_exact_into(stream, 2, &mut crlf).await?;
        if crlf.as_slice() != b"\r\n" {
            return Err(Http01Error::Protocol);
        }
    }
}

struct ChunkReader {
    buf: Vec<u8>,
    pos: usize,
    total_wire: usize,
}

impl ChunkReader {
    fn new(initial: &[u8]) -> Self {
        Self {
            buf: initial.to_vec(),
            pos: 0,
            total_wire: initial.len(),
        }
    }

    fn available(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn consume(&mut self, n: usize) {
        self.pos += n;
        if self.pos > 4096 && self.pos >= self.buf.len() / 2 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    async fn fill(&mut self, stream: &mut TcpStream) -> Result<usize, Http01Error> {
        let mut tmp = [0u8; 1024];
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|_| Http01Error::Connect)?;
        if n == 0 {
            return Err(Http01Error::Protocol);
        }
        self.total_wire = self
            .total_wire
            .checked_add(n)
            .ok_or(Http01Error::TooLarge)?;
        if self.total_wire > MAX_WIRE_CHUNKED_BYTES {
            return Err(Http01Error::TooLarge);
        }
        self.buf.extend_from_slice(&tmp[..n]);
        Ok(n)
    }

    async fn read_crlf_line(
        &mut self,
        stream: &mut TcpStream,
        max_len: usize,
    ) -> Result<Vec<u8>, Http01Error> {
        loop {
            if let Some(rel) = self.available().windows(2).position(|w| w == b"\r\n") {
                if rel > max_len {
                    return Err(Http01Error::Protocol);
                }
                let line = self.available()[..rel].to_vec();
                self.consume(rel + 2);
                return Ok(line);
            }
            if self.available().len() > max_len + 2 {
                return Err(Http01Error::Protocol);
            }
            self.fill(stream).await?;
        }
    }

    async fn read_exact_into(
        &mut self,
        stream: &mut TcpStream,
        mut remaining: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), Http01Error> {
        while remaining > 0 {
            if self.available().is_empty() {
                self.fill(stream).await?;
            }
            let take = remaining.min(self.available().len());
            out.extend_from_slice(&self.available()[..take]);
            self.consume(take);
            remaining -= take;
        }
        Ok(())
    }
}

fn parse_chunk_size(line: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(line).ok()?;
    let size_part = text.split(';').next()?;
    // RFC 9112 §7.1: chunk-size = 1*HEXDIG (optional BWS before ';' is tolerated after digits).
    let digits = size_part.trim_end_matches([' ', '\t']);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    usize::from_str_radix(digits, 16).ok()
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

/// Validates RFC 9112 §4 status line: `HTTP/1.0` or `HTTP/1.1` followed by SP and 3-digit status.
fn status_code(header: &str) -> Option<u16> {
    let line = header.split("\r\n").next()?;
    if line.contains('\r') || line.contains('\n') {
        return None;
    }
    let rest = line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| line.strip_prefix("HTTP/1.0 "))?;
    let code_str = match rest.split_once(' ') {
        Some((code, _reason)) => code,
        None => rest,
    };
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let code = code_str.parse::<u16>().ok()?;
    if (100..=599).contains(&code) {
        Some(code)
    } else {
        None
    }
}

fn body_framing(header: &str) -> Result<BodyFraming, Http01Error> {
    let mut content_length = None;
    let mut transfer_encodings = Vec::new();
    for line in header.split("\r\n").skip(1) {
        if line.contains('\r') || line.contains('\n') {
            return Err(Http01Error::Protocol);
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(Http01Error::Protocol);
        };
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(Http01Error::Protocol);
            }
            let trimmed = value.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Http01Error::Protocol);
            }
            let parsed = trimmed
                .parse::<usize>()
                .map_err(|_| Http01Error::Protocol)?;
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            for coding in value.split(',') {
                let coding = coding.trim().to_ascii_lowercase();
                if coding.is_empty() {
                    return Err(Http01Error::Protocol);
                }
                transfer_encodings.push(coding);
            }
        }
    }
    if !transfer_encodings.is_empty() {
        // RFC 9112 §6.3: reject messages with both Transfer-Encoding and Content-Length.
        if content_length.is_some() {
            return Err(Http01Error::Protocol);
        }
        if transfer_encodings.len() == 1 && transfer_encodings[0] == "chunked" {
            return Ok(BodyFraming::Chunked);
        }
        return Err(Http01Error::Protocol);
    }
    Ok(match content_length {
        Some(len) => BodyFraming::ContentLength(len),
        None => BodyFraming::UntilEof,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::{
        BODY_LIMIT, BoxFuture, Http01Client, Http01Error, Http01Outcome, IpCidr, OverrideResolver,
        ResolveName, SystemResolver, TcpHttp01, fetch_connected, fetch_connected_with_timeout,
        is_allowed_ip, is_global_ip, request_bytes, status_code,
    };

    #[test]
    fn blocks_non_global_ips_and_allows_public_ips() {
        let blocked = [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "10.255.255.254",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "127.255.255.254",
            "168.63.129.16",
            "169.254.169.254",
            "169.254.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.1",
            "192.0.0.192",
            "192.0.2.1",
            "192.168.0.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:168.63.129.16",
            "::ffff:169.254.169.254",
            "::ffff:192.0.0.192",
            "::ffff:10.0.0.1",
            "64:ff9b::1",
            "100::1",
            "2001:db8::1",
            "2002:a9fe:a9fe::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ];
        for text in blocked {
            let ip: IpAddr = text.parse().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
            assert!(!is_global_ip(ip), "{text} should be blocked");
        }

        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.128.0.1",
            "168.63.129.15",
            "168.63.129.17",
            "172.32.0.1",
            "192.0.1.1",
            "2606:2800:220:1:248:1893:25c8:1946",
            "::ffff:93.184.216.34",
        ];
        for text in allowed {
            let ip: IpAddr = text.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            assert!(is_global_ip(ip), "{text} should be allowed");
        }
    }

    #[tokio::test]
    async fn custom_blocked_cidrs_parse_and_reject_ipv4_ipv6_and_mapped_addrs() -> Result<(), String>
    {
        let v4_cidr = IpCidr::parse("34.118.224.5/20").map_err(str::to_owned)?;
        assert_eq!(v4_cidr.to_string(), "34.118.224.0/20");
        let v6_cidr = IpCidr::parse("2606:2800:220::1/48").map_err(str::to_owned)?;
        assert_eq!(v6_cidr.to_string(), "2606:2800:220::/48");
        let all_v4 = IpCidr::parse("0.0.0.0/0").map_err(str::to_owned)?;
        assert!(all_v4.contains(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        let all_v6 = IpCidr::parse("::/0").map_err(str::to_owned)?;
        let sample_v6: IpAddr = "2606:2800:220::1"
            .parse()
            .map_err(|e: std::net::AddrParseError| e.to_string())?;
        assert!(all_v6.contains(sample_v6));
        // Pure IPv6 ::/0 must not accidentally block IPv4 targets.
        assert!(!all_v6.contains(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));

        // IPv4-mapped IPv6 CIDR with >= /96 normalizes to IPv4; < /96 is rejected.
        let mapped_v4 = IpCidr::parse("::ffff:34.118.224.0/116").map_err(str::to_owned)?;
        assert_eq!(mapped_v4, v4_cidr);
        assert!(mapped_v4.contains(IpAddr::V4(Ipv4Addr::new(34, 118, 224, 1))));
        assert!(IpCidr::parse("::ffff:34.118.224.0/20").is_err());

        for bad in [
            "",
            "10.0.0.1",
            "10.0.0.0/33",
            "2001:db8::/129",
            "::ffff:10.0.0.0/24",
            "::ffff:10.0.0.0/95",
            "10.0.0.0/-1",
            "10.0.0.0/+24",
            " 10.0.0.0/24",
            "10.0.0.0/24 ",
            "not-an-ip/24",
            "10.0.0.0/abc",
            "10.0.0.0/",
        ] {
            assert!(IpCidr::parse(bad).is_err(), "{bad:?} should fail");
        }

        let blocked = vec![v4_cidr, v6_cidr];
        for denied in [
            "34.118.224.1",
            "34.118.239.254",
            "::ffff:34.118.224.1",
            "2606:2800:220:1:248:1893:25c8:1946",
            "168.63.129.16",
            "192.0.0.192",
        ] {
            let ip: IpAddr = denied
                .parse()
                .map_err(|e: std::net::AddrParseError| e.to_string())?;
            assert!(!is_allowed_ip(ip, &blocked), "{denied} should be blocked");
        }
        for ok in [
            "34.118.223.255",
            "34.118.240.1",
            "2606:2800:221::1",
            "1.1.1.1",
        ] {
            let ip: IpAddr = ok
                .parse()
                .map_err(|e: std::net::AddrParseError| e.to_string())?;
            assert!(is_allowed_ip(ip, &blocked), "{ok} should be allowed");
        }

        let mut map = HashMap::new();
        map.insert(
            "mtc.example.test".to_string(),
            IpAddr::V4(Ipv4Addr::new(34, 118, 224, 5)),
        );
        let resolver = OverrideResolver::with_blocked_cidrs(map, blocked);
        // Explicit --resolve testbed override takes precedence over blocked_cidrs,
        // while non-overridden lookups still enforce blocked_cidrs.
        assert_eq!(
            resolver.resolve("mtc.example.test").await,
            Ok(IpAddr::V4(Ipv4Addr::new(34, 118, 224, 5)))
        );
        assert_eq!(
            resolver.resolve("34.118.224.1").await,
            Err(Http01Error::Resolve)
        );
        assert_eq!(
            resolver.resolve("168.63.129.16").await,
            Err(Http01Error::Resolve)
        );
        assert_eq!(
            resolver.resolve("192.0.0.192").await,
            Err(Http01Error::Resolve)
        );
        assert_eq!(
            resolver.resolve("2606:2800:220::1").await,
            Err(Http01Error::Resolve)
        );
        assert_eq!(
            resolver.resolve("1.1.1.1").await,
            Ok(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
        );
        Ok(())
    }

    #[tokio::test]
    async fn system_resolver_blocks_loopback_and_override_allows_explicit_host() {
        assert_eq!(
            SystemResolver.resolve("127.0.0.1").await,
            Err(Http01Error::Resolve)
        );
        assert_eq!(
            SystemResolver.resolve("168.63.129.16").await,
            Err(Http01Error::Resolve)
        );
        assert_eq!(
            SystemResolver.resolve("169.254.169.254").await,
            Err(Http01Error::Resolve)
        );
        assert_eq!(
            SystemResolver.resolve("192.0.0.192").await,
            Err(Http01Error::Resolve)
        );
        assert_eq!(
            SystemResolver.resolve("::1").await,
            Err(Http01Error::Resolve)
        );
        assert_eq!(
            SystemResolver.resolve("localhost").await,
            Err(Http01Error::Resolve)
        );

        let mut map = HashMap::new();
        map.insert(
            "mtc.example.test".to_string(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        );
        map.insert("example.com".to_string(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        let resolver = OverrideResolver::new(map);
        assert_eq!(
            resolver.resolve("MTC.Example.Test").await,
            Ok(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        // Non-.test override pointing to non-global IP must be blocked (SSRF defense).
        assert_eq!(
            resolver.resolve("example.com").await,
            Err(Http01Error::Resolve)
        );
        assert_eq!(
            resolver.resolve("127.0.0.1").await,
            Err(Http01Error::Resolve)
        );
        assert_eq!(
            resolver.resolve("localhost").await,
            Err(Http01Error::Resolve)
        );
        assert_eq!(
            resolver.resolve("intranet").await,
            Err(Http01Error::Resolve)
        );
    }

    #[test]
    fn rejects_crlf_and_whitespace_in_host_and_token() {
        assert!(request_bytes("mtc.example.test", "valid_token-123").is_ok());
        for bad_host in [
            "",
            "bad host.test",
            "bad\r\nX-Injected: 1",
            "bad\nhost.test",
            "bad\thost.test",
            "bad/path.test",
        ] {
            assert_eq!(
                request_bytes(bad_host, "valid_token"),
                Err(Http01Error::Protocol),
                "host={bad_host:?}"
            );
        }
        for bad_token in [
            "",
            "tok en",
            "tok\r\nHost: evil",
            "tok\n",
            "../etc/passwd",
            "tok?q=1",
        ] {
            assert_eq!(
                request_bytes("mtc.example.test", bad_token),
                Err(Http01Error::Protocol),
                "token={bad_token:?}"
            );
        }
    }

    #[tokio::test]
    async fn validates_http1_status_line() {
        assert_eq!(
            status_code("HTTP/1.1 200 OK\r\nContent-Length: 0"),
            Some(200)
        );
        assert_eq!(status_code("HTTP/1.0 200\r\n"), Some(200));
        assert_eq!(status_code("HTTP/1.1 302 Found\r\nLocation: /x"), Some(302));
        for bad in [
            "HTTP/2 200 OK",
            "HTTP/1.2 200 OK",
            "GARBAGE 200 OK",
            "HTTP/1.1  200 OK",
            "HTTP/1.1 20 OK",
            "HTTP/1.1 999 Odd",
            "HTTP/1.1 abc OK",
        ] {
            assert_eq!(status_code(bad), None, "{bad:?}");
        }
    }

    async fn serve_once(raw: Vec<u8>) -> Result<std::net::SocketAddr, std::io::Error> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req = [0u8; 512];
                let _ = stream.read(&mut req).await;
                let _ = stream.write_all(&raw).await;
                let _ = stream.shutdown().await;
            }
        });
        Ok(addr)
    }

    #[tokio::test]
    async fn decodes_chunked_transfer_encoding_and_enforces_limits() -> Result<(), String> {
        let req = request_bytes("mtc.example.test", "tok123").map_err(|e| e.to_string())?;
        let raw = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Transfer-Encoding: chunked\r\n",
            "\r\n",
            "6;ext=val\r\n",
            "tok123\r\n",
            "5\r\n",
            ".thum\r\n",
            "1\r\n",
            "b\r\n",
            "0\r\n",
            "X-Trailer: ignored\r\n",
            "\r\n"
        )
        .as_bytes()
        .to_vec();
        let addr = serve_once(raw).await.map_err(|e| e.to_string())?;
        let outcome = fetch_connected(addr, &req)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(
            outcome,
            Http01Outcome::Body {
                status: 200,
                body: b"tok123.thumb".to_vec(),
            }
        );

        // Oversized chunked response fails with TooLarge.
        let big_size = format!("{:x}", BODY_LIMIT + 1);
        let raw_big =
            format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{big_size}\r\n")
                .into_bytes();
        let addr_big = serve_once(raw_big).await.map_err(|e| e.to_string())?;
        assert_eq!(
            fetch_connected(addr_big, &req).await,
            Err(Http01Error::TooLarge)
        );

        // Both Transfer-Encoding and Content-Length rejected.
        let raw_both = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n".to_vec();
        let addr_both = serve_once(raw_both).await.map_err(|e| e.to_string())?;
        assert_eq!(
            fetch_connected(addr_both, &req).await,
            Err(Http01Error::Protocol)
        );

        // Invalid status line rejected.
        let raw_h2 = b"HTTP/2 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec();
        let addr_h2 = serve_once(raw_h2).await.map_err(|e| e.to_string())?;
        assert_eq!(
            fetch_connected(addr_h2, &req).await,
            Err(Http01Error::Protocol)
        );

        // Redirect is returned as Redirect and not followed.
        let raw_redir =
            b"HTTP/1.1 301 Moved\r\nLocation: http://169.254.169.254/\r\nContent-Length: 0\r\n\r\n"
                .to_vec();
        let addr_redir = serve_once(raw_redir).await.map_err(|e| e.to_string())?;
        assert_eq!(
            fetch_connected(addr_redir, &req).await,
            Ok(Http01Outcome::Redirect { status: 301 })
        );
        Ok(())
    }

    #[tokio::test]
    async fn overall_deadline_stops_slow_drip_server_and_slow_dns() -> Result<(), String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let task = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req = [0u8; 512];
                let _ = stream.read(&mut req).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
                    .await;
                for _ in 0..1000 {
                    if stream.write_all(b"a").await.is_err() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
            }
        });
        let req = request_bytes("mtc.example.test", "tok123").map_err(|e| e.to_string())?;
        let res = fetch_connected_with_timeout(addr, &req, Duration::from_millis(200)).await;
        task.abort();
        assert_eq!(res, Err(Http01Error::Timeout));

        // A slow lookup is cut off by the timeout.
        struct SlowResolver;
        impl ResolveName for SlowResolver {
            fn resolve<'a>(&'a self, _name: &'a str) -> BoxFuture<'a, Result<IpAddr, Http01Error>> {
                Box::pin(async {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    Ok(IpAddr::V4(Ipv4Addr::LOCALHOST))
                })
            }
        }
        let client = TcpHttp01::new(SlowResolver).with_timeout(Duration::from_millis(80));
        let dns_res = client.fetch("mtc.example.test", "tok123").await;
        assert_eq!(dns_res, Err(Http01Error::Timeout));
        Ok(())
    }
}
