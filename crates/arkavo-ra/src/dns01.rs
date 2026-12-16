//! Minimal async DNS resolver over UDP with `RFC 1035` §4.2.2 TCP fallback on
//! truncation (`TC=1`) and EDNS0 `DO=1`. It looks up TXT records for `dns-01`
//! (`RFC 8555` §8.4) and, when configured, the addresses that `http-01` and
//! `tls-alpn-01` connect to.
//!
//! Avoids heavy DNS frameworks while remaining strictly non-blocking,
//! pointer-loop-safe, and bounded. Challenge tokens, key authorizations, and
//! TXT digests are never written to `tracing`.

use std::collections::HashMap;
use std::future::Future;
use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Mutex;
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::util::b64url;

/// Boxed send future used by [`Dns01Resolver`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

const QTYPE_A: u16 = 1;
const QTYPE_CNAME: u16 = 5;
const QTYPE_TXT: u16 = 16;
const QTYPE_AAAA: u16 = 28;
const QTYPE_OPT: u16 = 41;
const QCLASS_IN: u16 = 1;
const EDNS_UDP_PAYLOAD_SIZE: u16 = 1232;

const OVERALL_TIMEOUT: Duration = Duration::from_secs(15);
const PER_SERVER_TIMEOUT: Duration = Duration::from_secs(5);
/// Total time for an address lookup, shared between the configured servers.
const ADDRESS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_UDP_RESPONSE: usize = 4096;
const MAX_TCP_RESPONSE: usize = 64 * 1024;
const MAX_RESOLV_CONF_BYTES: u64 = 64 * 1024;
const MAX_NAME_POINTERS: usize = 16;
const MAX_CNAME_DEPTH: usize = 8;

/// Failure querying `_acme-challenge.<domain>` TXT records.
/// Display text never contains tokens, key authorizations, or TXT values.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Dns01Error {
    /// No upstream DNS resolver is configured or query name is invalid.
    #[error("dns resolver configuration invalid")]
    Config,
    /// DNS query timed out.
    #[error("dns query timed out")]
    Timeout,
    /// Network send/receive failure.
    #[error("dns transport error")]
    Network,
    /// Malformed or mismatched DNS response packet.
    #[error("dns protocol error")]
    Protocol,
    /// Upstream resolver returned a non-NOERROR/non-NXDOMAIN error (e.g. SERVFAIL).
    #[error("dns server failure")]
    ServFail,
    /// DNSSEC `AD` bit was required but not set by the validating resolver.
    #[error("dnssec authentication required")]
    Unauthenticated,
}

/// Computes the `RFC 8555` §8.4 `_acme-challenge.<domain>` query name.
#[must_use]
pub(crate) fn challenge_fqdn(domain: &str) -> String {
    format!("_acme-challenge.{domain}")
}

/// Computes the expected `dns-01` TXT value: `base64url_nopad(SHA-256(keyAuthorization))`.
#[must_use]
pub(crate) fn expected_txt_value(key_authorization: &[u8]) -> String {
    b64url(digest(&SHA256, key_authorization).as_ref())
}

/// Non-blocking TXT lookup abstraction for `dns-01`.
pub trait Dns01Resolver: Send + Sync {
    /// Returns all TXT record values (each with its character-strings concatenated)
    /// for `fqdn` (e.g. `_acme-challenge.example.test`). Returns an empty list on `NXDOMAIN`.
    fn lookup_txt<'a>(&'a self, fqdn: &'a str) -> BoxFuture<'a, Result<Vec<String>, Dns01Error>>;
}

/// Production async UDP + TCP-fallback DNS resolver for TXT and address records.
pub struct UdpTcpDnsResolver {
    servers: Vec<SocketAddr>,
    require_ad: bool,
    overall_timeout: Duration,
    per_server_timeout: Duration,
}

impl UdpTcpDnsResolver {
    /// Creates a resolver targeting explicit upstream DNS server socket addresses.
    #[must_use]
    pub fn new(servers: Vec<SocketAddr>, require_ad: bool) -> Self {
        Self {
            servers,
            require_ad,
            overall_timeout: OVERALL_TIMEOUT,
            per_server_timeout: PER_SERVER_TIMEOUT,
        }
    }

    /// Loads `nameserver` addresses from `/etc/resolv.conf` (falling back to an
    /// empty list that fails closed if queried).
    #[must_use]
    pub fn from_system_resolv_conf(require_ad: bool) -> Self {
        let servers = read_resolv_conf().unwrap_or_default();
        Self::new(servers, require_ad)
    }

    #[cfg(test)]
    pub(crate) fn with_timeouts(mut self, overall: Duration, per_server: Duration) -> Self {
        self.overall_timeout = overall;
        self.per_server_timeout = per_server;
        self
    }
}

impl Dns01Resolver for UdpTcpDnsResolver {
    fn lookup_txt<'a>(&'a self, fqdn: &'a str) -> BoxFuture<'a, Result<Vec<String>, Dns01Error>> {
        Box::pin(async move {
            let per_server = self.per_server_timeout.min(self.overall_timeout);
            let records = self
                .lookup(fqdn, QTYPE_TXT, self.overall_timeout, per_server)
                .await?;
            decode_txt(&records)
        })
    }
}

impl UdpTcpDnsResolver {
    /// Returns every address of `fqdn`, IPv4 first, or an empty list if the name
    /// has none.
    ///
    /// # Errors
    /// Fails unless both the A and the AAAA lookup are answered, so a blocked
    /// address can't be hidden by making one of them fail. With `require_ad`,
    /// both answers must be authenticated.
    pub(crate) async fn lookup_addresses(&self, fqdn: &str) -> Result<Vec<IpAddr>, Dns01Error> {
        let overall = ADDRESS_TIMEOUT.min(self.overall_timeout);
        let servers = u32::try_from(self.servers.len()).unwrap_or(u32::MAX).max(1);
        let per_server = self.per_server_timeout.min(overall / servers);
        let (v4, v6) = tokio::try_join!(
            self.lookup(fqdn, QTYPE_A, overall, per_server),
            self.lookup(fqdn, QTYPE_AAAA, overall, per_server),
        )?;
        let mut out = Vec::with_capacity(v4.len() + v6.len());
        for rdata in v4 {
            let octets = <[u8; 4]>::try_from(rdata).map_err(|_| Dns01Error::Protocol)?;
            out.push(IpAddr::from(octets));
        }
        for rdata in v6 {
            let octets = <[u8; 16]>::try_from(rdata).map_err(|_| Dns01Error::Protocol)?;
            out.push(IpAddr::from(octets));
        }
        Ok(out)
    }

    /// Asks each server in turn for the `qtype` records of `fqdn` and returns
    /// their record data.
    async fn lookup(
        &self,
        fqdn: &str,
        qtype: u16,
        overall: Duration,
        per_server: Duration,
    ) -> Result<Vec<Vec<u8>>, Dns01Error> {
        if self.servers.is_empty() {
            return Err(Dns01Error::Config);
        }
        let target_norm = normalize_qname(fqdn)?;
        let require_ad = self.require_ad;

        timeout(overall, async {
            let mut last_err = Dns01Error::Config;
            for &server in &self.servers {
                // Plain UDP/TCP DNS transport cannot authenticate the DNSSEC AD bit
                // across an untrusted network path; require a local loopback
                // validating resolver whenever `require_ad` is enabled.
                if require_ad && !server.ip().is_loopback() {
                    last_err = Dns01Error::Config;
                    continue;
                }
                let txid = random_txid()?;
                let query = build_query(txid, &target_norm, qtype)?;
                match timeout(
                    per_server,
                    query_server(server, txid, &query, &target_norm, qtype, require_ad),
                )
                .await
                {
                    Ok(Ok(records)) => return Ok(records),
                    Ok(Err(err)) => last_err = err,
                    Err(_) => last_err = Dns01Error::Timeout,
                }
            }
            Err(last_err)
        })
        .await
        .map_err(|_| Dns01Error::Timeout)?
    }
}

/// In-memory map-backed [`Dns01Resolver`] for deterministic local testing.
#[derive(Default)]
pub struct MapDns01Resolver {
    records: Mutex<HashMap<String, Vec<String>>>,
}

impl MapDns01Resolver {
    /// Creates an empty resolver map.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets TXT record values for `fqdn` (case-insensitive, trailing dot ignored).
    pub fn set_txt(&self, fqdn: &str, values: Vec<String>) {
        let key = fqdn.trim_end_matches('.').to_ascii_lowercase();
        if let Ok(mut guard) = self.records.lock() {
            guard.insert(key, values);
        }
    }
}

impl Dns01Resolver for MapDns01Resolver {
    fn lookup_txt<'a>(&'a self, fqdn: &'a str) -> BoxFuture<'a, Result<Vec<String>, Dns01Error>> {
        let key = fqdn.trim_end_matches('.').to_ascii_lowercase();
        let values = self
            .records
            .lock()
            .ok()
            .and_then(|guard| guard.get(&key).cloned())
            .unwrap_or_default();
        Box::pin(async move { Ok(values) })
    }
}

async fn query_server(
    server: SocketAddr,
    txid: u16,
    query: &[u8],
    target_norm: &str,
    qtype: u16,
    require_ad: bool,
) -> Result<Vec<Vec<u8>>, Dns01Error> {
    let udp_resp = exchange_udp(server, query).await?;
    let packet = if is_truncated_matching_txid(&udp_resp, txid) {
        exchange_tcp(server, query).await?
    } else {
        udp_resp
    };
    parse_response(&packet, txid, target_norm, qtype, require_ad)
}

async fn exchange_udp(server: SocketAddr, query: &[u8]) -> Result<Vec<u8>, Dns01Error> {
    let bind_addr = match server {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let sock = UdpSocket::bind(bind_addr)
        .await
        .map_err(|_| Dns01Error::Network)?;
    sock.connect(server)
        .await
        .map_err(|_| Dns01Error::Network)?;
    sock.send(query).await.map_err(|_| Dns01Error::Network)?;
    let mut buf = vec![0u8; MAX_UDP_RESPONSE];
    let n = sock.recv(&mut buf).await.map_err(|_| Dns01Error::Network)?;
    buf.truncate(n);
    Ok(buf)
}

async fn exchange_tcp(server: SocketAddr, query: &[u8]) -> Result<Vec<u8>, Dns01Error> {
    let mut stream = TcpStream::connect(server)
        .await
        .map_err(|_| Dns01Error::Network)?;
    let len = u16::try_from(query.len()).map_err(|_| Dns01Error::Config)?;
    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(query);
    stream
        .write_all(&framed)
        .await
        .map_err(|_| Dns01Error::Network)?;
    let mut len_buf = [0u8; 2];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|_| Dns01Error::Network)?;
    let resp_len = usize::from(u16::from_be_bytes(len_buf));
    if !(12..=MAX_TCP_RESPONSE).contains(&resp_len) {
        return Err(Dns01Error::Protocol);
    }
    let mut buf = vec![0u8; resp_len];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|_| Dns01Error::Network)?;
    Ok(buf)
}

fn is_truncated_matching_txid(packet: &[u8], txid: u16) -> bool {
    if packet.len() < 12 {
        return false;
    }
    let resp_txid = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    resp_txid == txid && (flags & 0x8000 != 0) && (flags & 0x0200 != 0)
}

fn random_txid() -> Result<u16, Dns01Error> {
    let mut bytes = [0u8; 2];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Dns01Error::Config)?;
    Ok(u16::from_be_bytes(bytes))
}

fn normalize_qname(fqdn: &str) -> Result<String, Dns01Error> {
    let trimmed = fqdn.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(Dns01Error::Config);
    }
    for label in trimmed.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Dns01Error::Config);
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn build_query(txid: u16, norm_fqdn: &str, qtype: u16) -> Result<Vec<u8>, Dns01Error> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&txid.to_be_bytes());
    // QR=0, OPCODE=0, RD=1 (0x0100), AD=1 (0x0020)
    out.extend_from_slice(&0x0120u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT = 1 (EDNS0 OPT)

    encode_qname(norm_fqdn, &mut out)?;
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());

    // EDNS0 OPT RR (RFC 6891): root label 0x00, TYPE=41, CLASS=1232, TTL=0x00008000 (DO=1), RDLEN=0
    out.push(0x00);
    out.extend_from_slice(&QTYPE_OPT.to_be_bytes());
    out.extend_from_slice(&EDNS_UDP_PAYLOAD_SIZE.to_be_bytes());
    out.extend_from_slice(&0x0000_8000u32.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    Ok(out)
}

fn encode_qname(norm_fqdn: &str, out: &mut Vec<u8>) -> Result<(), Dns01Error> {
    for label in norm_fqdn.split('.') {
        let len = u8::try_from(label.len()).map_err(|_| Dns01Error::Config)?;
        if len == 0 || len > 63 {
            return Err(Dns01Error::Config);
        }
        out.push(len);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0x00);
    Ok(())
}

/// Parses an RFC 1035 DNS response packet, validating TXID, flags, question match,
/// optional DNSSEC `AD` bit, and CNAME chain inside Answer section. Returns the data
/// of every `expected_qtype` record at the end of that chain.
fn parse_response(
    packet: &[u8],
    expected_txid: u16,
    expected_qname: &str,
    expected_qtype: u16,
    require_ad: bool,
) -> Result<Vec<Vec<u8>>, Dns01Error> {
    if packet.len() < 12 {
        return Err(Dns01Error::Protocol);
    }
    let txid = u16::from_be_bytes([packet[0], packet[1]]);
    if txid != expected_txid {
        return Err(Dns01Error::Protocol);
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let qr = (flags & 0x8000) != 0;
    let opcode = (flags >> 11) & 0x0f;
    let tc = (flags & 0x0200) != 0;
    let ad = (flags & 0x0020) != 0;
    let rcode = flags & 0x000f;
    if !qr || opcode != 0 || tc {
        return Err(Dns01Error::Protocol);
    }
    let qdcount = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let ancount = usize::from(u16::from_be_bytes([packet[6], packet[7]]));
    if qdcount != 1 {
        return Err(Dns01Error::Protocol);
    }

    let mut pos = 12usize;
    let (qname, next_pos) = read_name(packet, pos)?;
    pos = next_pos;
    if pos + 4 > packet.len() {
        return Err(Dns01Error::Protocol);
    }
    let qtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
    let qclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
    pos += 4;
    if !qname.eq_ignore_ascii_case(expected_qname)
        || qtype != expected_qtype
        || qclass != QCLASS_IN
    {
        return Err(Dns01Error::Protocol);
    }

    if rcode == 3 {
        // NXDOMAIN
        if require_ad && !ad {
            return Err(Dns01Error::Unauthenticated);
        }
        return Ok(Vec::new());
    }
    if rcode != 0 {
        return Err(Dns01Error::ServFail);
    }
    if require_ad && !ad {
        return Err(Dns01Error::Unauthenticated);
    }

    let mut cnames: Vec<(String, String)> = Vec::new();
    let mut records: Vec<(String, Vec<u8>)> = Vec::new();
    for _ in 0..ancount {
        let (owner, after_name) = read_name(packet, pos)?;
        if after_name + 10 > packet.len() {
            return Err(Dns01Error::Protocol);
        }
        let rtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
        let rclass = u16::from_be_bytes([packet[after_name + 2], packet[after_name + 3]]);
        let rdlen = usize::from(u16::from_be_bytes([
            packet[after_name + 8],
            packet[after_name + 9],
        ]));
        let rdata_start = after_name + 10;
        let rdata_end = rdata_start.checked_add(rdlen).ok_or(Dns01Error::Protocol)?;
        if rdata_end > packet.len() {
            return Err(Dns01Error::Protocol);
        }
        if rclass == QCLASS_IN {
            if rtype == QTYPE_CNAME {
                let (target, consumed_end) = read_name(packet, rdata_start)?;
                if consumed_end != rdata_end {
                    return Err(Dns01Error::Protocol);
                }
                cnames.push((owner.to_ascii_lowercase(), target.to_ascii_lowercase()));
            } else if rtype == expected_qtype {
                let rdata = packet[rdata_start..rdata_end].to_vec();
                records.push((owner.to_ascii_lowercase(), rdata));
            }
        }
        pos = rdata_end;
    }

    // Resolve optional CNAME chain inside Answer section (bounded to prevent cycles).
    let mut target = expected_qname.to_ascii_lowercase();
    for _ in 0..MAX_CNAME_DEPTH {
        if let Some((_, next)) = cnames.iter().find(|(owner, _)| *owner == target) {
            if *next == target {
                break;
            }
            target = next.clone();
        } else {
            break;
        }
    }

    Ok(records
        .into_iter()
        .filter(|(owner, _)| *owner == target)
        .map(|(_, rdata)| rdata)
        .collect())
}

/// Decodes TXT records, skipping any that are not UTF-8.
fn decode_txt(records: &[Vec<u8>]) -> Result<Vec<String>, Dns01Error> {
    let mut out = Vec::with_capacity(records.len());
    for rdata in records {
        out.extend(parse_txt_rdata(rdata)?);
    }
    Ok(out)
}

/// Decodes RFC 1035 §3.3.14 TXT RDATA (`1*(<character-string>)`) into a concatenated UTF-8 string.
fn parse_txt_rdata(rdata: &[u8]) -> Result<Option<String>, Dns01Error> {
    if rdata.is_empty() {
        return Err(Dns01Error::Protocol);
    }
    let mut pos = 0usize;
    let mut bytes = Vec::with_capacity(rdata.len());
    while pos < rdata.len() {
        let len = usize::from(rdata[pos]);
        pos += 1;
        let end = pos.checked_add(len).ok_or(Dns01Error::Protocol)?;
        if end > rdata.len() {
            return Err(Dns01Error::Protocol);
        }
        bytes.extend_from_slice(&rdata[pos..end]);
        pos = end;
    }
    Ok(String::from_utf8(bytes).ok())
}

/// Decompresses an RFC 1035 domain name safely (bounded pointer hops, max 253 chars, loop-proof).
fn read_name(packet: &[u8], start: usize) -> Result<(String, usize), Dns01Error> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut end_pos = None;
    let mut jumps = 0usize;
    let mut total_len = 0usize;

    loop {
        if pos >= packet.len() {
            return Err(Dns01Error::Protocol);
        }
        let len_byte = packet[pos];
        if len_byte == 0 {
            let final_pos = end_pos.unwrap_or(pos + 1);
            return Ok((labels.join("."), final_pos));
        }
        match len_byte & 0xc0 {
            0xc0 => {
                if pos + 1 >= packet.len() {
                    return Err(Dns01Error::Protocol);
                }
                jumps += 1;
                if jumps > MAX_NAME_POINTERS {
                    return Err(Dns01Error::Protocol);
                }
                let offset = usize::from(u16::from_be_bytes([len_byte & 0x3f, packet[pos + 1]]));
                if offset >= packet.len() {
                    return Err(Dns01Error::Protocol);
                }
                if end_pos.is_none() {
                    end_pos = Some(pos + 2);
                }
                pos = offset;
            }
            0x00 => {
                let len = usize::from(len_byte);
                let next = pos + 1 + len;
                if next > packet.len() {
                    return Err(Dns01Error::Protocol);
                }
                total_len = total_len.saturating_add(len + 1);
                if total_len > 255 {
                    return Err(Dns01Error::Protocol);
                }
                let label = std::str::from_utf8(&packet[pos + 1..next])
                    .map_err(|_| Dns01Error::Protocol)?;
                labels.push(label.to_owned());
                pos = next;
            }
            _ => return Err(Dns01Error::Protocol),
        }
    }
}

fn read_resolv_conf() -> Option<Vec<SocketAddr>> {
    let file = std::fs::File::open("/etc/resolv.conf").ok()?;
    let mut raw = String::new();
    file.take(MAX_RESOLV_CONF_BYTES)
        .read_to_string(&mut raw)
        .ok()?;
    let mut servers = Vec::new();
    for line in raw.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        let mut parts = stripped.split_whitespace();
        if parts.next() == Some("nameserver")
            && let Some(ip_str) = parts.next()
            && let Ok(ip) = ip_str.parse::<IpAddr>()
        {
            servers.push(SocketAddr::new(ip, 53));
        }
    }
    Some(servers)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    use super::{
        Dns01Error, Dns01Resolver, QCLASS_IN, QTYPE_CNAME, QTYPE_TXT, UdpTcpDnsResolver,
        challenge_fqdn, decode_txt, encode_qname, expected_txt_value, parse_response,
    };

    fn parse_txt_response(
        packet: &[u8],
        txid: u16,
        qname: &str,
        require_ad: bool,
    ) -> Result<Vec<String>, Dns01Error> {
        decode_txt(&parse_response(packet, txid, qname, QTYPE_TXT, require_ad)?)
    }

    fn build_response(
        txid: u16,
        flags: u16,
        qname: &str,
        answers: &[(&str, u16, Vec<u8>)],
    ) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        out.extend_from_slice(&txid.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        out.extend_from_slice(
            &u16::try_from(answers.len())
                .map_err(|e| e.to_string())?
                .to_be_bytes(),
        );
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        encode_qname(qname, &mut out).map_err(|e| e.to_string())?;
        out.extend_from_slice(&QTYPE_TXT.to_be_bytes());
        out.extend_from_slice(&QCLASS_IN.to_be_bytes());
        for (owner, rtype, rdata) in answers {
            encode_qname(owner, &mut out).map_err(|e| e.to_string())?;
            out.extend_from_slice(&rtype.to_be_bytes());
            out.extend_from_slice(&QCLASS_IN.to_be_bytes());
            out.extend_from_slice(&60u32.to_be_bytes());
            out.extend_from_slice(
                &u16::try_from(rdata.len())
                    .map_err(|e| e.to_string())?
                    .to_be_bytes(),
            );
            out.extend_from_slice(rdata);
        }
        Ok(out)
    }

    fn txt_rdata(chunks: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for c in chunks {
            out.push(u8::try_from(c.len()).unwrap_or(0));
            out.extend_from_slice(c);
        }
        out
    }

    #[test]
    fn parses_multi_chunk_txt_cname_and_rejects_pointer_loops() -> Result<(), String> {
        let fqdn = challenge_fqdn("dns.example.test");
        assert_eq!(fqdn, "_acme-challenge.dns.example.test");
        let digest_txt = expected_txt_value(b"token123.thumb456");
        let (left, right) = digest_txt.split_at(20);

        // Multi-chunk TXT over CNAME delegation with AD=1.
        let mut cname_rdata = Vec::new();
        encode_qname("delegate.auth.test", &mut cname_rdata).map_err(|e| e.to_string())?;
        let resp = build_response(
            0x1234,
            0x81a0, // QR=1, RD=1, RA=1, AD=1, NOERROR
            &fqdn,
            &[
                (&fqdn, QTYPE_CNAME, cname_rdata),
                (
                    "delegate.auth.test",
                    QTYPE_TXT,
                    txt_rdata(&[left.as_bytes(), right.as_bytes()]),
                ),
            ],
        )?;
        let txts = parse_txt_response(&resp, 0x1234, &fqdn, true).map_err(|e| e.to_string())?;
        assert_eq!(txts, vec![digest_txt]);

        // Wrong TXID rejected.
        assert_eq!(
            parse_txt_response(&resp, 0x9999, &fqdn, false),
            Err(Dns01Error::Protocol)
        );
        // AD required when AD=0 rejected.
        let no_ad = build_response(0x1234, 0x8180, &fqdn, &[])?;
        assert_eq!(
            parse_txt_response(&no_ad, 0x1234, &fqdn, true),
            Err(Dns01Error::Unauthenticated)
        );
        // NXDOMAIN returns empty vec.
        let nx = build_response(0x1234, 0x8183, &fqdn, &[])?;
        assert_eq!(
            parse_txt_response(&nx, 0x1234, &fqdn, false).map_err(|e| e.to_string())?,
            Vec::<String>::new()
        );
        // SERVFAIL returns ServFail.
        let sf = build_response(0x1234, 0x8182, &fqdn, &[])?;
        assert_eq!(
            parse_txt_response(&sf, 0x1234, &fqdn, false),
            Err(Dns01Error::ServFail)
        );
        // Self-referential compression pointer loop in Question fails safely.
        let mut loop_pkt = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        loop_pkt.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x10, 0x00, 0x01]);
        assert_eq!(
            parse_txt_response(&loop_pkt, 0x1234, &fqdn, false),
            Err(Dns01Error::Protocol)
        );
        Ok(())
    }

    #[tokio::test]
    async fn udp_and_tcp_truncation_fallback_round_trip() -> Result<(), String> {
        let fqdn = "_acme-challenge.udp-tcp.example.test";
        let expected = expected_txt_value(b"tok.thumb");

        // Bind a UDP socket + TCP listener on the same loopback port for TC fallback test.
        let tcp = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let addr: SocketAddr = tcp.local_addr().map_err(|e| e.to_string())?;
        let udp = UdpSocket::bind(addr).await.map_err(|e| e.to_string())?;

        let fqdn_udp = fqdn.to_owned();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = udp.recv_from(&mut buf).await
                && n >= 12
            {
                let txid = u16::from_be_bytes([buf[0], buf[1]]);
                // Reply with TC=1 (truncated) over UDP to force TCP fallback.
                if let Ok(trunc) = build_response(txid, 0x8380, &fqdn_udp, &[]) {
                    let _ = udp.send_to(&trunc, peer).await;
                }
            }
        });

        let fqdn_tcp = fqdn.to_owned();
        let expected_tcp = expected.clone();
        let tcp_task = tokio::spawn(async move {
            if let Ok((mut stream, _)) = tcp.accept().await {
                let mut len_buf = [0u8; 2];
                if stream.read_exact(&mut len_buf).await.is_ok() {
                    let len = usize::from(u16::from_be_bytes(len_buf));
                    let mut req = vec![0u8; len];
                    if stream.read_exact(&mut req).await.is_ok() && req.len() >= 12 {
                        let txid = u16::from_be_bytes([req[0], req[1]]);
                        if let Ok(resp) = build_response(
                            txid,
                            0x81a0,
                            &fqdn_tcp,
                            &[(&fqdn_tcp, QTYPE_TXT, txt_rdata(&[expected_tcp.as_bytes()]))],
                        ) && let Ok(rlen) = u16::try_from(resp.len())
                        {
                            let mut framed = Vec::with_capacity(2 + resp.len());
                            framed.extend_from_slice(&rlen.to_be_bytes());
                            framed.extend_from_slice(&resp);
                            let _ = stream.write_all(&framed).await;
                        }
                    }
                }
            }
        });

        let resolver = UdpTcpDnsResolver::new(vec![addr], true)
            .with_timeouts(Duration::from_secs(5), Duration::from_secs(2));
        let got = resolver.lookup_txt(fqdn).await.map_err(|e| e.to_string())?;
        assert_eq!(got, vec![expected]);
        udp_task.abort();
        tcp_task.abort();

        // Non-loopback resolver with require_ad=true must fail closed with Config.
        let remote: SocketAddr = "1.1.1.1:53".parse().map_err(|e: std::net::AddrParseError| e.to_string())?;
        let remote_ad = UdpTcpDnsResolver::new(vec![remote], true);
        assert_eq!(
            remote_ad.lookup_txt(fqdn).await,
            Err(Dns01Error::Config)
        );
        Ok(())
    }
}
