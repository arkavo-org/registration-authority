//! Builds the three domain-control validators from one set of DNS settings, so
//! `arkavo-ra` and `arkavo-mpic-vantage` can't apply `--dns-resolver` or
//! `--require-dnssec-ad` to only some of them.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use crate::dns01::UdpTcpDnsResolver;
use crate::http01::{IpCidr, OverrideResolver, TcpHttp01};
use crate::tls_alpn01::TcpTlsAlpn01;

/// Production validators sharing one DNS configuration.
pub(crate) struct Validators {
    pub http01: Arc<TcpHttp01<OverrideResolver>>,
    pub dns01: Arc<UdpTcpDnsResolver>,
    pub tls_alpn01: Arc<TcpTlsAlpn01<OverrideResolver>>,
}

impl Validators {
    /// With `dns_resolver` or `require_dnssec_ad` set, all three methods use the
    /// same DNS resolver and DNSSEC requirement. With neither, `http-01` and
    /// `tls-alpn-01` look addresses up with the system resolver.
    pub fn new(
        resolves: HashMap<String, IpAddr>,
        blocked_cidrs: Vec<IpCidr>,
        dns_resolver: Vec<SocketAddr>,
        require_dnssec_ad: bool,
    ) -> Self {
        let use_for_addresses = !dns_resolver.is_empty() || require_dnssec_ad;
        let dns01 = Arc::new(if dns_resolver.is_empty() {
            UdpTcpDnsResolver::from_system_resolv_conf(require_dnssec_ad)
        } else {
            UdpTcpDnsResolver::new(dns_resolver, require_dnssec_ad)
        });
        let addresses = || {
            let resolver =
                OverrideResolver::with_blocked_cidrs(resolves.clone(), blocked_cidrs.clone());
            if use_for_addresses {
                resolver.with_dns(Arc::clone(&dns01))
            } else {
                resolver
            }
        };
        Self {
            http01: Arc::new(TcpHttp01::new(addresses())),
            tls_alpn01: Arc::new(TcpTlsAlpn01::new(addresses())),
            dns01,
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, SocketAddr};
    use std::sync::{Arc, Mutex};

    use tokio::net::UdpSocket;

    use super::Validators;
    use crate::dns01::{Dns01Resolver, UdpTcpDnsResolver};
    use crate::http01::{Http01Client, Http01Error, OverrideResolver, ResolveName};
    use crate::tls_alpn01::{TlsAlpn01Client, TlsAlpn01Error};

    const A: u16 = 1;
    const TXT: u16 = 16;
    const AAAA: u16 = 28;

    /// What the test DNS server answers for one record type.
    #[derive(Clone, Copy)]
    enum Reply {
        Records(&'static [&'static str]),
        ServFail,
    }

    struct DnsServer {
        addr: SocketAddr,
        asked: Arc<Mutex<Vec<(String, u16)>>>,
    }

    impl DnsServer {
        /// Serves `a` and `aaaa` for every name, with the AD flag set to `ad`.
        async fn start(a: Reply, aaaa: Reply, ad: bool) -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
            let addr = socket.local_addr().expect("address");
            let asked = Arc::new(Mutex::new(Vec::new()));
            let log = Arc::clone(&asked);
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                    let (name, qtype, question_end) = question(&buf[..n]);
                    log.lock().expect("log").push((name, qtype));
                    let reply = match qtype {
                        A => a,
                        AAAA => aaaa,
                        _ => Reply::Records(&[]),
                    };
                    let response = response(&buf[..question_end], qtype, reply, ad);
                    let _ = socket.send_to(&response, peer).await;
                }
            });
            Self { addr, asked }
        }

        fn asked(&self) -> Vec<(String, u16)> {
            let mut asked = self.asked.lock().expect("log").clone();
            asked.sort();
            asked
        }

        fn resolver(&self, require_ad: bool) -> OverrideResolver {
            OverrideResolver::new(HashMap::new()).with_dns(Arc::new(UdpTcpDnsResolver::new(
                vec![self.addr],
                require_ad,
            )))
        }
    }

    fn question(query: &[u8]) -> (String, u16, usize) {
        let mut labels = Vec::new();
        let mut pos = 12;
        while query[pos] != 0 {
            let end = pos + 1 + usize::from(query[pos]);
            labels.push(String::from_utf8_lossy(&query[pos + 1..end]).into_owned());
            pos = end;
        }
        let qtype = u16::from_be_bytes([query[pos + 1], query[pos + 2]]);
        (labels.join("."), qtype, pos + 5)
    }

    fn response(question: &[u8], qtype: u16, reply: Reply, ad: bool) -> Vec<u8> {
        let (records, rcode): (&[&str], u16) = match reply {
            Reply::Records(records) => (records, 0),
            Reply::ServFail => (&[], 2),
        };
        let mut out = question.to_vec();
        let flags = 0x8180 | if ad { 0x0020 } else { 0 } | rcode;
        out[2..4].copy_from_slice(&flags.to_be_bytes());
        let count = u16::try_from(records.len()).expect("count");
        out[6..8].copy_from_slice(&count.to_be_bytes());
        out[10..12].copy_from_slice(&0u16.to_be_bytes()); // no OPT record
        for record in records {
            let rdata = match record.parse::<IpAddr>().expect("address") {
                IpAddr::V4(ip) => ip.octets().to_vec(),
                IpAddr::V6(ip) => ip.octets().to_vec(),
            };
            out.extend_from_slice(&[0xc0, 0x0c]);
            out.extend_from_slice(&qtype.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&60u32.to_be_bytes());
            out.extend_from_slice(&u16::try_from(rdata.len()).expect("length").to_be_bytes());
            out.extend_from_slice(&rdata);
        }
        out
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("address")
    }

    const PUBLIC_V4: Reply = Reply::Records(&["1.1.1.1"]);
    const PUBLIC_V6: Reply = Reply::Records(&["2606:4700:4700::1111"]);
    const LOOPBACK_V4: Reply = Reply::Records(&["127.0.0.1"]);
    const LOOPBACK_V6: Reply = Reply::Records(&["::1"]);
    const NONE: Reply = Reply::Records(&[]);

    #[tokio::test]
    async fn every_method_asks_the_configured_resolver() {
        // The server returns a loopback address, so nothing is ever connected to.
        let dns = DnsServer::start(LOOPBACK_V4, NONE, true).await;
        let validators = Validators::new(HashMap::new(), Vec::new(), vec![dns.addr], true);

        let http = validators.http01.fetch("http.example.com", "tok").await;
        assert_eq!(http, Err(Http01Error::Resolve));
        let tls = validators.tls_alpn01.verify("tls.example.com", [0; 32]);
        assert_eq!(tls.await, Err(TlsAlpn01Error::Resolve));
        let txt = validators.dns01.lookup_txt("txt.example.com").await;
        assert_eq!(txt, Ok(Vec::new()));

        assert_eq!(
            dns.asked(),
            [
                ("http.example.com".to_owned(), A),
                ("http.example.com".to_owned(), AAAA),
                ("tls.example.com".to_owned(), A),
                ("tls.example.com".to_owned(), AAAA),
                ("txt.example.com".to_owned(), TXT),
            ]
        );
    }

    #[tokio::test]
    async fn overrides_do_not_reach_the_configured_resolver() {
        let dns = DnsServer::start(PUBLIC_V4, NONE, true).await;
        let host = HashMap::from([("mtc.example.test".to_owned(), ip("127.0.0.1"))]);
        let resolver = OverrideResolver::new(host)
            .with_dns(Arc::new(UdpTcpDnsResolver::new(vec![dns.addr], true)));
        assert_eq!(
            resolver.resolve("mtc.example.test").await,
            Ok(ip("127.0.0.1"))
        );
        assert_eq!(
            resolver.resolve("localhost").await,
            Err(Http01Error::Resolve)
        );
        assert_eq!(dns.asked(), []);
    }

    #[tokio::test]
    async fn address_lookups_enforce_dnssec_only_when_required() {
        let signed = DnsServer::start(PUBLIC_V4, PUBLIC_V6, true).await;
        let unsigned = DnsServer::start(PUBLIC_V4, PUBLIC_V6, false).await;
        let name = "www.example.com";
        assert_eq!(signed.resolver(true).resolve(name).await, Ok(ip("1.1.1.1")));
        assert_eq!(
            unsigned.resolver(false).resolve(name).await,
            Ok(ip("1.1.1.1"))
        );
        assert_eq!(
            unsigned.resolver(true).resolve(name).await,
            Err(Http01Error::Resolve)
        );
    }

    #[tokio::test]
    async fn address_lookups_check_both_families() {
        for (a, aaaa, expected) in [
            (PUBLIC_V4, NONE, Ok(ip("1.1.1.1"))),
            (NONE, PUBLIC_V6, Ok(ip("2606:4700:4700::1111"))),
            (NONE, NONE, Err(Http01Error::Resolve)),
            // One blocked address refuses the name, whichever family it is in.
            (PUBLIC_V4, LOOPBACK_V6, Err(Http01Error::Resolve)),
            (LOOPBACK_V4, PUBLIC_V6, Err(Http01Error::Resolve)),
            (
                Reply::Records(&["1.1.1.1", "169.254.169.254"]),
                NONE,
                Err(Http01Error::Resolve),
            ),
            // A failed lookup could hide a blocked address.
            (PUBLIC_V4, Reply::ServFail, Err(Http01Error::Resolve)),
            (Reply::ServFail, PUBLIC_V6, Err(Http01Error::Resolve)),
        ] {
            let dns = DnsServer::start(a, aaaa, true).await;
            assert_eq!(
                dns.resolver(true).resolve("www.example.com").await,
                expected
            );
        }
    }

    #[tokio::test]
    async fn a_dead_first_server_leaves_time_for_the_second() {
        // Bound but never answers.
        let dead = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let live = DnsServer::start(LOOPBACK_V4, NONE, true).await;
        let servers = vec![dead.local_addr().expect("address"), live.addr];
        let validators = Validators::new(HashMap::new(), Vec::new(), servers, true);
        let http = validators.http01.fetch("http.example.com", "tok").await;
        assert_eq!(http, Err(Http01Error::Resolve));
        assert_eq!(live.asked().len(), 2);
    }
}
