// Transparent macOS flows target the application's resolver. Select the
// route per question, and never send proxy DNS to that LAN address.
use super::*;
use crate::policy::{Exit, Flow, Policy};

impl Resolver {
    // A VPN can own a real DNS endpoint in 198.18/15. Only forward an
    // already-approved DNS question to the original system resolver. Check
    // again for each query, including on a TCP stream that outlives the VPN.
    fn can_forward_native_dns(&self, address: IpAddr) -> bool {
        let ip = address.to_canonical();
        if self.real_address(ip) {
            return true;
        }
        let IpAddr::V4(v4) = ip else { return false };
        if !self.desktop || !matches!(v4.octets(), [198, 18 | 19, _, _]) {
            return false;
        }
        // DNS to a current resolver uses its service address, even if a
        // cached non-DNS flow still needs the old binding for that IP.
        self.system_resolvers
            .lock()
            .is_ok_and(|servers| servers.contains(&ip))
    }
}

pub(crate) fn resolver_address(host: &str) -> io::Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if ip.is_unspecified() || ip.is_multicast() {
            return Err(invalid());
        }
        return Ok(SocketAddr::new(ip, 53));
    }
    let (addr, zone) = host.split_once('%').ok_or_else(invalid)?;
    let ip = addr.parse::<std::net::Ipv6Addr>().map_err(|_| invalid())?;
    if !ip.is_unicast_link_local() || zone.is_empty() || zone.len() >= libc::IF_NAMESIZE {
        return Err(invalid());
    }
    let name = std::ffi::CString::new(zone).map_err(|_| invalid())?;
    let index = zone
        .parse::<u32>()
        .unwrap_or_else(|_| unsafe { libc::if_nametoindex(name.as_ptr()) });
    if index == 0 {
        return Err(invalid());
    }
    Ok(std::net::SocketAddrV6::new(ip, 53, 0, index).into())
}

pub(crate) struct Query {
    server: SocketAddr,
    by_query: bool,
    book: Option<Arc<crate::control::Book>>,
    native: Option<Arc<crate::control::Native>>,
    strict: bool,
    udp: bool,
    process: String,
    path: String,
    user: String,
}

/// A name a rule blocks: the null address for one second, and no record of
/// any other type. mDNSResponder keeps a refusal or a negative answer for 77 s
/// whatever its SOA says (it takes 60 s at least, then adds a quarter and 2 s),
/// so the name stayed dead after Rabbo was switched off; a positive answer
/// keeps its own TTL.
fn null_answer(q: &Packet<'_>) -> io::Result<Vec<u8>> {
    let mut out = response(q, RCODE::NoError);
    let question = &q.questions[0];
    let record = if question.qtype == TYPE::A.into() {
        Some(RData::A(std::net::Ipv4Addr::UNSPECIFIED.into()))
    } else if question.qtype == TYPE::AAAA.into() {
        Some(RData::AAAA(std::net::Ipv6Addr::UNSPECIFIED.into()))
    } else {
        None
    };
    if let Some(record) = record {
        out.answers.push(ResourceRecord::new(
            question.qname.clone(),
            CLASS::IN,
            1,
            record,
        ));
    }
    encode(out)
}

impl Query {
    pub(crate) fn new(f: &Flow, by_query: bool) -> io::Result<Self> {
        Ok(Self {
            server: resolver_address(f.host)?,
            by_query,
            book: None,
            native: None,
            strict: f.strict,
            udp: f.udp,
            process: f.process.to_owned(),
            path: f.path.to_owned(),
            user: f.user.to_owned(),
        })
    }
    pub(crate) fn tracked(
        mut self,
        state: &State,
        native: Option<Arc<crate::control::Native>>,
    ) -> Self {
        self.book = Some(state.book.clone());
        self.native = native;
        self
    }
    fn route(&self, policy: &Policy, domain: &str) -> Exit {
        let addr = self.server.ip().to_string();
        let host = if self.by_query { domain } else { &addr };
        // Never resolve the question to evaluate an address rule.
        policy
            .routed(
                &self.flow(host, self.strict || policy.dns.protected(domain, None)),
                Some(None),
            )
            .0
    }
    fn flow<'a>(&'a self, host: &'a str, strict: bool) -> Flow<'a> {
        Flow {
            udp: self.udp,
            source: None,
            in_port: None,
            kind: "TUNNEL",
            in_name: "native",
            host,
            port: 53,
            process: &self.process,
            path: &self.path,
            user: &self.user,
            strict,
        }
    }
    pub(crate) async fn answer(&self, policy: &Policy, data: &[u8]) -> io::Result<Vec<u8>> {
        let q = parse(data)?;
        if q.has_flags(Flags::RESPONSE) || !q.answers.is_empty() || !q.name_servers.is_empty() {
            return Err(invalid());
        }
        let domain = name(&q.questions[0].qname.to_string()).map_err(|_| invalid())?;
        let exit = self.route(policy, &domain);
        let dns = &policy.dns;
        let trace = self.book.as_ref().map(|book| {
            let addr = self.server.ip().to_string();
            let flow = Flow {
                host: &addr,
                port: 53,
                process: &self.process,
                path: &self.path,
                user: &self.user,
                udp: self.udp,
                strict: self.strict,
                source: None,
                in_port: None,
                kind: "TUNNEL",
                in_name: "native",
            };
            let mut trace = book.begin(&flow, &addr);
            trace.native(self.native.clone());
            trace.decide(&exit, None, "");
            trace
        });
        let chain = match &exit {
            Exit::Proxy(n) => n.name.as_str(),
            Exit::Direct => "DIRECT",
            _ => {
                if let Some(t) = &trace {
                    t.fail("rejected");
                }
                return match exit {
                    Exit::Reject if self.by_query => null_answer(&q),
                    _ => encode(response(&q, RCODE::Refused)),
                };
            }
        };
        let mark = |path: &str| {
            if let Some(t) = &trace {
                t.dns(path, &[chain]);
                t.ready();
            }
        };
        let strict = self.strict || dns.strict || dns.protected(&domain, Some(self.server.ip()));
        // Never send private names to a public DNS service. Strict queries
        // keep their encrypted-only path and blocked routes stay blocked.
        let private = !strict && dns.desktop && dns.private_name(&domain);
        if !private || domain == "use-application-dns.net" {
            if let Some(answer) = dns.local(&q, &domain)? {
                mark("fake");
                return Ok(answer);
            }
        }
        let result = timeout(QUERY_TIMEOUT, async {
            if private || (!strict && matches!(exit, Exit::Direct)) {
                if !dns.can_forward_native_dns(self.server.ip()) {
                    return Err(invalid());
                }
                mark("forward");
                return if self.udp {
                    upstream(dns.upstream(), self.server, data).await
                } else {
                    tcp_upstream(dns.sockets(), self.server, data).await
                };
            }
            let (_, epoch) = dns.server(&domain)?;
            if !strict && !self.by_query && dns.desktop {
                mark("core");
                return dns
                    .cached_exchange(None, epoch, data.to_vec(), None, true)
                    .await;
            }
            if let Exit::Proxy(node) = &exit {
                if !strict
                    && self.by_query
                    && dns.desktop
                    && dns.valid_hint(self.server.ip())
                    && q.questions[0].qtype == TYPE::A.into()
                {
                    let flow = self.flow(&domain, strict);
                    if let Some(answer) =
                        Box::pin(dns.country_dns_reply(policy, &flow, data, epoch)).await
                    {
                        if let Some(t) = &trace {
                            t.decide(&Exit::Direct, None, "DNS");
                            t.dns("core", &["DIRECT"]);
                            t.ready();
                        }
                        return Ok(answer);
                    }
                }
                mark("doh");
                return dns
                    .cached_exchange(None, epoch, data.to_vec(), Some(node.clone()), false)
                    .await;
            }
            Err(invalid())
        })
        .await;
        let Ok(Ok(bytes)) = result else {
            if let Some(t) = &trace {
                t.fail("dns");
            }
            return encode(response(&q, RCODE::ServerFailure));
        };
        if self.udp
            && bytes.len()
                > q.opt()
                    .map_or(512, |o| o.udp_packet_size.clamp(512, 4096) as usize)
        {
            let mut reply = response(&q, RCODE::NoError);
            reply.set_flags(Flags::TRUNCATION);
            return encode(reply);
        }
        Ok(bytes)
    }
    pub(crate) async fn stream(
        &self,
        mut io: tokio::net::UnixStream,
        state: &State,
    ) -> io::Result<()> {
        loop {
            timeout(Duration::from_secs(15), async {
                let n = io.read_u16().await? as usize;
                if !(12..=LIMIT).contains(&n) {
                    return Err(invalid());
                }
                let mut data = vec![0; n];
                io.read_exact(&mut data).await?;
                let policy = state.policy.read().map_err(|_| invalid())?.clone();
                state
                    .meters
                    .dns
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let reply = self.answer(&policy, &data).await?;
                io.write_u16(reply.len() as u16).await?;
                io.write_all(&reply).await
            })
            .await??;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Core;
    use serde_json::json;
    use std::io::{Read, Write};
    use std::os::fd::FromRawFd;

    fn query(name: &str) -> Vec<u8> {
        let mut q = Packet::new_query(123);
        q.questions.push(Question::new(
            Name::new(name).unwrap(),
            TYPE::A.into(),
            CLASS::IN.into(),
            false,
        ));
        encode(q).unwrap()
    }

    fn policy() -> Policy {
        Policy::compile(&json!({"version":1,"nodes":[{"name":"via","type":"http","server":"node.invalid","port":443}],
            "dns":{"hosts":{"local.test":"192.0.2.3"}},"rules":"DOMAIN,private.test,via\nDOMAIN,deny.test,REJECT\nMATCH,DIRECT"}).to_string()).unwrap()
    }
    #[test]
    fn vpn_resolver_is_live_dns_only_and_never_an_allocatable_fake() {
        let config = r#"{"version":1,"dns":{"desktopDNS":true,"fakeIpRange":"198.18.0.1/16"},"rules":"MATCH,DIRECT"}"#;
        let core = Core::start(config).unwrap();
        let original = core.state.resolver().unwrap();
        let vpn: IpAddr = "198.18.0.2".parse().unwrap();
        let mapped = "::ffff:198.18.0.2".parse().unwrap();
        assert!(!original.can_forward_native_dns(vpn));
        core.control(r#"{"op":"splitZones","zones":["office.test"],"systemResolvers":["::ffff:198.18.0.2","198.18.0.4","198.19.0.2"]}"#).unwrap();
        for ip in [
            vpn,
            mapped,
            "198.19.0.2".parse().unwrap(),
            "198.18.0.4".parse().unwrap(),
        ] {
            assert!(original.can_forward_native_dns(ip));
            assert!(!original.valid_hint(ip));
        }
        for ip in ["198.18.0.3", "198.19.1.1", "224.0.0.1"] {
            assert!(!original.can_forward_native_dns(ip.parse().unwrap()));
        }
        assert!(original.split("git.office.test"));
        assert!(core
            .control(r#"{"op":"splitZones","zones":[],"systemResolvers":["invalid"]}"#)
            .is_err());
        assert!(original.split("git.office.test"));
        core.apply(config).unwrap();
        let current = core.state.resolver().unwrap();
        assert!(current.can_forward_native_dns(vpn));
        core.control(r#"{"op":"splitZones","zones":[],"systemResolvers":["192.168.100.1"]}"#)
            .unwrap();
        for dns in [original, current] {
            assert!(!dns.can_forward_native_dns(vpn));
            assert!(dns.can_forward_native_dns("192.168.100.1".parse().unwrap()));
        }
    }

    #[test]
    fn routes_by_question_without_resolving_first() {
        let p = policy();
        let f = Flow {
            udp: true,
            source: None,
            in_port: None,
            kind: "TUNNEL",
            in_name: "native",
            host: "192.168.1.1",
            port: 53,
            process: "",
            path: "",
            user: "",
            strict: false,
        };
        let q = Query::new(&f, true).unwrap();
        assert!(matches!(q.route(&p, "private.test"), Exit::Proxy(_)));
        assert!(matches!(q.route(&p, "deny.test"), Exit::Reject));
        assert!(matches!(q.route(&p, "local.test"), Exit::Direct));
        let strict = Query::new(&Flow { strict: true, ..f }, false).unwrap();
        assert!(matches!(strict.route(&p, "local.test"), Exit::StrictDenied));
        assert!(matches!(resolver_address("fe80::1%7"),Ok(SocketAddr::V6(ip)) if ip.scope_id()==7));
        for invalid in ["fe80::1%0", "2001:db8::1%7", "example.test%7"] {
            assert!(resolver_address(invalid).is_err());
        }
    }
    #[test]
    fn native_tcp_and_udp_query_flag_passes_through_ffi() {
        let p = policy();
        let c = Core::start_policy(p, Some(crate::desktop::Desktop::new(None))).unwrap();
        let addr = c"192.168.1.1".as_ptr();
        let by_query = crate::ffi::ArFlowOptions::anonymous(4);
        let fd = unsafe { crate::ffi::ar_core_open_tcp(&c, addr, 53, &by_query) };
        assert!(fd >= 0);
        let mut stream = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let fd = unsafe { crate::ffi::ar_core_open_udp(&c, &by_query) };
        assert!(fd >= 0);
        let udp = unsafe { std::os::unix::net::UnixDatagram::from_raw_fd(fd) };
        udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let peer = wire::encode("192.168.1.1", 53);
        for (name, ip) in [("local.test", "192.0.2.3"), ("deny.test", "0.0.0.0")] {
            let q = query(name);
            stream.write_all(&(q.len() as u16).to_be_bytes()).unwrap();
            stream.write_all(&q).unwrap();
            let mut n = [0; 2];
            stream.read_exact(&mut n).unwrap();
            let mut answer = vec![0; u16::from_be_bytes(n) as usize];
            stream.read_exact(&mut answer).unwrap();
            let reply = parse(&answer).unwrap();
            assert_eq!(reply.rcode(), RCODE::NoError);
            assert_eq!((reply.answers.len(), reply.answers[0].ttl), (1, 1));
            let RData::A(a) = &reply.answers[0].rdata else {
                panic!("not an address")
            };
            assert_eq!(std::net::Ipv4Addr::from(a.address).to_string(), ip);
            udp.send(&[peer.as_slice(), q.as_slice()].concat()).unwrap();
            let mut frame = [0; 2048];
            let n = udp.recv(&mut frame).unwrap();
            assert_eq!(&frame[..peer.len()], &peer);
            assert_eq!(&frame[peer.len()..n], &answer);
        }
    }

    #[tokio::test]
    async fn private_names_follow_local_resolver_unless_strict_or_blocked() {
        let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let p=Policy::compile(r#"{"version":1,"dns":{"desktopDNS":true,"splitZones":["office.test"]},"nodes":[{"type":"http","name":"via","server":"127.0.0.1","port":1}],"rules":"DOMAIN,blocked.corp,REJECT\nMATCH,via"}"#).unwrap();
        let f = Flow {
            udp: true,
            host: "127.0.0.1",
            port: 53,
            strict: false,
            in_name: "native",
            source: None,
            in_port: None,
            kind: "TUNNEL",
            process: "",
            path: "",
            user: "",
        };
        let mut request = Query::new(&f, false).unwrap();
        request.server = resolver.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buf = [0; 512];
            for name in ["git.corp", "vpn.office.test"] {
                let (n, src) = timeout(Duration::from_secs(2), resolver.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                let q = parse(&buf[..n]).unwrap();
                assert_eq!(q.questions[0].qname.to_string(), name);
                resolver
                    .send_to(&encode(response(&q, RCODE::NoError)).unwrap(), src)
                    .await
                    .unwrap();
            }
            let mut buf = [0; 512];
            assert!(
                timeout(Duration::from_millis(100), resolver.recv_from(&mut buf))
                    .await
                    .is_err()
            );
        });
        for name in ["git.corp", "vpn.office.test"] {
            let bytes = request.answer(&p, &query(name)).await.unwrap();
            assert_eq!(parse(&bytes).unwrap().rcode(), RCODE::NoError);
        }
        request.by_query = true;
        let blocked = request.answer(&p, &query("blocked.corp")).await.unwrap();
        let blocked = parse(&blocked).unwrap();
        assert_eq!(
            (blocked.rcode(), blocked.answers.len()),
            (RCODE::NoError, 1)
        );
        request.by_query = false;
        request.strict = true;
        let guarded = request.answer(&p, &query("git.corp")).await.unwrap();
        assert_eq!(parse(&guarded).unwrap().rcode(), RCODE::ServerFailure);
        server.await.unwrap();
    }
}
