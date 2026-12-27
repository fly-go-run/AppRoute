use super::*;
use crate::policy::{Exit, Flow, Node, Policy};

// Keep the overall query deadline, including UDP truncation and TCP retry.
pub(super) async fn query_any(
    plain: Plain<'_>,
    servers: &[SocketAddr],
    data: &[u8],
) -> io::Result<Vec<u8>> {
    let mut last = None;
    for (i, server) in servers.iter().enumerate() {
        let limit = if i + 1 == servers.len() {
            QUERY_TIMEOUT
        } else {
            Duration::from_millis(850)
        };
        let start = tokio::time::Instant::now();
        let Ok(Ok(mut bytes)) = timeout(limit, upstream(plain, *server, data)).await else {
            continue;
        };
        // A broken relay can put OPT in the answer section and the actual
        // address in additional records. Such relays answer plain DNS
        // correctly, so ask the same server once without EDNS, within the
        // same deadline, before trying the next configured resolver.
        if misplaced_opt(&parse(&bytes)?) {
            let Some(without) = without_opt(data) else {
                continue;
            };
            let rest = limit.saturating_sub(start.elapsed());
            match timeout(rest, upstream(plain, *server, &without)).await {
                Ok(Ok(retry)) if !misplaced_opt(&parse(&retry)?) => bytes = retry,
                _ => continue,
            }
        }
        if !matches!(
            parse(&bytes)?.rcode(),
            RCODE::ServerFailure | RCODE::Refused
        ) {
            return Ok(bytes);
        }
        last = Some(bytes);
    }
    last.ok_or_else(invalid)
}

fn misplaced_opt(answer: &Packet<'_>) -> bool {
    answer
        .answers
        .iter()
        .chain(&answer.name_servers)
        .any(|rr| matches!(rr.rdata, RData::OPT(_)))
}

// The same query with its OPT record removed; None when it has none.
fn without_opt(data: &[u8]) -> Option<Vec<u8>> {
    let mut q = parse(data).ok()?;
    q.opt()?;
    *q.opt_mut() = None;
    encode(q).ok()
}

pub(super) async fn proxy_query(
    node: Arc<Node>,
    data: &[u8],
    dns: &Resolver,
    epoch: u64,
) -> io::Result<Vec<u8>> {
    if let Some(l) = &dns.lan {
        for r in &l.remote {
            if let Ok(Ok(bytes)) = timeout(
                QUERY_TIMEOUT / l.remote.len() as u32,
                Box::pin(r.query(node.clone(), data, dns, epoch)),
            )
            .await
            {
                return Ok(bytes);
            }
        }
        return Err(invalid());
    }
    for ip in [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)] {
        let host = ip.to_string();
        let secure = Secure {
            address: SocketAddr::new(ip.into(), 443),
            node: Some(Exit::Proxy(node.clone())),
            tls: crate::secure::tls_client(&host, "").map_err(|_| invalid())?,
            http: Some((host, "/dns-query".into())),
        };
        if let Ok(Ok(bytes)) = timeout(
            QUERY_TIMEOUT / 2,
            Box::pin(secure.exchange(dns.sockets(), data, Some((dns, epoch)))),
        )
        .await
        {
            return Ok(bytes);
        }
    }
    Err(invalid())
}

pub(super) fn dns_flow(host: &str, strict: bool) -> Flow<'_> {
    Flow {
        host,
        port: 443,
        strict,
        udp: false,
        source: None,
        in_port: None,
        kind: "TUNNEL",
        in_name: "tun",
        process: "",
        path: "",
        user: "",
    }
}

impl Resolver {
    pub(crate) fn update_zones(&self, zones: Vec<String>) -> Result<(), String> {
        let zones = zones.iter().map(|s| name(s)).collect::<Result<_, _>>()?;
        let mut net = self.network.lock().map_err(|_| "DNS unavailable")?;
        net.split_zones = zones;
        net.changes = net.changes.wrapping_add(1);
        net.cache.clear();
        net.reverse.clear();
        net.idle.clear();
        net.epoch = net.epoch.wrapping_add(1);
        Ok(())
    }

    pub(super) fn split(&self, host: &str) -> bool {
        self.network
            .lock()
            .map_or(true, |net| net.split_zones.iter().any(|s| matches(host, s)))
    }

    // DNS6 applies to the built-in Apple URL regardless of the user's name
    // for that set. systemDNSDomains (e.g. +.apple.com) affects plain DNS,
    // and is not itself an intranet or split-horizon exemption here.
    pub(crate) fn prefer_domestic(&self, host: &str) -> bool {
        if !self.desktop || self.strict || self.secure.is_some() {
            return false;
        }
        let Some(apple) = &self.apple else {
            return false;
        };
        let Ok(host) = name(host) else { return false };
        if matches!(host.as_str(), "www.apple.com" | "captive.apple.com")
            || self.hosts.contains_key(&host)
            || self.protected(&host, None)
            || self.private_name(&host)
        {
            return false;
        }
        apple.matches(
            &dns_flow(&host, false),
            &host,
            &mut crate::rules::Lookup {
                ip: None,
                answer: Some(None),
                swapped: false,
                pending: false,
                disabled: true,
                no_query: true,
            },
        )
    }

    pub(crate) async fn apple_addresses(
        &self,
        host: &str,
        port: u16,
        hint: Option<IpAddr>,
    ) -> io::Result<(Vec<SocketAddr>, Vec<SocketAddr>)> {
        let (_, epoch) = self.server(host)?;
        let domestic = async {
            let bytes = self.domestic_a(host, epoch).await?;
            let answer = parse(&bytes)?;
            let mut list = self.addresses(&answer, host, TYPE::A, port)?;
            list.retain(|a| self.valid_hint(a.ip()) && !crate::sniff::skips_address(a.ip()));
            if list.is_empty() {
                Err(invalid())
            } else {
                Ok(list)
            }
        };
        // Pin the two independent lookups before select! can duplicate their
        // storage in every caller, including mobile dials that skip DNS6.
        let system = async {
            match hint {
                Some(ip) => Ok(vec![SocketAddr::new(ip, port)]),
                None => self.real(host, port).await,
            }
        };
        let (primary, fallback) = choose_apple(Box::pin(system), Box::pin(domestic)).await?;
        self.check_direct(&primary)?;
        self.check_direct(&fallback)?;
        Ok((primary, fallback))
    }

    pub(super) async fn smart_answer(
        &self,
        policy: &Policy,
        host: &str,
        data: &[u8],
        flow: Flow<'_>,
    ) -> io::Result<Vec<u8>> {
        let q = parse(data)?;
        let strict = flow.strict;
        let (mut exit, mut rule, _) = policy.routed(&flow, None);
        if policy.gateway_direct(&flow, None).is_some() {
            exit = Exit::Direct;
        }
        let undecided = matches!(exit, Exit::Lookup);
        if undecided {
            (exit, rule, _) = policy.routed(&flow, Some(None));
        }
        let (server, epoch) = self.server(host)?;
        let bytes = match exit {
            Exit::Reject => {
                self.count_route("rejected");
                return encode(response(&q, RCODE::NameError));
            }
            Exit::Direct if !strict => {
                self.count_route("direct");
                self.exchange(server, epoch, data.to_vec()).await?
            }
            Exit::Proxy(node) => {
                let domestic = if !strict
                    && (undecided || rule.starts_with("MATCH,"))
                    && q.questions[0].qtype == TYPE::A.into()
                {
                    self.local_country_reply(policy, &flow, data, server, epoch, undecided)
                        .await
                } else {
                    None
                };
                if let Some(answer) = domestic {
                    self.count_route("domestic");
                    answer
                } else {
                    self.count_route("proxy");
                    self.cached_exchange(None, epoch, data.to_vec(), Some(node), false)
                        .await?
                }
            }
            _ => {
                return encode(response(
                    &q,
                    if self.gateway() {
                        RCODE::ServerFailure
                    } else {
                        RCODE::Refused
                    },
                ))
            }
        };
        let answer = parse(&bytes)?;
        let kind = if q.questions[0].qtype == TYPE::A.into() {
            TYPE::A
        } else {
            TYPE::AAAA
        };
        let list = self.addresses(&answer, host, kind, 443)?;
        if let Some(ttl) = answer
            .answers
            .iter()
            .map(|r| r.ttl)
            .min()
            .filter(|t| *t > 0)
        {
            let until = Instant::now() + Duration::from_secs(ttl.min(self.reverse_ttl) as u64);
            let mut net = self.network.lock().map_err(|_| invalid())?;
            if net.epoch != epoch {
                return Err(ErrorKind::Interrupted.into());
            }
            for addr in list {
                if !self.real_address(addr.ip()) || crate::sniff::skips_address(addr.ip()) {
                    continue;
                }
                if net.reverse.len() >= 1024 {
                    net.reverse
                        .retain(|_, (_, expiry)| *expiry > Instant::now());
                }
                if net.reverse.len() >= 1024 && !net.reverse.contains_key(&addr.ip()) {
                    continue;
                }
                let record = net
                    .reverse
                    .entry(addr.ip())
                    .or_insert((Some(host.to_owned()), until));
                if record.1 <= Instant::now() {
                    record.0 = Some(host.to_owned());
                } else if record.0.as_deref() != Some(host) {
                    record.0 = None;
                }
                record.1 = until.max(record.1);
            }
        }
        self.guard_answer(host, &bytes);
        Ok(bytes)
    }

    #[cfg(test)]
    pub(crate) fn remember(&self, ip: IpAddr, name: &str) {
        let until = Instant::now() + Duration::from_secs(60);
        let mut net = self.network.lock().unwrap();
        net.reverse.insert(ip, (Some(name.to_owned()), until));
    }

    pub(crate) fn remembered(&self, host: &str) -> Option<String> {
        if !self.mobile || self.pool.is_some() {
            return None;
        }
        let ip: IpAddr = host.parse().ok()?;
        let net = self.network.lock().ok()?;
        let (name, until) = net.reverse.get(&ip)?;
        if Instant::now() >= *until {
            return None;
        }
        name.clone()
    }
}

async fn choose_apple(
    system: impl std::future::Future<Output = io::Result<Vec<SocketAddr>>>,
    domestic: impl std::future::Future<Output = io::Result<Vec<SocketAddr>>>,
) -> io::Result<(Vec<SocketAddr>, Vec<SocketAddr>)> {
    let primary = |list| (list, Vec::new());
    tokio::pin!(system, domestic);
    let grace = Duration::from_millis(300);
    let (dom, sys) = tokio::select! {
        biased;
        answer=&mut system=>{
            let Ok(list)=answer else {return domestic.await.map(primary)};
            if list.iter().any(|a| crate::sniff::skips_address(a.ip())) {return Ok(primary(list))}
            let Ok(Ok(dom))=timeout(grace,domestic).await else { return Ok(primary(list)) };
            (dom,list)
        }
        answer=&mut domestic=>{
            let Ok(list)=answer else {return system.await.map(primary)};
            let Ok(Ok(sys))=timeout(grace,system).await else { return Ok(primary(list)) };
            if sys.iter().any(|a| crate::sniff::skips_address(a.ip())) {return Ok(primary(sys))}
            (list,sys)
        }
    };
    let fallback = sys.into_iter().filter(|a| !dom.contains(a)).collect();
    Ok((dom, fallback))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    pub(super) async fn loopback_dns() -> UdpSocket {
        UdpSocket::bind("127.0.0.1:0").await.unwrap()
    }

    fn query(host: &str, kind: TYPE) -> Vec<u8> {
        let mut packet = Packet::new_query(77);
        packet.questions.push(Question::new(
            Name::new(host).unwrap(),
            kind.into(),
            CLASS::IN.into(),
            false,
        ));
        encode(packet).unwrap()
    }
    fn policy(dns: serde_json::Value, rules: &str) -> Policy {
        Policy::compile(&json!({"version":1,"dns":dns,"rules":rules}).to_string()).unwrap()
    }
    #[tokio::test]
    async fn desktop_hosts_preserve_families_before_fake_and_skip_synthetic() {
        let mut p = policy(json!({"fakeIpRange":"198.18.0.1/16"}), "MATCH,DIRECT");
        let dns = Arc::get_mut(&mut p.dns).unwrap();
        dns.hosts = system_hosts(b"127.0.0.1 LocalHost. alias # comment\n::1 alias\n::1 alias\n198.18.0.9 bad\ninvalid ip", dns.pool.as_deref());
        assert_eq!(dns.real("alias", 443).await.unwrap().len(), 2);
        assert_eq!(
            dns.real("localhost", 443).await.unwrap()[0].ip(),
            Ipv4Addr::LOCALHOST
        );
        for bad in ["bad", "comment", "ip"] {
            assert!(!dns.hosts.contains_key(bad));
        }
        for kind in [TYPE::A, TYPE::AAAA] {
            let raw = dns.local_answer(&query("alias", kind)).unwrap().unwrap();
            let out = parse(&raw).unwrap();
            assert_eq!(out.answers.len(), 1);
            assert_eq!(out.answers[0].rdata.type_code(), kind);
        }
    }

    #[test]
    fn lookup_futures_fit_mobile_workers() {
        // The same futures sit inside concurrent dials and DNS timeouts.
        // Catch accidental embedding of TLS, QUIC or a pair of DNS6 lookups.
        let p = policy(json!({"mobileDNS": true}), "MATCH,DIRECT");
        let dns = &p.dns;
        let sizes = [
            ("real", std::mem::size_of_val(&dns.real("node.test", 443))),
            (
                "direct",
                std::mem::size_of_val(&dns.direct("site.test", 443)),
            ),
            (
                "answer",
                std::mem::size_of_val(&dns.answer(&[], false, false)),
            ),
        ];
        assert!(sizes.iter().all(|(_, size)| *size <= 4096), "{sizes:?}");
    }

    #[test]
    fn apple_use_tracks_url_and_exempts_portals_and_split_zones() {
        let p=Policy::compile(&json!({"version":1,"rules":"MATCH,DIRECT","dns":{"desktopDNS":true,"systemDomains":["apple.com"]},"ruleSets":{"renamed":{"behavior":"domain","snapshot":APPLE_URL}}}).to_string()).unwrap();
        assert!(p.dns.prefer_domestic("aod.itunes.apple.com"));
        assert!(!p.dns.private_name("aod.itunes.apple.com"));
        assert!(!p.dns.accepts_tcp_hint("unrelated.net"));
        assert!(p.dns.accepts_tcp_hint("aod.itunes.apple.com"));
        assert!(p.dns.accepts_tcp_hint("nas.home.arpa"));
        for host in [
            "www.apple.com",
            "captive.apple.com",
            "aod.itunes.apple.com.evil.test",
            "intra.corp",
            "example.test",
        ] {
            assert!(!p.dns.prefer_domestic(host));
        }
        p.dns.update_zones(vec!["itunes.apple.com".into()]).unwrap();
        assert!(!p.dns.prefer_domestic("aod.itunes.apple.com"));
        let p = policy(json!({"desktopDNS":true}), "MATCH,DIRECT");
        assert!(!p.dns.prefer_domestic("aod.itunes.apple.com"));
    }
    /// A stored configuration recompiled by a source refresh keeps the split
    /// zones and upstreams the host reported since; a host's configuration
    /// applied after a download keeps them only if they changed meanwhile.
    #[test]
    fn a_new_policy_follows_the_network_the_host_reported() {
        let cfg = json!({"desktopDNS":true,"upstreams":["192.0.2.1:53"],"splitZones":["old.corp"]});
        let live = policy(cfg.clone(), "MATCH,DIRECT");
        let upstream = |p: &Policy| p.dns.network.lock().unwrap().upstream;
        let mark = live.dns.network_mark();
        // Nothing reported: a host's own configuration stands, whatever it says.
        let mut next = policy(
            json!({"desktopDNS":true,"upstreams":["192.0.2.9:53"]}),
            "MATCH,DIRECT",
        );
        let dns = Arc::get_mut(&mut next.dns).unwrap();
        dns.follow_network_since(mark);
        dns.keep_pool(&live.dns).unwrap();
        assert_eq!(upstream(&next), Some("192.0.2.9:53".parse().unwrap()));
        assert!(!next.dns.split("a.old.corp"));
        // A VPN came up during the download: its zones and servers win.
        live.dns.update_zones(vec!["corp.example".into()]).unwrap();
        live.dns
            .update_upstreams(vec!["192.0.2.7:53".into()])
            .unwrap();
        let mut next = policy(cfg.clone(), "MATCH,DIRECT");
        let dns = Arc::get_mut(&mut next.dns).unwrap();
        dns.follow_network_since(mark);
        dns.keep_pool(&live.dns).unwrap();
        assert!(next.dns.split("intra.corp.example") && !next.dns.split("a.old.corp"));
        assert_eq!(upstream(&next), Some("192.0.2.7:53".parse().unwrap()));
        // A source refresh always takes the live state.
        let mut next = policy(cfg, "MATCH,DIRECT");
        let dns = Arc::get_mut(&mut next.dns).unwrap();
        dns.follow_live_network();
        dns.keep_pool(&live.dns).unwrap();
        assert!(next.dns.split("intra.corp.example"));
        assert_eq!(upstream(&next), Some("192.0.2.7:53".parse().unwrap()));
    }
    #[tokio::test]
    async fn direct_apple_prefers_domestic_but_preserves_lan_and_system_fallback() {
        let sys: SocketAddr = "192.0.2.2:443".parse().unwrap();
        let dom: SocketAddr = "203.0.113.2:443".parse().unwrap();
        let lan: SocketAddr = "10.1.1.1:443".parse().unwrap();
        let task = |addr| async move { Ok(vec![addr]) };
        assert_eq!(
            choose_apple(task(sys), task(dom)).await.unwrap(),
            (vec![dom], vec![sys])
        );
        assert_eq!(
            choose_apple(task(lan), task(dom)).await.unwrap(),
            (vec![lan], vec![])
        );
        assert_eq!(
            choose_apple(task(sys), async { Err(invalid()) })
                .await
                .unwrap(),
            (vec![sys], vec![])
        );
        assert_eq!(
            choose_apple(async { Err(invalid()) }, task(dom))
                .await
                .unwrap(),
            (vec![dom], vec![])
        );
        assert_eq!(
            choose_apple(task(sys), std::future::pending())
                .await
                .unwrap(),
            (vec![sys], vec![])
        );
    }

    #[tokio::test]
    async fn mobile_dns_checks_rules_before_sending_plaintext() {
        let p = policy(
            json!({"mobileDNS":true,"tunServers":["198.18.0.2"],"upstreams":["192.0.2.2:53"]}),
            "DOMAIN,blocked.test,REJECT\nMATCH,DIRECT",
        );
        assert!(p.dns.intercept("8.8.8.8", 53));
        assert!(!p.dns.intercept("8.8.8.8", 443));
        for (host, strict, expected) in [
            ("blocked.test", false, RCODE::NameError),
            ("private.test", true, RCODE::Refused),
            ("use-application-dns.net", false, RCODE::NameError),
        ] {
            let data = query(host, TYPE::A);
            let bytes = p
                .dns
                .answer_with_limit(&data, false, strict, 1200, Some(&p))
                .await
                .unwrap();
            assert_eq!(parse(&bytes).unwrap().rcode(), expected);
        }
        assert!(
            !policy(json!({"tunServers":["198.18.0.2"]}), "MATCH,DIRECT")
                .dns
                .intercept("8.8.8.8", 53)
        );
    }

    async fn reply(socket: &UdpSocket, expected: TYPE, address: Option<IpAddr>, rcode: RCODE) {
        let mut buf = [0; 512];
        let (n, addr) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let q = parse(&buf[..n]).unwrap();
        assert_eq!(q.questions[0].qtype, expected.into());
        let mut out = response(&q, rcode);
        if let Some(ip) = address {
            let rr = match ip {
                IpAddr::V4(a) => RData::A(a.into()),
                IpAddr::V6(a) => RData::AAAA(a.into()),
            };
            out.answers.push(ResourceRecord::new(
                q.questions[0].qname.clone(),
                CLASS::IN,
                60,
                rr,
            ));
        }
        socket.send_to(&encode(out).unwrap(), addr).await.unwrap();
    }

    // R66S real-IP DNS: a protected name resolves to a LAN address, then the
    // client connects to that address (SOCKS5 by address, redirect, tproxy).
    #[tokio::test]
    async fn a_protected_name_keeps_its_local_address_protected() {
        let compile = |guarded: &[&str]| {
            Policy::compile(
                &json!({"version":1,"dns":{"mobileDNS":true,"upstreams":["192.0.2.2:53"]},
                    "nodes":[{"type":"http","name":"node","server":"127.0.0.1","port":9}],
                    "strictDestinations":{"domains":guarded},
                    "builtinRules":{"platform":"router"},
                    "rules":"DOMAIN-SUFFIX,test,node\nMATCH,DIRECT"})
                .to_string(),
            )
            .unwrap()
        };
        let p = compile(&["nas.test"]);
        let Exit::Proxy(node) = p.routed(&dns_flow("nas.test", false), None).0 else {
            panic!("the name goes through the node");
        };
        let answer = |host: &str, ip: &str, ttl: u32| {
            let q = query(host, TYPE::A);
            let mut out = response(&parse(&q).unwrap(), RCODE::NoError);
            let IpAddr::V4(a) = ip.parse().unwrap() else {
                unreachable!()
            };
            out.answers.push(ResourceRecord::new(
                Name::new(host).unwrap(),
                CLASS::IN,
                ttl,
                RData::A(a.into()),
            ));
            p.dns.prime(&node, &q, &encode(out).unwrap());
            q
        };
        let by_address = |p: &Policy, host: &str, strict: bool| {
            let f = Flow {
                port: 445,
                ..dns_flow(host, strict)
            };
            (p.routed(&f, None).0, p.local_network(&f).map(|(e, _)| e))
        };
        let direct = |p: &Policy, host| {
            [false, true].into_iter().all(|strict| {
                matches!(
                    by_address(p, host, strict),
                    (Exit::Direct, Some(Exit::Direct))
                )
            })
        };
        let denied = |p: &Policy, host| {
            [false, true].into_iter().all(|strict| {
                matches!(
                    by_address(p, host, strict),
                    (Exit::StrictDenied, Some(Exit::StrictDenied))
                )
            })
        };
        assert!(direct(&p, "192.168.1.20"));
        for (host, ip) in [
            ("nas.test", "192.168.1.20"),
            ("printer.test", "192.168.1.21"),
        ] {
            let q = answer(host, ip, 5);
            let bytes = p
                .dns
                .smart_answer(&p, host, &q, dns_flow(host, false))
                .await
                .unwrap();
            assert_eq!(parse(&bytes).unwrap().answers.len(), 1, "{host}");
        }
        // The address the protected name gave stays refused, in either form,
        // for strict and other flows; the other name's address goes direct.
        assert!(denied(&p, "192.168.1.20"));
        assert!(denied(&p, "::ffff:192.168.1.20"));
        assert!(direct(&p, "192.168.1.21"));
        // A short TTL still covers the minute clients keep an answer.
        let guarded = p.dns.guarded_answers.lock().unwrap();
        let until = guarded[&"192.168.1.20".parse::<IpAddr>().unwrap()].1;
        assert!(until > Instant::now() + Duration::from_secs(55));
        drop(guarded);
        // A reload keeps it while the name is still protected.
        let mut next = compile(&["nas.test"]);
        Arc::get_mut(&mut next.dns)
            .unwrap()
            .keep_pool(&p.dns)
            .unwrap();
        assert!(denied(&next, "192.168.1.20"));
        let mut next = compile(&[]);
        Arc::get_mut(&mut next.dns)
            .unwrap()
            .keep_pool(&p.dns)
            .unwrap();
        assert!(direct(&next, "192.168.1.20"));
    }

    #[tokio::test]
    async fn misplaced_opt_cannot_hide_the_address_in_additional() {
        let first = loopback_dns().await;
        let second = loopback_dns().await;
        let servers = [first.local_addr().unwrap(), second.local_addr().unwrap()];
        let server = tokio::spawn(async move {
            let mut buf = [0; 512];
            let (n, peer) = first.recv_from(&mut buf).await.unwrap();
            let mut bad = buf[..n].to_vec();
            bad[2..12].copy_from_slice(&[0x81, 0, 0, 1, 0, 1, 0, 0, 0, 1]);
            // Same section counts and record order as the R66S home relay.
            bad.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
            bad.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
            first.send_to(&bad, peer).await.unwrap();
            reply(
                &second,
                TYPE::A,
                Some("192.0.2.2".parse().unwrap()),
                RCODE::NoError,
            )
            .await;
        });
        let raw = query_any(
            Plain::unbound(),
            &servers,
            &query("www.example.test", TYPE::A),
        )
        .await
        .unwrap();
        let a = parse(&raw).unwrap();
        assert!(matches!(a.answers[0].rdata, RData::A(_)));
        assert!(a.additional_records.is_empty());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn misplaced_opt_retries_the_only_server_without_edns() {
        let only = loopback_dns().await;
        let servers = [only.local_addr().unwrap()];
        let server = tokio::spawn(async move {
            let mut buf = [0; 512];
            let (n, peer) = only.recv_from(&mut buf).await.unwrap();
            // The relay misplaces OPT only when the query carries one.
            assert_eq!(buf[10..12], [0, 1]);
            let mut bad = buf[..n - 11].to_vec();
            bad[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
            bad.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
            only.send_to(&bad, peer).await.unwrap();
            let (n, peer) = only.recv_from(&mut buf).await.unwrap();
            assert_eq!(buf[10..12], [0, 0]);
            let mut good = buf[..n].to_vec();
            good[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
            good.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
            only.send_to(&good, peer).await.unwrap();
        });
        let mut q = query("www.example.test", TYPE::A);
        q[10..12].copy_from_slice(&[0, 1]);
        q.extend([0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0]);
        let raw = query_any(Plain::unbound(), &servers, &q).await.unwrap();
        let a = parse(&raw).unwrap();
        assert!(matches!(a.answers[0].rdata, RData::A(_)));
        assert!(without_opt(&query("plain.test", TYPE::A)).is_none());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn one_server_can_fail_and_aaaa_filter_only_applies_to_clients() {
        let first = loopback_dns().await;
        let second = loopback_dns().await;
        let p = policy(
            json!({"filterAAAA":true,"upstreams":[first.local_addr().unwrap(),second.local_addr().unwrap()]}),
            "MATCH,DIRECT",
        );
        let server = tokio::spawn(async move {
            for kind in [TYPE::A, TYPE::AAAA] {
                reply(&first, kind, None, RCODE::ServerFailure).await;
                reply(
                    &second,
                    kind,
                    (kind == TYPE::AAAA).then(|| "2001:db8::123".parse().unwrap()),
                    RCODE::NoError,
                )
                .await;
            }
        });
        let addresses = p.dns.real("node.test", 443).await.unwrap();
        assert_eq!(addresses[0].to_string(), "[2001:db8::123]:443");
        server.await.unwrap();
        let answer = p
            .dns
            .answer(&query("node.test", TYPE::AAAA), false, false)
            .await
            .unwrap();
        assert!(parse(&answer).unwrap().answers.is_empty());
    }

    #[tokio::test]
    async fn reverse_hint_is_ambiguous_for_shared_cdn_addresses_and_expires_on_network_change() {
        let socket = loopback_dns().await;
        let mut p = policy(
            json!({"routes":{"test":socket.local_addr().unwrap()}}),
            "MATCH,DIRECT",
        );
        Arc::get_mut(&mut p.dns).unwrap().mobile = true;
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                reply(
                    &socket,
                    TYPE::A,
                    Some("203.0.113.7".parse().unwrap()),
                    RCODE::NoError,
                )
                .await;
            }
        });
        for (host, expected) in [("one.test", Some("one.test")), ("two.test", None)] {
            p.dns
                .smart_answer(&p, host, &query(host, TYPE::A), dns_flow(host, false))
                .await
                .unwrap();
            assert_eq!(p.dns.remembered("203.0.113.7").as_deref(), expected);
        }
        server.await.unwrap();
        p.dns.clear_cache();
        assert!(p.dns.network.lock().unwrap().reverse.is_empty());
    }

    #[tokio::test]
    async fn apple_unlisted_names_use_the_default_ip_rule_with_and_without_fake_ip() {
        use crate::platform::{Platform, Target};
        for target in [Target::Macos, Target::Ios] {
            for fake in [false, true] {
                let mobile = target == Target::Ios;
                let mut dns = json!({"mobileDNS":mobile,"desktopDNS":!mobile});
                if fake {
                    dns["fakeIpRange"] = json!("198.18.0.1/16");
                }
                // No countrySet or domain exception. The IP set stands in for the
                // last resolving rule in the shared Apple DefaultProfile.
                let config = json!({
                    "version":1, "dns":dns,
                    "nodes":[{"type":"http","name":"proxy","server":"127.0.0.1","port":1234}],
                    "ruleSets":{"geoip-cn":{"behavior":"ipcidr","payload":["203.0.113.0/24"]}},
                    "rules":"RULE-SET,geoip-cn,DIRECT\nMATCH,proxy"
                });
                let core =
                    crate::Core::start_for(&config.to_string(), Platform::for_target(target))
                        .unwrap();
                let p = core.state.policy.read().unwrap().clone();
                let socket = loopback_dns().await;
                // Install a loopback fixture only in the test, after mobile validation.
                p.dns.network.lock().unwrap().upstream = Some(socket.local_addr().unwrap());
                let host = "unlisted.test";
                let request = query(host, TYPE::A);
                let domestic: IpAddr = "203.0.113.7".parse().unwrap();
                let mut address = domestic.to_string();
                if fake || mobile {
                    let lookup = p
                        .dns
                        .answer_with_limit(&request, false, false, 1200, Some(&p));
                    let raw = if fake {
                        lookup.await.unwrap()
                    } else {
                        let (answer, ()) = tokio::join!(
                            lookup,
                            reply(&socket, TYPE::A, Some(domestic), RCODE::NoError)
                        );
                        answer.unwrap()
                    };
                    let packet = parse(&raw).unwrap();
                    let RData::A(a) = &packet.answers[0].rdata else {
                        panic!("expected A record")
                    };
                    address = Ipv4Addr::from(a.address).to_string();
                } else {
                    // macOS without enhanced mode receives the system's address.
                    assert!(core.local_dns(&request).unwrap().is_none());
                }
                let plan = core
                    .state
                    .plan(Flow {
                        in_name: if mobile { "tun" } else { "native" },
                        ..dns_flow(&address, false)
                    })
                    .unwrap();
                assert_eq!(plan.fake, fake);
                let plan = if fake {
                    assert_eq!(plan.host, host);
                    let (resolved, ()) = tokio::join!(
                        plan.resolve(443),
                        reply(&socket, TYPE::A, Some(domestic), RCODE::NoError)
                    );
                    assert_eq!(p.dns.restore(&address).unwrap().as_deref(), Some(host));
                    resolved.unwrap()
                } else {
                    assert_eq!(address, domestic.to_string());
                    plan
                };
                assert!(matches!(plan.exit, Exit::Direct), "{target:?} fake={fake}");
                assert!(plan.rule.contains("geoip-cn"));

                // A foreign address supplied by the system must not be forced DIRECT.
                let foreign = core
                    .state
                    .plan(Flow {
                        in_name: if mobile { "tun" } else { "native" },
                        ..dns_flow("198.51.100.7", false)
                    })
                    .unwrap();
                assert!(matches!(foreign.exit, Exit::Proxy(_)));
            }
        }
    }

    #[tokio::test]
    async fn unlisted_domains_use_domestic_answers_only_when_eligible() {
        // Same order as the gateway: specific domain policy, then IP set, then MATCH.
        // The two resolvers deliberately place the same service on different networks.
        for (host, set, strict, candidate, expected) in [
            (
                "new.test",
                "geoip-cn",
                false,
                Some("203.0.113.7"),
                "203.0.113.7",
            ),
            (
                "other.test",
                "geoip-cn",
                false,
                Some("198.51.100.7"),
                "192.0.2.1",
            ),
            ("disabled.test", "", false, None, "192.0.2.1"),
            ("explicit.test", "geoip-cn", false, None, "192.0.2.1"),
            ("strict.test", "geoip-cn", true, None, "192.0.2.1"),
        ] {
            let socket = loopback_dns().await;
            let p = Policy::compile(&json!({
                "version":1, "dns":{"countrySet":set,"routes":{"test":socket.local_addr().unwrap()}},
                "nodes":[{"type":"http","name":"proxy","server":"127.0.0.1","port":1234}],
                "ruleSets":{"geoip-cn":{"behavior":"ipcidr","payload":["203.0.113.0/24"]}},
                "rules":"DOMAIN,explicit.test,proxy\nRULE-SET,geoip-cn,DIRECT\nMATCH,proxy"
            }).to_string()).unwrap();
            let proxy = (expected == "192.0.2.1").then(|| local_doh(&p.dns, 1));
            let request = query(host, TYPE::A);
            let lookup = p
                .dns
                .smart_answer(&p, host, &request, dns_flow(host, strict));
            let direct = async {
                if let Some(ip) = candidate {
                    reply(&socket, TYPE::A, Some(ip.parse().unwrap()), RCODE::NoError).await;
                }
            };
            let (raw, ()) = timeout(Duration::from_secs(2), async {
                tokio::join!(lookup, direct)
            })
            .await
            .unwrap();
            let raw = raw.unwrap();
            let answer = parse(&raw).unwrap();
            let addresses = p.dns.addresses(&answer, host, TYPE::A, 443).unwrap();
            assert_eq!(
                addresses,
                vec![SocketAddr::new(expected.parse().unwrap(), 443)],
                "{host}"
            );
            let (exit, _, _) = p.routed_at(&dns_flow(host, strict), Some(addresses[0].ip()));
            assert_eq!(
                matches!(exit, Exit::Direct),
                expected == "203.0.113.7",
                "{host}"
            );
            if let Some(proxy) = proxy {
                proxy.await.unwrap();
            }
            if candidate.is_none() {
                assert_eq!(
                    socket.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
                    ErrorKind::WouldBlock,
                    "unexpected plaintext lookup: {host}"
                );
            }
        }
    }

    #[tokio::test]
    async fn synthetic_domestic_candidate_falls_back_to_the_proxy_answer() {
        let socket = loopback_dns().await;
        let p = Policy::compile(&json!({
            "version":1, "dns":{"fakeIpRange":"198.18.0.1/16","routes":{"test":socket.local_addr().unwrap()}},
            "nodes":[{"type":"http","name":"proxy","server":"127.0.0.1","port":1234}],
            "ruleSets":{"geoip-cn":{"behavior":"ipcidr","payload":["192.0.2.0/24"]}},
            "rules":"MATCH,proxy"
        }).to_string()).unwrap();
        let host = "fallback.test";
        let data = query(host, TYPE::A);
        let server = tokio::spawn(async move {
            reply(
                &socket,
                TYPE::A,
                Some("198.18.0.42".parse().unwrap()),
                RCODE::NoError,
            )
            .await;
        });
        let proxy = local_doh(&p.dns, 1);
        let raw = p
            .dns
            .smart_answer(&p, host, &data, dns_flow(host, false))
            .await
            .unwrap();
        server.await.unwrap();
        proxy.await.unwrap();
        let answer = parse(&raw).unwrap();
        assert_eq!(
            p.dns.addresses(&answer, host, TYPE::A, 443).unwrap(),
            vec!["192.0.2.1:443".parse::<SocketAddr>().unwrap()]
        );
    }

    fn local_doh(dns: &Resolver, queries: usize) -> tokio::task::JoinHandle<()> {
        let (client, mut remote) = tokio::io::duplex(8192);
        let server = tokio::spawn(async move {
            for _ in 0..queries {
                let mut headers = Vec::new();
                while !headers.ends_with(b"\r\n\r\n") {
                    headers.push(remote.read_u8().await.unwrap())
                }
                let text = String::from_utf8(headers).unwrap();
                assert!(text.contains("Connection: keep-alive"));
                let n: usize = text
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                    .unwrap()
                    .parse()
                    .unwrap();
                let mut raw = vec![0u8; n];
                remote.read_exact(&mut raw).await.unwrap();
                let packet = parse(&raw).unwrap();
                let mut a = response(&packet, RCODE::NoError);
                a.answers.push(ResourceRecord::new(
                    packet.questions[0].qname.clone(),
                    CLASS::IN,
                    60,
                    RData::A(Ipv4Addr::new(192, 0, 2, 1).into()),
                ));
                let body = encode(a).unwrap();
                remote.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",body.len()).as_bytes()).await.unwrap();
                remote.write_all(&body).await.unwrap();
            }
        });
        dns.store_idle(
            0,
            Idle {
                stream: Box::new(client),
                _guard: None,
                until: Instant::now(),
                address: "1.1.1.1:443".parse().unwrap(),
                node: "proxy".into(),
            },
        );
        server
    }

    #[tokio::test]
    async fn encrypted_cache_and_streams_are_scoped_and_reset() {
        // A pre-connected duplex endpoint lets this test exercise the
        // application protocol without making any Internet connections.
        let p=Policy::compile(r#"{"version":1,"nodes":[{"type":"http","name":"proxy","server":"127.0.0.1","port":1234}],"rules":"MATCH,proxy"}"#).unwrap();
        let dns = &p.dns;
        let node = p.nodes["proxy"].clone();
        let server = local_doh(dns, 2);
        for host in ["one.test", "two.test", "one.test"] {
            let response = dns
                .cached_exchange(None, 0, query(host, TYPE::A), Some(node.clone()), false)
                .await
                .unwrap();
            assert_eq!(parse(&response).unwrap().answers.len(), 1);
        }
        server.await.unwrap();
        let q = query("one.test", TYPE::A);
        assert!(dns
            .cached_exchange(None, 0, q.clone(), None, false)
            .await
            .is_err());
        assert_eq!(dns.network.lock().unwrap().idle.len(), 1);
        dns.clear_cache();
        assert!(dns.network.lock().unwrap().idle.is_empty());
        assert!(dns
            .cached_exchange(None, 0, q, Some(node), false)
            .await
            .is_err());
    }
}

#[cfg(test)]
mod apple_tests;
