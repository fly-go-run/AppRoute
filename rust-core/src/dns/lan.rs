//! The resolver's gateway mode (RR2): answering LAN clients for a gateway
//! host, enabled by the configuration's `dns.gateway`. Trust full host ECS
//! only on the dnsmasq loopback hop.
use super::*;
use crate::policy::{Flow, Node, Policy};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Answers by kind; the gateway reports them (`/metrics` `dns`).
#[derive(Default)]
pub(crate) struct Counters {
    pub total: AtomicU64,
    pub direct: AtomicU64,
    pub proxy: AtomicU64,
    pub domestic: AtomicU64,
    pub fake: AtomicU64,
    pub https: AtomicU64,
    pub aaaa: AtomicU64,
    pub rejected: AtomicU64,
    pub hosts: AtomicU64,
    pub errors: AtomicU64,
}

/// `dns.gateway` of the configuration.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Config {
    /// Where LAN clients ask; the resolver listens here instead of loopback
    /// `listenPort` (`Resolver::listen`).
    pub(super) listen: SocketAddr,
    /// Answer HTTPS and SVCB queries empty.
    block_https_svcb: bool,
    /// Where a proxied name is asked, through its node.
    remote_doh: Vec<String>,
}

pub(crate) struct Lan {
    pub block_https: bool,
    pub remote: Vec<Remote>,
    pub counts: Arc<Counters>,
}
impl Lan {
    pub(super) fn new(config: Config) -> Result<Self, String> {
        Ok(Self {
            block_https: config.block_https_svcb,
            counts: Default::default(),
            remote: config
                .remote_doh
                .iter()
                .map(|v| Remote::parse(v))
                .collect::<Result<_, _>>()?,
        })
    }
}
pub(crate) struct Remote {
    address: SocketAddr,
    http: Option<(String, String)>,
}
impl Remote {
    pub fn parse(url: &str) -> Result<Self, String> {
        let bad = "remote_doh requires https://IP/path or tcp://IP:port";
        let (scheme, rest) = url.split_once("://").ok_or(bad)?;
        let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        if !url.bytes().all(|b| b.is_ascii_graphic()) || url.contains(['#', '\\']) {
            return Err(bad.into());
        }
        let default = if scheme == "tcp" { 53 } else { 443 };
        let address = authority
            .parse::<SocketAddr>()
            .or_else(|_| {
                authority
                    .trim_matches(['[', ']'])
                    .parse::<IpAddr>()
                    .map(|ip| SocketAddr::new(ip, default))
            })
            .map_err(|_| bad)?;
        let ip = address.ip().to_canonical();
        if address.port() == 0 || ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
            return Err(bad.into());
        }
        let http = match scheme {
            "tcp" if path.is_empty() => None,
            "https" => Some((
                authority.to_string(),
                if path.is_empty() { "/dns-query" } else { path }.to_string(),
            )),
            _ => return Err(bad.into()),
        };
        Ok(Self { address, http })
    }
    pub(super) async fn query(
        &self,
        node: Arc<Node>,
        data: &[u8],
        dns: &Resolver,
        epoch: u64,
    ) -> io::Result<Vec<u8>> {
        let host = self.address.ip().to_string();
        if let Some(http) = &self.http {
            return Secure {
                address: self.address,
                node: Some(crate::policy::Exit::Proxy(node)),
                tls: crate::secure::tls_client(&host, "").map_err(|_| invalid())?,
                http: Some(http.clone()),
            }
            .exchange(dns.sockets(), data, Some((dns, epoch)))
            .await;
        }
        let link =
            wire::bootstrap(&node, &host, self.address.port(), Some(dns), dns.sockets()).await?;
        let (mut io, _task) = crate::relay::local_stream(link);
        io.write_u16(data.len() as u16).await?;
        io.write_all(data).await?;
        io.flush().await?;
        let n = io.read_u16().await? as usize;
        if !(12..=LIMIT).contains(&n) {
            return Err(invalid());
        }
        let mut raw = vec![0; n];
        io.read_exact(&mut raw).await?;
        if !valid_reply(&parse(data)?, &raw) || raw[2] & 2 != 0 {
            return Err(invalid());
        }
        Ok(raw)
    }
}
fn client(q: &mut Packet<'_>, peer: SocketAddr) -> io::Result<SocketAddr> {
    let mut ip = peer.ip().to_canonical();
    if !q.additional_records.is_empty() {
        return Err(invalid());
    }
    if let Some(opt) = q.opt_mut() {
        if ip.is_loopback() {
            let mut ecs = opt.opt_codes.iter().filter(|c| c.code == 8);
            if let Some(c) = ecs.next() {
                if ecs.next().is_some() {
                    return Err(invalid());
                }
                ip = match &*c.data {
                    [0, 1, 32, 0, a, b, c, d] => IpAddr::from([*a, *b, *c, *d]),
                    [0, 2, 128, 0, addr @ ..] if addr.len() == 16 => {
                        IpAddr::from(<[u8; 16]>::try_from(addr).unwrap()).to_canonical()
                    }
                    _ => return Err(invalid()),
                };
            }
        }
        opt.opt_codes.retain(|c| c.code != 8);
    }
    Ok(SocketAddr::new(ip, peer.port()))
}

// EDNS options belong to one hop. In particular some home relays put a
// reflected OPT before the A record, where a client sees it as the answer.
// simple-dns 0.11 does not expose the DO flag in OPT's TTL field.
fn dnssec_ok(q: &Packet<'_>, data: &[u8]) -> bool {
    let Some(opt) = q.opt() else { return false };
    let size: usize = opt.opt_codes.iter().map(|v| 4 + v.data.len()).sum();
    // client() accepts only one additional RR, the trailing root OPT.
    data.len()
        .checked_sub(size + 11)
        .is_some_and(|i| data[i..i + 3] == [0, 0, 41] && data[i + 7] & 0x80 != 0)
}

fn upstream_query(q: &Packet<'_>, dnssec: bool) -> io::Result<Vec<u8>> {
    let mut request = Packet::new_query(q.id());
    request.set_flags(Flags::RECURSION_DESIRED);
    request.questions = q.questions.clone();
    let mut raw = encode(request)?;
    if dnssec {
        append_opt(&mut raw, true);
    }
    Ok(raw)
}

fn append_opt(raw: &mut Vec<u8>, dnssec: bool) {
    let count = u16::from_be_bytes([raw[10], raw[11]]) + 1;
    raw[10..12].copy_from_slice(&count.to_be_bytes());
    // Root, OPT, 1232-byte UDP payload, version 0, no options.
    raw.extend([
        0,
        0,
        41,
        4,
        208,
        0,
        0,
        if dnssec { 128 } else { 0 },
        0,
        0,
        0,
    ]);
}

fn client_reply(q: &Packet<'_>, raw: &[u8], dnssec: bool, tcp: bool) -> io::Result<Vec<u8>> {
    let mut reply = parse(raw)?;
    reply.set_id(q.id());
    reply.questions = q.questions.clone();
    reply.remove_flags(
        Flags::AUTHORITATIVE_ANSWER | Flags::RECURSION_DESIRED | Flags::CHECKING_DISABLED,
    );
    reply.set_flags(Flags::RECURSION_AVAILABLE);
    for flag in [Flags::RECURSION_DESIRED, Flags::CHECKING_DISABLED] {
        if q.has_flags(flag) {
            reply.set_flags(flag);
        }
    }
    if !dnssec {
        reply.remove_flags(Flags::AUTHENTIC_DATA);
    }
    *reply.opt_mut() = None;
    let limit = q
        .opt()
        .map_or(512, |o| o.udp_packet_size.clamp(512, 1232) as usize);
    let mut out = encode(reply)?;
    if !tcp && out.len() + if q.opt().is_some() { 11 } else { 0 } > limit {
        let mut truncated = response(q, RCODE::NoError);
        truncated.set_flags(Flags::TRUNCATION);
        out = encode(truncated)?;
    }
    if q.opt().is_some() {
        append_opt(&mut out, dnssec);
    }
    Ok(out)
}

impl Resolver {
    pub(super) fn count_route(&self, path: &str) {
        if let Some(l) = &self.lan {
            let c = &l.counts;
            match path {
                "direct" => &c.direct,
                "domestic" => &c.domestic,
                "proxy" => &c.proxy,
                _ => &c.rejected,
            }
            .fetch_add(1, Relaxed);
        }
    }

    pub(super) async fn gateway_answer(
        &self,
        p: &Policy,
        data: &[u8],
        peer: SocketAddr,
        tcp: bool,
    ) -> io::Result<Vec<u8>> {
        let lan = self.lan.as_ref().ok_or_else(invalid)?;
        let c = &lan.counts;
        c.total.fetch_add(1, Relaxed);
        let mut q = parse(data)?;
        if q.has_flags(Flags::RESPONSE) || !q.answers.is_empty() || !q.name_servers.is_empty() {
            return Err(invalid());
        }
        let dnssec = dnssec_ok(&q, data);
        let Ok(source) = client(&mut q, peer) else {
            c.errors.fetch_add(1, Relaxed);
            return encode(response(&q, RCODE::FormatError));
        };
        let host = name(&q.questions[0].qname.to_string()).map_err(|_| invalid())?;
        let kind = u16::from(q.questions[0].qtype);
        if let Some(raw) = self.local(&q, &host)? {
            if host == "use-application-dns.net" {
                &c.rejected
            } else if matches!(kind, 64 | 65) && lan.block_https {
                &c.https
            } else if kind == 28 && self.filter_aaaa {
                &c.aaaa
            } else if self.hosts.contains_key(&host) {
                &c.hosts
            } else {
                &c.fake
            }
            .fetch_add(1, Relaxed);
            return client_reply(&q, &raw, dnssec, tcp);
        }
        let flow = p.identify(Flow {
            source: Some(source),
            in_name: "router-dns",
            kind: "DNS",
            strict: self.strict || self.protected(&host, None),
            ..routing::dns_flow(&host, false)
        })?;
        let raw = upstream_query(&q, dnssec)?;
        let out = match timeout(
            Duration::from_secs(5),
            self.smart_answer(p, &host, &raw, flow),
        )
        .await
        {
            Ok(Ok(bytes)) => bytes,
            _ => encode(response(&q, RCODE::ServerFailure))?,
        };
        if matches!(out[3] & 15, 2 | 5) {
            c.errors.fetch_add(1, Relaxed);
        }
        client_reply(&q, &out, dnssec, tcp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_edns_is_hop_local_and_reply_advertises_recursion() {
        let mut q = Packet::new_query(42);
        q.questions.push(Question::new(
            Name::new("WwW.example.test").unwrap(),
            TYPE::A.into(),
            CLASS::IN.into(),
            false,
        ));
        q.set_flags(Flags::CHECKING_DISABLED);
        for dnssec in [false, true] {
            let mut data = encode(q.clone()).unwrap();
            append_opt(&mut data, dnssec);
            let client = parse(&data).unwrap();
            assert_eq!(dnssec_ok(&client, &data), dnssec);
            let request = upstream_query(&client, dnssec).unwrap();
            let upstream = parse(&request).unwrap();
            assert!(upstream.has_flags(Flags::RECURSION_DESIRED));
            assert!(!upstream.has_flags(Flags::CHECKING_DISABLED));
            assert_eq!(upstream.opt().is_some(), dnssec);
            assert_eq!(dnssec_ok(&upstream, &request), dnssec);
            let mut answer = response(&upstream, RCODE::NoError);
            answer.remove_flags(Flags::RECURSION_AVAILABLE);
            answer.answers.push(ResourceRecord::new(
                upstream.questions[0].qname.clone(),
                CLASS::IN,
                30,
                RData::A(Ipv4Addr::new(192, 0, 2, 1).into()),
            ));
            let out = client_reply(&client, &encode(answer).unwrap(), dnssec, false).unwrap();
            let reply = parse(&out).unwrap();
            assert!(reply.has_flags(Flags::RECURSION_AVAILABLE | Flags::CHECKING_DISABLED));
            assert!(!reply.has_flags(Flags::RECURSION_DESIRED));
            assert_eq!(reply.answers.len(), 1);
            assert_eq!(reply.opt().unwrap().udp_packet_size, 1232);
            assert_eq!(dnssec_ok(&reply, &out), dnssec);
        }
    }
}
