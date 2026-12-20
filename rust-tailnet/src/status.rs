use serde_json::{Value, json};
use simple_dns::{CLASS, Packet, PacketFlag, RCODE, ResourceRecord, TYPE, rdata::RData};
use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, SocketAddr},
};
use tailscale::NodeInfo;

pub fn tail(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => matches!(v.octets(), [100, 64..=127, _, _]),
        IpAddr::V6(v) => v.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}
fn ips(n: &NodeInfo) -> Vec<IpAddr> {
    [
        IpAddr::V4(n.tailnet_address.ipv4.addr()),
        IpAddr::V6(n.tailnet_address.ipv6.addr()),
    ]
    .into_iter()
    .filter(|ip| tail(*ip))
    .collect()
}
fn clean(s: &str) -> String {
    s.trim_end_matches('.').to_ascii_lowercase()
}

#[derive(Default)]
pub struct Snapshot {
    pub locked: bool,
    pub lock_denied: bool,
    #[cfg(feature = "lab")]
    pub rebinds: u64,
    pub state: &'static str,
    pub auth: Option<String>,
    pub sleeping: bool,
    pub listeners: BTreeMap<u16, bool>,
    pub tags: HashMap<IpAddr, Vec<String>>,
    pub names: HashMap<String, Vec<IpAddr>>,
    pub routes: Vec<(String, Vec<SocketAddr>, bool)>,
    pub suffix: String,
    pub own: Vec<IpAddr>,
    hostname: String,
    domain: String,
    peers: Vec<Value>,
}
impl Snapshot {
    pub fn reset(&mut self, state: &'static str) {
        *self = Self {
            state,
            sleeping: self.sleeping,
            ..Default::default()
        };
    }
    pub fn update(
        &mut self,
        me: NodeInfo,
        peers: Vec<NodeInfo>,
        domain: String,
        dns: Option<(bool, Vec<(String, IpAddr)>)>,
    ) {
        self.domain = domain;
        let (magic, records) = dns.unwrap_or((true, vec![]));
        self.state = "running";
        self.auth = None;
        self.suffix = clean(me.tailnet.as_deref().unwrap_or_default());
        self.own = ips(&me);
        self.hostname = me.hostname;
        self.tags.clear();
        self.names.clear();
        self.peers.clear();
        for p in peers {
            let addresses = ips(&p);
            if addresses.is_empty() || addresses.iter().any(|a| self.own.contains(a)) {
                continue;
            }
            let name = clean(&p.hostname);
            if magic
                && !self.suffix.is_empty()
                && p.tailnet.as_deref().map(clean).as_ref() == Some(&self.suffix)
            {
                self.names.insert(clean(&p.fqdn(false)), addresses.clone());
            }
            for ip in &addresses {
                self.tags.insert(*ip, p.tags.clone());
            }
            if self.peers.len() < 500 {
                self.peers.push(json!({"name":name,"ips":addresses,"online":p.status==ts_control::NodeStatus::Online,"os":p.os}));
            }
        }
        self.add_records(records);
        self.peers
            .sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    }
    fn add_records(&mut self, records: Vec<(String, IpAddr)>) {
        // Additional DNS aliases can only name existing peers. Never
        // override an authenticated device name or authorize a new route.
        if self.suffix.is_empty() {
            return;
        }
        let suffix = format!(".{}", self.suffix);
        let mut aliases = HashMap::<String, Vec<IpAddr>>::new();
        for (key, addr) in records {
            let name = clean(&key);
            if !name.ends_with(&suffix)
                || self.names.contains_key(&name)
                || !self.tags.contains_key(&addr)
            {
                continue;
            }
            let ips = aliases.entry(name).or_default();
            if ips.len() < 16 && !ips.contains(&addr) {
                ips.push(addr);
            }
        }
        self.names.extend(aliases);
    }
    pub fn status(&self, full: bool) -> Value {
        let mut v = json!({"enabled":true,"state":self.state,"sleeping":self.sleeping,
            "forwards":self.listeners.iter().map(|(p,on)|json!({"port":p,"listening":on})).collect::<Vec<_>>()});
        #[cfg(feature = "lab")]
        {
            v["rebinds"] = json!(self.rebinds);
        }
        if self.state == "running" {
            if self.locked {
                v["tailnetLock"] = json!(true);
            }
            if !self.domain.is_empty() {
                v["tailnet"] = json!(self.domain);
            }
            v["hostname"] = json!(self.hostname);
            v["ips"] = json!(self.own);
            v["suffix"] = json!(self.suffix);
            if full {
                v["peers"] = json!(self.peers);
            }
        }
        if full && matches!(self.state, "needs-login" | "expired") && self.auth.is_some() {
            v["authURL"] = json!(self.auth);
        }
        if self.state == "stopped" {
            v["problem"] = json!(if self.lock_denied {
                "tailnet-lock"
            } else {
                "start-failed"
            });
        }
        v
    }
    pub fn dns(&self, bytes: &[u8]) -> Result<Option<Vec<u8>>, ()> {
        if self.suffix.is_empty() || self.state != "running" {
            return Err(());
        }
        let mut q = Packet::parse(bytes).map_err(|_| ())?;
        if q.questions.len() != 1
            || q.opcode() != simple_dns::OPCODE::StandardQuery
            || q.has_flags(PacketFlag::RESPONSE)
            || !q.answers.is_empty()
            || q.questions[0].qclass != CLASS::IN.into()
        {
            return Err(());
        }
        let question = q.questions[0].clone();
        let mut name = clean(&question.qname.to_string());
        if !name.contains('.') {
            name = format!("{name}.{}", self.suffix);
            if !self.names.contains_key(&name) {
                return Ok(None);
            }
        }
        if !name.ends_with(&format!(".{}", self.suffix)) {
            return Ok(None);
        }
        q.additional_records.clear();
        q.name_servers.clear();
        let mut out = q.into_reply();
        if let Some(addrs) = self.names.get(&name) {
            for ip in addrs {
                let data = match ip {
                    IpAddr::V4(a) if question.qtype == TYPE::A.into() => RData::A((*a).into()),
                    IpAddr::V6(a) if question.qtype == TYPE::AAAA.into() => {
                        RData::AAAA((*a).into())
                    }
                    _ => continue,
                };
                out.answers.push(ResourceRecord::new(
                    question.qname.clone(),
                    CLASS::IN,
                    10,
                    data,
                ));
            }
        } else {
            *out.rcode_mut() = RCODE::NameError;
        }
        out.build_bytes_vec().map(Some).map_err(|_| ())
    }
    // Device names and aliases have priority. Only explicitly delegated
    // subzones of our own suffix may send a query to a tailnet resolver.
    pub fn resolver(&self, bytes: &[u8]) -> Option<Vec<SocketAddr>> {
        let q = Packet::parse(bytes).ok()?;
        let question = q.questions.first()?;
        let name = clean(&question.qname.to_string());
        if self.state != "running"
            || self.suffix.is_empty()
            || !name.ends_with(&format!(".{}", self.suffix))
            || self.names.contains_key(&name)
            || !(question.qtype == TYPE::A.into() || question.qtype == TYPE::AAAA.into())
        {
            return None;
        }
        let (_, servers, local) = self
            .routes
            .iter()
            .filter(|(zone, _, _)| {
                let zone = clean(zone);
                zone.ends_with(&format!(".{}", self.suffix))
                    && (name == zone
                        || name
                            .strip_suffix(&zone)
                            .is_some_and(|prefix| prefix.ends_with('.')))
            })
            .max_by_key(|(zone, _, _)| zone.trim_end_matches('.').len())?;
        if *local {
            return None;
        }
        Some(
            servers
                .iter()
                .copied()
                .filter(|s| s.port() != 0 && self.tags.contains_key(&s.ip()))
                .take(3)
                .collect(),
        )
    }
    pub fn checked_answer(
        &self,
        query: &[u8],
        reply: &[u8],
        server: SocketAddr,
    ) -> Option<Vec<u8>> {
        if !self.resolver(query)?.contains(&server) {
            return None;
        }
        let q = Packet::parse(query).ok()?;
        let r = Packet::parse(reply).ok()?;
        if r.id() != q.id()
            || !r.has_flags(PacketFlag::RESPONSE)
            || r.has_flags(PacketFlag::TRUNCATION)
            || r.opcode() != q.opcode()
            || r.questions.len() != 1
            || q.questions.len() != 1
            || r.questions[0].qname != q.questions[0].qname
            || r.questions[0].qclass != q.questions[0].qclass
            || r.questions[0].qtype != q.questions[0].qtype
            || !matches!(r.rcode(), RCODE::NoError | RCODE::NameError)
            || r.answers.len() > 16
            || (r.rcode() == RCODE::NameError && !r.answers.is_empty())
        {
            return None;
        }
        let mut out = q.into_reply();
        *out.rcode_mut() = r.rcode();
        let question = out.questions.first()?;
        for answer in r.answers {
            if answer.name != question.qname || answer.class != CLASS::IN {
                return None;
            }
            let ip = match &answer.rdata {
                RData::A(v) if question.qtype == TYPE::A.into() => IpAddr::V4(v.address.into()),
                RData::AAAA(v) if question.qtype == TYPE::AAAA.into() => {
                    IpAddr::V6(v.address.into())
                }
                _ => return None,
            };
            if !self.tags.contains_key(&ip) {
                return None;
            }
            out.answers.push(ResourceRecord::new(
                question.qname.clone(),
                CLASS::IN,
                answer.ttl.min(10),
                answer.rdata,
            ));
        }
        out.build_bytes_vec_compressed().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn question(kind: u8) -> Vec<u8> {
        let mut bytes = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        bytes.extend_from_slice(b"\x04PEER\x03lab\x02ts\x03net\x00");
        bytes.extend_from_slice(&[0, kind, 0, 1]);
        bytes
    }
    #[test]
    fn private_dns_and_redaction() {
        let mut s = Snapshot::default();
        s.reset("needs-login");
        s.auth = Some("sensitive".into());
        assert!(s.status(false).get("authURL").is_none());
        assert_eq!(s.status(true)["authURL"], "sensitive");
        assert!(s.dns(&question(1)).is_err());
        s.reset("running");
        s.suffix = "lab.ts.net".into();
        s.names.insert(
            "peer.lab.ts.net".into(),
            vec![
                "100.64.0.1".parse().unwrap(),
                "fd7a:115c:a1e0::1".parse().unwrap(),
            ],
        );
        let mut short = question(1);
        short.drain(17..28);
        let reply = s.dns(&short).unwrap().unwrap();
        assert_eq!(Packet::parse(&reply).unwrap().answers.len(), 1);
        short[13] = b'X';
        assert!(s.dns(&short).unwrap().is_none());
        for kind in [1, 28, 16] {
            let bytes = s.dns(&question(kind)).unwrap().unwrap();
            let r = Packet::parse(&bytes).unwrap();
            assert!(r.has_flags(PacketFlag::RESPONSE));
            assert_eq!(r.id(), 0x1234);
            assert_eq!(r.answers.len(), usize::from(kind != 16));
        }
        let mut q = question(1);
        q[13] = b'X';
        let missing = s.dns(&q).unwrap().unwrap();
        assert_eq!(Packet::parse(&missing).unwrap().rcode(), RCODE::NameError);
        q[18] = b'Z';
        assert!(s.dns(&q).unwrap().is_none());
        q[2] = 0x80;
        assert!(s.dns(&q).is_err());
        assert!(!tail("100.128.0.1".parse().unwrap()));
        assert!(!tail("fd7a:115c:a1e1::1".parse().unwrap()));
    }
}
