use super::{Exit, Flow, Identity, IpAddr, SocketAddr};
use crate::{engine::Plan, policy::Policy};

#[derive(PartialEq)]
enum Destination {
    Direct,
    Proxy([u8; 32], Option<[u8; 32]>),
}
impl Destination {
    fn of(exit: &Exit) -> Option<Self> {
        match exit {
            Exit::Direct => Some(Self::Direct),
            Exit::Proxy(n) if n.supports_udp() => Some(Self::Proxy(
                n.config_id,
                n.entry_node().ok()?.map(|v| v.config_id),
            )),
            _ => None,
        }
    }
}

// Capture the decision before a selector moves. Rechecking a live route
// must not create another connection event or trigger a lookup.
pub(crate) struct Path {
    destination: Destination,
    host: String,
    original: String,
    hint: Option<IpAddr>,
    source: Option<SocketAddr>,
    in_port: Option<u16>,
    port: u16,
    kind: &'static str,
    inbound: &'static str,
    strict: bool,
}
impl Path {
    pub fn capture(f: &Flow<'_>, plan: &Plan, hint: Option<IpAddr>) -> Option<Self> {
        let host = if hint.is_some() { f.host } else { &plan.host };
        Some(Self {
            destination: Destination::of(&plan.exit)?,
            host: host.to_owned(),
            original: f.host.to_owned(),
            hint,
            source: f.source,
            in_port: f.in_port,
            port: f.port,
            kind: f.kind,
            inbound: f.in_name,
            strict: plan.strict,
        })
    }
    pub fn unchanged(&self, p: &Policy, id: &Identity) -> bool {
        let Ok(restored) = p.dns.restore(&self.original) else {
            return false;
        };
        if restored.as_deref().unwrap_or(&self.original) != self.host
            || p.dns.intercept(&self.original, self.port)
            || self.hint.is_some_and(|ip| !p.dns.valid_hint(ip))
        {
            return false;
        }
        let flow = Flow {
            host: &self.host,
            port: self.port,
            udp: true,
            process: &id.process,
            user: &id.user,
            path: &id.path,
            strict: self.strict,
            source: self.source,
            in_port: self.in_port,
            kind: self.kind,
            in_name: self.inbound,
        };
        if id.direct {
            return !self.strict
                && p.allows_direct(&self.host)
                && self.destination == Destination::Direct;
        }
        let exit = p.recheck(&flow, self.hint.map(Some));
        Destination::of(&exit).is_some_and(|next| next == self.destination)
    }
}
