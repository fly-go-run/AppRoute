//! Domestic fallback shared by native DNS, real-IP DNS and fake-IP dials.
//! Lookup eligibility is separate from accepting an answer. Only the configured
//! resolver can return LAN addresses. A second lookup must match the actual
//! flow's resolving DIRECT rule, never just the IP database.
use super::*;
use crate::{
    platform::CountryLookup,
    policy::{Flow, Policy},
};

const BUDGET: Duration = Duration::from_millis(crate::defaults::COUNTRY_TIMEOUT_MS);
const MAX_CANDIDATES: usize = 16;

impl Resolver {
    fn may_retry_country(&self, policy: &Policy, flow: &Flow<'_>, original: &[SocketAddr]) -> bool {
        original.len() <= MAX_CANDIDATES
            && policy.country_match(flow, None)
            && original
                .iter()
                .all(|a| self.public_candidate(a.ip()) && policy.country_match(flow, Some(a.ip())))
    }

    /// Real-IP hosts start with the configured resolver and share one deadline
    /// across both lookups. Never replace an explicit proxy or a split zone.
    pub(super) async fn local_country_reply(
        &self,
        policy: &Policy,
        flow: &Flow<'_>,
        data: &[u8],
        server: Option<SocketAddr>,
        epoch: u64,
        undecided: bool,
    ) -> Option<Vec<u8>> {
        let cn = policy.country.as_ref()?;
        let deadline = tokio::time::Instant::now() + BUDGET;
        let answer = tokio::time::timeout_at(deadline, self.exchange(server, epoch, data.to_vec()))
            .await
            .ok()?
            .ok()?;
        let addresses = self
            .addresses(&parse(&answer).ok()?, flow.host, TYPE::A, 443)
            .ok()?;
        if !addresses.is_empty() && addresses.iter().all(|a| {
            matches!(a.ip(), IpAddr::V4(ip) if cn.contains_v4(ip) || ip.is_private() || ip.is_link_local())
        }) {
            return Some(answer);
        }
        if !self.mobile
            || self.gateway()
            || !undecided
            || !self.may_retry_country(policy, flow, &addresses)
        {
            return None;
        }
        let check = self.country_answer(policy, flow, epoch, data.to_vec());
        tokio::time::timeout_at(deadline, Box::pin(check))
            .await
            .ok()?
            .map(|(raw, _)| raw)
    }

    // A second, public DNS question must never escape private or split DNS.
    // Keep this independent of Apple's service-specific DNS6 preference.
    fn country_epoch(&self, host: &str) -> Option<u64> {
        let host = name(host).ok()?;
        let (server, epoch) = self.server(&host).ok()?;
        if self.gateway()
            || self.strict
            || self.secure.is_some()
            || self.local_source(&host)
            || self.protected(&host, None)
            || matches(&host, "ts.net")
            || matches(&host, "arpa")
            || matches(&host, "onion")
            || server.is_some_and(|s| !self.real_address(s.ip()) || s.ip().is_loopback())
            || self
                .system_resolvers
                .lock()
                .ok()?
                .iter()
                .any(|ip| !self.real_address(*ip) || ip.is_loopback())
        {
            return None;
        }
        Some(epoch)
    }

    fn public_candidate(&self, ip: IpAddr) -> bool {
        self.valid_hint(ip) && !crate::sniff::skips_address(ip)
    }

    pub(super) fn a_request(host: &str) -> io::Result<Vec<u8>> {
        let mut q = Packet::new_query(0);
        q.set_flags(Flags::RECURSION_DESIRED);
        q.questions.push(Question::new(
            Name::new(host).map_err(|_| invalid())?,
            TYPE::A.into(),
            CLASS::IN.into(),
            false,
        ));
        encode(q)
    }

    pub(super) async fn domestic_a(&self, host: &str, epoch: u64) -> io::Result<Vec<u8>> {
        self.cached_exchange(None, epoch, Self::a_request(host)?, None, true)
            .await
    }

    // Only a complete, homogeneous answer that the actual flow's policy
    // routes through the country set can replace the original destination.
    async fn country_answer(
        &self,
        policy: &Policy,
        flow: &Flow<'_>,
        epoch: u64,
        request: Vec<u8>,
    ) -> Option<(Vec<u8>, Vec<SocketAddr>)> {
        let host = name(flow.host).ok()?;
        if self.country_epoch(&host) != Some(epoch) {
            return None;
        }
        let raw = timeout(
            BUDGET,
            Box::pin(self.cached_exchange(None, epoch, request, None, true)),
        )
        .await
        .ok()?
        .ok()?;
        let answer = parse(&raw).ok()?;
        let list = self.addresses(&answer, &host, TYPE::A, flow.port).ok()?;
        let cn = policy.country.as_ref()?;
        if list.is_empty()
            || list.len() > MAX_CANDIDATES
            || !list.iter().all(|a| {
                matches!(a.ip(),IpAddr::V4(v) if cn.contains_v4(v))
                    && self.public_candidate(a.ip())
                    && policy.country_direct(flow, a.ip())
            })
            || self.country_epoch(&host) != Some(epoch)
        {
            return None;
        }
        Some((raw, list))
    }

    pub(super) async fn country_dns_reply(
        &self,
        policy: &Policy,
        flow: &Flow<'_>,
        data: &[u8],
        epoch: u64,
    ) -> Option<Vec<u8>> {
        if !policy.country_match(flow, None) {
            return None;
        }
        self.country_answer(policy, flow, epoch, data.to_vec())
            .await
            .map(|(raw, _)| raw)
    }

    pub(crate) async fn route_addresses(
        &self,
        policy: &Policy,
        flow: &Flow<'_>,
        hint: Option<IpAddr>,
    ) -> Vec<SocketAddr> {
        // A tunnel without upstreams may be using Private DNS.
        let tunnel = policy.platform.target.country_lookup() == CountryLookup::TunnelUpstream
            && self.pool.is_some();
        let epoch = (flow.port != 53
            && (self.desktop || (self.mobile && self.pool.is_some()) || tunnel))
            .then(|| self.country_epoch(flow.host))
            .flatten();
        if tunnel
            && hint.is_none()
            && policy.country_match(flow, None)
            && self
                .server(flow.host)
                .map_or(true, |(server, _)| server.is_none())
        {
            return Vec::new();
        }
        let original = match hint {
            Some(ip) => vec![SocketAddr::new(ip, flow.port)],
            None => match self.real(flow.host, flow.port).await {
                Ok(list) => list,
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::InvalidData
                            | ErrorKind::Interrupted
                            | ErrorKind::PermissionDenied
                    ) =>
                {
                    return vec![]
                }
                Err(_) => vec![],
            },
        };
        let Some(epoch) = epoch else { return original };
        if !self.may_retry_country(policy, flow, &original) {
            return original;
        }
        let Ok(request) = Self::a_request(flow.host) else {
            return original;
        };
        self.country_answer(policy, flow, epoch, request)
            .await
            .map_or(original, |(_, list)| list)
    }
}
