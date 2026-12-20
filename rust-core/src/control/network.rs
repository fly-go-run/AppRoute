// The host's network events: `{"op":"network"}` (PL2 M4, CLAUDE.md
// "Everyday transitions": the same network keeps connections, only a
// different network closes them).
//
// A request is one of three kinds; everything is validated before anything
// changes.
//
// - Socket options only: `interface` (physical interface index, 0: none) and
//   `keepalive` (TCP keepalive idle seconds), and `timeZone` (PL2-M2, the
//   day boundary of today's traffic). They may also ride on the other two
//   kinds. A connectivity event also writes today's traffic.
// - DNS only: `upstreams` (a list) or the older `upstream` (one address or
//   null), without `online` or `change`. The DNS servers changed and nothing
//   else did: the core replaces the upstreams, which clears the DNS cache.
//   Connections, UDP associations, node sessions and group checks are
//   untouched.
// - A connectivity event: `online` and `change`, where `change` is
//
//   | change | meaning                        | online |
//   |--------|--------------------------------|--------|
//   | 0      | the same network               | true   |
//   | 1      | offline (also asleep)          | false  |
//   | 2      | the path moved within the same network (an address, the default route or an interface) | true |
//   | 3      | another network                | true   |
//
//   An online event may carry `upstreams`/`upstream`; without them it clears
//   the DNS cache. With 2 it may carry `addresses`, the host's interface
//   addresses now.
//
// What each event resets ("back" is an online event after an offline one):
//
// | event        | DNS cache | node sessions, QUIC paths | UDP associations | TCP connections | group checks |
// |--------------|-----------|---------------------------|------------------|-----------------|--------------|
// | DNS only     | cleared   | kept                      | kept             | kept            | none         |
// | 1 offline    | cleared   | kept                      | kept             | kept            | paused       |
// | 0 same       | cleared   | reset if back             | reset if back    | kept            | if back      |
// | 2 path moved | cleared   | reset                     | reset            | those on an address no longer in `addresses` | yes |
// | 3 another    | cleared   | reset                     | reset            | all closed      | yes          |
//
// The macOS readiness check runs on 0, 3 and on any return from offline.
use super::{json, Ordering, Value};
use crate::engine::State;
use std::{collections::HashSet, net::IpAddr, sync::Arc};

/// The levels of `change` above 0 (the same network).
const OFFLINE: u64 = 1;
const PATH: u64 = 2;
const OTHER: u64 = 3;

impl State {
    pub(crate) fn network(
        self: &Arc<Self>,
        req: &Value,
        handle: &tokio::runtime::Handle,
    ) -> Result<Value, String> {
        let field = |name: &str| {
            req.get(name)
                .map(|v| v.as_u64().and_then(|v| u32::try_from(v).ok()))
                .map(|v| v.ok_or(format!("invalid {name}")))
                .transpose()
        };
        let interface = field("interface")?;
        let keepalive = field("keepalive")?;
        // PL2-M2: the host's zone for today's traffic (src/traffic/zone.rs).
        // It may ride on any kind of request, or come alone.
        let zone = req
            .get("timeZone")
            .map(|v| crate::traffic::Zone::from_host(v, (super::now() / 1000) as i64))
            .transpose()?
            .flatten();
        let set_zone = || {
            if let Some(zone) = &zone {
                self.set_time_zone(zone.clone());
            }
        };
        let set_sockets = |sockets: &crate::platform::SocketPrep| {
            if let Some(index) = interface {
                sockets.set_interface(index);
            }
            if let Some(secs) = keepalive {
                sockets.set_keepalive(secs);
            }
        };
        let event = req.get("online").is_some() || req.get("change").is_some();
        let dns = req.get("upstreams").is_some() || req.get("upstream").is_some();
        if !event && !dns {
            if interface.is_none() && keepalive.is_none() && req.get("timeZone").is_none() {
                return Err("missing connectivity".into());
            }
            if interface.is_some() || keepalive.is_some() {
                set_sockets(self.resolver().map_err(|_| "unavailable")?.sockets());
            }
            set_zone();
            return Ok(json!({"ok":true}));
        }
        let level = if event {
            let online = req["online"].as_bool().ok_or("missing connectivity")?;
            let change = req["change"]
                .as_u64()
                .filter(|v| *v <= OTHER)
                .ok_or("invalid change")?;
            if online == (change == OFFLINE) {
                return Err("invalid change".into());
            }
            Some(change)
        } else {
            None
        };
        if level == Some(OFFLINE) && dns {
            return Err("invalid DNS update".into());
        }
        let upstreams = if let Some(value) = req.get("upstreams") {
            if req.get("upstream").is_some() {
                return Err("invalid DNS update".into());
            }
            Some(serde_json::from_value(value.clone()).map_err(|_| "invalid DNS upstreams")?)
        } else if let Some(value) = req.get("upstream") {
            Some(if value.is_null() {
                vec![]
            } else {
                vec![value.as_str().ok_or("invalid DNS upstream")?.into()]
            })
        } else {
            None
        };
        let p = self.policy.read().map_err(|_| "unavailable")?;
        // update_upstreams checks every address before it changes anything.
        match upstreams {
            Some(list) => p.dns.update_upstreams(list)?,
            None => p.dns.clear_cache(),
        }
        set_sockets(p.dns.sockets());
        set_zone();
        let total = self.book.count();
        let Some(change) = level else {
            return Ok(json!({"kept":total,"closed":0}));
        };
        // A sleep, an outage or a change: today's traffic is written now.
        self.sample_traffic(handle);
        let online = change != OFFLINE;
        let back = online && !*self.network.borrow();
        let changed = online != *self.network.borrow();
        if changed || change >= PATH {
            let mut row = json!({"connectivity":if online {"online"} else {"offline"}});
            if online {
                row["change"] = json!(["same", "", "interfaces", "major"][change as usize]);
            }
            self.book.diagnostic("network-change", row);
        }
        if let Some(d) = &self.desktop {
            d.readiness.network(self, handle, online, changed, change);
        }
        if changed || change >= PATH {
            self.network.send_replace(online);
        }
        if !(back || change >= PATH) {
            return Ok(json!({"kept":total,"closed":0}));
        }
        for n in p.nodes.values() {
            n.failures.store(0, Ordering::Release);
            if let Some(q) = &n.quic {
                q.reset_path();
            }
        }
        let closed = match change {
            OTHER => self.book.close(None),
            PATH => {
                let live: HashSet<IpAddr> = req["addresses"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.as_str()?.parse().ok())
                    .collect();
                self.book.close_gone(&live)
            }
            _ => 0,
        };
        self.reset_udp();
        Ok(json!({"kept":total.saturating_sub(closed),"closed":closed}))
    }
}

impl super::Book {
    /// Closes the connections from a concrete local address that is no
    /// longer among `live`. An empty `live` (the host sent none) closes none.
    fn close_gone(&self, live: &HashSet<IpAddr>) -> usize {
        if live.is_empty() {
            return 0;
        }
        let rows = self.records.lock().unwrap();
        rows.active
            .values()
            .filter(|row| {
                row.local
                    .get()
                    .is_some_and(|ip| !ip.is_loopback() && !live.contains(ip))
                    && !row.cancel.send_replace(true)
            })
            .count()
    }
}

#[cfg(test)]
mod tests {
    use crate::Core;
    use std::sync::atomic::Ordering;

    const CONFIG: &str = r#"{"version":1,"dns":{"upstream":"192.0.2.1:53"},"nodes":[{"type":"http","name":"node","server":"node.test","port":8080}],"rules":"MATCH,node"}"#;

    // What each level resets, read from the core's own state: the node
    // sessions (failure count), the UDP epoch and the online flag the group
    // checks wait on. src/dns.rs checks a DNS-only update's DNS epoch.
    #[test]
    fn each_level_resets_what_the_contract_says() {
        let core = Core::start(CONFIG).unwrap();
        let node = core.state.policy.read().unwrap().nodes["node"].clone();
        let mut online = core.state.network.subscribe();
        online.mark_unchanged();
        // (request, node sessions reset, UDP reset, group checks woken, online after)
        let steps = [
            (
                r#"{"op":"network","upstreams":["192.0.2.53:53"]}"#,
                false,
                false,
                false,
                true,
            ),
            (
                r#"{"op":"network","upstream":null}"#,
                false,
                false,
                false,
                true,
            ),
            (
                r#"{"op":"network","online":true,"change":0}"#,
                false,
                false,
                false,
                true,
            ),
            (
                r#"{"op":"network","online":false,"change":1}"#,
                false,
                false,
                true,
                false,
            ),
            (
                r#"{"op":"network","online":false,"change":1}"#,
                false,
                false,
                false,
                false,
            ),
            (
                r#"{"op":"network","online":true,"change":0,"upstreams":["192.0.2.53:53"]}"#,
                true,
                true,
                true,
                true,
            ),
            (
                r#"{"op":"network","online":true,"change":2,"addresses":["192.0.2.9"]}"#,
                true,
                true,
                true,
                true,
            ),
            (
                r#"{"op":"network","online":true,"change":3}"#,
                true,
                true,
                true,
                true,
            ),
            (
                r#"{"op":"network","online":false,"change":1}"#,
                false,
                false,
                true,
                false,
            ),
            (
                r#"{"op":"network","online":true,"change":3,"upstreams":["192.0.2.53:53"]}"#,
                true,
                true,
                true,
                true,
            ),
        ];
        for (req, sessions, udp, woken, after) in steps {
            node.failures.store(2, Ordering::Release);
            let udp_before = core.state.udp_epoch.load(Ordering::Acquire);
            let reply = core.control(req).unwrap();
            assert!(reply.contains("\"kept\""), "{req}: {reply}");
            assert_eq!(
                node.failures.load(Ordering::Acquire) == 0,
                sessions,
                "{req}"
            );
            assert_eq!(
                core.state.udp_epoch.load(Ordering::Acquire) != udp_before,
                udp,
                "{req}"
            );
            assert_eq!(online.has_changed().unwrap(), woken, "{req}");
            online.mark_unchanged();
            assert_eq!(*core.state.network.borrow(), after, "{req}");
        }
    }

    #[test]
    fn a_level_that_contradicts_connectivity_is_rejected() {
        let core = Core::start(CONFIG).unwrap();
        for req in [
            r#"{"op":"network","online":true,"change":1}"#,
            r#"{"op":"network","online":false,"change":0}"#,
            r#"{"op":"network","online":false,"change":3}"#,
            r#"{"op":"network","online":true,"change":4}"#,
            r#"{"op":"network","online":true}"#,
            r#"{"op":"network","change":2}"#,
            r#"{"op":"network","online":false,"change":1,"upstream":null}"#,
            r#"{"op":"network"}"#,
        ] {
            assert!(core.control(req).is_err(), "{req}");
        }
        assert!(*core.state.network.borrow());
    }
}
