// OBS1/2: only aggregate counts and enum tokens cross the diagnostics
// boundary. Never attach a flow record, destination, rule or raw error.
use super::{json, now, Book, Ordering, Value};

#[derive(Default)]
pub(super) struct Window {
    start: u64,
    tcp: Value,
    udp: Value,
    dns: Value,
}
fn add(row: &mut Value, key: &str, n: u64) {
    row[key] = json!(row[key].as_u64().unwrap_or(0).saturating_add(n));
}
impl Window {
    pub(super) fn finish(&mut self, row: &Value) {
        let failure = row["failure"].as_str().unwrap_or("");
        if row["dns"].is_string() {
            add(&mut self.dns, "completed", 1);
            let key = match (failure, row["dns"].as_str()) {
                ("cancelled", _) => "cancelled",
                ("", Some("fake")) => "fake",
                ("", Some("forward")) => "forwarded",
                ("", _) => "replies",
                _ => "errors",
            };
            add(&mut self.dns, key, 1);
            return;
        }
        let direct = row["chain"]
            .as_array()
            .and_then(|v| v.last())
            .is_some_and(|v| v == "DIRECT");
        let opened = row["dialMs"].is_number();
        if row["network"] == "udp" {
            let key = match failure {
                "quic-blocked" => Some("quicDrops"),
                "rejected" | "strict-direct" => Some("policyDrops"),
                "udp-unsupported" | "missing-via" => Some("noRouteDrops"),
                _ => None,
            };
            if let Some(key) = key {
                add(&mut self.udp, key, 1);
                return;
            }
            let exit = &mut self.udp[if direct { "direct" } else { "proxy" }];
            if !opened {
                add(exit, "associationFailures", 1);
                return;
            }
            add(exit, "associationsOpened", 1);
            add(exit, "sentBytes", row["up"].as_u64().unwrap_or(0));
            let down = row["down"].as_u64().unwrap_or(0);
            add(exit, "receivedBytes", down);
            add(
                exit,
                if down > 0 {
                    "closedWithReply"
                } else {
                    "closedWithoutReply"
                },
                1,
            );
        } else if opened {
            add(
                &mut self.tcp,
                if row["down"].as_u64().unwrap_or(0) > 0 {
                    "closedWithData"
                } else {
                    "closedWithoutData"
                },
                1,
            );
        } else if !matches!(failure, "cancelled" | "dial" | "") {
            let key = match failure {
                "timeout" => "timeoutFailures",
                "refused" => "refusedFailures",
                "dns" => "dnsFailures",
                "rejected" | "strict-direct" => "rejectedFailures",
                _ => "otherFailures",
            };
            add(&mut self.tcp, key, 1);
            add(&mut self.tcp, "failed", 1);
            add(
                &mut self.tcp,
                if direct {
                    "directFailed"
                } else {
                    "proxyFailed"
                },
                1,
            );
        }
    }
}
impl Book {
    pub(crate) fn diagnostic(&self, event: &str, mut fields: Value) {
        let Some((generation, callback)) = self.hook.lock().ok().and_then(|v| *v) else {
            return;
        };
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed) + 1;
        let t = now();
        fields["schema"] = json!(1);
        fields["source"] = json!("core");
        fields["generation"] = json!(generation);
        fields["runID"] = json!(*self.run_id.get_or_init(|| t));
        fields["sequence"] = json!(sequence);
        fields["event"] = json!(event);
        let event =
            json!({"kind":"network-diagnostic","token":0,"port":0,"at":t,"diagnostic":fields});
        if let Ok(msg) = std::ffi::CString::new(event.to_string()) {
            callback(generation, msg.as_ptr());
        }
    }
    /// A policy the host did not ask for went into effect (a source
    /// refresh, PL2-M3): the app-policy targets it names nothing for, so a
    /// host that decides flows itself (the Mac extension) follows it. Names
    /// only, as `policyIssues` answers them.
    pub(crate) fn published(&self, missing: &std::collections::BTreeSet<String>) {
        let Some((generation, callback)) = self.hook.lock().ok().and_then(|v| *v) else {
            return;
        };
        let event = json!({"kind":"missing-targets","token":0,"port":0,"at":now(),"missingTargets":missing});
        if let Ok(msg) = std::ffi::CString::new(event.to_string()) {
            callback(generation, msg.as_ptr());
        }
    }
    pub(super) fn flush_window(&self) {
        if !self.enabled.load(Ordering::Relaxed) {
            return;
        }
        let t = now();
        let mut w = std::mem::replace(
            &mut *self.window.lock().unwrap(),
            Window {
                start: t,
                ..Window::default()
            },
        );
        let duration = t.saturating_sub(w.start.max(*self.run_id.get_or_init(|| t)));
        let active: Vec<_> = self
            .records
            .lock()
            .unwrap()
            .active
            .values()
            .cloned()
            .collect();
        let mut pending = 0u64;
        let mut oldest = 0u64;
        let mut tcp = 0u64;
        for live in active {
            let info = live.info.lock().unwrap();
            if info["network"] == "tcp" && !info["dns"].is_string() {
                tcp += 1;
                if info["state"] == "dialing" {
                    pending += 1;
                    oldest = oldest.max(live.start.elapsed().as_millis() as u64);
                }
            }
        }
        if !w.tcp.is_null() || tcp != 0 {
            w.tcp["activeConnections"] = json!(tcp);
            w.tcp["pendingTCPFlows"] = json!(pending);
            w.tcp["oldestPendingTCPMs"] = json!(oldest);
            w.tcp["windowMs"] = json!(duration);
            self.diagnostic("tcp-window", w.tcp);
        }
        if !w.udp.is_null() {
            self.diagnostic("udp-window", json!({"windowMs":duration,"udp":w.udp}));
        }
        if !w.dns.is_null() {
            self.diagnostic("dns-window", json!({"windowMs":duration,"dns":w.dns}));
        }
    }
    pub(super) fn opened(&self, info: &Value) {
        if self.enabled.load(Ordering::Relaxed)
            && info["network"] == "tcp"
            && !info["dns"].is_string()
        {
            let mut w = self.window.lock().unwrap();
            add(&mut w.tcp, "established", 1);
            let direct = info["chain"]
                .as_array()
                .and_then(|v| v.last())
                .is_some_and(|v| v == "DIRECT");
            add(
                &mut w.tcp,
                if direct {
                    "directEstablished"
                } else {
                    "proxyEstablished"
                },
                1,
            );
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counters_never_contain_destination_or_credentials() {
        let mut w = Window::default();
        for (protocol, failure) in [("tcp", "refused"), ("udp", ""), ("udp", "quic-blocked")] {
            w.finish(&json!({"chain":["sensitive"],"network":protocol,"failure":failure,"host":"secret.test"}));
        }
        assert_eq!(w.tcp["refusedFailures"], 1);
        assert_eq!(w.udp["quicDrops"], 1);
        assert_eq!(w.udp["proxy"]["associationFailures"], 1);
        let output = json!([w.tcp, w.udp, w.dns]).to_string();
        assert!(!output.contains("secret") && !output.contains("sensitive"));
    }
}
