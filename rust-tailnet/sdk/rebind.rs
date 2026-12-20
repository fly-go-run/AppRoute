// The host network can change while the overlay is carrying TCP streams.
// Keep the existing netstack, node keys, transport ID and routing actors.
/// Snapshot of physical addresses, or None to keep native netmon data.
pub struct HostNetwork(pub Option<Vec<ipnet::IpNet>>);

fn attach_direct(
    actor: &ActorRef<DirectActor>,
    socket: Arc<UdpSocket>,
) -> tokio::sync::oneshot::Sender<()> {
    let (done, stop) = tokio::sync::oneshot::channel();
    actor.attach_stream(udp_rx(socket).take_until(stop).boxed(), (), ());
    done
}

impl Message<HostNetwork> for DirectActor {
    type Reply = bool;

    async fn handle(&mut self, host: HostNetwork, ctx: &mut Context<Self, bool>) -> bool {
        // Bind replacements before releasing the old sockets. A transient
        // loss of the default route must not tear down the VPN.
        let Ok(four) = UdpSocket::bind("0.0.0.0:0").await else { return false; };
        let six = UdpSocket::bind("[::]:0").await.ok().map(Arc::new);
        let four = Arc::new(four);
        let mut receivers = vec![attach_direct(ctx.actor_ref(), four.clone())];
        if let Some(six) = &six {
            receivers.push(attach_direct(ctx.actor_ref(), six.clone()));
        }
        self.sock4 = four;
        self.sock6 = six;
        // The peer may still reply to the previous direct endpoint while
        // it learns our new port. Retain just one retiring receiver pair.
        let old = std::mem::replace(&mut self.receivers,receivers);
        if let Some(prev)=self.retiring.take(){ prev.abort(); }
        self.retiring=Some(tokio::spawn(async move{
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            drop(old);
        }));
        self.network_changed = std::time::Instant::now();
        self.stun_addr = None;
        if let Some(addrs) = host.0 {
            self.addrs_v4.clear();
            self.addrs_v6.clear();
            self.reachable.clear();
            for cidr in addrs {
                let ip = cidr.addr();
                if is_tailscale(&ip) || ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
                    continue;
                }
                let Some(sock) = self.sock(ip.is_ipv4()) else { continue; };
                let Ok(local) = sock.local_addr() else { continue; };
                let ep = Endpoint {
                    ty: EndpointType::Local,
                    endpoint: SocketAddr::new(ip, local.port()),
                };
                if ip.is_ipv4() { self.addrs_v4.push(ep); } else { self.addrs_v6.push(ep); }
                self.reachable.insert(cidr, ());
            }
        } else {
            // Keep the current native netmon snapshot and update the ports.
            if let Ok(local) = self.sock4.local_addr() {
                for ep in &mut self.addrs_v4 { ep.endpoint.set_port(local.port()); }
            }
            if let Some(local) = self.sock6.as_ref().and_then(|s| s.local_addr().ok()) {
                for ep in &mut self.addrs_v6 { ep.endpoint.set_port(local.port()); }
            } else {
                self.addrs_v6.clear();
            }
        }
        let published = self.publish_endpoints().await.is_ok();
        let _ = self.env.tell::<crate::stunner::Stunner, _>(None, crate::stunner::Tick).await;
        published
    }
}
