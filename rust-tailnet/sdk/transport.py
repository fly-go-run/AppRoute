"""Small, checked extensions to the pinned network stack and runtime."""
from pathlib import Path


def aead(change, tunnel):
    # Keep the SDK session counters, packet format and replay checks intact.
    # ring provides a native ARM64 implementation of the same AEAD.
    change(tunnel, "Cargo.toml", "[lib]", '[dependencies.ring]\nversion = "=0.17.14"\n\n[lib]')
    file = "src/session.rs"
    change(tunnel, file, """use aead::AeadInPlace;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};""",
           Path(__file__).with_name("packet_cipher.rs").read_text())
    change(tunnel, file, "match self.cipher.decrypt_in_place(nonce.as_ref(), &[], pkt) {",
           "match self.cipher.open(nonce, pkt) {")
    change(tunnel, file, ".encrypt_in_place(nonce.as_ref(), &[], packet)", ".seal(&nonce, packet)")


def apply(change, sdk, runtime, stack, smol):
    network_failures(change, runtime)
    socket_ownership(change, stack)
    # A small trailing segment of a request must not wait for the ACK of
    # an earlier full segment. Apply to both outbound and accepted streams.
    for file, name, addr in [('stream','sock','connect(self.iface.context(), remote_endpoint, local_endpoint)'),
                             ('listener','listener','listen(local_endpoint)'),
                             ('listener','new_listener','listen(listener.local_endpoint)')]:
        call = f"if let Err(e) = {name}.{addr}"
        indent = " " * (12 if name == "new_listener" else 16)
        change(stack, f"src/netcore/socket_impl/tcp/{file}.rs", call,
               f"{name}.set_nagle_enabled(false);\n{indent}{call}")
    direct = "src/direct.rs"
    change(runtime, direct, "    sock4: Arc<UdpSocket>,", """    sock4: Arc<UdpSocket>,
    retiring: Option<tokio::task::JoinHandle<()>>,
    receivers: Vec<tokio::sync::oneshot::Sender<()>>,
    network_changed: std::time::Instant,""")
    change(runtime, direct, "slf.attach_stream(udp_rx(sock4.clone()).boxed(), (), ());",
           "let mut receivers = vec![attach_direct(&slf, sock4.clone())];")
    change(runtime, direct, "slf.attach_stream(udp_rx(sock6.clone()).boxed(), (), ());",
           "receivers.push(attach_direct(&slf, sock6.clone()));")
    change(runtime, direct, "            stun_addr: None,", """            stun_addr: None,
            receivers,
            retiring: None,
            network_changed: std::time::Instant::now(),""")
    change(runtime, direct, "        self.stun_addr = Some(msg.addr);", """        if msg.measured < self.network_changed { return; }
        self.stun_addr = Some(msg.addr);""")
    change(runtime, direct, "struct UdpTx(ToUnderlay);",
           "struct UdpTx(ToUnderlay);\n" + Path(__file__).with_name("rebind.rs").read_text())
    # A port handoff lasts 3s, shorter than PeerPd's 5s periodic probe.
    # Announce changed endpoints to active peers immediately via disco.
    # A repeated publication of the same endpoints must not reset probes.
    change(runtime, "src/path_discoverer.rs", """        self.this_node_endpoints = msg.0;

        if !self.started_probing {""", """        let changed = self.this_node_endpoints != msg.0;
        self.this_node_endpoints = msg.0;

        if changed || !self.started_probing {""")
    change(runtime, "src/stunner.rs", "struct Tick;", "pub(crate) struct Tick;")
    change(runtime, "src/stunner.rs", "            if let Ok(Some(x)) =",
           "            let started = Instant::now();\n            if let Ok(Some(x)) =")
    change(runtime, "src/stunner.rs", "                        measured: Instant::now(),",
           "                        measured: started,")
    change(runtime, "src/lib.rs", "forward!(NetstackActor, netstack_actor::GetChannel);",
           "forward!(NetstackActor, netstack_actor::GetChannel);\nforward!(direct::DirectActor, direct::HostNetwork);")
    change(sdk, "src/lib.rs", "impl Device {", """impl Device {
    /// Replace direct sockets and publish the host's new addresses without replacing the overlay.
    pub async fn network_changed(&self, addresses: Option<Vec<(IpAddr,u8)>>) -> Result<bool, Error> {
        let addresses = addresses.map(|list| list.into_iter().filter_map(|(ip,bits)| {
            ts_runtime::host_prefix(ip,bits)
        }).collect());
        self.runtime.ask(ts_runtime::HostNetwork(addresses)).await
            .map_err(ts_runtime::Error::from).map_err(Into::into)
    }
""")
    change(runtime, "src/lib.rs", "pub use registry::Registry;", """pub use registry::Registry;
/// Make a checked prefix from the embedding host.
pub fn host_prefix(ip: std::net::IpAddr, bits:u8)->Option<ipnet::IpNet> {
    ipnet::IpNet::new(ip,bits).ok()
}""")

    # smoltcp Socket::close queues a FIN while permitting the receiver to
    # drain. Only Drop is allowed to transfer the handle to pending_closes.
    command = "src/netcore/command/tcp/stream.rs"
    change(stack, command, "    /// Close this connection.", """    /// Queue FIN but keep the read half and handle alive.
    ShutdownWrite,
    /// Close this connection.""")
    change(stack, command, '            Self::Close => f.write_str("Close"),',
           '            Self::ShutdownWrite => f.write_str("ShutdownWrite"),\n            Self::Close => f.write_str("Close"),')
    tcp = "src/netcore/socket_impl/tcp/stream.rs"
    change(stack, tcp, "            TcpStreamCommand::Close => {", """            TcpStreamCommand::ShutdownWrite => {
                self.socket_set.get_mut::<tcp::Socket>(handle.unwrap()).close();
                Response::Ok
            }
            TcpStreamCommand::Close => {""")
    change(stack, "src/netsock/tcp/stream.rs", "    /// Report the local endpoint to which this stream is connected.", """    /// Close just the write direction and keep receiving.
    pub async fn close_write(&self) -> Result<(), netcore::Error> {
        match self.request(tcp::stream::Command::ShutdownWrite).await? {
            Response::Ok => Ok(()),
            _ => Err(netcore::Error::wrong_type()),
        }
    }

    /// Report the local endpoint to which this stream is connected.""")
    # A dropped connecting future owns no TcpStream that can issue Close.
    change(stack, "src/netcore/mod.rs", '            tracing::trace!("caller channel dropped, bail");', """            if matches!(command, Command::TcpStream(tcp::stream::Command::Connect { .. })) {
                if let Some(handle) = handle {
                    self.socket_set.remove(handle);
                }
            }
            tracing::trace!("caller channel dropped, bail");""")
    # Keep TCP sequence numbers and timeout state to ACK retransmitted FINs.
    # Eliminate the two large payload buffers only after the last user dropped
    # the socket and all send/receive payload has been processed.
    change(smol, "src/socket/tcp.rs", "    fn set_state(&mut self, state: State) {", """    /// Reclaim payload capacity of a retired socket, preserving TIME_WAIT.
    pub fn compact_time_wait(&mut self) {
        if self.state == State::TimeWait && self.recv_queue() == 0 && self.send_queue() == 0
            && self.recv_capacity() > 1 {
            self.rx_buffer = SocketBuffer::new(alloc::vec![0_u8; 1]);
            self.tx_buffer = SocketBuffer::new(alloc::vec![0_u8; 1]);
        }
    }

    fn set_state(&mut self, state: State) {""")
    change(stack, tcp, """                let sock = self.socket_set.get::<tcp::Socket>(handle);
                sock.state()""", """                let sock = self.socket_set.get_mut::<tcp::Socket>(handle);
                sock.compact_time_wait();
                sock.state()""")
    change(stack, "src/netcore/mod.rs", """        if changed {
            self.drain_tcp_closes();
        }""", """        if !self.pending_tcp_closes.is_empty() {
            self.drain_tcp_closes();
        }""")

    # During teardown the registry can already be gone when a delayed STUN
    # operation asks for DirectActor. A transport error has no handler error.
    change(runtime, "src/env.rs", "Err(e) => match e.unwrap_err() {",
           "Err(SendError::HandlerError(e)) => match e {")
    change(runtime, "src/env.rs", """                },
            }

            tracing::trace!("in ask: actor not available, wait until register");""", """                },
                Err(e) => return Err(e).with_actor_info(&self.registry),
            }

            tracing::trace!("in ask: actor not available, wait until register");""")
    # Rebinding and shutdown may race a completed STUN request.
    change(runtime, "src/stunner.rs", """                    .await
                    .unwrap();

                return;""", """                    .await
                    .ok();

                return;""")


def shutdown(change, runtime, derp):
    change(runtime, "src/task.rs", """            // The task was never canceled because it was still in the abort handle (the
            // only way this particular task would be canceled), so the error must be due to
            // a panic. Rethrow it here to make it appear as this actor's panic to kameo.
            std::panic::resume_unwind(e.into_panic())""", """            // The host can shut down the runtime while this task is still
            // running. Preserve actual panics, but cancellation is normal.
            if let Ok(payload) = e.try_into_panic() {
                std::panic::resume_unwind(payload)
            }""")
    change(derp, "src/dial.rs", """        // A JoinError is either a cancellation (not the case by inspection) or a task panic.
        // Hence, this unwrap just forwards the inner panic, which is the behavior we want here.
        match task.unwrap() {""", """        let outcome = match task {
            Ok(outcome) => outcome,
            Err(e) if e.is_cancelled() => return Err(Error::Io),
            Err(e) => std::panic::resume_unwind(e.into_panic()),
        };
        match outcome {""")
    change(derp, "src/client.rs", "crate::dial::dial_region_tls(region).await.unwrap()",
           "crate::dial::dial_region_tls(region).await.map_err(|_| Error::Http)?")
    change(derp, "src/client.rs", "let conn = connect(region).await?.unwrap();",
           "let conn = connect(region).await?.ok_or(Error::Http)?;")


def forwarding(change, kameo):
    # The generic Signal -> SendError conversion downcasts the signal to the
    # requested payload and unwraps. A forward requests (M, ReplySender), but
    # the signal stores the two separately, so a forward to a stopped or full
    # mailbox panicked (kameo src/error.rs) instead of returning the error.
    # Reconstitute the pair for the async and the immediate forward.
    file = "src/request/ask.rs"
    change(kameo, file, "impl<A, M> AskRequest<'_, A, M, WithoutRequestTimeout, WithoutRequestTimeout>",
           """fn unsent<A, M>(signal: Signal<A>) -> Option<(M, ReplySender<<A::Reply as Reply>::Value>)>
where
    A: Actor + Message<M>,
    M: Send + 'static,
{
    let Signal::Message { message, reply: Some(sender), .. } = signal else {
        return None;
    };
    let message = message.as_any().downcast::<M>().ok()?;
    Some((*message, ReplySender::new(sender)))
}

impl<A, M> AskRequest<'_, A, M, WithoutRequestTimeout, WithoutRequestTimeout>""")
    change(kameo, file, """        let tx = self.actor_ref.mailbox_sender();
        match self.mailbox_timeout.into() {
            Some(timeout) => {
                tx.send_timeout(signal, timeout).await?;
            }
            None => {
                tx.send(signal).await?;
            }
        }

        Ok(())""", """        use tokio::sync::mpsc::error::SendTimeoutError;
        let tx = self.actor_ref.mailbox_sender();
        let (signal, timed_out) = match self.mailbox_timeout.into() {
            Some(timeout) => match tx.send_timeout(signal, timeout).await {
                Ok(()) => return Ok(()),
                Err(SendTimeoutError::Timeout(signal)) => (signal, true),
                Err(SendTimeoutError::Closed(signal)) => (signal, false),
            },
            None => match tx.send(signal).await {
                Ok(()) => return Ok(()),
                Err(error) => (error.0, false),
            },
        };
        Err(match unsent::<A, M>(signal) {
            Some(pair) if timed_out => SendError::Timeout(Some(pair)),
            Some(pair) => SendError::ActorNotRunning(pair),
            None => SendError::ActorStopped,
        })""")
    change(kameo, file, """        let tx = self.actor_ref.mailbox_sender();
        tx.try_send(signal)?;

        Ok(())""", """        use tokio::sync::mpsc::error::TrySendError;
        let tx = self.actor_ref.mailbox_sender();
        tx.try_send(signal).map_err(|error| {
            let (signal, full) = match error {
                TrySendError::Full(signal) => (signal, true),
                TrySendError::Closed(signal) => (signal, false),
            };
            match unsent::<A, M>(signal) {
                Some(pair) if full => SendError::MailboxFull(pair),
                Some(pair) => SendError::ActorNotRunning(pair),
                None => SendError::ActorStopped,
            }
        })""")


def lifecycle(change, kameo, runtime, sdk):
    # Cancellation during SDK startup must not detach a live runtime.
    change(sdk, "src/lib.rs", "        rt.wait_for_startup_result()", """
        struct StartupGuard<F: FnOnce()>(Option<F>);
        impl<F: FnOnce()> Drop for StartupGuard<F> {
            fn drop(&mut self) {
                if let Some(kill) = self.0.take() { kill(); }
            }
        }
        let mut startup = StartupGuard(Some(|| { rt.kill(); }));
        rt.wait_for_startup_result()""")
    change(sdk, "src/lib.rs", "        Ok(Self {\n            runtime: rt,",
           "        startup.0 = None;\n        drop(startup);\n        Ok(Self {\n            runtime: rt,")

    # Device::shutdown must stop the whole device, not only the actors that
    # the runtime supervises. Background tasks are linked to their owner as
    # siblings (Task::spawn_link: netstack, dataplane, DERP runners).
    #
    # 1. When a supervisor shuts down for good, kameo drops the child's
    #    sibling links unnotified: in the restart path the supervisor notifies
    #    them, but in its final shutdown it no longer does. Notify them here.
    change(kameo, "src/links.rs",
           "                    tokio::spawn(parent_link.notify(parent_id, id, reason, None, None));",
           """                    // The supervisor will not restart us, so it will not
                    // notify our sibblings either. Do it here.
                    self.sibblings = sibblings;
                    self.notify_sibblings(id, &reason);
                    tokio::spawn(parent_link.notify(parent_id, id, reason, None, None));""")
    # 2. A Task promises that its owner dying stops it, but kameo's default
    #    link handling ignores a normal stop or a supervisor shutdown. Before,
    #    a stopped device kept its netstack and dataplane loops running until
    #    the host dropped the executor, which then cancelled them in arbitrary
    #    order while other actors still sent to them.
    change(runtime, "src/task.rs", """    // In case there's a condition where the actor is retained in memory for a while after it's""",
           """    async fn on_link_died(
        &mut self,
        _: WeakActorRef<Self>,
        id: kameo::actor::ActorId,
        reason: ActorStopReason,
    ) -> Result<core::ops::ControlFlow<ActorStopReason>, Self::Error> {
        Ok(core::ops::ControlFlow::Break(if reason.is_normal() {
            ActorStopReason::Normal
        } else {
            ActorStopReason::LinkDied { id, reason: Box::new(reason) }
        }))
    }

    // In case there's a condition where the actor is retained in memory for a while after it's""")
    # 3. The supervisor waits for its children's mailboxes to close, which
    #    happens before their on_stop. PathDiscoverer's on_stop publishes to the
    #    bus, which the host's executor can already have dropped by then.
    change(runtime, "src/path_discoverer.rs", """            .publish(BestPaths(Arc::new(self.best_paths.clone())))
            .await
            .unwrap();""", """            .publish(BestPaths(Arc::new(self.best_paths.clone())))
            .await
            .ok();""")
    # 4. Stop through a shared handle. Device::shutdown consumes the Device,
    #    so a host had to wait for every clone in its forwarding tasks to drop
    #    and leaked a running device when one outlived the wait.
    change(sdk, "src/lib.rs", "impl Device {", """impl Device {
    /// Stop the runtime while other handles may still exist; their requests then fail.
    pub async fn stop(&self, timeout: Duration) -> bool {
        let stopped = async {
            let _ = self.runtime.stop_gracefully().await;
            self.runtime.wait_for_shutdown().await;
        };
        if tokio::time::timeout(timeout, stopped).await.is_err() {
            self.runtime.kill();
            return false;
        }
        true
    }
""")


def network_failures(change, runtime):
    # Keep an established map stream on update failure. Without an initial
    # stream, take the same supervised exit as a failed registration.
    control = "src/control_runner.rs"
    change(runtime, control, "self.with_map_request(false,", "if self.with_map_request(false,")
    change(runtime, control, """        })
        .await
        .unwrap();
    }
}""", """        })
        .await.is_err() {
            tracing::warn!("map request update failed");
        }
    }
}""")
    change(runtime, control, "let reader = self\n            .with_map_request(true,",
           "let Ok(reader) = self\n            .with_map_request(true,")
    change(runtime, control, """            .await
            .unwrap();

        let stream = map_stream(reader)""", """            .await else {
                tracing::warn!("initial map request failed");
                ctx.stop();
                return;
            };

        let stream = map_stream(reader)""")
    change(runtime, control, """                .unwrap()
        {
            tracing::trace!(new_dial_plan""", """                .unwrap_or(false)
        {
            tracing::trace!(new_dial_plan""")
    direct = "src/direct.rs"
    for after in ("self.reachable.insert(addr, ());\n        }\n\n", "self.stun_addr = Some(msg.addr);\n"):
        change(runtime, direct, after + "        self.publish_endpoints().await.unwrap()",
               after + "        let _ = self.publish_endpoints().await;")
    change(runtime, direct, """                    self.tx
                        .send((self.transport_id, DynEndpoint::udp(ep), pkts))
                        .unwrap();""", """                    if self.tx.send((self.transport_id, DynEndpoint::udp(ep), pkts)).is_err() {
                        return;
                    }""")
    # try_unfold ends the receiver on the first Err. Preserve the socket
    # across path changes and rate-limit a persistent receive failure.
    change(runtime, direct, "futures_util::stream::try_unfold((sock, buf),", "futures_util::stream::unfold((sock, buf),")
    change(runtime, direct, """        let mut v = vec![];

        // Batch receive:""", """        let batch = async {
        let mut v = vec![];

        // Batch receive:""")
    change(runtime, direct, "Ok(Some((v.into_iter().into_group_map(), (sock, buf))))", """Ok(v.into_iter().into_group_map())
        }.await;
        if batch.is_err() {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        Some((batch, (sock, buf)))""")
    change(runtime, direct, """        const ACCEPTABLE_ERR: &[io::ErrorKind] = {
            use io::ErrorKind::*;
            &[NetworkDown, NetworkUnreachable, HostUnreachable, TimedOut]
        };

""", "")
    change(runtime, direct, """            Err(e) if ACCEPTABLE_ERR.contains(&e.kind()) => {
                tracing::error!(error = %e, "udp receive error");
            }
            Err(e) => {
                tracing::error!(error = %e, "unrecoverable error, die");
                panic!()
            }""", """            Err(e) => tracing::warn!(error = %e, "udp receive error"),""")


def socket_ownership(change, stack):
    # Drop cannot block the executor on a full queue. Queue the same close
    # asynchronously, retaining its ordering after already submitted work.
    change(stack, "src/netcore/command/request.rs",
           "Ok(_) | Err(flume::TrySendError::Full(_)) => Ok(()),", """Ok(_) => Ok(()),
            Err(flume::TrySendError::Full(request)) => {
                let runtime = tokio::runtime::Handle::try_current().map_err(|_| ChannelClosedError)?;
                let tx = command_tx.clone();
                runtime.spawn(async move { drop(tx.send_async(request).await); });
                Ok(())
            },""")
    # A cancelled bind/connect/accept has no user handle whose Drop would
    # close the new socket. No other failed reply transfers ownership.
    change(stack, "src/netcore/mod.rs", '                    tracing::debug!(resp = ?resp.0, "response channel closed");',
           """                    match resp.0 {
                        Response::TcpStream(tcp::stream::Response::Connected { handle })
                        | Response::TcpListen(tcp::listen::Response::Accepted { handle, .. })
                        | Response::Udp(udp::Response::Bound { handle, .. })
                        | Response::Raw(raw::Response::Opened { handle }) => {
                            self.socket_set.remove(handle);
                        }
                        Response::TcpListen(tcp::listen::Response::Listening { handle }) => {
                            drop(self.process_tcp_listen(tcp::listen::Command::Close { handle }, None));
                        }
                        _ => {}
                    }""")
    change(stack, "src/netcore/socket_impl/tcp/listener.rs",
           'tracing::warn!("half-open socket in unexpected state, dropping");',
           """tracing::warn!("half-open socket in unexpected state, dropping");
                            sock.abort();
                            self.pending_tcp_closes.push(*half_open);""")
    # Each queued connection has two 64 KiB buffers. Bound their combined
    # backlog per listener and keep accepting once the application drains it.
    change(stack, "src/netcore/socket_impl/tcp/listener.rs",
           """                tcp::State::SynReceived => {
                    tracing::trace!("socket pending, not yet established");""",
           """                tcp::State::SynReceived | tcp::State::Established | tcp::State::CloseWait
                    if listener.half_open_queue.len() + listener.accept_queue.len() >= 32 => {
                    sock.abort();
                    self.pending_tcp_closes.push(listener.current_socket_handle);
                }
                tcp::State::SynReceived => {
                    tracing::trace!("socket pending, not yet established");""")
