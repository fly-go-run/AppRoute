use crate::{
    engine::State,
    metrics::relay,
    policy::{Exit, Flow},
    wire, Core,
};
use std::{io, sync::Arc, time::Duration};
use tokio::net::{TcpListener, TcpStream};

pub(super) fn start(core: &Core, listener: std::net::TcpListener, socks: bool) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    for worker in &core.workers {
        let _scope = worker.handle.enter();
        let socket = TcpListener::from_std(listener.try_clone()?)?;
        let state = core.state.clone();
        worker.handle.spawn(async move {
            loop {
                match socket.accept().await {
                    Ok((stream, _)) => {
                        let Ok(permit) = state.slots.clone().try_acquire_owned() else {
                            continue;
                        };
                        let state = state.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = if socks {
                                serve_socks(stream, &state).await
                            } else {
                                serve(stream, &state).await
                            };
                        });
                    }
                    Err(err) => {
                        eprintln!("approuted: redirect accept: {err}");
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                }
            }
        });
    }
    Ok(())
}

async fn serve(mut stream: TcpStream, state: &Arc<State>) -> io::Result<()> {
    let local = stream.local_addr()?;
    let dst = socket2::SockRef::from(&stream)
        .original_dst_v4()?
        .as_socket()
        .ok_or(io::ErrorKind::InvalidData)?;
    if dst.port() == 0 || dst == local || (dst.ip().is_loopback() && dst.port() == local.port()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    stream.set_nodelay(true)?;
    let source = stream.peer_addr()?;
    let port = dst.port();
    let mut plan = state.plan(Flow {
        host: &dst.ip().to_string(),
        port,
        source: Some(source),
        in_port: Some(local.port()),
        process: &source.ip().to_string(),
        user: "",
        path: "",
        strict: false,
        udp: false,
        kind: "REDIRECT",
        in_name: "redirect",
    })?;
    if matches!(plan.exit, Exit::Reject | Exit::StrictDenied) && !plan.wants_name() {
        return Ok(());
    }
    let Some(early) = plan.sniff(&mut stream, port, &state.sniff_skips).await else {
        return Ok(());
    };
    let remote = wire::dial(plan, port).await?;
    relay(stream.split(), remote, early, &state.meters).await
}

async fn serve_socks(mut stream: TcpStream, state: &Arc<State>) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let r = tokio::time::timeout(Duration::from_secs(10), wire::request(&mut stream)).await??;
    if !r.socks {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if r.udp {
        return wire::reply(&mut stream, true, 7).await;
    }
    let peer = stream.peer_addr()?;
    let source = std::net::SocketAddr::new(peer.ip().to_canonical(), peer.port());
    let plan = state.plan(Flow {
        host: &r.host,
        port: r.port,
        source: Some(source),
        in_port: Some(stream.local_addr()?.port()),
        process: &source.ip().to_string(),
        user: "",
        path: "",
        strict: false,
        udp: false,
        kind: "SOCKS5",
        in_name: "router-socks",
    })?;
    if matches!(plan.exit, Exit::Reject | Exit::StrictDenied | Exit::Dns) {
        return wire::reply(&mut stream, true, 2).await;
    }
    match wire::dial(plan, r.port).await {
        Ok(remote) => {
            wire::reply(&mut stream, true, 0).await?;
            relay(stream.split(), remote, r.early, &state.meters).await
        }
        _ => wire::reply(&mut stream, true, 5).await,
    }
}
