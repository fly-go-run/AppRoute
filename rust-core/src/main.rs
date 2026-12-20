use approute_rust::Core;
use std::{env, fs, process::ExitCode};

fn run() -> Result<(), String> {
    let mut args = env::args_os().skip(1).peekable();
    let check = args.peek().is_some_and(|s| s == "--check");
    if check {
        args.next();
    }
    let device = if !check && args.peek().is_some_and(|s| s == "--tun-fd") {
        use std::os::fd::{FromRawFd, OwnedFd};
        args.next();
        let fd = args
            .next()
            .and_then(|s| s.to_str()?.parse::<i32>().ok())
            .filter(|n| *n >= 3)
            .ok_or("invalid TUN descriptor")?;
        // Duplicate before reading config or starting workers, so a stale
        // number cannot alias a descriptor opened by the runtime.
        let owned = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        if owned < 0 {
            return Err("cannot duplicate TUN descriptor".into());
        }
        Some(unsafe { OwnedFd::from_raw_fd(owned) })
    } else {
        None
    };
    let path = args
        .next()
        .ok_or("usage: approute-rs [--check | --tun-fd FD] CONFIG")?;
    if args.next().is_some() {
        return Err("unexpected argument".into());
    }
    let read = || fs::read_to_string(&path).map_err(|_| "cannot read configuration".to_string());
    if check {
        Core::validate(&read()?)?;
        println!("OK");
        return Ok(());
    }
    let core = Core::start(&read()?)?;
    core.set_reload_path(std::path::PathBuf::from(&path))?;
    let mut management = false;
    if let Ok(port) = env::var("APPROUTE_CONTROLLER_PORT") {
        let key =
            env::var("APPROUTE_CONTROLLER_SECRET").map_err(|_| "missing controller secret")?;
        let bound = core
            .listen(port.parse().map_err(|_| "invalid controller port")?, &key)
            .map_err(|_| "controller unavailable")?;
        management = true;
        println!("CONTROLLER READY 127.0.0.1:{bound}");
    }
    use std::os::fd::AsFd;
    let session = device
        .as_ref()
        .map(|d| core.attach_fd(d.as_fd(), 1500, "", "", false))
        .transpose()
        .map_err(|_| "cannot attach nonblocking TUN descriptor")?;
    if session.is_some() {
        println!("TUN READY");
    } else if core.port() != 0 {
        println!("READY 127.0.0.1:{}", core.port());
    } else if let Some(dns) = core.dns_listen() {
        println!("DNS READY {dns}");
    } else if !management {
        return Err("set mixedPort or dns.listenPort for standalone use".into());
    }
    core.wait(|| match read().and_then(|s| core.apply(&s)) {
        Ok(()) => eprintln!("configuration applied"),
        Err(e) => eprintln!("keeping old configuration: {e}"),
    })
    .map_err(|_| "signal handler unavailable".into())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
