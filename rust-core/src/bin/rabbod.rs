#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if let Some(status) = rabbo_rust::router::ctl(&args) {
        return status.into();
    }
    match rabbo_rust::router::run(args.into_iter()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rabbod: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("rabbod requires Linux");
    std::process::exit(1);
}
