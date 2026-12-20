#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    match approute_rust::router::run(std::env::args_os().skip(1)) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("approuted: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("approuted requires Linux");
    std::process::exit(1);
}
