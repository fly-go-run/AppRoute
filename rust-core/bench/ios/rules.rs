//! Run one phase per process so that lifetime peaks are independent.
use super::*;
use std::{env, time::Instant};

fn measure(label: &str) {
    // The iOS Simulator exports this Darwin API but libc declares it only on macOS.
    unsafe extern "C" {
        fn proc_pid_rusage(pid: i32, flavor: i32, out: *mut libc::rusage_info_v4) -> i32;
    }
    let mut info = unsafe { std::mem::zeroed::<libc::rusage_info_v4>() };
    assert_eq!(
        unsafe { proc_pid_rusage(libc::getpid(), libc::RUSAGE_INFO_V4, &mut info) },
        0
    );
    println!(
        "{label} current={:.2} peak={:.2} MiB",
        info.ri_phys_footprint as f64 / 1048576.,
        info.ri_lifetime_max_phys_footprint as f64 / 1048576.
    );
}

#[test]
#[ignore = "manual Apple rule memory benchmark"]
fn footprint() {
    let home = PathBuf::from(env::var_os("AR_BENCH_HOME").unwrap());
    let phase = env::var("AR_BENCH_PHASE").unwrap();
    let mut sources = vec![];
    for name in ["geosite-cn.txt", "geosite-global.txt"] {
        let url = include_str!("../../../TransparentProxy/RuleSets/manifest.txt")
            .lines()
            .find_map(|s| {
                let mut fields = s.split_whitespace();
                (fields.next()? == name).then(|| fields.next().unwrap())
            })
            .unwrap();
        let set = Set::compile(Definition {
            interval: None,
            behavior: "domain".into(),
            payload: vec![],
            snapshot: Some(url.into()),
        })
        .unwrap();
        let remote = Remote::new(url.into(), "domain".into(), "text".into(), set, None, true);
        let file = remote.cache(&home, name);
        sources.push((remote, file, super::super::snapshot(url).unwrap().1));
    }
    measure("bundled");
    let start = Instant::now();
    if phase != "cold" {
        for (remote, file, _) in &sources {
            assert!(remote.restore(file).is_some());
        }
        measure("restored");
    }
    if phase != "restore" {
        for (remote, file, body) in &sources {
            let (report, set) =
                Remote::prepare(body.to_string(), "domain", "text", Some(file)).unwrap();
            assert!(report["entries"].as_u64().unwrap() > 20_000);
            *remote.value.write().unwrap() = set;
        }
        measure(&phase);
    }
    std::hint::black_box(&sources);
    println!("elapsed={:?}", start.elapsed());
}
