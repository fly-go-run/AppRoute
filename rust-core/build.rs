// Keep the exact URL-to-snapshot mapping shared with the Go client.
use std::{env, fs, path::PathBuf};
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var_os("CARGO_FEATURE_PROXY").is_none() {
        return;
    }
    let folder = PathBuf::from("../TransparentProxy/RuleSets");
    let manifest = folder.join("manifest.txt");
    println!("cargo:rerun-if-changed={}", manifest.display());
    let mut code = String::from(
        "pub(crate) fn snapshot(url:&str)->Option<(&'static str,&'static str)>{match url {\n",
    );
    for line in fs::read_to_string(&manifest)
        .unwrap()
        .lines()
        .map(str::trim)
        .filter(|s| !s.starts_with('#') && !s.is_empty())
    {
        let mut parts = line.split_whitespace();
        let file = parts.next().unwrap();
        let url = parts.next().unwrap();
        assert!(!file.contains('/') && file.ends_with(".txt"));
        let path = folder.join(file).canonicalize().unwrap();
        println!("cargo:rerun-if-changed={}", path.display());
        let kind = if file.starts_with("geoip-") {
            "ipcidr"
        } else {
            "domain"
        };
        code.push_str(&format!(
            "{url:?}=>Some(({kind:?},include_str!({path:?}))),\n"
        ));
    }
    code.push_str("_=>None}}");
    fs::write(
        PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("snapshots.rs"),
        code,
    )
    .unwrap();
}
