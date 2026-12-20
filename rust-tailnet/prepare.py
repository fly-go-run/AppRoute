"""Materialize the pinned SDK's peer-list extension in target/, never in CARGO_HOME."""
import hashlib
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import sys
sys.dont_write_bytecode = True
from sdk import transport, guard, control as control_patch

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "target" / "sdk"
os.chdir(ROOT)
OUT.mkdir(parents=True, exist_ok=True)


def write(path, text):
    if path.exists() and path.read_text() == text:
        return
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as f:
        f.write(text)
    os.replace(f.name, path)


def change(base, name, old, new):
    file = base / name
    src = file.read_text()
    if src.count(old) != 1:
        raise ValueError(f"unsupported SDK revision in {name}")
    write(file, src.replace(old, new))


def extend(runtime, sdk, control):
    # Logout is a signed re-registration with an expiry in the past. Keep
    # normal registration unchanged and never log a request or response body.
    change(control, "src/client/mod.rs", "pub use register::{RegistrationError, register};",
           "pub use register::{RegistrationError, register, expire};")
    file = "src/client/register.rs"
    change(control, file, "#[tracing::instrument(skip_all, fields(%control_url))]", "#[tracing::instrument(skip_all)]")
    change(control, file, "pub async fn register(", """pub async fn expire(
    config: &crate::Config,
    keys: &ts_keys::NodeState,
    connection: &Http2<BytesBody>,
) -> Result<(), RegistrationError> {
    send(true, config, &config.server_url, None, None, keys, connection).await
}

#[allow(clippy::too_many_arguments)]
async fn send(
    expire: bool,""")
    change(control, file, "        ephemeral: config.ephemeral,", """        ephemeral: config.ephemeral,
        expiry: expire.then(|| chrono::Utc::now() - chrono::Duration::seconds(1)),""")
    change(control, file, "    if !register_resp.machine_authorized {", """    if !register_resp.error.is_empty() {
        return Err(RegistrationError::Internal(InternalErrorKind::Http));
    }
    if expire && register_resp.auth_url.is_empty() {
        return Ok(());
    }
    if register_resp.node_key_expired && register_resp.auth_url.is_empty() {
        return Err(RegistrationError::Internal(InternalErrorKind::Http));
    }
    if !register_resp.auth_url.is_empty() || !register_resp.machine_authorized {""")
    change(control, file, "        %body,\n", "")
    change(control, file, "    tracing::trace!(registration_response_body = %body);", "")
    change(control, file, "        let body = core::str::from_utf8(&body).unwrap_or(\"<invalid utf8>\");\n        tracing::error!(%body, %status, \"registration failed\");",
           '        tracing::error!(%status, "registration failed");')
    change(control, file, "/// Send a request to the control server to register this device.", """/// Register a device, following a pending browser authorization when supplied.
pub async fn register(
    config: &crate::Config,
    url: &Url,
    auth_key: Option<&str>,
    followup: Option<Url>,
    keys: &ts_keys::NodeState,
    connection: &Http2<BytesBody>,
) -> Result<(), RegistrationError> {
    send(false, config, url, auth_key, followup, keys, connection).await
}

/// Expire the current node key.""")

    # A control server may include the same DERP directory on every map.
    # Publishing a fresh latency triggers another map. Break that feedback
    # loop without delaying directory changes or a new session after rebind.
    source = "src/derp_latency.rs"
    change(runtime, source, "    env: Env,", """    env: Env,
    last: Option<(ts_control::DerpMap, std::time::Instant)>,""")
    change(runtime, source, "Ok(Self { env })", "Ok(Self { env, last: None })")
    change(runtime, source, '        tracing::trace!("new derp map: beginning measurement");', """        if self.last.as_ref().is_some_and(|(previous, at)| {
            previous == derp_map && at.elapsed() < std::time::Duration::from_secs(60)
        }) {
            return;
        }
        self.last = Some((derp_map.clone(), std::time::Instant::now()));""")
    # Upstream Device offers single-peer lookups but no enumeration. Expose
    # the same authenticated PeerDb for the UI and the read-only DNS cache.
    change(runtime, "src/peer_tracker/peer_db.rs", "impl PeerDb {", """impl PeerDb {
    pub(super) fn snapshot(&self) -> Vec<Node> {
        self.peers.values().cloned().collect()
    }
""")
    change(runtime, "src/peer_tracker/mod.rs", "        /// Lookup a peer by name.", """        /// Snapshot for the embedding host.
        #[message]
        pub fn peer_snapshot(&self) -> Vec<Node> { self.peer_db.snapshot() }

        /// Lookup a peer by name.""")
    change(runtime, "src/lib.rs", "    peer_tracker::PeerByName,", """    peer_tracker::PeerSnapshot,
    peer_tracker::PeerByName,""")
    change(sdk, "src/lib.rs", "impl Device {", """impl Device {
    /// Bind the host's reserved source port instead of a random unchecked port.
    pub async fn tcp_from(&self, local: SocketAddr, remote: SocketAddr) -> Result<netstack::TcpStream, Error> {
        self.channel.tcp_connect(local, remote).await.map_err(Into::into)
    }

    /// Snapshot of the local control-plane peer set.
    pub async fn peer_snapshot(&self) -> Result<Vec<NodeInfo>, Error> {
        self.runtime.ask(ts_runtime::PeerSnapshot).await
            .map_err(ts_runtime::Error::from).map_err(Into::into)
    }
""")
    change(runtime, "src/control_runner.rs", 'tracing::warn!(auth_url = %u, "machine not authorized");',
           'tracing::debug!("waiting for browser authorization");')


# Fetch the transport archive alone, before resolving the SDK. The lockfile
# records the patched path package, so Cargo never resolves its old equality crate.
TRANSPORT_SHA256 = "dc61276c5ea0d0c9b88f0ef376fca414ca5d7fd56fc409e1d7248b8065c5dbdc"


def endpoint_equality(base):
    change(base, "Cargo.toml", '[dependencies.dyn-eq]\nversion = "0.1"\n', '')
    source = "src/endpoint.rs"
    change(base, source, "use dyn_eq::DynEq;\n", "")
    change(base, source, "Any + DynEq + private::Sealed", "Any + private::Sealed")
    change(base, source, "T: DynEq + Ord + 'static", "T: Ord + 'static")
    change(base, source, "dyn_eq::eq_trait_object!(Endpoint);", """
// DynOrd compares concrete endpoints and returns None across types.
// Keep equality consistent with DynEndpoint::cmp, including borrowed endpoints.
impl PartialEq for dyn Endpoint + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.dyn_cmp(other) == Some(Ordering::Equal)
    }
}
impl Eq for dyn Endpoint + '_ {}""")


def prepare():
    manifest = (ROOT / "Cargo.toml").read_text()
    lock = (ROOT / "Cargo.lock").read_text()
    digest = hashlib.sha256(Path(__file__).read_bytes() + lock.encode())
    for path in sorted((ROOT / "sdk").glob("*.*")):
        if path.suffix in (".py", ".rs"):
            digest.update(path.read_bytes())
    fingerprint = digest.hexdigest()[:16]
    base = OUT / fingerprint
    crates = dict.fromkeys(("ts_runtime", "tailscale", "ts_derp", "ts_control", "ts_control_serde", "ts_netstack_smoltcp"), "0.7.1")
    crates["ts_transport"] = "0.7.1"
    crates["smoltcp"] = "0.14.0"
    crates["ts_tunnel"] = "0.7.1"
    crates["kameo"] = "0.21.1"
    if not base.is_dir():
        import re
        cache = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry/cache"
        with tempfile.TemporaryDirectory(dir=OUT) as tmp:
            # Bootstrap the local transport patch first. All subsequent
            # downloads use the same patch and locked graph as the build.
            for name in ["ts_transport", *(n for n in crates if n != "ts_transport")]:
                version = crates[name]
                archive = f"{name}-{version}"
                if name == "ts_transport":
                    checksum = TRANSPORT_SHA256
                else:
                    spec = re.search(r'name = "' + name + r'"\nversion = "' + re.escape(version) +
                                     r'"\nsource = "[^"]+"\nchecksum = "([0-9a-f]+)"', lock)
                    checksum = spec.group(1)
                sources = list(cache.glob(f"*/{archive}.crate"))
                if not sources:
                    if name == "ts_transport":
                        # Keep Cargo from resolving the enclosing project before
                        # its local transport patch exists.
                        with tempfile.TemporaryDirectory() as isolated:
                            subprocess.run(["cargo", "info", f"{name}@{version}"], cwd=isolated,
                                           stdout=subprocess.DEVNULL, check=True)
                    else:
                        patch = f'patch.crates-io.ts_transport.path="{tmp}/ts_transport"'
                        subprocess.run(["cargo", "fetch", "--config", patch, "--locked",
                                        "--target", sys.argv[1]], check=True)
                    sources = list(cache.glob(f"*/{archive}.crate"))
                path = next(p for p in sources if hashlib.sha256(p.read_bytes()).hexdigest() == checksum)
                with tarfile.open(path, "r:gz") as f:
                    for member in f:
                        if not member.isfile() or not member.name.startswith(archive + "/") or ".." in Path(member.name).parts:
                            raise ValueError("unexpected SDK archive entry")
                        f.extract(member, tmp)
                (Path(tmp) / archive).rename(Path(tmp) / name)
                if name == "ts_transport":
                    endpoint_equality(Path(tmp) / name)
            extend(Path(tmp) / "ts_runtime", Path(tmp) / "tailscale", Path(tmp) / "ts_control")
            control_patch.wire(change, Path(tmp)/"ts_control_serde", Path(tmp)/"ts_control", Path(tmp)/"ts_runtime")
            control_patch.apply(change, Path(tmp)/"tailscale", Path(tmp)/"ts_runtime", Path(tmp)/"ts_control")
            guard.apply(change, Path(tmp)/"tailscale", Path(tmp)/"ts_runtime", Path(tmp)/"ts_control")
            transport.aead(change, Path(tmp) / "ts_tunnel")
            transport.forwarding(change,Path(tmp)/"kameo")
            transport.shutdown(change, Path(tmp)/"ts_runtime",Path(tmp)/"ts_derp")
            transport.lifecycle(change, *(Path(tmp) / c for c in ("kameo","ts_runtime","tailscale")))
            transport.apply(change, *(Path(tmp) / c for c in ("tailscale","ts_runtime","ts_netstack_smoltcp","smoltcp")))
            # Cargo tracks workspace-relative paths. Include the revision in
            # each dependency path to invalidate old lab AND shipping variants.
            for name in crates:
                (Path(tmp)/name).rename(Path(tmp)/f"{name}-{fingerprint}")
            if not base.exists():
                os.rename(tmp, base)
    manifest = manifest.replace("[lib]", '[lib]\npath = "../../../src/lib.rs"')
    manifest = manifest.replace('"../rust-core"', '"../../../../rust-core"')
    manifest += "\n[patch.crates-io]\n"
    for name in crates:
        manifest += f'{name} = {{ path = "{name}-{fingerprint}" }}\n'
    parts = lock.split("[[package]]")
    for i, part in enumerate(parts):
        if part.startswith('\nname = "ts_tunnel"\nversion = "0.7.1"\n'):
            part = part.replace(' "rand 0.10.5",', ' "rand 0.10.5",\n "ring",')
        if any(part.startswith(f'\nname = "{n}"\nversion = "{v}"\n') for n,v in crates.items()):
            parts[i] = "".join(s for s in part.splitlines(True) if not s.startswith(("source =", "checksum =")))
    write(base / "Cargo.toml", manifest)
    write(base / "Cargo.lock", "[[package]]".join(parts))
    print(base / "Cargo.toml")


if __name__ == "__main__":
    prepare()
