"""RR1e. Run as root inside a disposable Linux VM with iproute2 and nftables.

Every daemon and script runs inside a fresh network namespace. We substitute
paths in copies of the actual deployment scripts, simulate procd and WAN HTTP
status, and use real curl, nft, dnsmasq, nslookup and two copies of the Rust gateway.
"""
import contextlib
import json
import os
from pathlib import Path
from select import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from router_netns import namespace, endpoint, link, WAN

CONFIG = """
home_dir: HOME
inbound: {redir_port: 7894, tproxy_port: 7893, socks_listen: '127.0.0.1:1080'}
controller: {listen: '127.0.0.1:9091', secret: rr1-test, base_path: /approute}
dns: {listen: ':1053', direct_servers: ['198.51.100.2:5353']}
nodes: ['socks5://198.51.100.3:1080#upstream']
use_default_rules: false
rules: ['MATCH,DIRECT']
"""

# Simulate procd spawning the supervisor as a separate process.
INIT = r"""
case "$1" in
    start)
        "$PWD/approuted-run.sh" >> daemon.log 2>&1 </dev/null &
        pid=$!
        echo "$pid" > wrapper.pid
        for i in $(seq 1 160); do
            kill -0 "$pid" 2>/dev/null || break
            [ ! -f approuted.ready ] || exit 0
            sleep 0.1
        done
        exit 1 ;;
    stop)
        [ -f wrapper.pid ] || exit 0
        pid=$(cat wrapper.pid)
        kill -TERM "$pid" 2>/dev/null || :
        for i in $(seq 1 160); do
            if ! kill -0 "$pid" 2>/dev/null || grep -q 'State:.*Z' /proc/"$pid"/status 2>/dev/null; then
                rm -f wrapper.pid
                exit 0
            fi
            sleep 0.1
        done
        exit 1 ;;
esac
"""
DNSMASQ = r"""
if [ -f dnsmasq.pid ]; then
    kill "$(cat dnsmasq.pid)" 2>/dev/null || :
    rm -f dnsmasq.pid
    sleep 0.1
fi
[ -f dnsmasq.d/99-approuted.conf ] || exit 0
dnsmasq -k -u root -C dnsmasq.d/99-approuted.conf -p 53 --no-hosts --pid-file= >> dnsmasq.log 2>&1 </dev/null &
echo $! > dnsmasq.pid
sleep 0.15
"""
CURL = r"""
case "$*" in
    *http://127.0.0.1:*) exec REAL_CURL "$@" ;;
    *baidu.com*) echo 200 ;;
    *generate_204*) if [ -e fail-once ]; then rm fail-once; echo 502; else echo 204; fi ;;
    *api.anthropic.com*) echo 403 ;;
    *) exit 1 ;;
esac
"""


def install(root, scripts, rust):
    def shell(name, body):
        f = root / name
        f.write_text("#!/bin/sh\n" + body)
        f.chmod(0o755)

    for name in ["switch_core.sh", "approuted-run.sh", "nftables.sh"]:
        data = (scripts / name).read_text()
        for old, new in [
            ("/usr/bin/approuted", "approuted"), ("/etc/init.d/approuted", "ap-init"),
            ("/etc/init.d/dnsmasq", "dns-init"), ("/usr/share/approuted/", ""),
            ("/etc/approuted/config.yaml", "gateway.yaml"), ("/var/lock/", ""),
            ("/tmp/approuted", "approuted"), ("/tmp/dnsmasq.d", "dnsmasq.d"),
        ]:
            data = data.replace(old, str(root) + "/" + new)
        shell(name, data)
    shell("curl", CURL.replace("REAL_CURL", shutil.which("curl")))
    shell("tailscale", 'test "$*" = "status --peers=false"\n')
    shell("uci", "exit 1\n")
    shell("logger", "exit 0\n")
    shell("dns-init", DNSMASQ)
    shell("ap-init", INIT)
    shutil.copy2(rust, root / "approuted")
    shutil.copy2(rust, root / "approuted-rs")
    (root / "gateway.yaml").write_text(CONFIG.replace("HOME", str(root / "state")))


def upstream(stop, udp):
    udp.settimeout(0.2)
    while not stop.is_set():
        try:
            q, peer = udp.recvfrom(4096)
        except socket.timeout:
            continue
        end = q.index(b"\x00", 12) + 5
        a = q[end-4:end-2] == b"\x00\x01"
        raw = q[:2] + struct.pack("!5H", 0x8180, 1, int(a), 0, 0) + q[12:end]
        if a:
            raw += struct.pack("!HHHIH", 0xc00c, 1, 1, 30, 4) + socket.inet_aton("198.51.100.2")
        udp.sendto(raw, peer)


def eventually(check, timeout=6):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if check():
            return
        time.sleep(0.1)
    raise AssertionError("condition did not become true")


def exercise(root, ns):
    env = dict(PATH=f"{root}:/usr/sbin:/usr/bin:/sbin:/bin", APPROUTED_LAN_IFACE="lan")
    prefix = ["ip", "netns", "exec", ns]
    opts = dict(env=env, cwd=root)

    def run(*args, ok=True):
        r = subprocess.run(prefix + list(args), **opts, capture_output=True, text=True, timeout=90)
        assert (r.returncode == 0) == ok, (args, r.returncode, r.stdout, r.stderr)
        return r.stdout

    def api(path, port=9091, verb="GET", data=None):
        args = ["curl", "-fsS", "--max-time", "4", "-X", verb, "-H", "Authorization: Bearer rr1-test"]
        if data:
            args += ["-d", json.dumps(data)]
        body = run(*args, f"http://127.0.0.1:{port}/approute{path}")
        return json.loads(body) if body else None

    def files():
        return {f: f.read_bytes() for f in (root / "state").rglob("*") if f.is_file()}

    rust = ["./approuted-rs", "-config", "gateway.yaml"]
    live = root / "approuted"
    config = root / "gateway.yaml"
    cfg = config.read_text()
    for bad in [cfg.replace("7893", "7895"), cfg.replace(":1053", "127.0.0.1:1053"),
                cfg.replace("9091", "9092"), cfg.replace("7894", "7894, fwmark: 1234")]:
        config.write_text(bad)
        run(*rust, "-prepare-openwrt", ok=False)
    config.write_text(cfg)
    run(*rust, "-shadow", "-dns-mode-file", "forbidden", ok=False)
    assert not (root / "forbidden").exists()
    run(*rust, "-prepare-openwrt")
    assert not (root / "approuted.ready").exists()
    run("nft", "list", "table", "inet", "approuted", ok=False)

    # A sentinel in the real set would be lost on any shadow flush.
    run("nft", "add", "table", "inet", "approuted")
    run("nft", "add", "set", "inet", "approuted", "node_bypass_v4", "{ type ipv4_addr; }")
    run("nft", "add", "element", "inet", "approuted", "node_bypass_v4", "{ 192.0.2.77 }")
    for home in [root / "state", root / "state/rust"]:
        (home / "outbound-mode").write_text("rule\n")
        (home / "availability.json").write_text("{}\n")
    before = files()
    routes = run("ip", "rule", "show")
    with subprocess.Popen(prefix + rust + ["-shadow"], **opts, stdout=subprocess.PIPE) as shadow:
        try:
            assert select([shadow.stdout], [], [], 10)[0]
            line = shadow.stdout.readline().decode()
            assert "shadow ready" in line, line
            private = Path(line.split("state ")[1].rstrip(")\n"))
            assert private.is_dir() and private.stat().st_mode & 0o777 == 0o700
            assert api("/router/config", 29091)["shadow"]
            run(*rust, "-probe-dns", "21053")
            run("curl", "-s", "--socks5-hostname", "127.0.0.1:21080", "--max-time", "4",
                "http://127.0.0.1:29091/ui")
            api("/router/mode", 29091, "PUT", {"mode": "direct"})
            api("/reload", 29091, "POST")
            shadow.send_signal(signal.SIGHUP)
            time.sleep(2.2)
            assert api("/router/config", 29091)["outboundMode"] == "direct"
            assert "192.0.2.77" in run("nft", "list", "set", "inet", "approuted", "node_bypass_v4")
            assert before == files() and routes == run("ip", "rule", "show")
            assert not (root / "approuted.ready").exists()
            assert not (root / "dnsmasq.d/99-approuted.conf").exists()
            run("curl", "-fsS", "--max-time", "1", "http://127.0.0.1:9091/", ok=False)
        finally:
            shadow.terminate()
            shadow.wait(5)
        assert shadow.returncode == 0 and not private.exists()
    run("nft", "delete", "table", "inet", "approuted")
    print("RR1e: preflight and isolated shadow including mode, DNS, SOCKS, HUP and reload passed", flush=True)

    ready = root / "approuted.ready"
    try:
        run("./ap-init", "start")
        assert ready.exists() and (root / "dnsmasq.d/99-approuted.conf").exists()
        # The official instance must stay online during a shadow run.
        wrapper_before = (root / "wrapper.pid").read_text()
        with subprocess.Popen(prefix + rust + ["-shadow"], **opts, stdout=subprocess.PIPE) as peer:
            try:
                assert select([peer.stdout], [], [], 10)[0] and b"shadow ready" in peer.stdout.readline()
                assert api("/router/config", 29091)["shadow"]
                assert not api("/router/config").get("shadow")
                run(*rust, "-probe-dns", "21053")
                run(*rust, "-probe-dns", "53")
            finally:
                peer.terminate()
                peer.wait(5)
        config.write_text(cfg.replace("7893", "7895"))
        run("./switch_core.sh", "rust", ok=False)
        assert ready.exists() and (root / "wrapper.pid").read_text() == wrapper_before
        config.write_text(cfg)
        (root / "fail-once").touch()
        assert "ROLLBACK_COMPLETE" in run("./switch_core.sh", "rust", ok=False)
        assert not live.is_symlink() and ready.exists()
        assert (root / "approuted-backup").read_bytes() == live.read_bytes()
        assert "CORE_HEALTHY_OK rust" in run("./switch_core.sh", "rust")
        assert live.resolve() == root / "approuted-rs"
        for path in ["/", "/ui", "/ui/index.html", "/approute/", "/approute/ui/", "/approute/ui/index.html"]:
            assert "AppRoute" in run("curl", "-fsS", "http://127.0.0.1:9091" + path)
        assert "401" in run("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                            "http://127.0.0.1:9091/approute/metrics")
        wrapper = int((root / "wrapper.pid").read_text())
        # Change a live DNS setting while retaining the startup DNS mode.
        config.write_text(cfg.replace("listen: ':1053'", "listen: ':1053', filter_aaaa: false, mode: fake-ip"))
        os.kill(wrapper, signal.SIGHUP)
        eventually(lambda: not api("/router/config")["filterAAAA"])
        assert api("/router/config")["dnsMode"] == "real-ip" and ready.exists()
        config.write_text(cfg)
        assert "CORE_HEALTHY_OK backup" in run("./switch_core.sh", "backup")
        assert live.resolve() == root / "approuted-backup"
        assert "CORE_HEALTHY_OK rust" in run("./switch_core.sh", "rust")
        wrapper = (root / "wrapper.pid").read_text().strip()
        pids = []
        for exe in Path("/proc").glob("[0-9]*/exe"):
            with contextlib.suppress(FileNotFoundError, PermissionError):
                if exe.samefile(live):
                    pids.append(exe.parent)
        assert len(pids) == 1, pids
        assert (pids[0] / "stat").read_text().split()[3] == wrapper
        daemon = int(pids[0].name)
        os.kill(daemon, signal.SIGKILL)
        eventually(lambda: not ready.exists() and not (root / "dnsmasq.d/99-approuted.conf").exists())
        run("nft", "list", "table", "inet", "approuted", ok=False)
        assert "0x50005734" not in run("ip", "rule", "show")
        print("RR1e: Rust upgrade, rollback, HUP, supervisor activation and crash cleanup passed")
    finally:
        run("./ap-init", "stop")


def main():
    if not __debug__ or len(sys.argv) != 3:
        raise SystemExit("router_deploy.py DEPLOY_R66S RUST_BIN (enable assertions)")
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        root = Path(tmp)
        install(root, *map(Path, sys.argv[1:]))
        ns, peer = [namespace(stack, n) for n in ("deploy", "up")]
        link(ns, "wan", peer, WAN, "198.51.100.2")
        sock = endpoint(stack, peer, socket.SOCK_DGRAM)
        sock.bind(("198.51.100.2", 5353))
        stop = threading.Event()
        t = threading.Thread(target=upstream, args=(stop, sock), daemon=True)
        t.start()
        try:
            exercise(root, ns)
        except BaseException:
            for name in ("daemon.log", "dnsmasq.log"):
                if (root / name).exists():
                    print((root / name).read_text()[-2400:], file=sys.stderr)
            raise
        finally:
            stop.set()
            t.join(1)


if __name__ == "__main__":
    main()
