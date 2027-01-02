"""Run the real Linux rabbod through REDIRECT in RR1's three disposable netns."""
import contextlib
import json
import os
from pathlib import Path
from select import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile

from router_netns import CLIENT, SERVER, WAN, endpoint, ip, link, namespace, rules

NODE = "198.51.100.3"
CONFIG = """
inbound: {redir_port: 7894, workers: 2, max_flows: 2048, fwmark: 0x50005733}
controller: {listen: '127.0.0.1:19091', secret: netns}
dns:
  listen: '127.0.0.1:11053'
  direct_servers: ['198.51.100.2:5353']
  reverse_map_ttl: 1m30s
nodes:
  - 'socks5://198.51.100.3:1080#upstream'
  - 'hysteria2://fixture@198.51.100.3:8443?sni=node.test#quic'
  - 'hysteria2://fixture@198.51.100.3:8444?sni=node.test&obfs=salamander&obfs-password=example#hy'
devices:
  - {cidr: 192.0.2.3, name: tv, direct: true}
  - {cidr: 192.0.2.4, name: locked, strict: true}
use_default_rules: false
rules:
  - DOMAIN,via.test,upstream
  - DOMAIN,allow.test,DIRECT
  - DOMAIN,mapped.test,DIRECT
  - DOMAIN,baidu.com,DIRECT
  - AND,((SRC-IP-CIDR,192.0.2.2/32),(DST-PORT,18080)),DIRECT
  - MATCH,REJECT
"""


def read(s, n):
    data = b""
    while len(data) < n:
        part = s.recv(n - len(data))
        assert part, "unexpected EOF"
        data += part
    return data


def event(process, expected):
    # Other lines may come first: the monitor reports the network in its own time.
    seen = ""
    while expected not in seen:
        assert select([process.stderr], [], [], 10)[0], "timed out waiting for " + expected + " after " + seen
        line = process.stderr.readline().decode()
        assert line, seen
        seen += line


def dns(stack, ns, upstream, tcp):
    # Mock the direct resolver and require a marked TCP retry after truncation.
    question = b"\x06mapped\x04test\x00\x00\x01\x00\x01"
    query = struct.pack("!6H", 42, 256, 1, 0, 0, 0) + question
    app = endpoint(stack, ns, socket.SOCK_DGRAM)
    app.connect(("127.0.0.1", 11053))
    app.send(query)
    q, peer = upstream.recvfrom(1024)
    assert q[12:] == question
    upstream.sendto(q[:2] + b"\x83\x80" + q[4:], peer)
    with tcp.accept()[0] as remote:
        remote.settimeout(3)
        q = read(remote, int.from_bytes(read(remote, 2), "big"))
        assert q[12:] == question
        answer = q[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + question
        answer += struct.pack("!HHHIH", 0xc00c, 1, 1, 45, 4) + socket.inet_aton(SERVER[0])
        remote.sendall(struct.pack("!H", len(answer)) + answer)
    assert app.recv(1024).endswith(socket.inet_aton(SERVER[0]))


def exercise(stack, client, router, upstream, binary, home):
    config = home / "test.yaml"
    config.write_text(CONFIG)
    command = ["ip", "netns", "exec", router, binary, "-config", str(config)]
    subprocess.run(command + ["-check"], check=True)
    assert subprocess.check_output(command + ["-print-dns-mode"]).strip() == b"real-ip"
    for bad in [CONFIG.replace("198.51.100.2:5353", "127.0.0.1:53"),
                CONFIG.replace("7894", "7894, tproxy_port: 11053"),
                CONFIG.replace("7894", "7894, ipv6: true"),
                CONFIG.replace("7894", "7894, udp_limits: {routes: 0}"),
                CONFIG.replace("7894", "7894, udp_limits: {queue_bytes: 268435457}"),
                CONFIG.replace("0x50005733", "0x50005734")]:
        config.write_text(bad)
        assert subprocess.run(command + ["-check"], capture_output=True).returncode != 0
    config.write_text(CONFIG)

    def listen(address):
        s = endpoint(stack, upstream, socket.SOCK_STREAM)
        s.bind(address)
        s.listen()
        return s

    raw = listen(SERVER)
    http = listen((SERVER[0], 8080))
    mapped = listen((SERVER[0], 9090))
    quic = [endpoint(stack, upstream, socket.SOCK_DGRAM) for _ in range(2)]
    for port, s in enumerate(quic, 8443):
        s.bind((NODE, port))
    node = listen((NODE, 1080))
    bypass = listen((NODE, 1081))
    # This address only enters the bypass set via bootstrap DNS.
    domain_peer = listen(("198.51.100.4", 1081))
    udp = endpoint(stack, upstream, socket.SOCK_DGRAM)
    udp.bind((SERVER[0], 5353))
    tcp = listen((SERVER[0], 5353))

    def connect(address, src=CLIENT):
        s = endpoint(stack, client, socket.SOCK_STREAM)
        s.bind((src, 0))
        s.connect(address)
        return s

    def check(listener, payload, src=CLIENT, proxied=False):
        with connect(listener.getsockname(), src) as app:
            app.sendall(payload)
            with (node if proxied else listener).accept()[0] as remote:
                remote.settimeout(3)
                assert remote.getpeername()[0] == WAN
                if proxied:
                    assert read(remote, 3) == b"\x05\x01\x00"
                    remote.sendall(b"\x05\x00")
                    assert read(remote, 5) == b"\x05\x01\x00\x03\x08"
                    assert read(remote, 10) == b"via.test" + struct.pack("!H", 8080)
                    remote.sendall(b"\x05\x00\x00\x01" + bytes(6))
                assert read(remote, len(payload)) == payload
                remote.sendall(b"ack")
                assert read(app, 3) == b"ack"

    def denied(listener, src):
        with connect(listener.getsockname(), src) as app:
            with contextlib.suppress(ConnectionResetError):
                assert app.recv(1) == b""
        assert not select([listener], [], [], 0.1)[0]

    # Occupied REDIRECT must prevent controller readiness.
    with endpoint(stack, router, socket.SOCK_STREAM) as blocker:
        blocker.bind(("", 7894))
        blocker.listen()
        result = subprocess.run(command, timeout=5, capture_output=True)
        assert result.returncode != 0 and b"REDIRECT" in result.stderr and not result.stdout
    mode = home / "mode"
    with subprocess.Popen(command + ["-dns-mode-file", str(mode)], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, bufsize=0) as daemon:
        try:
            assert select([daemon.stdout], [], [], 10)[0]
            ready = daemon.stdout.readline()
            assert b"ready" in ready, daemon.stderr.readline()
            assert mode.read_text().strip() == "real-ip"
            with endpoint(stack, router, socket.SOCK_STREAM) as ctrl:
                ctrl.connect(("127.0.0.1", 19091))
                ctrl.sendall(b"GET /version HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer netns\r\n\r\n")
                assert b"200" in ctrl.recv(1024)
            def ctl(*words, **env):
                done = subprocess.run(["ip", "netns", "exec", router, binary, "ctl", *words], capture_output=True,
                                      timeout=40, env={**os.environ, "RABBOD_CONF": str(config), **env})
                assert not done.stderr, done.stderr
                return done.returncode, json.loads(done.stdout)

            # The automatic group probes the same SOCKS node at startup.
            with node.accept()[0] as health:
                health.settimeout(3)
                assert read(health, 3) == b"\x05\x01\x00"
            for s in quic:
                data, peer = s.recvfrom(4096)
                assert len(data) >= 1200 and peer[0] == WAN
            check(raw, b"plain\x00data")
            check(http, b"GET / HTTP/1.1\r\nHost: allow.test\r\n\r\n")
            check(http, b"GET / HTTP/1.1\r\nHost: via.test\r\n\r\n", proxied=True)
            check(bypass, b"bypass")
            denied(bypass, "192.0.2.4")
            denied(mapped, CLIENT)
            check(mapped, b"device", "192.0.2.3")
            with subprocess.Popen(command + ["-probe-dns", "11053"]) as probe:
                query, peer = udp.recvfrom(1024)
                response = query[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + query[12:]
                response += struct.pack("!HHHIH", 0xc00c, 1, 1, 45, 4)
                udp.sendto(response + socket.inet_aton("198.51.100.10"), peer)
                assert probe.wait(4) == 0
            dns(stack, router, udp, tcp)
            check(mapped, b"remembered")
            # AG1: the command for agents, asking the running daemon.
            code, status = ctl("status")
            assert code == 0 and status["data"]["core"] == "running" and not status["data"]["on"], status
            code, rows = ctl("devices")
            assert [d["name"] for d in rows["data"]["items"]] == ["tv", "locked"], rows
            with connect(SERVER) as app, raw.accept()[0]:
                code, rows = ctl("connections", "--device", CLIENT)
                assert code == 0 and rows["data"]["total"] >= 1, rows
                assert rows["data"]["items"][0]["host"] == "mapped.test", rows
                del app
            code, why = ctl("why", SERVER[0] + ":%d" % SERVER[1], "--device", "locked")
            assert code == 0 and why["data"]["verdict"].startswith("blocked"), why
            code, why = ctl("why", "%s:%d" % SERVER, "--device", "tv")
            with raw.accept()[0] as remote:
                assert remote.getpeername()[0] == WAN
            assert why["data"]["verdict"] == "reachable" and why["data"]["route"]["chain"] == ["DIRECT"], why
            code, why = ctl("why", "allow.test:5353", "--udp")
            assert code == 0 and why["data"]["verdict"] == "preview_only", why
            code, error = ctl("test", "nothing")
            assert code == 1 and error["error"]["code"] == "not_found", error
            code, error = ctl("status", RABBOD_CTRL_PORT="19099")
            assert code == 3 and error["error"]["code"] == "not_running", error
            code, error = ctl("status", RABBOD_CONF="/nonexistent")
            assert code == 3 and error["error"]["code"] == "config_unreadable", error
            assert NODE not in json.dumps([ctl(c) for c in ("nodes", "groups", "rules", "subs")])
            # Keep both endpoints open, then transfer through every flow.
            # Exceed the normal standalone core limit (1024) in the router.
            with contextlib.ExitStack() as batch:
                flows = []
                for _ in range(1050):
                    app = endpoint(batch, client, socket.SOCK_STREAM)
                    app.connect(SERVER)
                    remote = batch.enter_context(raw.accept()[0])
                    remote.settimeout(3)
                    flows.append((app, remote))
                for app, remote in flows:
                    remote.sendall(b"x")
                    assert read(app, 1) == b"x"
            config.write_text("invalid: true\n")
            daemon.send_signal(signal.SIGHUP)
            event(daemon, "keeping previous")
            check(raw, b"old")
            config.write_text(CONFIG.replace("direct: true", "policy: REJECT"))
            daemon.send_signal(signal.SIGHUP)
            event(daemon, "reloaded")
            denied(mapped, "192.0.2.3")
        finally:
            daemon.terminate()
            try:
                daemon.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon.kill()
                raise
        assert daemon.returncode == 0

    # New daemon with just a named node. The startup probe and bypass resolver
    # can issue concurrent requests. Do not rely on lookup order or cache hits.
    domain_config = CONFIG[:CONFIG.index("nodes:")] + """
nodes: ['socks5://node.test:1080#name']
use_default_rules: false
rules: ['MATCH,REJECT']
"""
    config.write_text(domain_config)
    with subprocess.Popen(command, stdout=subprocess.PIPE, bufsize=0) as named:
        try:
            answers = 0
            while True:
                ready = select([udp, named.stdout], [], [], 8)[0]
                assert ready, "node bootstrap timed out"
                if named.stdout in ready:
                    assert b"ready" in named.stdout.readline()
                    break
                packet, peer = udp.recvfrom(1024)
                assert packet[12:-4] == b"\x04node\x04test\x00"
                ipv4 = packet[-4:-2] == b"\x00\x01"
                answer = packet[:2] + struct.pack("!5H", 0x8180, 1, int(ipv4), 0, 0) + packet[12:]
                if ipv4:
                    answer += struct.pack("!HHHIH", 0xc00c, 1, 1, 45, 4)
                    answer += socket.inet_aton("198.51.100.4")
                    answers += 1
                udp.sendto(answer, peer)
            assert answers
            check(domain_peer, b"bootstrap bypass")
        finally:
            named.terminate()
            named.wait(5)
        assert named.returncode == 0


def main():
    if not __debug__:
        raise SystemExit("Enable Python assertions")
    with contextlib.ExitStack() as stack:
        client, router, upstream = [namespace(stack, suffix) for suffix in ("c", "r", "u")]
        link(router, "lan", client, "192.0.2.1", CLIENT)
        link(router, "wan", upstream, WAN, SERVER[0])
        for addr in ("192.0.2.3", "192.0.2.4"):
            ip("-n", client, "addr", "add", addr + "/24", "dev", "eth0")
        ip("-n", upstream, "addr", "add", NODE + "/24", "dev", "eth0")
        ip("-n", upstream, "addr", "add", "198.51.100.4/24", "dev", "eth0")
        rules(router)
        nft = ["ip", "netns", "exec", router, "nft"]
        subprocess.run(nft + ["-f", "-"], check=True, text=True, input="""
add rule inet rr1 tcp_in iifname "lan" ip daddr 198.51.100.0/24 tcp dport { 8080, 9090, 1081 } redirect to :7894
add rule inet rr1 require_mark oifname "wan" meta mark 0x50005733 udp dport 8443 counter
add rule inet rr1 require_mark oifname "wan" meta mark 0x50005733 udp dport 8444 counter
add rule inet rr1 require_mark oifname "wan" meta mark 0x50005733 tcp dport 1080 counter
add rule inet rr1 require_mark oifname "wan" meta mark 0x50005733 tcp dport 18080 counter
add rule inet rr1 require_mark oifname "wan" meta mark 0x50005733 udp dport 5353 counter
add rule inet rr1 require_mark oifname "wan" meta mark 0x50005733 tcp dport 5353 counter
""")
        with tempfile.TemporaryDirectory() as tmp:
            exercise(stack, client, router, upstream, os.path.abspath(sys.argv[1]), Path(tmp))
        counters = subprocess.check_output(nft + ["list", "chain", "inet", "rr1", "require_mark"])
        assert counters.count(b"counter packets") == 6 and b"counter packets 0 " not in counters
    print("RR1b passed: REDIRECT, Host replay, SOCKS, source rules, bypass, DNS, SO_MARK, 1050 flows, reload")


if __name__ == "__main__":
    main()
