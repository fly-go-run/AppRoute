"""RR1d real ARM64 gateway. Run in the disposable Linux environment from README."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
from select import select
import socket
import struct
import subprocess
import sys
import tempfile
import time

from router_netns import CLIENT, SERVER, endpoint, namespace
from router_tcp import NODE, read
from router_udp import echo, setup, udp

LAN = "192.0.2.1"
DNS = (LAN, 11053)
IP = SERVER[0]
CONFIG = """
home_dir: HOME
dhcp_leases: HOME/leases
inbound: {redir_port: 7894, tproxy_port: 7893, socks_listen: ':1085', workers: 2}
controller: {listen: ':19091', secret: controller-test, base_path: /approute/}
dns:
  listen: ':11053'
  direct_servers: [198.51.100.2:5353]
  remote_doh: ['tcp://203.0.113.12:5353']
  cn_ip_fallback: ''
  filter_aaaa: false
nodes: ['socks5://198.51.100.3:1080#upstream']
groups:
  - {name: first, type: select, members: [upstream, DIRECT], initial: upstream}
  - {name: second, type: select, members: [upstream, DIRECT], initial: upstream}
devices:
  - {cidr: 192.0.2.2, name: laptop}
  - {cidr: 192.0.2.3, name: strict, strict: true}
  - {cidr: 192.0.2.4, policy: REJECT}
strict_destinations: {domains: [protected.test], target: upstream}
use_default_rules: false
rules:
  - DOMAIN,blocked.test,REJECT
  - DST-PORT,11001,first
  - DST-PORT,11002,second
  - MATCH,DIRECT
"""


def api(ns, path, verb="GET", data=None, auth=True, status=200):
    with contextlib.ExitStack() as stack:
        s = endpoint(stack, ns, socket.SOCK_STREAM)
        s.connect((LAN, 19091))
        body = b"" if data is None else json.dumps(data).encode()
        headers = "Authorization: Bearer controller-test\r\n" if auth else ""
        s.sendall((f"{verb} {path} HTTP/1.1\r\nHost: gateway\r\nConnection: close\r\n{headers}"
                   f"Content-Length: {len(body)}\r\n\r\n").encode() + body)
        with s.makefile("rb") as f:
            head, raw = f.read().split(b"\r\n\r\n", 1)
        assert int(head.split()[1]) == status, (verb, path, head, raw[:100])
        if b"text/html" in head:
            assert b"AppRoute" in raw and b"controller-test" not in raw
            return
        return json.loads(raw) if raw else None


def query(name, kind=1, ecs=None):
    q = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    q += struct.pack("!BHH", 0, kind, 1)
    opts = b""
    if ecs:
        opts = struct.pack("!HHHBB", 8, 8, 1, 32, 0) + socket.inet_aton(ecs)
    return struct.pack("!6H", 43, 256, 1, 0, 0, 1) + q + struct.pack("!BHHIH", 0, 41, 4096, 0, len(opts)) + opts


def without_opt(packet):
    assert packet[10:12] == b"\x00\x01"
    assert packet[-11:] == struct.pack("!BHHIH", 0, 41, 1232, 0, 0)
    return packet[:-11]


def answer(q, count=1):
    assert b"\x00\x08\x00\x08\x00\x01\x20\x00" not in q, "ECS leaked upstream"
    name = q[12:q.index(b"\x00", 12) + 5]
    record = struct.pack("!HHHIH", 0xc00c, 1, 1, 60, 4) + socket.inet_aton(IP)
    return q[:2] + struct.pack("!5H", 0x8180, 1, count, 0, 0) + name + record * count


def send_tcp(sock, q):
    sock.sendall(struct.pack("!H", len(q)) + q)


def recv_tcp(sock):
    return read(sock, int.from_bytes(read(sock, 2), "big"))


def socks_server(stack, node, ip, port):
    upstream = stack.enter_context(node.accept()[0])
    upstream.settimeout(3)
    assert read(upstream, 3) == b"\x05\x01\x00"
    upstream.sendall(b"\x05\x00")
    dest = read(upstream, 10)
    assert dest == b"\x05\x01\x00\x01" + socket.inet_aton(ip) + struct.pack("!H", port), dest
    upstream.sendall(b"\x05\x00\x00\x01" + bytes(6))
    return upstream


def dns_tests(stack, client, router, resolver, node):
    app = udp(stack, client)
    local = udp(stack, router)
    for s, addr, q, code in [
        (app, DNS, query("blocked.test"), 3),
        (app, DNS, query("visible.test", 65), 0),
        (app, DNS, query("visible.test", 64), 0),
        (local, ("127.0.0.1", 11053), query("policy.test", ecs="192.0.2.4"), 3),
        (local, ("127.0.0.1", 11053), query("strict.test", ecs="192.0.2.3"), 2),
        (udp(stack, client, v6=True), ("2001:db8:1::1", 11053), query("blocked.test"), 3),
    ]:
        s.sendto(q, addr)
        raw = s.recv(4096)
        assert raw[3] & 15 == code and raw[6:8] == bytes(2), raw
    assert not select([resolver, node], [], [], 0.05)[0]

    app.sendto(query("local.test"), DNS)
    hosts = without_opt(app.recv(4096))
    assert hosts.endswith(socket.inet_aton("192.0.2.10")) and int.from_bytes(hosts[-10:-6], "big") == 30
    # Direct LAN senders cannot claim a different device, even via port 53 NAT.
    app.sendto(query("policy.test", ecs="192.0.2.4"), (LAN, 53))
    q, peer = resolver.recvfrom(4096)
    assert q[10:12] == bytes(2), "client EDNS leaked to the home relay"
    reply = bytearray(answer(q))
    reply[3] = 0  # the R66S upstream omits RA
    resolver.sendto(reply, peer)
    raw = without_opt(app.recv(4096))
    assert raw[3] & 128 and raw.endswith(socket.inet_aton(IP))

    app.sendto(query("big.test"), DNS)
    q, peer = resolver.recvfrom(4096)
    resolver.sendto(answer(q, 85), peer)
    raw = app.recv(4096)
    assert raw[2] & 2 and len(raw) <= 1232
    tcp = endpoint(stack, client, socket.SOCK_STREAM)
    tcp.connect((LAN, 53))
    send_tcp(tcp, query("big.test"))
    assert len(recv_tcp(tcp)) > 1232
    send_tcp(tcp, query("blocked.test"))
    assert recv_tcp(tcp)[3] & 15 == 3
    tcp.close()

    app.sendto(query("protected.test", ecs="192.0.2.4"), DNS)
    remote = socks_server(stack, node, "203.0.113.12", 5353)
    send_tcp(remote, answer(recv_tcp(remote)))
    assert without_opt(app.recv(4096)).endswith(socket.inet_aton(IP))
    assert not select([resolver], [], [], 0.05)[0]
    print("RR1d: dual stack, DNS redirect, TCP retry, ECS, strict proxy and privacy passed")


def dns_transport_isolation(client):
    # Hold persistent TCP sessions after one complete query. A LAN UDP
    # lookup must still be handled without waiting for their idle timeouts.
    with contextlib.ExitStack() as group:
        request = query("local.test")
        for _ in range(64):
            s = endpoint(group, client, socket.SOCK_STREAM)
            s.connect(DNS)
            send_tcp(s, request)
            assert without_opt(recv_tcp(s)).endswith(socket.inet_aton("192.0.2.10"))
        app = udp(group, client)
        app.sendto(request, DNS)
        assert select([app], [], [], 1)[0], "TCP sessions exhausted the UDP DNS slots"
        assert without_opt(app.recv(4096)).endswith(socket.inet_aton("192.0.2.10"))
    print("RR1g: UDP DNS served with all 64 TCP sessions open")


def associations(stack, client, node):
    flows = []
    for port in [11001, 11002]:
        app = endpoint(stack, client, socket.SOCK_STREAM)
        app.connect((LAN, 1085))
        app.sendall(b"\x05\x01\x00")
        assert read(app, 2) == b"\x05\x00"
        app.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(IP) + struct.pack("!H", port))
        remote = socks_server(stack, node, IP, port)
        assert read(app, 10)[:2] == b"\x05\x00"
        flows.append((app, remote))
    rows = api(client, "/connections")["connections"]
    assert any(c["metadata"]["sourceIP"] == CLIENT and c["metadata"]["process"] == "laptop"
               and c["chains"][0] == "upstream" and "rulePayload" in c for c in rows)
    api(client, "/proxies/first", "PUT", {"name": "DIRECT"}, status=204)
    assert flows[0][0].recv(1) == b""
    flows[1][1].sendall(b"still-live")
    assert read(flows[1][0], 10) == b"still-live"
    print("RR1d: SOCKS5 source identity and selective group retirement passed")


@contextlib.contextmanager
def daemon(cmd):
    with subprocess.Popen(cmd, stdout=subprocess.PIPE) as proc:
        try:
            assert select([proc.stdout], [], [], 10)[0] and b"ready" in proc.stdout.readline()
            yield
        finally:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
        assert proc.returncode == 0


def udp_switch(stack, client, upstream):
    # The two groups can also share a DIRECT socket. Switching one should
    # leave both the unrelated UDP association and its NAT mapping alone.
    api(client, "/proxies/second", "PUT", {"name": "DIRECT"}, status=204)
    a = udp(stack, upstream, (IP, 11001))
    b = udp(stack, upstream, (IP, 11002))
    app = udp(stack, client)
    peer = echo(app, a, b"first")
    assert echo(app, b, b"second") == peer
    api(client, "/proxies/first", "PUT", {"name": "upstream"}, status=204)
    for _ in range(80):
        if api(client, "/metrics")["tproxyUDP"]["routes"] == 1:
            break
        time.sleep(0.01)
    else:
        raise AssertionError("expected a single remaining association")
    assert echo(app, b, b"retained") == peer
    api(client, "/proxies/first", "PUT", {"name": "DIRECT"}, status=204)
    print("RR1d: UDP selection scoped by group, unrelated mapping retained")


def conflict_load(stack, client, router, upstream):
    # Reuse the unmarked router-origin route installed by router_udp.setup.
    server = udp(stack, upstream, (IP, 18101))
    for i in range(64):
        echo(udp(stack, router), server, bytes([i]))

    def await_cap(expected):
        for _ in range(145):
            m = api(client, "/metrics")
            if m["tproxyUDP"]["maxLocal"] == expected:
                return m
            time.sleep(0.25)
        raise AssertionError((m["conflicts"], m["tproxyUDP"]))

    m = await_cap(16)
    assert m["conflicts"]["protectionActive"] and m["tproxyUDP"]["localActive"] == 64
    udp(stack, router).sendto(b"rejected", server.getsockname())
    assert not select([server], [], [], 0.1)[0]
    echo(udp(stack, client), server, b"LAN unaffected")
    subprocess.run(["ip", "netns", "exec", router, "nft", "delete", "table", "inet", "passwall"], check=True)
    m = await_cap(256)
    assert not m["conflicts"]["protectionActive"] and m["tproxyUDP"]["rejectedLocal"] >= 1
    print("RR1d: real nft conflict with 64 local UDP sessions, emergency cap and recovery passed")


def cached_sources(cmd, cfg, home, client):
    folder = home / "separate"
    folder.mkdir()
    cache = folder / "rust"
    sub = "https://example.test/sub?secret=token"
    rules = "https://example.test/custom"
    cfg.write_text(f"""
home_dir: {folder}
inbound: {{redir_port: 7894}}
dns: {{listen: ':11053'}}
controller: {{listen: ':19091', secret: controller-test}}
subscriptions: [{{id: lab, name: lab, url: '{sub}'}}]
rule_sets: [{{name: custom, behavior: domain, format: text, url: '{rules}'}}]
use_default_rules: false
rules: ['RULE-SET,custom,REJECT', 'MATCH,DIRECT']
""")
    assert b"static checks" in subprocess.check_output(cmd + ["-check"])
    assert not cache.exists()
    (cache / "rust-rule-cache").mkdir(parents=True)
    def digest(value):
        return hashlib.sha256(value.encode()).hexdigest()

    def write(path, body):
        path.write_bytes(hashlib.sha256(body).digest() + body)

    body = cache / ("subscription-" + digest("lab\0" + sub))
    write(body, b"proxies:\n  - {name: cached, type: socks5, server: 198.51.100.3, port: 1080}\n")
    rules_file = cache / "rust-rule-cache" / digest(f"custom\0{rules}\0domain\0text")
    write(rules_file, b'{"behavior":"domain","payload":["blocked.test"]}')
    previous = json.dumps({"version": 1, "selections": {"节点选择": "cached"}})
    (folder / "selections.v1.json").write_text(previous)
    checked = subprocess.check_output(cmd + ["-check"])
    assert b"token" not in checked and b"static checks" not in checked
    with daemon(cmd):
        assert "token" not in str(api(client, "/router/config"))
        assert api(client, "/proxies")["proxies"]["节点选择"]["now"] == "cached · lab"
        assert api(client, "/providers/rules")["providers"]["custom"]["ruleCount"] == 1
        assert api(client, "/preview", "POST", {"host": "blocked.test"})["outcome"] == "reject"
    assert (folder / "selections.v1.json").read_text() == previous
    body.write_bytes(b"corrupt")
    result = subprocess.run(cmd + ["-check"], capture_output=True)
    assert result.returncode and b"token" not in result.stderr
    print("RR1d: cold preflight, warm subscriptions, external rules, Go choices and corrupt cache passed")


def contract(client):
    paths = {
        "/version": "version",
        "/status": "traffic",
        "/metrics": "uptimeSec memAlloc memSys activeConns uploadTotal downloadTotal dns tproxyUDP directUDPSockets bypassedNodeIPs",
        "/proxies": "proxies",
        "/connections": "connections uploadTotal downloadTotal",
        "/providers/rules": "providers",
        "/router/availability": "dates days",
        "/router/config": "redirPort tproxyPort socksListen dnsListen dnsMode outboundMode devices directServers remoteDoH",
    }
    for path, keys in paths.items():
        result = api(client, path)
        missing = set(keys.split()) - result.keys()
        assert not missing, (path, missing, result)
    result = api(client, "/preview", "POST", {"host": "blocked.test", "network": "tcp", "port": 443})
    assert set(["rule", "payload", "outcome", "candidateChain"]) <= result.keys(), result
    assert result["outcome"] == "reject", result


def reference(cmd, client):
    with subprocess.Popen(cmd) as proc:
        try:
            for _ in range(12):
                assert proc.poll() is None
                try:
                    api(client, "/version")
                    break
                except OSError:
                    time.sleep(0.05)
            contract(client)
            print("Go dashboard contract passed")
        finally:
            proc.terminate()
            proc.wait(5)


def exercise(stack, client, router, upstream, binary, home):
    cfg = home / "gateway.yaml"
    config = CONFIG.replace("HOME", str(home))
    if len(sys.argv) == 2:
        config = config.replace("  filter_aaaa: false", """  filter_aaaa: false
  hosts: {baidu.com: 198.51.100.6, local.test: 192.0.2.10}""")
        config = config.replace("  - MATCH,DIRECT", "  - DOMAIN,www.gstatic.com,REJECT\n  - MATCH,DIRECT")
    cfg.write_text(config)
    (home / "leases").write_text("123 mac 192.0.2.2 old *\n123 mac 192.0.2.8 tv *\n")
    (home / "outbound-mode").write_text("rule\n")
    cmd = ["ip", "netns", "exec", router, binary, "-config", str(cfg)]
    if len(sys.argv) == 3:
        reference(cmd[:4] + [os.path.abspath(sys.argv[2])] + cmd[5:], client)
        return
    subprocess.run(["ip", "netns", "exec", router, "sysctl", "-qw", "net.ipv6.bindv6only=1"], check=True)
    nft = ["ip", "netns", "exec", router, "nft"]
    subprocess.run(nft + ["-f", "-"], check=True, text=True, input="""
add rule inet rr1 tcp_in iifname "lan" meta l4proto { tcp, udp } th dport 53 redirect to :11053
table inet approuted {
    set node_bypass_v4 { type ipv4_addr; }
}
table inet passwall {
    chain proxy {
        meta l4proto tcp meta mark set 0x01
    }
}
""")
    node = endpoint(stack, upstream, socket.SOCK_STREAM)
    node.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    node.bind((NODE, 1080))
    node.listen()
    resolver = udp(stack, upstream, (IP, 5353))
    with daemon(cmd):
        with node.accept()[0] as health:
            health.settimeout(3)
            assert read(health, 3) == b"\x05\x01\x00"
        for path in ["/", "/ui", "/approute/", "/approute/ui/index.html"]:
            api(client, path, auth=False)
        for path in ["/metrics", "/approute/router/config", "/uiX"]:
            api(client, path, auth=False, status=401)
        contract(client)
        assert api(client, "/preview", "POST", {"host": "protected.test", "network": "udp", "port": 443})["outcome"] == "quic-blocked"
        assert api(client, "/preview", "POST", {"host": "files.lan"})["outcome"] == "direct"
        assert api(client, "/preview", "POST", {"host": "files.lan", "srcIP": "192.0.2.3"})["outcome"] == "strict-direct"
        assert api(client, "/preview", "POST", {"host": "normal.test", "srcIP": "192.0.2.4"})["outcome"] == "reject"
        data = api(client, "/approute/router/config")
        assert data["outboundMode"] == "rule" and "controller-test" not in str(data)
        assert "socks5://" not in str(data)
        assert api(client, "/router/devices")[CLIENT] == "laptop"
        assert api(client, "/router/devices")["192.0.2.8"] == "tv"
        assert len(api(client, "/router/availability")["dates"]) == 7
        assert "direct" in api(client, "/status")["traffic"]
        assert "providers" in api(client, "/providers/rules")
        r = api(client, "/preview", "POST", {"host": "blocked.test"})
        assert r["outcome"] == "reject" and r["rule"] == "Domain", r
        dns_tests(stack, client, router, resolver, node)
        dns_transport_isolation(client)
        associations(stack, client, node)
        udp_switch(stack, client, upstream)
        m = api(client, "/metrics")
        for key in ["uptimeSec", "memAlloc", "memSys", "activeConns", "uploadTotal",
                    "downloadTotal", "dns", "directUDPSockets", "tproxyUDP", "bypassedNodeIPs"]:
            assert key in m, key
        assert m["dns"]["proxyDoH"] == 1 and m["dns"]["blockedHTTPS"] == 2, m["dns"]
        assert m["conflicts"]["severity"] == "critical", m
        assert NODE.encode() in subprocess.check_output(nft + ["list", "set", "inet", "approuted", "node_bypass_v4"])
        # Reject the gateway's own LAN resolver as an upstream, just like loopback.
        cfg.write_text(config.replace("198.51.100.2:5353", "192.0.2.1:53"))
        api(client, "/reload", "POST", status=400)
        assert api(client, "/router/config")["directServers"] == ["198.51.100.2:5353"]
        cfg.write_text(config.replace("7894", "7895").replace("filter_aaaa: false", "filter_aaaa: true"))
        api(client, "/reload", "POST", status=204)
        data = api(client, "/router/config")
        assert data["filterAAAA"] and data["redirPort"] == 7894 and data["restartRequired"] == ["inbound.redir_port"]
        cfg.write_text("invalid: true\n")
        api(client, "/router/mode", "PUT", {"mode": "direct"}, status=400)
        assert api(client, "/router/config")["outboundMode"] == "rule"
        cfg.write_text(config)
        api(client, "/router/mode", "PUT", {"mode": "direct"}, status=204)
        assert (home / "outbound-mode").read_text().strip() == "rule"
        assert (home / "rust/outbound-mode").read_text().strip() == "direct"
        # The conflict probe spans two 30-second polls. Check the first
        # saved snapshot before the next in-memory minute sample arrives.
        if os.environ.get("RR1_TEST_HISTORY"):
            history = home / "rust/availability.json"
            for _ in range(150):
                if history.exists():
                    break
                time.sleep(0.1)
            days = json.loads(history.read_bytes())
            assert api(client, "/router/availability")["days"] == days
            rows = next(iter(days.values()))
            assert sum(h["total"] - h["failed"] for h in rows["本机 DNS"]) == 1
            assert sum(h["failed"] for h in rows["外网 · Gstatic"]) == 1
            print("RR1d: DNS success and offline proxy failure persisted by UTC+8 hour")
        if os.environ.get("RR1_TEST_CONFLICT"):
            conflict_load(stack, client, router, upstream)
    cfg.write_text(config.replace("  listen: ':11053'", "  listen: ':11053'\n  mode: fake-ip"))
    for _ in range(2):
        with daemon(cmd):
            assert api(client, "/proxies/first")["now"] == "DIRECT"
            assert api(client, "/router/config")["outboundMode"] == "direct"
            app = udp(stack, client)
            if _ == 0:
                app.sendto(query("allocate-first.test"), DNS)
                app.recv(4096)
            app.sendto(query("sticky.test"), DNS)
            ip = without_opt(app.recv(4096))[-4:]
            assert ip[:2] == b"\xc6\x12"
            if _ == 0:
                saved = ip
            else:
                assert saved == ip
    print("RR1d: dashboard, nft sync, conflicts, reload, mode and selection state passed")
    cached_sources(cmd, cfg, home, client)


def main():
    if not __debug__:
        raise SystemExit("Enable Python assertions")
    with contextlib.ExitStack() as stack, tempfile.TemporaryDirectory() as tmp:
        args = [namespace(stack, s) for s in ("c", "r", "u")]
        setup(*args)
        exercise(stack, *args, os.path.abspath(sys.argv[1]), Path(tmp))


if __name__ == "__main__":
    main()
