"""Linux RR1c: the actual daemon between disposable client and upstream netns."""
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
import time

from router_netns import CLIENT, SERVER, WAN, endpoint, ip, link, namespace, rules
from router_tcp import NODE, read

HOST = SERVER[0]
CONFIG = """
inbound:
  redir_port: 7894
  tproxy_port: 7893
  workers: 2
  ipv6: true
  udp_limits: {%s}
controller: {listen: '127.0.0.1:19091', secret: netns}
dns: {listen: '127.0.0.1:11053'}
nodes: ['socks5://198.51.100.3:1080#upstream']
devices:
  - {cidr: 192.0.2.3, name: direct, direct: true}
  - {cidr: 192.0.2.4, name: strict, strict: true}
use_default_rules: false
rules:
  - DST-PORT,18082,upstream
  - DST-PORT,443,upstream
  - DST-PORT,18083,REJECT
  - MATCH,DIRECT
"""


def setup(client, router, upstream):
    link(router, "lan", client, "192.0.2.1", CLIENT)
    link(router, "wan", upstream, WAN, HOST)
    for addr in ("192.0.2.3", "192.0.2.4"):
        ip("-n", client, "addr", "add", addr + "/24", "dev", "eth0")
    ip("-n", upstream, "addr", "add", NODE + "/24", "dev", "eth0")
    for ns, dev, suffix in [(router, "lan", "1::1"), (client, "eth0", "1::2"),
                            (router, "wan", "2::1"), (upstream, "eth0", "2::2")]:
        ip("-n", ns, "-6", "addr", "add", "2001:db8:" + suffix + "/64", "dev", dev, "nodad")
    ip("-n", client, "-6", "route", "add", "default", "via", "2001:db8:1::1")
    ip("-n", router, "-6", "rule", "add", "fwmark", "0x50005734", "table", "100")
    ip("-n", router, "-6", "route", "add", "local", "default", "dev", "lo", "table", "100")
    rules(router)
    subprocess.run(["ip", "netns", "exec", router, "sysctl", "-qw",
                    "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.lo.rp_filter=0"], check=True)
    # 18100 deliberately recaptures the daemon's DIRECT traffic. 18101
    # intercepts only unmarked, locally originated traffic.
    subprocess.run(["ip", "netns", "exec", router, "nft", "-f", "-"], check=True, text=True, input="""
add rule inet rr1 udp_in iifname "lan" ip daddr 198.51.100.2 ip protocol udp tproxy ip to :7893 meta mark set 0x50005734 accept
add rule inet rr1 udp_in iifname "lan" ip6 daddr 2001:db8:2::2 meta l4proto udp tproxy ip6 to :7893 meta mark set 0x50005734 accept
add rule inet rr1 udp_in iifname "lo" ip daddr 198.51.100.2 udp dport { 18100, 18101 } counter tproxy ip to :7893 meta mark set 0x50005734 accept
insert rule inet rr1 require_mark ip daddr 198.51.100.2 udp dport { 18100, 18101 } meta mark 0x50005734 accept
add chain inet rr1 reroute { type route hook output priority mangle; }
add rule inet rr1 reroute ip daddr 198.51.100.2 udp dport 18100 counter meta mark set 0x50005734
add rule inet rr1 reroute ip daddr 198.51.100.2 udp dport 18101 meta mark 0 meta mark set 0x50005734
add rule inet rr1 require_mark oifname "lan" meta l4proto udp meta mark != 0x50005733 drop
""")


def metrics(ns):
    with contextlib.ExitStack() as stack:
        s = endpoint(stack, ns, socket.SOCK_STREAM)
        s.connect(("127.0.0.1", 19091))
        s.sendall(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer netns\r\n\r\n")
        return json.loads(s.makefile("rb").read().split(b"\r\n\r\n", 1)[1])


def wait_for(router, predicate):
    for _ in range(80):
        m = metrics(router)
        if predicate(m["tproxyUDP"], m["directUDPSockets"]):
            return m
        time.sleep(0.025)
    subprocess.run(["ip", "netns", "exec", router, "nft", "list", "table", "inet", "rr1"])
    raise AssertionError((m["tproxyUDP"], m["directUDPSockets"]))


@contextlib.contextmanager
def daemon(router, upstream, binary, limits):
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        config = Path(tmp) / "config.yaml"
        config.write_text(CONFIG % limits)
        node = endpoint(stack, upstream, socket.SOCK_STREAM)
        node.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        node.bind((NODE, 1080))
        node.listen()
        cmd = ["ip", "netns", "exec", router, binary, "-config", str(config)]
        with subprocess.Popen(cmd, stdout=subprocess.PIPE) as proc:
            try:
                assert select([proc.stdout], [], [], 8)[0] and b"ready" in proc.stdout.readline()
                with node.accept()[0] as health:
                    health.settimeout(3)
                    assert read(health, 3) == b"\x05\x01\x00"
                yield node, proc, config
            finally:
                proc.terminate()
                try:
                    proc.wait(5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    raise
            assert proc.returncode == 0


def udp(stack, ns, addr=None, v6=False):
    s = endpoint(stack, ns, socket.SOCK_DGRAM, family=socket.AF_INET6 if v6 else socket.AF_INET)
    if addr:
        s.bind(addr)
    return s


def echo(app, server, data):
    target = server.getsockname()
    app.sendto(data, target)
    packet, peer = server.recvfrom(65536)
    assert packet == data and peer[0] in (WAN, "2001:db8:2::1"), (packet[:20], peer)
    server.sendto(b"ack" + data, peer)
    data_back, addr = app.recvfrom(65536)
    assert data_back == b"ack" + data and addr[:2] == target[:2]
    return peer


def paths(client, router, upstream, binary):
    with daemon(router, upstream, binary, "") as (node, proc, config), contextlib.ExitStack() as stack:
        app = udp(stack, client)
        first = udp(stack, upstream, SERVER)
        other = udp(stack, upstream, (HOST, 18081))
        peer = echo(app, first, b"x")
        for packet in (b"", bytes(range(256)), b"\x00\x00\x00\xff" * 700):
            assert echo(app, other, packet) == peer
        assert echo(app, first, b"again") == peer
        # Unknown remote endpoints cannot inject packets on a shared DIRECT port.
        rogue = udp(stack, upstream)
        rogue.sendto(b"rogue", peer)
        assert not select([app], [], [], 0.1)[0]
        m = metrics(router)
        assert (m["tproxyUDP"]["active"], m["tproxyUDP"]["routes"]) == (1, 2)
        assert m["directUDPSockets"]["active"] == 1

        # Keep SOCKS association setup blocked. Other paths must remain responsive.
        proxy = (HOST, 18082)
        app.sendto(b"proxy", proxy)
        control = stack.enter_context(node.accept()[0])
        control.settimeout(3)
        assert read(control, 3) == b"\x05\x01\x00"
        # The stalled path used to occupy all 64 client slots. A live
        # DIRECT path on the same source socket must retain capacity.
        for i in range(1, 477):
            app.sendto(struct.pack("!H", i), proxy)
            time.sleep(0.001)
        m = wait_for(router, lambda u, d: u["queuedBytes"] == 477 * u["queueLimits"]["minCharge"])
        assert m["tproxyUDP"]["queueDropped"] == 0
        assert echo(app, first, b"unblocked") == peer
        relay = udp(stack, upstream, (NODE, 10080))
        relay.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        control.sendall(b"\x05\x00")
        assert read(control, 10) == b"\x05\x03\x00\x01" + bytes(6)
        control.sendall(b"\x05\x00\x00\x01" + socket.inet_aton(NODE) + struct.pack("!H", 10080))
        packet, via = relay.recvfrom(1024)
        header = b"\x00\x00\x00\x01" + socket.inet_aton(HOST) + struct.pack("!H", 18082)
        assert packet == header + b"proxy"
        for i in range(1, 477):
            assert relay.recvfrom(1024) == (header + struct.pack("!H", i), via)
        m = wait_for(router, lambda u, d: u["queuedBytes"] == 0)
        assert m["tproxyUDP"]["queueDropped"] == 0
        assert m["tproxyUDP"]["queueWait"]["over100ms"] > 0
        assert m["tproxyUDP"]["queueWait"]["maxUs"] >= 100_000
        relay.sendto(header[:-2] + struct.pack("!H", 18081) + b"wrong-peer", via)
        assert not select([app], [], [], 0.1)[0]
        relay.sendto(header + b"proxied", via)
        assert app.recvfrom(1024) == (b"proxied", proxy)

        quic = udp(stack, upstream, (HOST, 443))
        app.sendto(b"no-proxy-quic", quic.getsockname())
        app.sendto(b"blocked", (HOST, 18083))
        strict = udp(stack, client, ("192.0.2.4", 0))
        strict.sendto(b"strict", SERVER)
        assert not select([app, first, quic, node, relay], [], [], 0.15)[0]
        assert metrics(router)["tproxyUDP"]["quicBlocked"] == 1
        direct = udp(stack, client, ("192.0.2.3", 0))
        echo(direct, quic, b"direct-quic")
        echo(udp(stack, client, v6=True), udp(stack, upstream, ("2001:db8:2::2", 18080), True), b"ipv6")
        app.sendto(b"loop", (HOST, 18100))
        wait_for(router, lambda u, d: u["loopbackDropped"] == 1)
        assert echo(app, first, b"survives-loop") == peer

        config.write_text((CONFIG % "").replace("MATCH,DIRECT", "MATCH,REJECT"))
        proc.send_signal(signal.SIGHUP)
        wait_for(router, lambda u, d: u["active"] == 0 and d["active"] == 0)
        app.sendto(b"after-reload", SERVER)
        assert not select([first], [], [], 0.15)[0]
    print("RR1c: multi-target DIRECT, SOCKS, QUIC, IPv6, loop protection and reload passed")


def limits(client, router, upstream, binary):
    with daemon(router, upstream, binary, "clients: 2, routes: 3, destinations: 2, queue_bytes: 512"), contextlib.ExitStack() as stack:
        app = udp(stack, client)
        first = udp(stack, upstream, SERVER)
        second = udp(stack, upstream, (HOST, 18081))
        assert echo(app, first, b"x") == echo(app, second, b"y")
        app.sendto(b"per-client", (HOST, 18084))
        echo(udp(stack, client), first, b"separate")
        udp(stack, client).sendto(b"over-cap", SERVER)
        app.sendto(bytes(600), SERVER)
        wait_for(router, lambda u, d: u["rejectedGlobal"] >= 2 and u["queueDropped"] == 1)
        peer = echo(app, first, b"existing")
        first.sendto(bytes(513), peer)
        m = wait_for(router, lambda u, d: u["queueDropped"] == 2 and u["queuedBytes"] == 0)
        assert m["tproxyUDP"]["queueDrops"]["byteBudget"] == 2
        assert echo(app, first, b"after-reply-overflow") == peer
    with daemon(router, upstream, binary, "direct_sockets: 1"), contextlib.ExitStack() as stack:
        app = udp(stack, client)
        server = udp(stack, upstream, SERVER)
        echo(app, server, b"a")
        udp(stack, client).sendto(b"b", SERVER)
        wait_for(router, lambda u, d: d["rejected"] == 1 and d["active"] == 1)
        echo(app, server, b"c")
    with daemon(router, upstream, binary, "local_clients: 1"), contextlib.ExitStack() as stack:
        server = udp(stack, upstream, (HOST, 18101))
        echo(udp(stack, router), server, b"router")
        udp(stack, router).sendto(b"over-local", server.getsockname())
        wait_for(router, lambda u, d: u["rejectedLocal"] == 1 and u["localActive"] == 1)
        echo(udp(stack, client), server, b"LAN unaffected")
    print("RR1c: client, target, local, socket and memory caps passed")


def stalled_cleanup(client, router, upstream, binary):
    # Verify that queued packets are freed on both failure and reload, and
    # neither path is counted as successful dequeue.
    with daemon(router, upstream, binary, "") as (node, proc, _), contextlib.ExitStack() as stack:
        app = udp(stack, client)
        server = udp(stack, upstream, SERVER)
        for reload in (False, True):
            app.sendto(b"first", (HOST, 18082))
            with node.accept()[0] as control:
                control.settimeout(3)
                assert read(control, 3) == b"\x05\x01\x00"
                for _ in range(31):
                    app.sendto(b"queued", (HOST, 18082))
                wait_for(router, lambda u, d: u["queuedBytes"] == 32 * u["queueLimits"]["minCharge"])
                if reload:
                    proc.send_signal(signal.SIGHUP)
                    assert control.recv(1) == b""
            m = wait_for(router, lambda u, d: u["queuedBytes"] == 0 and u["routes"] == 0)
            assert m["tproxyUDP"]["queueWait"]["dequeued"] == 0
            assert m["activeUdpRoutes"] == 0
        echo(app, server, b"still-usable")
    print("RR1g: pending queues released on handshake failure and reload")


def reply_collision(client, router, upstream, binary):
    with daemon(router, upstream, binary, ""), contextlib.ExitStack() as stack:
        for v6 in (False, True):
            app = udp(stack, client, v6=v6)
            for port in (41641, 4397):
                host = "2001:db8:2::2" if v6 else HOST
                wildcard = "::" if v6 else "0.0.0.0"
                server = udp(stack, upstream, (host, port), v6)
                with udp(stack, router, (wildcard, port), v6) as owner:
                    # Force EADDRINUSE for any transparent per-peer bind.
                    peer = echo(app, server, b"occupied")
                    for data in (b"", b"odd", bytes(1280), bytes(2700)):
                        assert echo(app, server, data) == peer
                    assert not select([owner], [], [], 0)[0]
                assert echo(app, server, b"released") == peer
        m = metrics(router)["tproxyUDP"]
        assert m["replyMode"] == "pktinfo" and m["replySent"] == 24, m
        assert m["replyPort41641Sent"] == 12 and m["replyErrors"] == 0, m
        assert m["queueDropped"] == 0 and m["lastReplyError"] is None, m
        for name in ("raw", "raw6"):
            rows = subprocess.check_output(["ip","netns","exec",router,"cat","/proc/net/"+name], text=True)
            sockets = [line.split() for line in rows.splitlines()[1:] if line.split()[1].endswith(":0011")]
            assert len(sockets) == 1 and int(sockets[0][4].split(":")[1],16) == 0, rows
    print("RR1f: dual-stack occupied reply ports, UDP origins and empty raw receive queues passed")


def fanout(client, router, upstream, binary):
    # Cross the client core's default route cap.
    with daemon(router, upstream, binary, "routes: 300"), contextlib.ExitStack() as stack:
        app = udp(stack, client)
        peer = None
        for i in range(300):
            with contextlib.ExitStack() as target:
                server = udp(target, upstream, (HOST, 20000 + i))
                current = echo(app, server, struct.pack("!H", i))
                if peer is None:
                    peer = current
                assert current == peer
        m = metrics(router)
        assert m["tproxyUDP"]["active"] == m["directUDPSockets"]["active"] == 1
        assert m["tproxyUDP"]["routes"] == m["activeUdpRoutes"] == 300
        app.sendto(b"overflow", (HOST, 20300))
        wait_for(router, lambda u, d: u["rejectedGlobal"] == 1)
        assert echo(app, udp(stack, upstream, (HOST, 20000)), b"reused") == peer
    print("RR1c: 300 concurrent routes, shared port, reuse and overflow passed")


def burst(client, router, upstream, binary):
    # This is a measurement, separate from the deterministic CI checks.
    with daemon(router, upstream, binary, ""), contextlib.ExitStack() as stack:
        app = udp(stack, client)
        server = udp(stack, upstream, SERVER)
        peer = echo(app, server, b"warm")
        app.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        previous = metrics(router)["tproxyUDP"]
        for size in (32, 96, 128, 256, 512):
            seen = set()
            for seq in range(8):
                for i in range(size):
                    server.sendto(struct.pack("!III", size, seq, i) + bytes(124), peer)
                deadline = time.monotonic() + 0.2
                while select([app], [], [], max(0, deadline - time.monotonic()))[0]:
                    packet, addr = app.recvfrom(2048)
                    group, batch, index = struct.unpack("!III", packet[:12])
                    assert addr == SERVER and len(packet) == 136
                    if group != size:
                        continue
                    assert batch <= seq and index < size
                    seen.add((batch, index))
                    if batch == seq and index == size - 1:
                        break
            current = metrics(router)["tproxyUDP"]
            drops = {k: v - previous["queueDrops"][k] for k, v in current["queueDrops"].items()}
            print("UDP burst", size, "received", len(seen), "of", size * 8,
                  "sent", current["replySent"] - previous["replySent"],
                  "send errors", current["replyErrors"] - previous["replyErrors"], "drops", drops)
            previous = current


def main():
    if not __debug__:
        raise SystemExit("Enable Python assertions")
    with contextlib.ExitStack() as stack:
        args = [namespace(stack, suffix) for suffix in ("c", "r", "u")]
        setup(*args)
        binary = os.path.abspath(sys.argv[1])
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as busy:
            config = Path(tmp) / "config.yaml"
            config.write_text(CONFIG % "")
            udp(busy, args[1], ("0.0.0.0", 7893))
            result = subprocess.run(["ip", "netns", "exec", args[1], binary, "-config", str(config)],
                                    capture_output=True, timeout=5)
            assert result.returncode != 0 and b"UDP TPROXY" in result.stderr and b"ready" not in result.stdout
        paths(*args, binary)
        limits(*args, binary)
        stalled_cleanup(*args, binary)
        reply_collision(*args, binary)
        fanout(*args, binary)
        if os.environ.get("RR1_TEST_BURST") == "1":
            burst(*args, binary)


if __name__ == "__main__":
    main()
