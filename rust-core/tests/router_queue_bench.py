"""RR1g: compare two release binaries in disposable Linux namespaces.

Run with Python 3.12+, iproute2, nftables and the same privileges as router_udp.py.
All sockets stay inside the synthetic client, gateway and upstream networks.
"""
import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
import math
from pathlib import Path
from select import select
import socket
import struct
import time
from unittest.mock import patch

import router_udp as lab
from router_netns import SERVER, namespace
from router_tcp import NODE, read


def percentile(samples, p):
    return round(sorted(samples)[math.ceil(len(samples) * p / 100) - 1] / 1000, 1) if samples else None


def cpu_ns(pid):
    # Sum scheduler time across daemon threads, excluding the Python load generator.
    total = 0
    for path in Path(f"/proc/{pid}/task").glob("*/schedstat"):
        try:
            total += int(path.read_text().split()[0])
        except FileNotFoundError:
            pass
    return total


def memory(pid):
    lines = Path(f"/proc/{pid}/status").read_text().splitlines()
    return {row.split(":")[0]: int(row.split()[1]) for row in lines
            if row.startswith(("VmRSS:", "VmHWM:"))}


def steady(client, router, upstream, binary, flows, batches):
    # 32 datagrams per batch. Timestamp at the client and read the clock at
    # the upstream in the same VM. This includes the userspace harness.
    with lab.daemon(router, upstream, binary, "") as (_, proc, _), ExitStack() as stack:
        apps = [lab.udp(stack, client) for _ in range(flows)]
        server = lab.udp(stack, upstream, SERVER)
        peers = {lab.echo(app, server, b"warm") for app in apps}
        assert len(peers) == flows
        server.settimeout(.03)
        payload = bytes(1188)
        samples = []
        seen = set()
        cpu = cpu_ns(proc.pid)
        start = time.monotonic_ns()
        for batch in range(batches):
            for j in range(32):
                index = batch * 32 + j
                packet = struct.pack("!IQ", index, time.monotonic_ns()) + payload
                apps[index % flows].sendto(packet, SERVER)
            for _ in range(32):
                try:
                    packet, addr = server.recvfrom(2048)
                except TimeoutError:
                    break
                now = time.monotonic_ns()
                i, sent = struct.unpack_from("!IQ", packet)
                assert addr in peers and i not in seen and len(packet) == 1200
                seen.add(i)
                samples.append(now - sent)
        elapsed = time.monotonic_ns() - start
        cpu = cpu_ns(proc.pid) - cpu
        assert cpu > 0, "scheduler runtime accounting required"
        stats = lab.metrics(router)["tproxyUDP"]
        return dict(scenario=f"direct-{flows}", offered=batches * 32, received=len(seen),
                    mbps=round(len(seen) * 1200 * 8000 / elapsed, 2),
                    p50_us=percentile(samples, 50), p95_us=percentile(samples, 95),
                    p99_us=percentile(samples, 99), cpu_pct=round(cpu * 100 / elapsed, 2),
                    cpu_us_per_packet=round(cpu / max(1, len(seen)) / 1000, 3),
                    drops=stats["queueDrops"], wait=stats.get("queueWait"), **memory(proc.pid))


def stalled(client, router, upstream, binary, destinations, count):
    # Same client socket, 1 established DIRECT, and N SOCKS destinations.
    ports = list(range(18200, 18200 + destinations))
    rules = "".join(f"  - DST-PORT,{p},upstream\n" for p in ports)
    cfg = lab.CONFIG.replace("  - MATCH,DIRECT", rules + "  - MATCH,DIRECT")
    with ExitStack() as stack:
        stack.enter_context(patch.object(lab, "CONFIG", cfg))
        node, proc, _ = stack.enter_context(lab.daemon(router, upstream, binary, ""))
        app = lab.udp(stack, client)
        live = lab.udp(stack, upstream, SERVER)
        peer = lab.echo(app, live, b"warm")
        relay = lab.udp(stack, upstream, (NODE, 10080))
        relay.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        controls = []
        stamps = {}
        for i in range(count):
            for port in ports:
                stamps[port, i] = time.monotonic_ns()
                app.sendto(struct.pack("!HH", port, i) + bytes(124), (lab.HOST, port))
                if not i:
                    s = stack.enter_context(node.accept()[0])
                    s.settimeout(3)
                    assert read(s, 3) == b"\x05\x01\x00"
                    controls.append(s)
            time.sleep(.0005)
        time.sleep(.02)
        pending = lab.metrics(router)["tproxyUDP"]
        started = time.monotonic_ns()
        assert lab.echo(app, live, b"probe") == peer
        direct_us = (time.monotonic_ns() - started) / 1000
        for s in controls:
            s.sendall(b"\x05\x00")
            assert read(s, 10) == b"\x05\x03\x00\x01" + bytes(6)
            s.sendall(b"\x05\x00\x00\x01" + socket.inet_aton(NODE) + struct.pack("!H", 10080))
        received = {port: [] for port in ports}
        samples = []
        while select([relay], [], [], .15)[0]:
            packet = relay.recv(2048)
            port, i = struct.unpack_from("!HH", packet, 10)
            assert packet[:10] == b"\x00\x00\x00\x01" + socket.inet_aton(lab.HOST) + struct.pack("!H", port)
            samples.append(time.monotonic_ns() - stamps[port, i])
            received[port].append(i)
        for indices in received.values():
            assert indices == sorted(set(indices))
        stats = lab.metrics(router)["tproxyUDP"]
        assert stats["queuedBytes"] == 0
        return dict(scenario=f"stall-{destinations}x{count}", offered=count * destinations,
                    received=len(samples), per_target=[len(v) for v in received.values()],
                    direct_us=round(direct_us, 1), p95_us=percentile(samples, 95),
                    queued=pending["queuedBytes"], drops=stats["queueDrops"],
                    wait=stats.get("queueWait"), **memory(proc.pid))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--batches", type=int, default=1000)
    args = parser.parse_args()
    if not __debug__ or min(args.rounds, args.batches) < 1:
        parser.error("enable assertions and specify positive counts")
    runs = [("baseline", args.baseline), ("candidate", args.candidate)]
    with ExitStack() as stack:
        env = [namespace(stack, tag) for tag in ("c", "r", "u")]
        lab.setup(*env)
        for i in range(args.rounds):
            for label, path in runs[::1 if i % 2 == 0 else -1]:
                digest = sha256(path.read_bytes()).hexdigest()
                for fn, params in [(steady, (1, args.batches)), (steady, (8, args.batches)),
                                   (stalled, (1, 477)), (stalled, (2, 384)), (stalled, (1, 640))]:
                    row = fn(*env, str(path.resolve()), *params)
                    print(json.dumps(dict(round=i + 1, version=label, sha256=digest, **row)), flush=True)


if __name__ == "__main__":
    main()
