"""Bounded echo fixture for an isolated lab. Only echoes the expected peer's probe."""
import argparse
import ipaddress
import socket
import time

p = argparse.ArgumentParser()
p.add_argument("bind")
p.add_argument("peer", help="expected source IP at the echo server")
p.add_argument("port", type=int)
p.add_argument("--requests", type=int, default=1)
p.add_argument("--replies", type=int, default=1)
p.add_argument("--interval", type=float, default=1)
args = p.parse_args()
family, kind, proto, _, addr = socket.getaddrinfo(args.bind, args.port, type=socket.SOCK_DGRAM,
                                                 flags=socket.AI_NUMERICHOST)[0]
if ipaddress.ip_address(args.bind).is_unspecified or args.port < 1024:
    p.error("bind an explicit lab address and unprivileged port")
with socket.socket(family, kind, proto) as sock:
    sock.bind(addr)
    sock.settimeout(30)
    print("ready", addr, flush=True)
    for _ in range(args.requests):
        data, source = sock.recvfrom(2048)
        if ipaddress.ip_address(source[0].split("%")[0]) != ipaddress.ip_address(args.peer.split("%")[0]) or len(data) != 128 or not data.startswith(b"AR-UDP-1"):
            raise SystemExit("unexpected source or payload")
        for i in range(args.replies):
            if i:
                time.sleep(args.interval)
            sock.sendto(data, source)
