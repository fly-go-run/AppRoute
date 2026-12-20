"""RR1a Linux kernel preflight. Uses test sockets, not the router daemon.

Run in a disposable Linux VM with Python 3.12+, iproute2, nftables,
CAP_SYS_ADMIN and CAP_NET_ADMIN. No rules or links in the host namespace.
"""
import contextlib
import os
import secrets
import socket
import struct
import subprocess
from select import select


CLIENT = "192.0.2.2"
WAN = "198.51.100.1"
SERVER = ("198.51.100.2", 18080)
MARK = 0x50005733
SO_ORIGINAL_DST = 80
IP_RECVORIGDSTADDR = 20


def ip(*args):
    subprocess.run(["ip", *args], check=True)


def namespace(stack, suffix):
    name = "rr1-" + secrets.token_hex(4) + suffix
    ip("netns", "add", name)
    stack.callback(ip, "netns", "del", name)
    ip("-n", name, "link", "set", "lo", "up")
    return name


def link(router, side, peer, gateway, address):
    ip("-n", router, "link", "add", side, "type", "veth", "peer", "name", "eth0", "netns", peer)
    for ns, dev, addr in [(router, side, gateway), (peer, "eth0", address)]:
        ip("-n", ns, "addr", "add", addr + "/24", "dev", dev)
        ip("-n", ns, "link", "set", dev, "up")
    ip("-n", peer, "route", "add", "default", "via", gateway)


def rules(router):
    ip("-n", router, "rule", "add", "fwmark", "0x50005734", "table", "100")
    ip("-n", router, "route", "add", "local", "default", "dev", "lo", "table", "100")
    subprocess.run(["ip", "netns", "exec", router, "nft", "-f", "-"], check=True, text=True, input="""
table inet rr1 {
    chain tcp_in {
        type nat hook prerouting priority dstnat - 1;
        iifname "lan" ip daddr 198.51.100.2 tcp dport 18080 redirect to :7894
    }
    chain udp_in {
        type filter hook prerouting priority mangle + 1;
        iifname "lan" ip daddr 198.51.100.2 udp dport 18080 tproxy ip to :7893 meta mark set 0x50005734 accept
    }
    chain require_mark {
        type filter hook output priority filter;
        oifname "wan" meta l4proto { tcp, udp } meta mark != 0x50005733 drop
        oifname "lan" udp sport 18080 meta mark != 0x50005733 drop
    }
}
""")


def endpoint(stack, ns, kind, *, transparent=False, mark=False, family=socket.AF_INET):
    # Linux retains the network namespace of a socket at creation time.
    with open("/proc/self/ns/net", "rb") as original, open("/run/netns/" + ns, "rb") as target:
        os.setns(target.fileno())
        try:
            sock = stack.enter_context(socket.socket(family, kind))
        finally:
            os.setns(original.fileno())
    sock.settimeout(3)
    if transparent:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TRANSPARENT, 1)
    if mark:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, MARK)
    return sock


def addr(raw):
    port, addr_bytes = struct.unpack_from("!2xH4s", raw)
    return socket.inet_ntoa(addr_bytes), port


def tcp(stack, client, router, upstream):
    listener = endpoint(stack, router, socket.SOCK_STREAM)
    listener.bind(("", 7894))
    listener.listen()
    server = endpoint(stack, upstream, socket.SOCK_STREAM)
    server.bind(SERVER)
    server.listen()
    app = endpoint(stack, client, socket.SOCK_STREAM)
    app.connect(SERVER)
    with listener.accept()[0] as inbound:
        inbound.settimeout(3)
        assert inbound.getpeername() == app.getsockname()
        dst = addr(inbound.getsockopt(socket.IPPROTO_IP, SO_ORIGINAL_DST, 16))
        assert dst == SERVER
        out = endpoint(stack, router, socket.SOCK_STREAM, mark=True)
        out.connect(dst)
        with server.accept()[0] as remote:
            remote.settimeout(3)
            assert remote.getpeername()[0] == WAN
            app.sendall(b"T")
            out.sendall(inbound.recv(1))
            assert remote.recv(1) == b"T"
            remote.sendall(b"R")
            inbound.sendall(out.recv(1))
            assert app.recv(1) == b"R"


def udp(stack, client, router, upstream):
    listener = endpoint(stack, router, socket.SOCK_DGRAM, transparent=True)
    listener.setsockopt(socket.IPPROTO_IP, IP_RECVORIGDSTADDR, 1)
    listener.bind(("", 7893))
    server = endpoint(stack, upstream, socket.SOCK_DGRAM)
    server.bind(SERVER)
    # Without this negative control a missing output rule would also pass.
    unmarked = endpoint(stack, router, socket.SOCK_DGRAM)
    with contextlib.suppress(PermissionError):  # OUTPUT drop can return EPERM to the sender.
        unmarked.sendto(b"must be dropped", SERVER)
    assert not select([server], [], [], 0.2)[0], "unmarked packet escaped"
    app = endpoint(stack, client, socket.SOCK_DGRAM)
    app.connect(SERVER)
    out = endpoint(stack, router, socket.SOCK_DGRAM, mark=True)
    reply = endpoint(stack, router, socket.SOCK_DGRAM, transparent=True, mark=True)
    reply.bind(SERVER)
    for packet in (b"first", b"established"):
        app.send(packet)
        data, control, flags, src = listener.recvmsg(128, socket.CMSG_SPACE(16))
        assert not flags and src == app.getsockname()
        destinations = [addr(raw) for level, kind, raw in control
                        if level == socket.IPPROTO_IP and kind == IP_RECVORIGDSTADDR]
        assert destinations == [SERVER]
        out.sendto(data, SERVER)
        data, peer = server.recvfrom(128)
        assert peer[0] == WAN and data == packet
        server.sendto(data, peer)
        reply.sendto(out.recv(128), src)
        assert app.recvfrom(128) == (packet, SERVER)


def main():
    if not hasattr(os, "setns") or not __debug__:
        raise SystemExit("Requires Linux Python 3.12+ with assertions enabled")
    with contextlib.ExitStack() as stack:
        client, router, upstream = [namespace(stack, suffix) for suffix in ("c", "r", "u")]
        link(router, "lan", client, "192.0.2.1", CLIENT)
        link(router, "wan", upstream, WAN, SERVER[0])
        rules(router)
        tcp(stack, client, router, upstream)
        udp(stack, client, router, upstream)
    print("RR1 kernel preflight passed: TCP REDIRECT, UDP TPROXY, SO_MARK and transparent replies")


if __name__ == "__main__":
    main()
