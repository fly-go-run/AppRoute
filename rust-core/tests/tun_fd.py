"""Pass a private, packet-oriented socket to the CLI or the real Kotlin/JNI wrapper."""
import json
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile


def packet(query=bytes.fromhex("b1230100000100000000000004666f6f6604746573740000010001"),
           address="10.73.0.2", port=53):
    udp = struct.pack("!HHHH", 31415, port, len(query) + 8, 0) + query
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, len(udp) + 20, 1, 0, 64, 17, 0,
                       socket.inet_aton("10.73.0.1"), socket.inet_aton(address))
    total = sum(struct.unpack("!10H", head))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return head[:10] + struct.pack("!H", 65535 - total) + head[12:] + udp


def verify(root, command):
    path = Path(root) / "config.json"
    path.write_text(json.dumps(dict(version=1, rules="MATCH,出口",
        groups=[dict(name="出口", type="select", initial="DIRECT", members=["DIRECT", "REJECT"])],
        dns=dict(tunServers=["10.73.0.2"], fakeIpRange="198.18.0.1/16"))))
    src, dst = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with src, dst:
        src.settimeout(4)
        dst.setblocking(False)
        cli = not command
        if cli:
            command = ["target/release/approute-rs", "--tun-fd"]
        fd = dst.fileno()
        with subprocess.Popen([*command, str(fd), path], pass_fds=[fd], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE) as process:
            try:
                if not select.select([process.stdout], [], [], 6)[0] or process.stdout.readline().strip() != b"TUN READY":
                    raise RuntimeError("TUN startup failed")
                src.send(packet())
                answer = src.recv(2048)
                if answer[28:30] != b"\xb1\x23" or answer[-4:] != bytes([198, 18, 0, 4]):
                    raise RuntimeError("unexpected tunnel DNS answer")
                if cli:
                    process.terminate()
                process.communicate(b"\x01", timeout=5)
                if process.returncode:
                    raise RuntimeError(f"failed with {process.returncode}")
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
        print("TUN DNS and shutdown passed via", "CLI" if cli else "Kotlin/JNI")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as root:
        verify(root, sys.argv[1:])
