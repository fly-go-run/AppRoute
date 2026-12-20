"""Check unsigned ARM64 Release build products without installing them."""
import argparse
import struct
from pathlib import Path
from zipfile import ZipFile

parser = argparse.ArgumentParser()
parser.add_argument("mac", type=Path, help="macOS extension executable")
parser.add_argument("ios", type=Path, help="PacketTunneliOS executable")
parser.add_argument("apk", type=Path)
args = parser.parse_args()


def check(label, data):
    for mark in (b"tailscale-rust", b"identity.json"):
        if mark not in data:
            raise ValueError(f"{label} is missing the Rust identity store")
    for mark in (b"Go buildinf:", b"runtime.goexit", b"tailscale.com/tsnet",
                 b"APPROUTE_LAB_", b"tskey-auth-kTEST", b"dyn_eq..DynEq", b"dyn-eq-0.1."):
        if mark in data:
            raise ValueError(f"{label} contains a retired dependency or test-only marker")
    print(label, len(data), "bytes")


for path in (args.mac, args.ios):
    data = path.read_bytes()
    if struct.unpack_from("<II", data) != (0xFEEDFACF, 0x0100000C):
        raise ValueError(f"{path} is not a thin ARM64 Mach-O")
    check(path.name, data)

with ZipFile(args.apk) as apk:
    prefix = "lib/arm64-v8a/"
    if prefix + "libapproutets.so" in apk.namelist():
        raise ValueError("APK contains libapproutets.so, the removed Go tsnet library")
    for name in apk.namelist():
        if name.startswith("lib/") and name.endswith(".so"):
            data = apk.read(name)
            if b"Go buildinf:" in data or b"runtime.goexit" in data:
                raise ValueError(f"{name} contains a Go runtime")
    for lib in ("libapproute_rust.so", "libapproute_rust_jni.so", "libapproute_tailnet.so"):
        data = apk.read(prefix + lib)
        if data[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", data, 18)[0] != 183:
            raise ValueError(f"{lib} is not an ARM64 ELF")
        phoff = struct.unpack_from("<Q", data, 32)[0]
        size, count = struct.unpack_from("<HH", data, 54)
        loads = []
        for i in range(count):
            off = phoff + i * size
            if struct.unpack_from("<I", data, off)[0] == 1:
                loads.append(struct.unpack_from("<Q", data, off + 48)[0])
        if not loads or min(loads) < 16384:
            raise ValueError(f"{lib} has insufficient LOAD alignment")
        if lib == "libapproute_tailnet.so":
            for suffix in ("Configure", "Stop", "Status", "Free", "Dial", "DNS",
                           "Rebind", "AndroidLink", "Action"):
                if ("ArTs"+suffix).encode() + b"\0" not in data:
                    raise ValueError(f"missing ArTs{suffix}")
            check(lib, data)
