#!/usr/bin/env python3
"""Check the signed Mach service against the groups macOS sees at activation."""
import plistlib
import subprocess
import sys
from pathlib import Path


def check(app):
    extensions = list((app / "Contents/Library/SystemExtensions").glob("*.systemextension"))
    if len(extensions) != 1:
        raise ValueError("expected exactly one AppRoute system extension")
    ext = extensions[0]
    info = plistlib.loads((ext / "Contents/Info.plist").read_bytes())
    entitlements = plistlib.loads(subprocess.check_output(
        ["codesign", "-d", "--entitlements", ":-", str(ext)], stderr=subprocess.DEVNULL))
    service = info["NetworkExtension"]["NEMachServiceName"]
    groups = entitlements.get("com.apple.security.application-groups", [])
    if not any(group and service.startswith(group + ".") for group in groups):
        raise ValueError("NEMachServiceName must start with a signed application group")


if __name__ == "__main__":
    check(Path(sys.argv[1]))
