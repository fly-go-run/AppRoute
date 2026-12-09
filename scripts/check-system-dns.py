#!/usr/bin/env python3
"""Bounded post-install check through macOS's system resolver; never changes DNS."""
import socket
import subprocess
import sys
import time

HOST = "chatgpt.com"


def probe():
    try:
        return 0 if socket.getaddrinfo(HOST, 443, type=socket.SOCK_STREAM) else 1
    except OSError:
        return 1


def check():
    # A thread timeout cannot cancel getaddrinfo. Isolate each call in a process
    # that subprocess.run kills and reaps on timeout. At most 3 * 3 + 2 seconds.
    for attempt in range(3):
        try:
            result = subprocess.run(
                [sys.executable, __file__, "--probe"],
                timeout=3, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            if result.returncode == 0:
                print(f"DNS check: system resolver can resolve {HOST}.")
                return 0
        except subprocess.TimeoutExpired:
            pass
        if attempt < 2:
            time.sleep(1)
    print(f"Warning: system DNS for {HOST} did not recover within the check window.", file=sys.stderr)
    print("If it remains stuck, run manually: sudo killall -HUP mDNSResponder", file=sys.stderr)
    print("Then rerun: /usr/bin/python3 scripts/check-system-dns.py", file=sys.stderr)
    print("No DNS settings were changed; a successful check does not prove the cause of a previous failure.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(probe() if sys.argv[1:] == ["--probe"] else check())
