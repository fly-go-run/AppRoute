#!/usr/bin/env python3
"""Preview or prune AppRoute compiler intermediates after builds have stopped."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "rust-core" / "target"
PRIVATE_GO = ROOT / ".build" / "rust-go-cache"
TRIPLES = ("aarch64-apple-darwin", "aarch64-apple-ios", "aarch64-apple-ios-sim",
           "aarch64-linux-android", "x86_64-unknown-linux-musl")


def entries():
    # Only known compiler directories and test executables. Do not glob
    # arbitrary projects, user-configured targets or shared toolchain caches.
    for base in (TARGET, TARGET / "keywords"):
        for root in (base, *(base / triple for triple in TRIPLES)):
            for profile in ("debug", "release"):
                for name in ("build", "deps", "incremental", ".fingerprint"):
                    yield root / profile / name
    for triple in ("aarch64-linux-android", "aarch64-apple-ios-sim"):
        yield TARGET / triple / "release" / "mobile-test"
    yield TARGET / "aarch64-apple-ios-sim" / "release" / "libapproute_rust.a"
    for name in ("zig-cache", "zig-local", "ios-check/module-cache", "ios-check/libapproutecore.a",
                 "mac-check/module-cache", "mac-check/libapproutecore.a", "mac-check/mac-smoke"):
        yield TARGET / name
    for name in ("go-baseline", "go64-baseline", "go128-baseline", "compare",
                 "duel", "jni-test", "abi-test", "mobile-test", "udp-swift-test", "backup-swift-test", "overlay.json", "relay64.go",
                 "relay128.go", "FlowCloseKind.swift"):
        yield TARGET / "release" / name


def checked(path):
    if path.is_symlink() or path.resolve() != path:
        raise SystemExit(f"Refusing symbolic link in {path}")
    return path.exists()


def sizes(paths):
    if paths:
        subprocess.run(["du", "-sh", *paths], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="remove only the listed build caches")
    parser.add_argument("--cross-only", action="store_true", help="keep the native toolchain warm for more tests")
    args = parser.parse_args()
    paths = []
    if checked(TARGET):
        tag = TARGET / "CACHEDIR.TAG"
        if not checked(tag) or not tag.read_text().startswith("Signature: 8a477f597d28d172789f06886806bc55"):
            raise SystemExit("Missing Cargo cache tag")
        paths = [p for p in entries() if checked(p)]
    if args.cross_only:
        paths = [p for p in paths if p.relative_to(TARGET).parts[0] not in ("debug", "release", "keywords")]
    if not args.cross_only and checked(PRIVATE_GO):
        readme = PRIVATE_GO / "README"
        if (checked(readme)
                and readme.read_text().startswith("This directory holds cached build artifacts from the Go build system.")
                and any((PRIVATE_GO / f"{i:02x}").is_dir() for i in range(256))):
            paths.append(PRIVATE_GO)
    if not paths:
        print("No compiler caches to trim.")
        return
    sizes(paths)
    if not args.apply:
        print("Preview only. Run with --apply when no tests or builds are running.")
        return
    for p in paths:
        if p == PRIVATE_GO:
            # Let Go manage only this project's temporary benchmark cache.
            subprocess.run(["go", "clean", "-cache"], check=True, cwd=ROOT / "rust-core",
                           env={**os.environ, "GOCACHE": str(PRIVATE_GO)})
        elif p.is_dir():
            shutil.rmtree(p)
        else:
            p.unlink()
    sizes([p for p in (TARGET, PRIVATE_GO) if p.exists()])


if __name__ == "__main__":
    main()
