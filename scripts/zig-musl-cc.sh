#!/usr/bin/env bash
# Cargo passes TARGET to ring's build script. cc-rs can additionally pass
# Clang's --target=... which conflicts with Zig's own -target option.
set -euo pipefail
case "${TARGET:-}" in
  aarch64-unknown-linux-musl|x86_64-unknown-linux-musl) ;;
  *) echo "Expected a Linux musl Cargo target" >&2; exit 2 ;;
esac
args=()
while (( $# )); do
  case "$1" in
    --target=*) ;;
    --target|-target) shift ;;
    *) args+=("$1") ;;
  esac
  shift
done
exec zig cc -target "${TARGET%%-*}-linux-musl" "${args[@]}"
