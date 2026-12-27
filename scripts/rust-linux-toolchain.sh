#!/usr/bin/env bash
# Shared by release binaries and their integration tests.
configure_linux_musl() {
  local target="$1" key="${1//-/_}" scripts
  case "$target" in
    aarch64-unknown-linux-musl|x86_64-unknown-linux-musl) ;;
    *) echo "Unsupported Linux target $target" >&2; return 2 ;;
  esac
  # Zig 0.16 supplies its own malloc when it drives the link. Let rustc
  # resolve -lc from the target's self-contained musl archives instead.
  export "CARGO_TARGET_$(printf '%s' "$key" | tr '[:lower:]' '[:upper:]')_LINKER=rust-lld"
  # A glibc host of the same architecture (CI's x86_64 Ubuntu) has no musl C
  # compiler either, so only a host without Zig relies on its own.
  if [[ "$(uname -s)" != Linux || "$(uname -m)" != "${target%%-*}" ]] || command -v zig >/dev/null; then
    scripts="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    export ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-$CARGO_TARGET_DIR/zig-cache}"
    export ZIG_LOCAL_CACHE_DIR="${ZIG_LOCAL_CACHE_DIR:-$CARGO_TARGET_DIR/zig-local}"
    export "CC_$key=$scripts/zig-musl-cc.sh" "AR_$key=zig ar"
  fi
}

# Inspect the final ELF before strip. Missing symbols must fail closed.
check_linux_allocator() {
  local nm_tool="${LLVM_NM:-nm}"
  if [[ -z "${LLVM_NM:-}" && "$(uname -s)" == Darwin ]]; then
    nm_tool="$(xcrun -f llvm-nm)"
  fi
  "$nm_tool" --defined-only "$1" | awk -v binary="$1" '
    $NF ~ /^(heap\.SmpAllocator\.|c\.malloc\.)/ { zig = 1 }
    $NF == "__malloc_context" { context = 1 }
    $NF == "__malloc_alloc_meta" { meta = 1 }
    END {
      if (zig || !context || !meta) {
        print binary, (zig ? "links Zig malloc" : "missing musl mallocng symbols") > "/dev/stderr"
        exit 1
      }
      print binary, "verified musl mallocng"
    }'
}
