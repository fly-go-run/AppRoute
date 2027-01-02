#!/usr/bin/env bash
# Keeps the build machine's folders out of what ships. Panic locations and C
# asserts hold source paths, which otherwise show the user name and checkout.

# Every source below the checkout, Cargo's and rustup's folders gets a fixed
# prefix, whatever flags the caller already set. rustc uses the last match, so
# the checkout comes last: it may lie below the others' parent.
hide_build_paths() {
  local root="$1" sep=$'\x1f' flags="${CARGO_ENCODED_RUSTFLAGS:-}" pair
  [[ -n "$flags" || -z "${RUSTFLAGS:-}" ]] || flags="$(printf '%s' "$RUSTFLAGS" | tr -s ' ' "$sep")"
  for pair in "${RUSTUP_HOME:-$HOME/.rustup}=/rustup" "${CARGO_HOME:-$HOME/.cargo}=/cargo" "$root=/rabbo"; do
    flags="${flags:+$flags$sep}--remap-path-prefix=$pair"
  done
  export CARGO_ENCODED_RUSTFLAGS="$flags"
  # C sources lie in Cargo's folder (ring) or are copied below the checkout
  # (rquickjs). CFLAGS has no quoting, so a folder with a space keeps its paths.
  for pair in "${CARGO_HOME:-$HOME/.cargo}=/cargo" "$root=/rabbo"; do
    [[ "$pair" == *" "* ]] || CFLAGS="${CFLAGS:+$CFLAGS }-ffile-prefix-map=$pair"
  done
  export CFLAGS="${CFLAGS:-}"
}

# Inspect the files that ship: one path below the home folder fails the build.
# Rust's macOS standard library was itself built below /Users/runner, which is
# also the home folder on GitHub's Mac runners; its paths are not this machine's.
check_build_paths() {
  local file found
  for file in "$@"; do
    found="$(LC_ALL=C grep -aoE -- "$HOME/[A-Za-z0-9_./@+-]*" "$file" \
      | LC_ALL=C grep -vF -- "/Users/runner/work/rust/rust/" | sort -u | head -5)" || true
    if [[ -n "$found" ]]; then
      echo "$file holds paths of this machine, for example:" >&2
      printf '%s\n' "$found" >&2
      return 1
    fi
  done
}
