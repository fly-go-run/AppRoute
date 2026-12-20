#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export PATH="$HOME/.cargo/bin:$PATH"
export RUSTUP_TOOLCHAIN="${APPROUTE_TAILNET_TOOLCHAIN:-1.96.1}"
export CARGO_TARGET_DIR="$PWD/target"
target="${CARGO_BUILD_TARGET:-$(rustc -vV | awk '/^host:/ {print $2}')}"
if [[ "$(uname -s)" == Darwin && "$target" == *-apple-darwin ]]; then
  export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-15.0}"
fi
manifest=$(python3 prepare.py "$target")
subcommand="$1"
shift
exec cargo "$subcommand" --manifest-path "$manifest" --locked "$@"
