#!/usr/bin/env bash
# Run the Linux ARM64 release tests in an offline Apple Container on Apple Silicon,
# or directly on a Linux ARM64 test host. No router configuration is mounted.
set -euo pipefail
cd "$(dirname "$0")/.."
target=aarch64-unknown-linux-musl
case "$(uname -sm)" in
  "Darwin arm64") use_container=1 ;;
  "Linux aarch64") use_container=0 ;;
  *) echo "Requires an ARM64 Linux host or Apple Silicon with Apple Container" >&2; exit 2 ;;
esac
source "$PWD/scripts/rust-linux-toolchain.sh"
export PATH="$HOME/.cargo/bin:$PATH"
# Honour a caller's output directory (agents build into .build-impl/).
ROUTER_OUT_DIR="${ROUTER_OUT_DIR:-$PWD/.build/router}"
[[ "$ROUTER_OUT_DIR" == /* ]] || ROUTER_OUT_DIR="$PWD/$ROUTER_OUT_DIR"
export ROUTER_OUT_DIR
mkdir -p "$ROUTER_OUT_DIR"
python3 scripts/check-router-egress.py
scripts/build-rust-core.sh linux arm64
scripts/build-rust-core.sh router arm64
stage="$(mktemp -d "$ROUTER_OUT_DIR/rr1-tests.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/tests"
cp "$ROUTER_OUT_DIR"/approuted-rs-linux-arm64{,.sha256} core/cmd/approuted/testdata/rr1.yaml "$stage/"
cp "$ROUTER_OUT_DIR"/approute-rs-linux-arm64{,.sha256} rust-core/examples/local.json "$stage/"
(
  cd rust-core
  export CARGO_TARGET_DIR="$PWD/target"
  configure_linux_musl "$target"
  cargo build --locked --release --no-default-features --features router --tests --target "$target" --message-format json-render-diagnostics |
    python3 -c '
import json, pathlib, shutil, sys
out = pathlib.Path(sys.argv[1])
for line in sys.stdin:
    item = json.loads(line)
    if item.get("executable") and item["profile"]["test"]:
        shutil.copy(item["executable"], out)
if not any(out.iterdir()):
    sys.exit("Cargo did not produce test executables")
' "$stage/tests"
)
for suite in "$stage"/tests/*; do
  check_linux_allocator "$suite"
done
run_tests='
  sha256sum -c approute-rs-linux-arm64.sha256 approuted-rs-linux-arm64.sha256
  ./approuted-rs-linux-arm64 -config rr1.yaml -check
  ./approute-rs-linux-arm64 --check local.json
  for suite in tests/*; do
    echo "$suite"
    "$suite" --quiet --test-threads=2
  done
'
if (( use_container )); then
  container run --rm --network none --cap-drop ALL -m 2G --mount "type=bind,source=$stage,target=/rr1,readonly" \
    -w /rr1 alpine:3.22 sh -ec "$run_tests"'
      if timeout 5 ./approuted-rs-linux-arm64 -config rr1.yaml >/tmp/denied 2>&1; then exit 1; fi
      grep "cannot mark outbound sockets" /tmp/denied
    '
else
  (cd "$stage" && sh -ec "$run_tests")
fi
