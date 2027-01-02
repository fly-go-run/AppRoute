#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="$PWD/rust-core/target"
export AR_LAB_SECONDS="${AR_LAB_SECONDS:-0}" AR_LAB_IDLE="${AR_LAB_IDLE:-0}"
[[ "$AR_LAB_SECONDS" =~ ^(0|[1-9][0-9]{0,5})$ && "$AR_LAB_IDLE" =~ ^(0|[1-9][0-9]{0,5})$ ]]
(( AR_LAB_IDLE <= AR_LAB_SECONDS && AR_LAB_SECONDS <= 604800 ))
args=(--manifest-path rust-core/Cargo.toml --locked --lib --release --no-default-features --features router)
if [[ $(uname) == Linux ]]; then
    exec cargo test "${args[@]}" -- --exact router::stability::recovery --ignored --nocapture
fi
source scripts/rust-linux-toolchain.sh
target=aarch64-unknown-linux-musl
configure_linux_musl "$target"
binary=$(cargo test "${args[@]}" --target "$target" --no-run --message-format json-render-diagnostics |
    python3 -c 'import sys,json
for line in sys.stdin:
    item=json.loads(line)
    if item.get("executable") and item["profile"]["test"]:print(item["executable"])')
test -x "$binary"
stage=$(mktemp -d "$CARGO_TARGET_DIR/lab.XXXXXXXX")
trap 'rm -f "$stage/lab"; rmdir "$stage"' EXIT
cp "$binary" "$stage/lab"
container run --rm --network none --cap-drop ALL -m 1G \
    --mount "type=bind,source=$stage,target=/lab,readonly" \
    -e "AR_LAB_SECONDS=$AR_LAB_SECONDS" -e "AR_LAB_IDLE=$AR_LAB_IDLE" \
    -e "AR_LAB_RAPID=${AR_LAB_RAPID:-0}" \
    alpine:3.22 timeout "$((AR_LAB_SECONDS + 180))" /lab/lab --exact router::stability::recovery --ignored --nocapture
