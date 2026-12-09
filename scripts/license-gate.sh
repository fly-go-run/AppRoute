#!/bin/bash
# License gate for the native Go kernel (docs/specs/V2-R0-skeleton-and-license-gate.md).
# Usage: scripts/license-gate.sh [module-dir]   (default: core, V2 and its gate tool)
# Checks the dependency closure of the shipped build (GOOS=darwin GOARCH=arm64
# CGO_ENABLED=1, plus GOOS=ios GOARCH=arm64 for core/) and of the tests; fails,
# one line per module, on any license
# outside MIT, BSD-2/3, Apache-2.0, ISC, MPL-2.0, CC0-1.0, Unlicense, on a
# missing or unrecognised license, and on module paths under
# github.com/metacubex/, github.com/sagernet/, github.com/Dreamacro/.
# LICENSE_GATE_TAGS adds the build tags of the shipped build (comma separated).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
tool="$root/V2/tools/licensegate"
bin="$(mktemp -d)/licensegate"
trap 'rm -rf "$(dirname "$bin")"' EXIT

(cd "$tool" && go build -o "$bin" .)

if [ $# -gt 0 ]; then
  dirs=("$(cd "$1" && pwd)")
else
  # The gate tool's own dependencies must pass too.
  dirs=("$root/core" "$root/V2" "$tool")
fi

tags="$("$root/scripts/tailscale-tags.sh")"
if [[ -n "${LICENSE_GATE_TAGS:-}" ]]; then tags="$tags,$LICENSE_GATE_TAGS"; fi
status=0
for d in "${dirs[@]}"; do
  "$bin" -dir "$d" -goos darwin -tags "$tags" -first-party-dir "$root/V2" || status=$?
  # core pulls in the full shipped V2 closure for iOS (V2's own test-only tailscale control server is non-iOS).
  if [[ "$d" == "$root/core" ]]; then
    "$bin" -dir "$d" -goos ios -tags "$tags" -first-party-dir "$root/V2" || status=$?
  fi
done
exit $status
