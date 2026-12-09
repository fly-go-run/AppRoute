#!/bin/sh
# Builds the two Xray servers the RL1 tests talk to (test fixtures, never shipped):
# old = v26.3.27 (Reality 20260322, accepts a hello with or without X25519MLKEM768),
# new = v26.9.30 (Reality 20260908+, rejects a hello without it; needs Go 1.27).
# Separate modules, so core/go.mod keeps its Go version. Usage: build.sh <outdir>
set -eu
out=$(cd "$(dirname "$1")" 2>/dev/null && pwd)/$(basename "$1")
mkdir -p "$out"
here=$(cd "$(dirname "$0")" && pwd)
(cd "$here/old" && go build -o "$out/xray-old" github.com/xtls/xray-core/main)
(cd "$here/new" && go build -o "$out/xray-new" github.com/xtls/xray-core/main)
echo "APPROUTE_XRAY_OLD=$out/xray-old APPROUTE_XRAY_NEW=$out/xray-new"
