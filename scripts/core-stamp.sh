#!/bin/zsh
# Writes .build/core/sources.stamp, a hash of the path, mtime and size of every core source file (the native integration and ABI) and of V2's Go files (the core links V2 packages through a replace in core/go.mod), only when it
# changed. The core build phase lists the stamp as an input, so Xcode re-runs build-core.sh when any of those files
# changes without us listing them in project.yml one by one.
set -euo pipefail
cd "${0:A:h}/.."
mkdir -p .build/core
new=$({ { find core -type f \( -name '*.go' -o -name '*.s' -o -name '*.c' -o -name '*.h' -o -name go.mod -o -name go.sum \) -not -path 'core/cmd/*' -not -path 'core/router/*' -print0
  find V2 -type f \( -name '*.go' -o -name go.mod -o -name go.sum \) -not -path 'V2/tools/*' -print0
  printf '%s\0' scripts/tailscale-tags.txt; } \
  | sort -z | xargs -0 stat -f '%N %m %z'; } | shasum)
[[ -f .build/core/sources.stamp && "$(cat .build/core/sources.stamp)" == "$new" ]] || echo "$new" > .build/core/sources.stamp
