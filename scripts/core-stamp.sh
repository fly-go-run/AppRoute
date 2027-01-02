#!/bin/zsh
# Invalidate the archive when Rust sources, SDK patches or bundled rules change.
set -euo pipefail
cd "${0:A:h}/.."
python3 scripts/sync-defaults.py --check
out=${RABBO_STAMP_DIR:-.build/core}
mkdir -p "$out"
new=$({ echo "${RABBO_TAILNET_TOOLCHAIN:-default}"; {
    find TransparentProxy/RuleSets rust-core/apple rust-tailnet/src rust-tailnet/sdk rust-core/src rust-core/include \
      -type f ! -name '*.pyc' -print0
    printf '%s\0' scripts/build-rust-tailnet.sh scripts/rust-build-paths.sh rust-tailnet/{Cargo.toml,Cargo.lock,prepare.py,cargo.sh} \
      rust-core/{Cargo.toml,Cargo.lock,build.rs}
  } \
  | sort -z | xargs -0 stat -f '%N %m %z'; } | shasum)
[[ -f "$out/sources.stamp" && "$(cat "$out/sources.stamp")" == "$new" ]] || echo "$new" > "$out/sources.stamp"
