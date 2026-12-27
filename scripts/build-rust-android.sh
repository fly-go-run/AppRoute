#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 scripts/sync-defaults.py --check
sdk="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
ndk="${ANDROID_NDK_HOME:-$sdk/ndk/28.2.13676358}"
case "$(uname -s)" in
  Darwin) host=darwin-x86_64 ;;
  Linux) host=linux-x86_64 ;;
  *) echo "Android build requires macOS or Linux" >&2; exit 1 ;;
esac
bin="$ndk/toolchains/llvm/prebuilt/$host/bin"
gradle="$PWD/Android/app/build/rust/libs/arm64-v8a"
out="${APPROUTE_CORE_OUTPUT:-$gradle}"
scripts/build-rust-core.sh android
# Gradle packages every file in its directory: start it empty, so the APK
# holds exactly the libraries of this build.
[[ "$out" != "$gradle" ]] || rm -rf "$gradle"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
APPROUTE_CORE_OUTPUT="$out" scripts/build-rust-tailnet.sh android "$bin"
# The optional library is opened with dlopen, so missing entry points would
# otherwise go unnoticed until a user enables Tailscale on the phone.
python3 scripts/check-abi.py --tailnet "$out/libapproute_tailnet.so"
cp rust-core/target/aarch64-linux-android/release/libapproute_rust.so "$out/"
"$bin/aarch64-linux-android29-clang" -shared -fPIC -O2 -Wall -Werror -I rust-core/include \
  -Wl,-z,max-page-size=16384 -Wl,--no-undefined -Wl,-soname,libapproute_rust_jni.so \
  rust-core/android/bridge.c -L"$out" -lapproute_rust -ldl -o "$out/libapproute_rust_jni.so"
