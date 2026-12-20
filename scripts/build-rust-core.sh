#!/usr/bin/env bash
# The standalone Rust engine and the small optional Go keyword index have
# separate Cargo output paths so building one cannot replace the other.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
router_out="${ROUTER_OUT_DIR:-$root/.build/router}"
[[ "$router_out" == /* ]] || router_out="$PWD/$router_out"
cd "$root/rust-core"
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="$PWD/target"

case "${1:-host}" in
  # A Linux host builds what Linux ships: no HTTP modules, which only
  # macOS, iOS and Android budget (src/platform/defaults.rs).
  host)
    features=()
    if [[ $(uname -s) == Linux ]]; then features=(--no-default-features --features proxy); fi
    cargo build --locked --release ${features[@]+"${features[@]}"} ;;
  ios)
    export LIBCLANG_PATH="${LIBCLANG_PATH:-$(xcode-select -p)/Toolchains/XcodeDefault.xctoolchain/usr/lib}"
    export BINDGEN_EXTRA_CLANG_ARGS_aarch64_apple_ios="-isysroot $(xcrun --sdk iphoneos --show-sdk-path)"
    cargo rustc --locked --release --lib --target aarch64-apple-ios --crate-type staticlib ;;
  android)
    sdk="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
    ndk="${ANDROID_NDK_HOME:-$sdk/ndk/28.2.13676358}"
    case "$(uname -s)" in
      Darwin) host=darwin-x86_64 ;;
      Linux) host=linux-x86_64 ;;
      *) echo "Android build requires macOS or Linux" >&2; exit 1 ;;
    esac
    export LIBCLANG_PATH="${LIBCLANG_PATH:-$ndk/toolchains/llvm/prebuilt/$host/lib}"
    export BINDGEN_EXTRA_CLANG_ARGS_aarch64_linux_android="--sysroot=$ndk/toolchains/llvm/prebuilt/$host/sysroot -I$ndk/toolchains/llvm/prebuilt/$host/sysroot/usr/include/aarch64-linux-android"
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$ndk/toolchains/llvm/prebuilt/$host/bin/aarch64-linux-android29-clang"
    export CC_aarch64_linux_android="$CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"
    export AR_aarch64_linux_android="$ndk/toolchains/llvm/prebuilt/$host/bin/llvm-ar"
    cargo rustc --locked --release --lib --target aarch64-linux-android --crate-type cdylib \
      -- -C link-arg=-Wl,-z,max-page-size=16384 ;;
  linux|router)
    case "${2-amd64}" in
      amd64|x86_64) arch=amd64; target=x86_64-unknown-linux-musl ;;
      arm64|aarch64) arch=arm64; target=aarch64-unknown-linux-musl ;;
      *) echo "usage: $0 $1 [amd64|arm64]" >&2; exit 2 ;;
    esac
    if (( $# > 2 )); then echo "usage: $0 $1 [amd64|arm64]" >&2; exit 2; fi
    source "$root/scripts/rust-linux-toolchain.sh"
    configure_linux_musl "$target"
    # Both Linux builds leave out the default `modules` feature (HTTP modules).
    program=approute-rs features=proxy
    if [[ "$1" == router ]]; then program=approuted features=router; fi
    cargo build --locked --release --no-default-features --features "$features" \
      --bin "$program" --target "$target"
    binary="$CARGO_TARGET_DIR/$target/release/$program"
    check_linux_allocator "$binary"
    if [[ "$arch" == arm64 ]]; then
      objdump="${LLVM_OBJDUMP:-llvm-objdump}"
      if [[ -z "${LLVM_OBJDUMP:-}" && "$(uname -s)" == Darwin ]]; then
        objdump="$(xcrun -f llvm-objdump)"
      fi
      python3 ../scripts/check-rust-stack.py --objdump "$objdump" "$binary"
    fi
    # Keep the standalone and experimental router artifacts separate from Go.
    mkdir -p "$router_out"
    name="approute-rs-linux-$arch"
    if [[ "$1" == router ]]; then name="approuted-rs-linux-$arch"; fi
    tmp="$(mktemp "$router_out/.$name.XXXXXX")"
    trap 'rm -f "$tmp" "$tmp.sha256"' EXIT
    if [[ "$(uname -s)" == Linux && "$(uname -m)" == "${target%%-*}" ]]; then
      strip -o "$tmp" "$binary"
    elif command -v "${LLVM_STRIP:-llvm-strip}" >/dev/null; then
      "${LLVM_STRIP:-llvm-strip}" -o "$tmp" "$binary"
    else
      echo "llvm-strip unavailable, keeping symbols" >&2
      cp "$binary" "$tmp"
    fi
    chmod 755 "$tmp"
    if command -v shasum >/dev/null; then
      hash="$(shasum -a 256 < "$tmp")"
    else
      hash="$(sha256sum < "$tmp")"
    fi
    printf '%s  %s\n' "${hash%% *}" "$name" > "$tmp.sha256"
    mv -f "$tmp" "$router_out/$name"
    mv -f "$tmp.sha256" "$router_out/$name.sha256"
    echo "$router_out/$name" ;;
  keywords)
    target="${2:-$(rustc -vV | awk '/^host:/ {print $2}')}"
    export CARGO_TARGET_DIR="$PWD/target/keywords"
    cargo rustc --locked --release --no-default-features --lib --target "$target" --crate-type staticlib
    echo "$CARGO_TARGET_DIR/$target/release/libapproute_rust.a" ;;
  *) echo "usage: $0 host|ios|android|linux|router|keywords [target]" >&2; exit 2 ;;
esac

# Inspect the actual library before the host copies it into a package: its
# stack use, and its exports against the one C header (ABI1).
case "${1:-host}" in
  android)
    python3 ../scripts/check-rust-stack.py --objdump "$ndk/toolchains/llvm/prebuilt/$host/bin/llvm-objdump" \
      target/aarch64-linux-android/release/libapproute_rust.so
    python3 ../scripts/check-abi.py --core target/aarch64-linux-android/release/libapproute_rust.so ;;
  ios)
    python3 ../scripts/check-rust-stack.py --objdump "$(xcrun -f llvm-objdump)" \
      target/aarch64-apple-ios/release/libapproute_rust.a
    python3 ../scripts/check-abi.py --core target/aarch64-apple-ios/release/libapproute_rust.a ;;
  host)
    if [[ "$(uname -sm)" == "Darwin arm64" ]]; then
      python3 ../scripts/check-rust-stack.py --objdump "$(xcrun -f llvm-objdump)" \
        target/release/libapproute_rust.a
    fi
    python3 ../scripts/check-abi.py --core target/release/libapproute_rust.a ;;
esac
