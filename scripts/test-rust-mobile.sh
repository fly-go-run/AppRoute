#!/usr/bin/env bash
# Isolated native loopback test on explicitly selected test devices.
# No APK, VPN, signing, app data, or system routing changes.
set -euo pipefail
cd "$(dirname "$0")/../rust-core"
export CARGO_TARGET_DIR="$PWD/target"
rounds="${ROUNDS:-10}"
[[ "$rounds" =~ ^[1-9][0-9]?$|^100$ ]]
test_args=("$rounds")
case "${MOBILE_TEST:-standard}" in
  standard) source_file=tests/mobile.c ;;
  modules) source_file=tests/mobile_modules.c ;;
  capacity) source_file=tests/mobile_capacity.c ;;
  recovery)
    source_file=tests/mobile_recovery.c
    test_args=("${AR_LAB_SECONDS:-0}" "${AR_LAB_IDLE:-0}" "${AR_LAB_RAPID:-0}")
    for value in "${test_args[@]}"; do [[ "$value" =~ ^[0-9]{1,6}$ ]]; done ;;
  *) echo 'MOBILE_TEST must be standard, modules, capacity or recovery' >&2; exit 2 ;;
esac
case "${1:-}" in
  android|android-device)
    serial="${2:?pass the exact adb serial}"
    if [[ "$1" == android ]]; then
        [[ "$serial" =~ ^emulator-[0-9]+$ ]]
    else
        [[ "$serial" =~ ^[a-zA-Z0-9][a-zA-Z0-9.:_-]+$ && "$serial" != emulator-* ]]
    fi
    sdk="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
    ndk="${ANDROID_NDK_HOME:-$sdk/ndk/28.2.13676358}"
    adb=("$sdk/platform-tools/adb" -P "${ANDROID_ADB_SERVER_PORT:-5037}" -s "$serial")
    [[ "$("${adb[@]}" shell getprop ro.product.cpu.abi)" == arm64-v8a ]]
    out=target/aarch64-linux-android/release
    test -s "$out/libapproute_rust.so"
    "$ndk/toolchains/llvm/prebuilt/darwin-x86_64/bin/aarch64-linux-android29-clang" \
      -Wall -Werror -O2 -Iinclude "$source_file" -L"$out" -lapproute_rust \
      -Wl,-z,max-page-size=16384 -o "$out/mobile-test"
    remote=$("${adb[@]}" shell mktemp -d /data/local/tmp/archeck.XXXXXXXX)
    [[ "$remote" =~ ^/data/local/tmp/archeck\.[A-Za-z0-9]{8}$ ]]
    cleanup_device() {
      "${adb[@]}" shell rm -f "$remote/mobile-test" "$remote/libapproute_rust.so"
      "${adb[@]}" shell rmdir "$remote"
    }
    trap cleanup_device EXIT
    "${adb[@]}" push "$out/libapproute_rust.so" "$out/mobile-test" "$remote/"
    "${adb[@]}" shell chmod 700 "$remote/mobile-test"
    "${adb[@]}" shell "cd $remote && LD_LIBRARY_PATH=$remote ./mobile-test ${test_args[*]}"
    ;;
  ios)
    id="${2:?pass an iOS Simulator UDID}"
    [[ "$id" =~ ^[A-Fa-f0-9-]{36}$ ]]
    out=target/aarch64-apple-ios-sim/release
    binary="$out/mobile-test-$$"
    trap 'rm -f "$binary"' EXIT
    # Keep native C dependencies on the extension's deployment target too.
    export IPHONEOS_DEPLOYMENT_TARGET=18.0
    export LIBCLANG_PATH="$(xcode-select -p)/Toolchains/XcodeDefault.xctoolchain/usr/lib"
    export BINDGEN_EXTRA_CLANG_ARGS_aarch64_apple_ios_sim="-isysroot $(xcrun --sdk iphonesimulator --show-sdk-path)"
    cargo rustc --locked --release --lib --target aarch64-apple-ios-sim --crate-type staticlib
    xcrun --sdk iphonesimulator clang -target arm64-apple-ios18.0-simulator -Iinclude \
        -Wall -Werror -O2 "$source_file" "$out/libapproute_rust.a" -lresolv -framework Security -framework CoreFoundation \
        -o "$binary"
    if xcrun simctl list devices | grep -F "($id) (Shutdown)" >/dev/null; then
        xcrun simctl boot "$id"
        trap 'rm -f "$binary"; xcrun simctl shutdown "$id"' EXIT
        xcrun simctl bootstatus "$id"
    fi
    xcrun simctl spawn "$id" "$PWD/$binary" "${test_args[@]}"
    ;;
  *) echo 'Usage: test-rust-mobile.sh android emulator-NNNN | android-device SERIAL | ios SIMULATOR_UDID' >&2; exit 2;;
esac
