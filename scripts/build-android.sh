#!/usr/bin/env bash
# Build a locally signed test APK without changing the shell's default JDK.
set -euo pipefail
cd "$(dirname "$0")/../Android"
if [[ "$(uname -s)" == Darwin ]]; then
    export ANDROID_HOME="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
    export JAVA_HOME="${APPROUTE_JAVA_HOME:-$(/usr/libexec/java_home -v 21)}"
else
    export ANDROID_HOME="${ANDROID_HOME:-$HOME/Android/Sdk}"
fi
if [[ "${1:-}" == --local-release ]]; then
    shift
    ./gradlew --console=plain :app:assembleRelease -PlocalSigning "$@"
    apk="$PWD/app/build/outputs/apk/release/app-release.apk"
else
    ./gradlew --console=plain :app:assembleDebug "$@"
    apk="$PWD/app/build/outputs/apk/debug/app-debug.apk"
fi
tools="$ANDROID_HOME/build-tools/36.0.0"
"$tools/apksigner" verify "$apk"
"$tools/zipalign" -c -P 16 4 "$apk"
libs=$(unzip -Z1 "$apk" | grep '^lib/arm64-v8a/libapproute.*\.so$' | LC_ALL=C sort)
expected=$'lib/arm64-v8a/libapproute_rust.so\nlib/arm64-v8a/libapproute_rust_jni.so\nlib/arm64-v8a/libapproute_tailnet.so'
if [[ "$libs" != "$expected" ]]; then
    printf 'Unexpected native libraries in APK\n%s\n' "$libs" >&2
    exit 1
fi
printf '%s\n' "$libs"
echo "AppRoute Android: $apk"
