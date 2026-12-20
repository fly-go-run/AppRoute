#!/usr/bin/env bash
# After a Rust debug build. Load the real APK as a class path, without installing it.
set -euo pipefail
cd "$(dirname "$0")/.."
serial="$1"
if [[ "$serial" != emulator-* ]]; then
    [[ "${APPROUTE_MODULE_DEVICE_TEST:-0}" == 1 && "$serial" =~ ^[a-zA-Z0-9.:_-]+$ ]]
fi
mode=offline
if [[ "${APPROUTE_WEB_TEST:-0}" == 1 ]]; then mode=online; fi
export JAVA_HOME="${APPROUTE_JAVA_HOME:-$(/usr/libexec/java_home -v 21)}"
sdk="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
adb=("$sdk/platform-tools/adb" -s "$serial")
[[ "$( "${adb[@]}" shell getprop ro.product.cpu.abi)" == arm64-v8a ]]
out=.build/AndroidModules
mkdir -p "$out"
apk=Android/app/build/outputs/apk/debug/app-debug.apk
classes=Android/app/build/tmp/kotlin-classes/debug
"$JAVA_HOME/bin/javac" -encoding UTF-8 -cp "$classes:$sdk/platforms/android-36/android.jar" \
  -d "$out" rust-core/tests/AndroidModules.java
"$sdk/build-tools/36.0.0/d8" --min-api 29 --output "$out/fixture.jar" "$out/org/approute/android/AndroidModules.class"
unzip -jo "$apk" 'lib/arm64-v8a/*.so' -d "$out" >/dev/null
remote=$("${adb[@]}" shell mktemp -d /data/local/tmp/armodule.XXXXXXXX)
[[ "$remote" =~ ^/data/local/tmp/armodule\.[A-Za-z0-9]{8}$ ]]
cleanup() {
  "${adb[@]}" shell "cd $remote && rm -f fakeip.v2 app-debug.apk fixture.jar libapproute_rust.so libapproute_rust_jni.so libapproute_tailnet.so Development.sgmodule HTTPDebug.sgmodule Tasks.sgmodule AsyncPanel.sgmodule"
  "${adb[@]}" shell rmdir "$remote"
}
trap cleanup EXIT
"${adb[@]}" push "$out/fixture.jar" "$apk" "$out"/libapproute_{rust,rust_jni,tailnet}.so docs/examples/{Development,HTTPDebug,Tasks,AsyncPanel}.sgmodule "$remote/" >/dev/null
"${adb[@]}" shell "cd $remote && chmod 444 app-debug.apk fixture.jar && LD_LIBRARY_PATH=$remote CLASSPATH=$remote/fixture.jar:$remote/app-debug.apk app_process / org.approute.android.AndroidModules $mode"
