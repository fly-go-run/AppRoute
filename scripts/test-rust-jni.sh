#!/usr/bin/env bash
# Host smoke test after Android :app:compileDebugKotlin and a native Rust build.
set -euo pipefail
cd "$(dirname "$0")/../rust-core"
export JAVA_HOME="${JAVA_HOME:-$(/usr/libexec/java_home -v 21)}"
sdk="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
classes=../Android/app/build/tmp/kotlin-classes/debug
stdlib=("$HOME"/.gradle/caches/modules-2/files-2.1/org.jetbrains.kotlin/kotlin-stdlib/2.1.21/*/kotlin-stdlib-2.1.21.jar)
test -f "$classes/org/approute/android/RustTunnel.class"
test -f "${stdlib[0]}"
out=target/release/jni-test
mkdir -p "$out"
cc -Wall -Werror -dynamiclib -Iinclude -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/darwin" \
    android/bridge.c target/release/libapproute_rust.a -ldl -lpthread -lm -framework Security -framework CoreFoundation -o "$out/libapproute_rust_jni.dylib"
"$JAVA_HOME/bin/javac" -encoding UTF-8 -d "$out" tests/TunnelSmoke.java
python3 -B tests/tun_fd.py "$JAVA_HOME/bin/java" -Xcheck:jni "-Djava.library.path=$out" \
    -cp "$out:$classes:${stdlib[0]}:$sdk/platforms/android-36/android.jar" TunnelSmoke
# PL2 M4: the network levels, plain Kotlin with no Android or JNI call.
"$JAVA_HOME/bin/javac" -encoding UTF-8 -cp "$classes:${stdlib[0]}" -d "$out" tests/AndroidNetwork.java
"$JAVA_HOME/bin/java" -cp "$out:$classes:${stdlib[0]}" AndroidNetwork
"$JAVA_HOME/bin/java" -cp "$classes:${stdlib[0]}" ../Android/tests/TrafficPollingSmoke.java
# android.jar only has org.json stubs. RustTunnel.config needs the real classes on the host.
json=$(find "$HOME/.m2/repository/org/json" "$HOME/.gradle/caches/modules-2/files-2.1/org.json" -name 'json-*.jar' ! -name '*sources*' 2>/dev/null | sort | tail -1 || true)
test -n "$json" || { echo "AndroidSources needs an org.json jar in ~/.m2 or the Gradle cache" >&2; exit 1; }
# A handled failure is logged; android.jar's Log is a stub that throws on the host.
"$JAVA_HOME/bin/javac" -encoding UTF-8 -d "$out" tests/host-android/android/util/Log.java
"$JAVA_HOME/bin/javac" -encoding UTF-8 -cp "$classes:${stdlib[0]}:$json" -d "$out" tests/AndroidSources.java
"$JAVA_HOME/bin/java" -Xcheck:jni "-Djava.library.path=$out" \
    -cp "$out:$classes:${stdlib[0]}:$json:$sdk/platforms/android-36/android.jar" AndroidSources
# The Android node form against the core's manual-node operations (rust-core/src/document/manual.rs).
"$JAVA_HOME/bin/javac" -encoding UTF-8 -cp "$classes:${stdlib[0]}:$json" -d "$out" tests/AndroidNodeForm.java
"$JAVA_HOME/bin/java" -Xcheck:jni "-Djava.library.path=$out" \
    -cp "$out:$classes:${stdlib[0]}:$json:$sdk/platforms/android-36/android.jar" AndroidNodeForm
