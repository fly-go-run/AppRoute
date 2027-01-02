#!/usr/bin/env bash
# Run after :app:compileDebugKotlin. No emulator or native library required.
set -euo pipefail
cd "$(dirname "$0")/.."
stdlib=("${GRADLE_USER_HOME:-$HOME/.gradle}"/caches/modules-2/files-2.1/org.jetbrains.kotlin/kotlin-stdlib/2.1.21/*/kotlin-stdlib-2.1.21.jar)
test -f "${stdlib[0]}"
"$JAVA_HOME/bin/java" tests/StringsSmoke.java
for test in RustHostSmoke TrafficPollingSmoke ImportChangesSmoke; do
    "$JAVA_HOME/bin/java" -cp "app/build/tmp/kotlin-classes/debug:${stdlib[0]}" "tests/$test.java"
done
