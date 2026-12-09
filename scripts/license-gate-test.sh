#!/bin/bash
# Self-test of scripts/license-gate.sh against the fake modules in
# V2/tools/licensegate/testdata: a GPL-3.0 dependency, a dependency without a
# license file, a github.com/sagernet/ path and a GPL dependency reached only
# from a test, a GPL module used by go.work, vendor mode and a GPL license in an
# imported subpackage directory must fail; an MIT dependency must pass.
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cases="$root/V2/tools/licensegate/testdata/cases"
failures=0

# expect <case> <pass|fail> <substring the output must contain>
expect() {
  local name="$1" want="$2" needle="$3" out status
  out="$("$root/scripts/license-gate.sh" "$cases/$name" 2>&1)"
  status=$?
  if [ "$want" = pass ] && [ $status -ne 0 ]; then
    echo "FAIL $name: expected pass, exit $status"; echo "$out"; failures=$((failures + 1)); return
  fi
  if [ "$want" = fail ] && [ $status -eq 0 ]; then
    echo "FAIL $name: expected failure, gate passed"; echo "$out"; failures=$((failures + 1)); return
  fi
  if ! grep -q -- "$needle" <<<"$out"; then
    echo "FAIL $name: output lacks '$needle'"; echo "$out"; failures=$((failures + 1)); return
  fi
  echo "ok   $name ($want): $(grep -m1 -- "$needle" <<<"$out")"
}

expect pass-mit            pass "license gate: ok, 1 modules"
expect fail-gpl            fail "example.com/gpldep v0.0.0: license GPL-3.0 in LICENSE is not allowed"
expect fail-nolicense      fail "example.com/nolicensedep v0.0.0: no license file found"
expect fail-sagernet       fail "github.com/sagernet/fakelib v0.0.0: module path under github.com/sagernet/ is not allowed"
expect fail-gpl-test-only  fail "example.com/gpldep v0.0.0 (test only): license GPL-3.0"
# a go.work that also uses the GPL module must not make it a skipped "main" module
expect fail-workspace/app  fail "example.com/gpldep v0.0.0: license GPL-3.0 in LICENSE is not allowed"
# vendor mode would hide the real sources from the gate
expect fail-vendor         fail "vendor mode is not supported"
# MIT root, GPL license in an imported subpackage directory
expect fail-subpackage     fail "example.com/subgpldep v0.0.0: package example.com/subgpldep/gplpkg: license GPL-3.0 in gplpkg/LICENSE is not allowed"
expect pass-subpackage-root pass "license gate: ok, 1 modules"

if [ $failures -ne 0 ]; then
  echo "license gate self-test: $failures failed"
  exit 1
fi
echo "license gate self-test: all 9 cases behave"
