#!/usr/bin/env bash
# PL1 (docs/specs/PL1-platform-capabilities.md): platform conditions in the
# shared Rust core may only shrink. Counts, per file under rust-core/src
# (except platform/, ffi.rs, router/, bin/), the lines with
#   os      a target_os / target_vendor / target_abi condition, not counting
#           the router build's `all(feature = "router", target_os = "linux")`
#   router  a `feature = "router"` condition
# and fails if any count exceeds its ceiling in scripts/platform-cfg-allowlist.txt.
#   --print   print the current counts in the allowlist format and exit 0
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
exec /usr/bin/env python3 -I - "$root" "${1:-}" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
src = root / "rust-core" / "src"
allowlist = root / "scripts" / "platform-cfg-allowlist.txt"
excluded = ("platform/", "ffi.rs", "router/", "bin/")
router_pair = re.compile(
    r'all\(\s*(feature\s*=\s*"router"\s*,\s*target_os\s*=\s*"linux"'
    r'|target_os\s*=\s*"linux"\s*,\s*feature\s*=\s*"router")\s*\)')
os_cond = re.compile(r'\btarget_(os|vendor|abi)\s*=')
router_cond = re.compile(r'feature\s*=\s*"router"')

counts = {}
for path in sorted(src.rglob("*.rs")):
    rel = path.relative_to(src).as_posix()
    if rel.startswith(excluded):
        continue
    for line in path.read_text().splitlines():
        if line.lstrip().startswith("//"):
            continue
        if os_cond.search(router_pair.sub("", line)):
            counts[("os", rel)] = counts.get(("os", rel), 0) + 1
        if router_cond.search(line):
            counts[("router", rel)] = counts.get(("router", rel), 0) + 1

def table(c):
    return "\n".join(f"{k} {f} {n}" for (k, f), n in sorted(c.items()))

if sys.argv[2] == "--print":
    print(table(counts))
    for kind in ("os", "router"):
        print(f"# {kind} total {sum(n for (k, _), n in counts.items() if k == kind)}")
    sys.exit(0)

ceilings = {}
for line in allowlist.read_text().splitlines():
    line = line.split("#", 1)[0].strip()
    if line:
        kind, rel, n = line.split()
        ceilings[(kind, rel)] = int(n)

failed = False
for key, n in sorted(counts.items()):
    limit = ceilings.get(key, 0)
    if n > limit:
        failed = True
        print(f"{key[0]} conditions in src/{key[1]}: {n}, allowed {limit}. "
              "Put the platform difference in src/platform/ (PL1).", file=sys.stderr)
lower = [f"{k} {f} {ceilings[(k, f)]} -> {counts.get((k, f), 0)}"
         for (k, f) in sorted(ceilings) if counts.get((k, f), 0) < ceilings[(k, f)]]
if lower:
    print("below the allowlist (lower it):\n  " + "\n  ".join(lower))
totals = {kind: sum(n for (k, _), n in counts.items() if k == kind) for kind in ("os", "router")}
print(f"platform cfg: os {totals['os']}, router {totals['router']}")
sys.exit(1 if failed else 0)
PY
