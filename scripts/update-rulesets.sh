#!/bin/zsh
# Refreshes the bundled rule-set snapshot (TransparentProxy/RuleSets/*.txt) from the URLs in manifest.txt, the one list
# the core also reads. Each file is downloaded to a temp name, checked to be a non-empty mihomo `text` rule set whose every
# line fits the set (domain sets: `+.example.com` or `example.com`; ip sets: one CIDR per line), and only then moved into
# place, so a failed run never leaves a broken snapshot. Commit the result.
set -euo pipefail
cd "${0:A:h}/../TransparentProxy/RuleSets"

# Prints the first bad line (and exits 1) or nothing. $1 = file, $2 = domain|ipcidr.
check_text() {
  if [[ "$2" == ipcidr ]]; then
    # A real parser: strict networks (no host bits set), IPv4 or IPv6, one per line, no blank lines.
    python3 -I -c '
import ipaddress, sys
lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
for number, line in enumerate(lines, 1):
    try:
        ipaddress.ip_network(line, strict=True)
    except ValueError:
        print(f"line {number}: not a CIDR: {line}"); sys.exit(1)
if not lines:
    print("empty"); sys.exit(1)
' "$1"
    return
  fi
  LC_ALL=C awk '
    function bad(why) { printf "line %d: %s: %s\n", NR, why, $0; failed = 1; exit 1 }
    { if ($0 !~ /^(\+\.)?[A-Za-z0-9_]([A-Za-z0-9_.-]*[A-Za-z0-9_])?$/ || $0 ~ /\.\./) bad("not a domain entry") }
    END { if (!failed && NR == 0) { print "empty"; exit 1 } }
  ' "$1"
}

fail=0
while read -r file url; do
  [[ -z "${file}" || "${file}" == \#* ]] && continue
  case "${file}" in
    geosite-*.txt) kind=domain ;;
    geoip-*.txt) kind=ipcidr ;;
    *) echo "unknown set kind: ${file}" >&2; fail=1; continue ;;
  esac
  tmp="${file}.download"
  if ! curl -fsSL --retry 3 --max-time 60 -o "${tmp}" "${url}"; then
    echo "download failed: ${file}" >&2; rm -f "${tmp}"; fail=1; continue
  fi
  if ! problem="$(check_text "${tmp}" "${kind}")"; then
    echo "not a valid ${kind} text rule set: ${file} (${problem})" >&2; rm -f "${tmp}"; fail=1; continue
  fi
  mv "${tmp}" "${file}"
  echo "updated ${file} ($(stat -f %z "${file}") bytes)"
done < manifest.txt
exit ${fail}
