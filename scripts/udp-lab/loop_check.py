"""Offline triage of bursts of completed, unanswered core UDP flows. No automatic routing changes."""
import argparse
import collections
import datetime
import json
import pathlib

p = argparse.ArgumentParser()
p.add_argument("files", nargs="+", type=pathlib.Path, help="rotated and current flows.jsonl, oldest first")
p.add_argument("--seconds", type=int, default=15)
p.add_argument("--minimum", type=int, default=1000)
args = p.parse_args()
if min(args.seconds, args.minimum) < 1:
    p.error("positive limits required")


def rows():
    for path in args.files:
        with path.open() as stream:
            for line in stream:
                try:
                    yield json.loads(line)
                except ValueError:
                    continue


def stamp(row):
    return datetime.datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00")).timestamp()


end = max((stamp(r) for r in rows() if r.get("timestamp")), default=0)
pending = {}
counts = collections.defaultdict(collections.Counter)
for row in rows():
    if row.get("proto") != "udp" or row.get("handling") != "core" or not row.get("pid"):
        continue
    if end - stamp(row) >= args.seconds or not row.get("remoteEndpoint"):
        continue
    key = row["pid"], row["remoteEndpoint"]
    pending[row["id"]] = key
    counts[key]["opened"] += 1
for row in rows():
    if not row.get("closedAt"):
        continue
    key = pending.pop(row.get("flowID"), None)
    if key is None:
        continue
    tally = counts[key]
    tally["closed"] += 1
    if row.get("downloadBytes") == 0 and (row.get("uploadBytes") or 0) > 0:
        tally["unanswered"] += 1
        tally["upload"] += row["uploadBytes"]
flagged = 0
for (pid, endpoint), tally in counts.items():
    if tally["unanswered"] >= args.minimum and tally["unanswered"] == tally["closed"]:
        # Omit endpoint names and addresses from the shareable report.
        flagged += 1
        print("possible loop", "pid", pid, dict(tally))
print("suspect pid/endpoint pairs", flagged)
