"""Report client-process medians of the data rounds from scripts/test-tailnet-lab.sh."""
import csv
import json
from pathlib import Path
from statistics import median
import sys

log = Path(sys.argv[1])
rounds = {}
checks = set()
for line in log.read_text().splitlines():
    if not line.startswith("ROUND "):
        continue
    _, number, payload = line.split(" ", 2)
    index = int(number)
    if index > 0:
        rounds[index] = json.loads(payload)
    else:
        checks.add(payload)
if checks != {"approval", "interactive"}:
    raise ValueError("missing approval or interactive test")
if not rounds:
    raise ValueError("no data rounds")

keys = list(rounds[min(rounds)])
with log.with_suffix(".csv").open("w", newline="") as out:
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["round", *keys])
    for index, result in sorted(rounds.items()):
        writer.writerow([index, *(round(result[k], 5) for k in keys)])
print(len(rounds), "rounds", {k: round(median(r[k] for r in rounds.values()), 3) for k in keys})
