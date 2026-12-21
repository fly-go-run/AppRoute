"""Sample CPU of one known PID without reading arguments or changing network state."""
import argparse
import csv
import re
import subprocess
import sys
import time

parser = argparse.ArgumentParser()
parser.add_argument("pid", type=int)
parser.add_argument("--seconds", type=int, default=1800)
parser.add_argument("--interval", type=int, default=5)
args = parser.parse_args()
if min(args.pid, args.seconds, args.interval) < 1:
    parser.error("expected positive PID, duration and interval")


def sample():
    proc = subprocess.run(["ps", "-p", str(args.pid), "-o", "lstart=,time="],
                          capture_output=True, text=True, env={"LC_ALL": "C"})
    if proc.returncode != 0 or not proc.stdout.strip():
        raise SystemExit("target exited, observation incomplete")
    born, clock = proc.stdout.strip().rsplit(None, 1)
    parts = list(map(float, reversed(re.split("[:-]", clock))))
    return born, sum(v * unit for v, unit in zip(parts, [1, 60, 3600, 86400]))


writer = csv.writer(sys.stdout)
writer.writerow(["unix_time", "pid", "elapsed_s", "cpu_seconds", "percent_one_core"])
start_id, baseline = sample()
start = prev_time = time.monotonic()
prev_cpu = baseline
while prev_time - start < args.seconds:
    time.sleep(min(args.interval, args.seconds - (prev_time - start)))
    identity, cpu = sample()
    now = time.monotonic()
    if identity != start_id or cpu < prev_cpu:
        raise SystemExit("PID reused, observation incomplete")
    writer.writerow([int(time.time()), args.pid, round(now - start, 3), round(cpu - baseline, 3),
                     round(100 * (cpu - prev_cpu) / (now - prev_time), 2)])
    sys.stdout.flush()
    prev_time, prev_cpu = now, cpu
