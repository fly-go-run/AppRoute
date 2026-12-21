"""Join a single probe invocation to an actual AppRoute UDP flow without printing unrelated logs."""
import argparse
import datetime
import ipaddress
import json
import pathlib
import re

p = argparse.ArgumentParser()
p.add_argument("group", choices=("B", "C", "D"))
p.add_argument("probe", type=pathlib.Path)
p.add_argument("--log-dir", default="/Library/Application Support/AppRoute", type=pathlib.Path)
args = p.parse_args()
text = args.probe.read_text()
headers = re.findall(r"^pid=(\d+) time=(\d+) mode=\w+ target=(\S+) port=(\d+)$", text, re.M)
if not headers or len(set(h[0] for h in headers)) != 1:
    p.error("capture one invocation per file")
pid, start, ip, port = headers[0]
target = ipaddress.ip_address(ip.split("%")[0])
if target.is_loopback or port == "53":
    p.error("use a non-loopback, non-DNS destination")
if "recvmsg errno" in text:
    p.error("incomplete receive")
for section in re.split(r"(?m)^pid=", text)[1:]:
    header = re.search(r"target=(\S+) port=(\d+)", section)
    replies = re.findall(r"reply=\d+ from=(\S+) port=(\d+) bytes=128 echo=1 .* ctrunc=0 so_error=0", section)
    if not header or not replies:
        p.error("no intact echo")
    expected = ipaddress.ip_address(header[1].split("%")[0])
    if expected.is_loopback or header[2] == "53":
        p.error("unexpected destination")
    for source, source_port in replies:
        if ipaddress.ip_address(source.split("%")[0]) != expected or source_port != header[2]:
            p.error("unexpected reply source")

def records():
    for file in ("flows.1.jsonl", "flows.jsonl"):
        path = args.log_dir / file
        if not path.is_file():
            continue
        with path.open() as stream:
            for line in stream:
                try:
                    yield json.loads(line)
                except ValueError:
                    continue

def matches(row):
    if row.get("pid") != int(pid) or row.get("proto") != "udp":
        return False
    host, _, number = (row.get("remoteEndpoint") or "").rpartition(":")
    when = datetime.datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00")).timestamp()
    try:
        return (abs(when - int(start)) <= 5 and number == port and
                ipaddress.ip_address(host.strip("[]").split("%")[0]) == target)
    except ValueError:
        return False

flows = [r for r in records() if matches(r)]
if len(flows) != 1:
    raise SystemExit(f"unconfirmed: {len(flows)} matching FlowRecords")
flow = flows[0]
print({k: flow.get(k) for k in ("id", "timestamp", "pid", "remoteEndpoint", "handling", "reason")})
if args.group == "D":
    if flow.get("handling") != "direct" or flow.get("reason") not in (None, "native-udp"):
        raise SystemExit("not an explicit native handback")
else:
    if flow.get("handling") != "core":
        raise SystemExit("not captured by core")
    updates = [r for r in records() if r.get("flowID") == flow["id"] and r.get("chain")]
    if not updates:
        raise SystemExit("unconfirmed: no route update yet")
    if not any((r.get("downloadBytes") or 0) > 0 for r in updates):
        raise SystemExit("unconfirmed: missing download counter")
    for update in updates:
        exit_name = update["chain"][-1]
        if exit_name in ("REJECT", "REJECT-DROP") or (exit_name == "DIRECT") != (args.group == "B"):
            raise SystemExit("unexpected exit")
    print("exit:", "DIRECT" if args.group == "B" else "proxy")
print("confirmed group", args.group)
