# macOS UDP ancillary data lab

Use an isolated Mac and an echo service you control. Never run two VPNs
together. Build the probe as a separate executable so it has its own path
in the app list. Bind the server to an explicit test address. Permit only
the expected source on the lab firewall, including the exit address for C.
Use the same destination, payload size and OS build across groups.

```sh
clang -Wall -Wextra -Werror -O2 scripts/udp-lab/probe.c -o /tmp/udp-probe
# On the server, fill in the destination and the expected client or exit IP.
python3 scripts/udp-lab/echo.py "$SERVER_IP" "$SOURCE_IP" 42783 --requests 2
# On the Mac, capture one invocation per file. Use a fresh filename per group.
set -o pipefail
/tmp/udp-probe connected 42783 1 5 "$SERVER_IP" | tee connected.log
/tmp/udp-probe unconnected 42783 1 5 "$SERVER_IP" | tee unconnected.log
```

* A. AppRoute stopped, no other tunnel. Record this state independently.
* B. AppRoute running, rule matching DIRECT through the core. Do not set
  the app itself to direct. The flow must say core and its exit DIRECT.
* C. AppRoute running with a known UDP-capable proxy exit. Confirm the
  expected source on the server. A fallback to DIRECT invalidates the run.
* D. Explicit system handback. Use a non-strict app policy with TCP only,
  no reserved fake range and Tailscale off, or the existing direct policy.
  Confirm direct handling and the reason in the flow log.

After the log flushes, run e.g.
`python3 scripts/udp-lab/verify.py B connected.log` for B, C, D.
The verifier only prints matched routing metadata. For multiple targets
it validates the first endpoint that opened the flow. Check each later
peer in the probe output and at its server. Never count an unmatched flow
as evidence for or against metadata loss. Repeat with a routable IPv6
address. A link-local address tests the system path only.

For downlink only, send a single request, then have the server stream
12 replies 30 seconds apart (`--replies 12 --interval 30`). Use
`unconnected 42783 12 40 "$SERVER_IP"` on the client. For a delayed
packet, request two replies a few seconds apart and exit the client
after one. Reopen and verify the new request's random payload. To test
one socket across peers, run an echo fixture on each host and pass both
addresses to the unconnected probe. Do not mix address families on a socket.

Record PID, time, destination and port, handling, exit, reply length,
source, ancillary level/type/length, local destination, interface index,
control truncation, SO_ERROR and payload equality. An absent or wrong
control message is an observation about that path, not proof of a client
event-loop failure. For CPU testing use the same workload and client
build for at least 30 minutes with independent thread and socket samples.
Restore the test policies and the initial switch state when finished.

`python3 scripts/udp-lab/observe.py "$CLIENT_PID" --seconds 1800 > cpu.csv`
samples cumulative process CPU time every five seconds and checks PID
continuity. Values are relative to one CPU core. This does not establish
which thread was busy. Compare the same business actions and inspect
thread stacks separately before attributing a spike to QUIC.

For offline loop triage run
`python3 scripts/udp-lab/loop_check.py "/Library/Application Support/AppRoute/flows.jsonl"`.
The default heuristic flags a PID/endpoint with at least 1,000 completed
core UDP flows opened in the last 15 seconds of the log, all uploading but
none receiving. Missing counters do not count as zero. This diagnostic
does not establish a forwarding loop or alter traffic. Unidirectional
workloads and outages are possible explanations.
