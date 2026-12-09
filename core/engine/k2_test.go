package engine

import (
	"context"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// dialFlags opens a core connection with flags, like dialFrom.
func dialFlags(t *testing.T, host string, port int, id Identity, srcPort uint16, flags Flags) net.Conn {
	t.Helper()
	fd, err := OpenTCPWithFlags(host, uint16(port), id, srcPort, uint64(srcPort), flags)
	if err != nil {
		t.Fatal(err)
	}
	return swiftSide(t, fd)
}

// endEvent waits up to d for the end event of a connection.
func (c *collector) endWithin(t *testing.T, port uint16, d time.Duration) Event {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		evs := c.forPort(port)
		if n := len(evs); n > 0 && evs[n-1].Closed {
			return evs[n-1]
		}
		if time.Now().After(deadline) {
			t.Fatalf("no end event for port %d within %v, got %+v", port, d, evs)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// tryEcho runs one round trip with a generous deadline and reports how long it took.
func tryEcho(conn net.Conn, within time.Duration) (time.Duration, error) {
	start := time.Now()
	_ = conn.SetDeadline(start.Add(within))
	msg := []byte("hello through the core")
	if _, err := conn.Write(msg); err != nil {
		return time.Since(start), err
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return time.Since(start), err
	}
	return time.Since(start), nil
}

func chainLast(ev Event) string {
	if n := len(ev.Chain); n > 0 {
		return ev.Chain[n-1]
	}
	return ""
}

// 1. The strict exit constraint.
func TestStrictFlowNeverExitsDirect(t *testing.T) {
	echo, accepted := echoServer(t)
	live, relayed := socksServer(t, echo)
	rules := policyBlock(
		"IN-USER,com.example.strict,"+SelectGroup,
		"IN-USER,com.example.loose,"+SelectGroup,
	) + "MATCH,DIRECT"
	port, secret := startCoreWithLinks(t, socksLink(live, "Live"), rules)
	events := collectEvents(t)
	strict := func(user string) Identity { return Identity{Process: "p", User: user} }

	// 节点选择 set to DIRECT by hand.
	selectNode(t, port, secret, SelectGroup, "DIRECT")

	conn := dialFlags(t, "127.0.0.1", echo, strict("com.example.strict"), 48001, FlagStrict)
	if _, err := tryEcho(conn, 3*time.Second); err == nil {
		t.Fatal("a strict flow got through 节点选择 set to DIRECT")
	}
	ev := events.endWithin(t, 48001, 3*time.Second)
	if ev.Failure != "strict-direct" || chainLast(ev) != "DIRECT" || len(ev.Chain) != 2 || ev.Chain[0] != SelectGroup || ev.Rule != "InUser" {
		t.Errorf("strict flow event: failure %q rule %q chain %v", ev.Failure, ev.Rule, ev.Chain)
	}
	if accepted.Load() != 0 {
		t.Fatal("a strict flow reached the destination")
	}

	// The same group and the same selection for a non-strict flow: it connects, directly.
	conn = dialFlags(t, "127.0.0.1", echo, strict("com.example.loose"), 48003, 0)
	if _, err := tryEcho(conn, 3*time.Second); err != nil {
		t.Fatalf("a non-strict flow through DIRECT: %v", err)
	}
	_ = conn.Close()
	if ev := events.endWithin(t, 48003, 3*time.Second); ev.Failure != "" || chainLast(ev) != "DIRECT" {
		t.Errorf("non-strict flow event: failure %q chain %v", ev.Failure, ev.Chain)
	}
	if accepted.Load() != 1 || relayed.Load() != 0 {
		t.Fatalf("accepted %d relayed %d, want 1 and 0", accepted.Load(), relayed.Load())
	}

	// A strict flow through a node works, also nested.
	selectNode(t, port, secret, SelectGroup, "Live")
	for i, user := range []string{"com.example.strict"} {
		conn = dialFlags(t, "127.0.0.1", echo, strict(user), uint16(48004+i), FlagStrict)
		if _, err := tryEcho(conn, 3*time.Second); err != nil {
			t.Fatalf("strict flow %s through a node: %v", user, err)
		}
		_ = conn.Close()
		if ev := events.endWithin(t, uint16(48004+i), 3*time.Second); ev.Failure != "" || chainLast(ev) != "Live" {
			t.Errorf("strict flow %s event: failure %q chain %v", user, ev.Failure, ev.Chain)
		}
	}
	if relayed.Load() != 1 {
		t.Fatalf("relayed %d, want 1", relayed.Load())
	}
}

// A strict flow a rule sends to DIRECT is blocked too, and REJECT stays REJECT.
func TestStrictFlowDirectRuleAndReject(t *testing.T) {
	echo, accepted := echoServer(t)
	startCore(t, policyBlock("IN-USER,com.example.d,DIRECT", "IN-USER,com.example.r,REJECT")+"MATCH,DIRECT")
	events := collectEvents(t)
	conn := dialFlags(t, "127.0.0.1", echo, Identity{User: "com.example.d"}, 48010, FlagStrict)
	if _, err := tryEcho(conn, 3*time.Second); err == nil {
		t.Fatal("a strict flow on a DIRECT rule got through")
	}
	if ev := events.endWithin(t, 48010, 3*time.Second); ev.Failure != "strict-direct" {
		t.Errorf("failure %q, want strict-direct", ev.Failure)
	}
	conn = dialFlags(t, "127.0.0.1", echo, Identity{User: "com.example.r"}, 48011, FlagStrict)
	_, _ = tryEcho(conn, 3*time.Second)
	if ev := events.endWithin(t, 48011, 3*time.Second); ev.Failure != "rejected" {
		t.Errorf("failure %q, want rejected (REJECT stays REJECT)", ev.Failure)
	}
	if accepted.Load() != 0 {
		t.Fatal("a blocked flow reached the destination")
	}
}

func TestEventJSONCarriesHostAndFailureKind(t *testing.T) {
	js := Event{Port: 7, At: time.UnixMilli(1), Closed: true, Failure: "strict-direct", Host: "example.com", DstIP: "93.184.216.34"}.JSON()
	for _, want := range []string{`"failure":"strict-direct"`, `"host":"example.com"`, `"dstIP":"93.184.216.34"`} {
		if !contains(js, want) {
			t.Errorf("%s missing %s", js, want)
		}
	}
	if js := (Event{Port: 7, Closed: true}).JSON(); contains(js, "host") || contains(js, "dstIP") {
		t.Errorf("an event without a sniffed host carries host fields: %s", js)
	}
}

// 3. A flow opened with an IP only reports the host the core sniffed, and its original IP; a flow opened with a
// hostname reports neither.
func TestSniffedHostInEvents(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	events := collectEvents(t)
	l, port := listenInRange(t, 8080, 8880)
	countingEcho(l)
	req := "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"

	conn := dialFrom(t, "127.0.0.1", port, Identity{Process: "curl"}, 48020)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, make([]byte, len(req))); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	evs := events.end(t, 48020)
	for i, ev := range evs {
		if ev.Host != "localhost" || ev.DstIP != "127.0.0.1" {
			t.Errorf("event %d: host %q dstIP %q, want localhost / 127.0.0.1", i, ev.Host, ev.DstIP)
		}
	}

	conn = dialFrom(t, "localhost", port, Identity{Process: "curl"}, 48021)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte(req))
	_, _ = io.ReadFull(conn, make([]byte, len(req)))
	_ = conn.Close()
	for i, ev := range events.end(t, 48021) {
		if ev.Host != "" || ev.DstIP != "" {
			t.Errorf("hostname flow, event %d: host %q dstIP %q, want none", i, ev.Host, ev.DstIP)
		}
	}
}

// refusedPortInRange is a port in [lo, hi] that refuses connections on both loopback addresses ("localhost" is both). Binding
// 127.0.0.1:p and closing it again does not make p closed: a process that listens on the wildcard address (a proxy client on
// 8080) still accepts there, because a more specific bind may sit beside a wildcard listener.
func refusedPortInRange(t *testing.T, lo, hi int) int {
	t.Helper()
	for p := lo; p <= hi; p++ {
		closed := true
		for _, host := range []string{"127.0.0.1", "::1"} {
			c, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(p)), time.Second)
			if err == nil {
				_ = c.Close()
				closed = false
			}
		}
		if closed {
			return p
		}
	}
	t.Skipf("no closed port in %d-%d", lo, hi)
	return 0
}

// A dial failure after sniffing carries the host too.
func TestSniffedHostOnDialFailure(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	events := collectEvents(t)
	// Nothing listens here: the sniffed name resolves (hosts file) to a closed port, so the dial is refused.
	port := refusedPortInRange(t, 8080, 8880)
	conn := dialFrom(t, "127.0.0.1", port, Identity{Process: "curl"}, 48022)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"))
	_, _ = io.ReadAll(conn)
	ev := events.endWithin(t, 48022, 10*time.Second)
	if ev.Failure != "refused" || ev.Host != "localhost" || ev.DstIP != "127.0.0.1" {
		t.Errorf("failure %q host %q dstIP %q", ev.Failure, ev.Host, ev.DstIP)
	}
}

// --- 2. Fast failover ---

// gate is a TCP front for a SOCKS node. While mute is set it accepts connections and never answers (a node that is
// up but dead); otherwise it waits delay and forwards to target.
func gate(t *testing.T, target int, mute *atomic.Bool, delay time.Duration) (port int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if mute != nil && mute.Load() {
					_, _ = io.Copy(io.Discard, c)
					return
				}
				time.Sleep(delay)
				up, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(target)))
				if err != nil {
					return
				}
				defer up.Close()
				go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
				// The delay is applied to every reply, not only to the connect: the core measures with unified delay (a
				// second request on the same connection), which would hide a connect-time delay and leave both nodes
				// equally fast.
				buf := make([]byte, 4096)
				for {
					n, err := up.Read(buf)
					if n > 0 {
						time.Sleep(delay)
						if _, werr := c.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

type failoverEnv struct {
	port, echo                int
	secret                    string
	accepted                  *atomic.Int32
	flakyRelayed, goodRelayed *atomic.Int32
	mute                      *atomic.Bool
	events                    *collector
}

// failoverNodes starts a core with a Flaky node (fast while it works) and, when withGood, a slower Good node, measures
// both through the probes the groups use (so the groups know their delays, as after a health check), and keeps the
// periodic checks away for the rest of the test.
func failoverNodes(t *testing.T, withGood bool, rules string) *failoverEnv {
	t.Helper()
	localProbes(t)
	autoCheckInterval, fallbackCheckInterval = 3600, 3600
	env := &failoverEnv{mute: new(atomic.Bool)}
	env.echo, env.accepted = echoServer(t)
	flakyBackend, flakyRelayed := socksServer(t, env.echo)
	goodBackend, goodRelayed := socksServer(t, env.echo)
	env.flakyRelayed, env.goodRelayed = flakyRelayed, goodRelayed
	links := socksLink(gate(t, flakyBackend, env.mute, 0), "Flaky")
	if withGood {
		// Slower than Flaky by more than the url-test tolerance (100 ms), so Flaky is the fastest member.
		links += "\n" + socksLink(gate(t, goodBackend, nil, 150*time.Millisecond), "Good")
	}
	port, secret := startCoreWithLinks(t, links, rules)
	env.events = collectEvents(t)
	env.port, env.secret = port, secret

	for _, name := range []string{"Flaky", "Good"} {
		x, ok := exitNamed(name)
		if !ok {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if _, err := x.(V2X.Checked).Probe(ctx, autoTestURL, "204", currentCheckGeneration()); err != nil {
			t.Fatalf("measuring %s: %v", name, err)
		}
		if _, err := x.(V2X.Checked).Probe(ctx, fallbackProbeURL, "200", currentCheckGeneration()); err != nil {
			t.Fatalf("measuring %s: %v", name, err)
		}
		cancel()
	}
	auto := cur.Load().exits[AutoGroup].(*nativeAuto)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_, _ = auto.Probe(ctx, fallbackProbeURL, "200", currentCheckGeneration())
	cancel()
	auto.ForceSet("") // drop the cached choice, pick again from the measurements
	if now := auto.Now(); now != "Flaky" {
		t.Fatalf("setup: 自动选择 picked %q, want Flaky", now)
	}
	return env
}

func (e *failoverEnv) flow(t *testing.T, user string, srcPort uint16, within time.Duration) (time.Duration, error) {
	t.Helper()
	return e.flowFlags(t, user, srcPort, within, 0)
}

func (e *failoverEnv) flowFlags(t *testing.T, user string, srcPort uint16, within time.Duration, flags Flags) (time.Duration, error) {
	t.Helper()
	conn := dialFlags(t, "127.0.0.1", e.echo, Identity{Process: "p", User: user}, srcPort, flags)
	elapsed, err := tryEcho(conn, within)
	_ = conn.Close()
	return elapsed, err
}

// A silent current member of 自动选择 no longer costs the whole dial budget: the healthy second node answers within
// the member's timeout (800 ms here, 1.5 x its 25 ms delay, clamped) plus its own latency.
func TestFastFailoverInAutoSelect(t *testing.T) {
	env := failoverNodes(t, true, policyBlock("IN-USER,com.example.auto,"+AutoGroup)+"MATCH,DIRECT")
	env.mute.Store(true)
	elapsed, err := env.flow(t, "com.example.auto", 48030, 6*time.Second)
	if err != nil {
		t.Fatalf("flow through 自动选择 with a silent current node: %v (after %v)", err, elapsed)
	}
	t.Logf("自动选择, silent current member: first request answered after %v", elapsed)
	if elapsed > 2500*time.Millisecond || elapsed < 700*time.Millisecond {
		t.Errorf("answered after %v, want between 0.7 s and 2.5 s", elapsed)
	}
	if env.goodRelayed.Load() != 1 || env.flakyRelayed.Load() != 0 || env.accepted.Load() != 1 {
		t.Errorf("good relayed %d, flaky relayed %d, accepted %d", env.goodRelayed.Load(), env.flakyRelayed.Load(), env.accepted.Load())
	}
	ev := env.events.endWithin(t, 48030, 3*time.Second)
	_ = ev
}

// The same silent member, with fast failover off: the first request waits for the whole 5 s dial budget and fails.
func TestFailoverOffKeepsUpstreamBehaviour(t *testing.T) {
	setFastFailover(false)
	t.Cleanup(func() { setFastFailover(true) })
	env := failoverNodes(t, true, policyBlock("IN-USER,com.example.auto,"+AutoGroup)+"MATCH,DIRECT")
	env.mute.Store(true)
	elapsed, err := env.flow(t, "com.example.auto", 48031, 7*time.Second)
	t.Logf("fast failover off: first request ended after %v (err %v)", elapsed, err)
	if err == nil || elapsed < 4*time.Second {
		t.Errorf("with the race off the request should wait out the dial budget and fail, got %v after %v", err, elapsed)
	}
}

// A fallback group (a non-strict app's hidden group) whose current member is silent moves on to the next member,
// 自动选择, whose healthy node carries the flow; DIRECT is not used.
func TestFastFailoverInFallbackGroup(t *testing.T) {
	env := failoverNodes(t, true, policyBlock("IN-USER,com.example.fb,Flaky"+FallbackSuffix)+"MATCH,DIRECT")
	env.mute.Store(true)
	elapsed, err := env.flow(t, "com.example.fb", 48032, 6*time.Second)
	if err != nil {
		t.Fatalf("flow through the fallback group with a silent current node: %v (after %v)", err, elapsed)
	}
	t.Logf("fallback group, silent current member: first request answered after %v", elapsed)
	if elapsed > 2500*time.Millisecond || elapsed < 700*time.Millisecond {
		t.Errorf("answered after %v, want between 0.7 s and 2.5 s", elapsed)
	}
	if env.goodRelayed.Load() != 1 || env.flakyRelayed.Load() != 0 {
		t.Errorf("good relayed %d, flaky relayed %d: the flow must use the healthy node, not DIRECT", env.goodRelayed.Load(), env.flakyRelayed.Load())
	}
}

// A hand-picked node is never replaced: 节点选择 pointing at the silent node waits and fails with kind timeout, even
// though 自动选择 has a healthy node.
func TestHandPickedSilentNodeIsNotReplaced(t *testing.T) {
	env := failoverNodes(t, true, policyBlock("IN-USER,com.example.pick,"+SelectGroup)+"MATCH,DIRECT")
	selectNode(t, env.port, env.secret, SelectGroup, "Flaky")
	env.mute.Store(true)
	elapsed, err := env.flow(t, "com.example.pick", 48033, 7*time.Second)
	if err == nil {
		t.Fatalf("a hand-picked silent node answered after %v: it was replaced", elapsed)
	}
	ev := env.events.endWithin(t, 48033, 7*time.Second)
	t.Logf("hand-picked silent node: ended after %v, failure %q", elapsed, ev.Failure)
	if ev.Failure != "timeout" || elapsed > 5500*time.Millisecond || elapsed < 4*time.Second {
		t.Errorf("failure %q after %v, want timeout within 4..5.5 s", ev.Failure, elapsed)
	}
	if env.goodRelayed.Load() != 0 || env.accepted.Load() != 0 {
		t.Errorf("good relayed %d, accepted %d: nothing may reach the destination", env.goodRelayed.Load(), env.accepted.Load())
	}
}

// A fallback group with only a silent node and DIRECT: DIRECT is used, and only after the node's attempt timed out.
func TestFallbackDirectOnlyAfterTheNodeFailed(t *testing.T) {
	env := failoverNodes(t, false, policyBlock("IN-USER,com.example.fb,Flaky"+FallbackSuffix)+"MATCH,DIRECT")
	env.mute.Store(true)
	elapsed, err := env.flow(t, "com.example.fb", 48034, 6*time.Second)
	if err != nil {
		t.Fatalf("flow after the node timed out: %v (after %v)", err, elapsed)
	}
	t.Logf("fallback group, silent node only: DIRECT carried the flow after %v", elapsed)
	if elapsed < 700*time.Millisecond || elapsed > 4*time.Second {
		t.Errorf("DIRECT used after %v, want after the node's timeout (>= 0.7 s) and well inside the budget", elapsed)
	}
	if env.accepted.Load() != 1 || env.flakyRelayed.Load() != 0 {
		t.Errorf("accepted %d, flaky relayed %d", env.accepted.Load(), env.flakyRelayed.Load())
	}
	ev := env.events.endWithin(t, 48034, 3*time.Second)
	if chainLast(ev) != "DIRECT" {
		t.Errorf("chain %v, want to end on DIRECT", ev.Chain)
	}
}

// vlessServer is a minimal plain-TCP VLESS server (TCP command, IPv4 or domain destination): it reads the request
// header, dials the destination, answers with the two-byte response header and relays. It records what each
// connection sent after the header, so a test can prove the first bytes of the app's stream reach the node exactly once.
func vlessServer(t *testing.T) (port int, payloads func() []string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var mu sync.Mutex
	var got []string
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				head := make([]byte, 18) // version, uuid, addons length
				if _, err := io.ReadFull(c, head); err != nil {
					return
				}
				rest := make([]byte, int(head[17])+1+2+1) // addons, command, port, address type
				if _, err := io.ReadFull(c, rest); err != nil {
					return
				}
				destPort := int(rest[len(rest)-3])<<8 | int(rest[len(rest)-2])
				var host string
				switch rest[len(rest)-1] {
				case 1:
					ip := make([]byte, 4)
					if _, err := io.ReadFull(c, ip); err != nil {
						return
					}
					host = net.IP(ip).String()
				case 2:
					n := make([]byte, 1)
					if _, err := io.ReadFull(c, n); err != nil {
						return
					}
					name := make([]byte, n[0])
					if _, err := io.ReadFull(c, name); err != nil {
						return
					}
					host = string(name)
				default:
					return
				}
				dst, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(destPort)))
				if err != nil {
					return
				}
				defer dst.Close()
				mu.Lock()
				idx := len(got)
				got = append(got, "")
				mu.Unlock()
				_, _ = c.Write([]byte{0, 0})
				go func() { _, _ = io.Copy(c, dst); _ = c.Close() }()
				buf := make([]byte, 4096)
				for {
					m, err := c.Read(buf)
					if m > 0 {
						mu.Lock()
						got[idx] += string(buf[:m])
						mu.Unlock()
						_, _ = dst.Write(buf[:m])
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

// Through a racing group the tunnel hands the peeked first bytes to the group (the handshake step), which writes them
// to the winning VLESS connection; they must arrive at the node exactly once, and the reply must come back whole.
func TestRaceWritesPeekedBytesOnce(t *testing.T) {
	a, payloadsA := vlessServer(t)
	b, payloadsB := vlessServer(t)
	link := func(port int, name string) string {
		return "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:" + strconv.Itoa(port) + "?security=none&type=tcp&encryption=none#" + name
	}
	localProbes(t)
	autoCheckInterval = 3600
	startCoreWithLinks(t, link(a, "A")+"\n"+link(b, "B"), policyBlock("IN-USER,com.example.auto,"+AutoGroup)+"MATCH,DIRECT")
	echo, _ := echoServer(t)
	// Measured through the probe, both nodes are alive members: the group races them.

	for _, name := range []string{"A", "B"} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if _, err := measuredNode(t, name).Probe(ctx, autoTestURL, "204", currentCheckGeneration()); err != nil {
			t.Fatalf("measuring %s: %v", name, err)
		}
		cancel()
	}
	cur.Load().exits[AutoGroup].(V2X.Chooser).ForceSet("")
	conn := dialFrom(t, "127.0.0.1", echo, Identity{Process: "p", User: "com.example.auto"}, 48040)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	msg := []byte("first bytes of the stream")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != string(msg) {
		t.Fatalf("reply %q err %v", got, err)
	}
	if _, err := conn.Write([]byte("more")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	// Exactly one node carried the stream: it received the first bytes and the follow-up once, in one connection. Any
	// other connection (a losing candidate, a health check) never saw more than the first bytes.
	whole := 0
	for _, p := range append(payloadsA(), payloadsB()...) {
		switch {
		case p == string(msg)+"more":
			whole++
		case strings.Contains(p, "more"):
			t.Errorf("a connection received %q: the follow-up without exactly one copy of the first bytes before it", p)
		case strings.HasPrefix(p, "first bytes") && p != string(msg):
			t.Errorf("a connection received %q, want the first bytes once", p)
		}
	}
	if whole != 1 {
		t.Errorf("%d connections carried the whole stream, want 1 (A %q, B %q)", whole, payloadsA(), payloadsB())
	}
}

// The strict rule holds on every real dial, not once before the retry loop: a node that fails, then the owner switches
// 节点选择 to DIRECT during mihomo's retry backoff. The next dial goes to DIRECT, which refuses it; nothing connects.
func TestStrictFlowSwitchedToDirectBetweenRetries(t *testing.T) {
	echo, accepted := echoServer(t)
	dead := freePort(t) // refused: mihomo retries with a growing pause
	port, secret := startCoreWithLinks(t, socksLink(dead, "Dead"), policyBlock("IN-USER,com.example.strict,"+SelectGroup)+"MATCH,DIRECT")
	events := collectEvents(t)
	selectNode(t, port, secret, SelectGroup, "Dead")

	conn := dialFlags(t, "127.0.0.1", echo, Identity{Process: "p", User: "com.example.strict"}, 48050, FlagStrict)
	_, _ = conn.Write([]byte("x"))
	time.Sleep(400 * time.Millisecond) // the first attempts have failed; the next retry is pending
	selectNode(t, port, secret, SelectGroup, "DIRECT")
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	_, _ = io.ReadAll(conn)
	ev := events.endWithin(t, 48050, 8*time.Second)
	if ev.Failure != "strict-direct" || chainLast(ev) != "DIRECT" {
		t.Errorf("failure %q chain %v, want strict-direct ending on DIRECT", ev.Failure, ev.Chain)
	}
	if accepted.Load() != 0 {
		t.Fatal("a strict flow reached the destination directly after its group was switched to DIRECT")
	}
}

// A strict flow on a fallback group [silent node, 自动选择, DIRECT] never starts DIRECT, in the race or after it.
func TestStrictFlowOnFallbackGroupNeverDialsDirect(t *testing.T) {
	env := failoverNodes(t, false, policyBlock("IN-USER,com.example.fb,Flaky"+FallbackSuffix)+"MATCH,DIRECT")
	env.mute.Store(true)
	elapsed, err := env.flowFlags(t, "com.example.fb", 48051, 7*time.Second, FlagStrict)
	if err == nil {
		t.Fatalf("a strict flow got through after %v", elapsed)
	}
	ev := env.events.endWithin(t, 48051, 7*time.Second)
	t.Logf("strict flow on [silent node, DIRECT]: ended after %v, failure %q", elapsed, ev.Failure)
	if env.accepted.Load() != 0 {
		t.Fatal("a strict flow reached the destination without the node")
	}
	if ev.Failure == "" {
		t.Error("the flow ended without a failure kind")
	}
}

// A nested group that resolves to DIRECT is refused too: the hidden fallback group [节点选择, 自动选择, DIRECT] with 节点选择
// on DIRECT and a dead node behind 自动选择. Used here with the strict flag (a strict app never gets a fallback group).
func TestStrictFlowThroughNestedGroupIsBlocked(t *testing.T) {
	echo, accepted := echoServer(t)
	port, secret := startCoreWithLinks(t, socksLink(freePort(t), "Dead"), policyBlock("IN-USER,com.example.nested,"+SelectGroup+FallbackSuffix)+"MATCH,DIRECT")
	events := collectEvents(t)
	selectNode(t, port, secret, SelectGroup, "DIRECT")
	conn := dialFlags(t, "127.0.0.1", echo, Identity{Process: "p", User: "com.example.nested"}, 48052, FlagStrict)
	_, _ = conn.Write([]byte("x"))
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	_, _ = io.ReadAll(conn)
	ev := events.endWithin(t, 48052, 8*time.Second)
	if ev.Failure == "" || accepted.Load() != 0 {
		t.Fatalf("failure %q, accepted %d: the strict flow must be blocked", ev.Failure, accepted.Load())
	}
	// Without the strict flag the same flow connects (DIRECT is the group's choice).
	conn = dialFlags(t, "127.0.0.1", echo, Identity{Process: "p", User: "com.example.nested"}, 48053, 0)
	if _, err := tryEcho(conn, 5*time.Second); err != nil {
		t.Fatalf("non-strict flow through the same groups: %v", err)
	}
}
