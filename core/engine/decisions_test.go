package engine

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// collector gathers the events the core reports.
type collector struct {
	mu     sync.Mutex
	events []Event
}

func collectEvents(t *testing.T) *collector {
	t.Helper()
	c := &collector{}
	SetEventHandler(func(ev Event) {
		c.mu.Lock()
		c.events = append(c.events, ev)
		c.mu.Unlock()
	})
	t.Cleanup(func() { SetEventHandler(nil) })
	return c
}

func (c *collector) forPort(port uint16) []Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []Event
	for _, ev := range c.events {
		if ev.Port == port {
			out = append(out, ev)
		}
	}
	return out
}

// end waits for the end event of a connection and returns all its events (the end event is last).
func (c *collector) end(t *testing.T, port uint16) []Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		evs := c.forPort(port)
		if n := len(evs); n > 0 && evs[n-1].Closed {
			return evs
		}
		if time.Now().After(deadline) {
			t.Fatalf("no end event for port %d, got %+v", port, evs)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func dialFrom(t *testing.T, host string, port int, id Identity, srcPort uint16) net.Conn {
	t.Helper()
	fd, err := OpenTCPFrom(host, uint16(port), id, srcPort, uint64(srcPort))
	if err != nil {
		t.Fatal(err)
	}
	return swiftSide(t, fd)
}

func swiftSide(t *testing.T, fd int) net.Conn {
	t.Helper()
	f := os.NewFile(uintptr(fd), "swift-side")
	conn, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func selectNode(t *testing.T, port int, secret, group, node string) {
	t.Helper()
	body := fmt.Sprintf(`{"name":%q}`, node)
	if code, resp := controllerDo(t, port, secret, http.MethodPut, "/proxies/"+url.PathEscape(group), body); code != 204 {
		t.Fatalf("select %s in %s: %d %s", node, group, code, resp)
	}
}

func TestDecisionForInUserRuleThroughSelector(t *testing.T) {
	ctlPort, secret := startCore(t, "IN-USER,com.example.foo,"+SelectGroup+"\nMATCH,DIRECT")
	selectNode(t, ctlPort, secret, SelectGroup, "DIRECT")
	events := collectEvents(t)
	port, _ := echoServer(t)

	conn := dialFrom(t, "127.0.0.1", port, fooApp, 41001)
	expectEcho(t, conn)
	// The rule match is reported while the connection is still open.
	waitFor(t, func() bool { return len(events.forPort(41001)) == 1 })
	early := events.forPort(41001)[0]
	if early.Closed || !early.HasDecision || early.HasBytes {
		t.Fatalf("early event %+v", early)
	}
	conn.Close()

	evs := events.end(t, 41001)
	if len(evs) != 2 {
		t.Fatalf("want 2 events, got %+v", evs)
	}
	want := []string{SelectGroup, "DIRECT"}
	for _, ev := range evs {
		if ev.Rule != "InUser" || ev.RulePayload != "com.example.foo" || !reflect.DeepEqual(ev.Chain, want) {
			t.Errorf("decision %q/%q %v, want InUser/com.example.foo %v", ev.Rule, ev.RulePayload, ev.Chain, want)
		}
	}
	end := evs[1]
	msg := int64(len("hello through the core"))
	if !end.HasBytes || end.Upload != msg || end.Download != msg || end.At.IsZero() {
		t.Errorf("end event %+v, want %d bytes each way", end, msg)
	}
}

func TestDecisionForMatchDirect(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	events := collectEvents(t)
	port, _ := echoServer(t)

	conn := dialFrom(t, "127.0.0.1", port, barApp, 41002)
	expectEcho(t, conn)
	conn.Close()
	evs := events.end(t, 41002)
	end := evs[len(evs)-1]
	if end.Rule != "Match" || end.RulePayload != "" || !reflect.DeepEqual(end.Chain, []string{"DIRECT"}) {
		t.Errorf("end event %+v", end)
	}
}

func TestDecisionForRejectHasChainAndEndEvent(t *testing.T) {
	startCore(t, "IN-USER,com.example.foo,REJECT\nMATCH,DIRECT")
	events := collectEvents(t)
	port, accepted := echoServer(t)

	expectRefused(t, dialFrom(t, "127.0.0.1", port, fooApp, 41003), accepted)
	evs := events.end(t, 41003)
	end := evs[len(evs)-1]
	if end.Rule != "InUser" || end.RulePayload != "com.example.foo" || !reflect.DeepEqual(end.Chain, []string{"REJECT"}) {
		t.Errorf("end event %+v", end)
	}
	if len(evs) > 2 {
		t.Errorf("more than two events: %+v", evs)
	}
	if end.Failure != "rejected" {
		t.Errorf("a REJECT connection ends with failure %q, want rejected", end.Failure)
	}
}

// A rejected connection ends within microseconds of its tracker being created (the first failed write removes it), so
// its decision is only observable at one synchronous point; try many, with data already waiting to be peeked.
func TestRejectedConnectionsAlwaysCarryTheirDecision(t *testing.T) {
	startCore(t, "IN-USER,com.example.foo,REJECT\nMATCH,DIRECT")
	events := collectEvents(t)
	port, _ := echoServer(t)

	const n = 200
	for i := 0; i < n; i++ {
		conn := dialFrom(t, "127.0.0.1", port, fooApp, uint16(46000+i))
		_, _ = conn.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
		if i%2 == 0 {
			conn.Close()
		} else {
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = io.ReadAll(conn)
		}
	}
	for i := 0; i < n; i++ {
		evs := events.end(t, uint16(46000+i))
		if last := evs[len(evs)-1]; !last.HasDecision || last.Rule != "InUser" || !reflect.DeepEqual(last.Chain, []string{"REJECT"}) {
			t.Fatalf("connection %d ended without its decision: %+v", i, evs)
		}
	}
}

// A connection whose dial fails never gets a tracker: it reports the failure and that it ended, and nothing else.
func TestEndEventWithoutTracker(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	events := collectEvents(t)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := l.Addr().(*net.TCPAddr).Port
	l.Close() // nothing listens here any more: DIRECT's dial is refused

	conn := dialFrom(t, "127.0.0.1", closedPort, barApp, 41004)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("x"))
	_, _ = io.ReadAll(conn)
	evs := events.end(t, 41004)
	if len(evs) != 1 || evs[0].HasBytes || !evs[0].Closed || evs[0].Failure != "refused" || !evs[0].HasElapsed {
		t.Errorf("events %+v, want a single end event with failure refused", evs)
	}
	if ev := evs[0]; ev.Rule != "Match" || !reflect.DeepEqual(ev.Chain, []string{"DIRECT"}) {
		t.Errorf("failed dial lost its decision: %+v", ev)
	}
}

func TestShortConnectionsStillGetEndEvents(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	events := collectEvents(t)
	port, _ := echoServer(t)

	// 1: opened and closed at once, no I/O. 2: one write, closed without reading. An app's close reaches the core the way
	// the pump passes it on (TCPFlowPump.swift): a half-close of the pair, the full close only once the flow is over. A
	// full close while the dial is pending is a hangup and ends the dial (A1), so it would lose the bytes.
	dialFrom(t, "127.0.0.1", port, barApp, 41005).Close()
	c2 := dialFrom(t, "127.0.0.1", port, barApp, 41006)
	_, _ = c2.Write([]byte("hi"))
	_ = c2.(interface{ CloseWrite() error }).CloseWrite()
	_, _ = io.Copy(io.Discard, c2) // the pump writes the answer into the closed flow, and closes both when that fails
	c2.Close()
	for _, p := range []uint16{41005, 41006} {
		evs := events.end(t, p)
		if len(evs) > 2 || !evs[len(evs)-1].Closed {
			t.Errorf("port %d events %+v", p, evs)
		}
	}
	// With data sent the tracker was seen (its decision is in the end event) and the upload is exact.
	end := events.end(t, 41006)
	last := end[len(end)-1]
	if !last.HasDecision || last.Rule != "Match" || !last.HasBytes || last.Upload != 2 {
		t.Errorf("short connection with data: %+v", last)
	}
}

// Each of many parallel connections has its own identity and byte count; every event must map to the right port.
func TestEventsJoinExactlyUnderConcurrency(t *testing.T) {
	const n = 80
	var rules []string
	for i := 0; i < n; i++ {
		rules = append(rules, fmt.Sprintf("IN-USER,app-%d,DIRECT", i))
	}
	startCore(t, strings.Join(rules, "\n")+"\nMATCH,REJECT")
	events := collectEvents(t)
	port, _ := echoServer(t)

	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			srcPort := uint16(42000 + i)
			fd, err := OpenTCPFrom("127.0.0.1", uint16(port), Identity{Process: "p", User: fmt.Sprintf("app-%d", i)}, srcPort, uint64(srcPort))
			if err != nil {
				t.Errorf("open %d: %v", i, err)
				return
			}
			f := os.NewFile(uintptr(fd), "swift-side")
			conn, err := net.FileConn(f)
			_ = f.Close()
			if err != nil {
				t.Errorf("conn %d: %v", i, err)
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			msg := make([]byte, (i+1)*100)
			if _, err := conn.Write(msg); err != nil {
				t.Errorf("write %d: %v", i, err)
				return
			}
			if _, err := io.ReadFull(conn, make([]byte, len(msg))); err != nil {
				t.Errorf("read %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		srcPort := uint16(42000 + i)
		evs := events.end(t, srcPort)
		if len(evs) > 2 {
			t.Errorf("port %d: %d events", srcPort, len(evs))
		}
		for _, ev := range evs {
			if ev.RulePayload != fmt.Sprintf("app-%d", i) || ev.Rule != "InUser" {
				t.Errorf("port %d: decision %s/%s, want app-%d", srcPort, ev.Rule, ev.RulePayload, i)
			}
		}
		if end := evs[len(evs)-1]; end.Upload != int64((i+1)*100) || end.Download != int64((i+1)*100) {
			t.Errorf("port %d: bytes %d/%d, want %d", srcPort, end.Upload, end.Download, (i+1)*100)
		}
	}
}

func TestSourcePortsAreUniqueAmongLiveConnections(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	port, _ := echoServer(t)

	conn := dialFrom(t, "127.0.0.1", port, barApp, 43000)
	if _, err := OpenTCPFrom("127.0.0.1", uint16(port), barApp, 43000, 43000); err == nil {
		t.Fatal("a live source port was handed out twice")
	}
	// Automatically chosen ports skip live ones too.
	held := map[uint16]bool{}
	for i := 0; i < 50; i++ {
		p, ok := claimPort(0)
		if !ok || held[p] {
			t.Fatalf("claimPort gave %d (ok=%v) twice", p, ok)
		}
		held[p] = true
	}
	for p := range held {
		livePorts.Delete(p)
	}
	// The port is free again once the connection has ended.
	conn.Close()
	waitFor(t, func() bool {
		fd, err := OpenTCPFrom("127.0.0.1", uint16(port), barApp, 43000, 43000)
		if err == nil {
			swiftSide(t, fd).Close()
		}
		return err == nil
	})
}

// The chain of a fallback group in front of a selector in front of DIRECT, outermost first.
func TestDecisionChainThroughFallbackAndSelector(t *testing.T) {
	shortHealthCheck(t)
	target := SelectGroup + FallbackSuffix
	ctlPort, secret := startCore(t, policyBlock("IN-USER,com.example.foo,"+target)+"MATCH,DIRECT")
	selectNode(t, ctlPort, secret, SelectGroup, "DIRECT")
	events := collectEvents(t)
	port, _ := echoServer(t)

	want := []string{target, SelectGroup, "DIRECT"}
	deadline := time.Now().Add(15 * time.Second)
	var last Event
	for i := uint16(0); ; i++ {
		srcPort := 44000 + i
		conn := dialFrom(t, "127.0.0.1", port, fooApp, srcPort)
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write([]byte("hello"))
		_, _ = io.ReadFull(conn, make([]byte, 5))
		conn.Close()
		evs := events.end(t, srcPort)
		last = evs[len(evs)-1]
		if reflect.DeepEqual(last.Chain, want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("chain %v, want %v", last.Chain, want)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// Large transfers arrive intact and a half-close (the app finished sending) still lets the reply come back.
func TestRelaySemantics(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	events := collectEvents(t)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	const size = 8 << 20
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		// Read until the client's half-close, then answer with the byte count: needs CloseWrite to be forwarded.
		n, _ := io.Copy(io.Discard, c)
		_, _ = fmt.Fprintf(c, "%d", n)
	}()

	conn := dialFrom(t, "127.0.0.1", l.Addr().(*net.TCPAddr).Port, barApp, 45000)
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := conn.Write(make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(conn)
	if err != nil || string(reply) != fmt.Sprint(size) {
		t.Fatalf("reply %q err %v, want %d", reply, err, size)
	}
	end := events.end(t, 45000)
	if last := end[len(end)-1]; last.Upload != size || last.Download != int64(len(reply)) {
		t.Errorf("bytes %d/%d, want %d/%d", last.Upload, last.Download, size, len(reply))
	}
}

func TestEventJSONOmitsUnknownFields(t *testing.T) {
	at := time.UnixMilli(1_700_000_000_123)
	bare, _ := json.Marshal(json.RawMessage(Event{Port: 7, At: at, Closed: true}.JSON()))
	if string(bare) != `{"token":0,"port":7,"at":1700000000123,"closed":true}` {
		t.Errorf("bare end event %s", bare)
	}
	full := Event{Token: 99, Port: 8, At: at, HasDecision: true, Rule: "InUser", RulePayload: "com.x", Chain: []string{"g", "n"},
		HasBytes: true, Upload: 5, Download: 6, Closed: true}.JSON()
	var got map[string]any
	if err := json.Unmarshal([]byte(full), &got); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"token", "port", "at", "rule", "rulePayload", "chain", "upload", "download", "closed"} {
		if _, ok := got[key]; !ok {
			t.Errorf("missing %q in %s", key, full)
		}
	}
	if len(got) != 9 {
		t.Errorf("unexpected fields in %s", full)
	}
	early := Event{Port: 9, At: at, HasDecision: true, Rule: "Match", Chain: []string{"DIRECT"}}.JSON()
	if strings.Contains(early, "closed") || strings.Contains(early, "upload") {
		t.Errorf("early event carries end fields: %s", early)
	}
	if !strings.Contains(early, `"rulePayload":""`) {
		t.Errorf("an empty payload must stay present: %s", early)
	}
}

// stalledHandler installs a handler that blocks until release is called and counts what it receives.
type stalledHandler struct {
	release chan struct{}
	mu      sync.Mutex
	rules   int
	ends    int
}

func stallEvents(t *testing.T) *stalledHandler {
	t.Helper()
	h := &stalledHandler{release: make(chan struct{})}
	SetEventHandler(func(ev Event) {
		<-h.release
		h.mu.Lock()
		defer h.mu.Unlock()
		if ev.Closed {
			h.ends++
		} else {
			h.rules++
		}
	})
	t.Cleanup(func() {
		select {
		case <-h.release:
		default:
			close(h.release)
		}
		SetEventHandler(nil)
	})
	return h
}

func (h *stalledHandler) counts() (rules, ends int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.rules, h.ends
}

func livePortCount() int {
	n := 0
	livePorts.Range(func(_, _ any) bool { n++; return true })
	return n
}

// A stalled handler never blocks the tunnel; rule events are dropped beyond the limit, but every end event, far more
// than the rule limit, arrives once the handler resumes.
func TestEndEventsAreNeverDroppedAndRuleEventsAreBounded(t *testing.T) {
	h := stallEvents(t)
	before := pendingEnds.Load()
	const ends = 3 * ruleEventLimit

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 3*ruleEventLimit; i++ {
			emit(Event{Port: uint16(i), HasDecision: true})
		}
		for i := 0; i < ends; i++ {
			reserved, ok := reserveEnd()
			if !ok || !reserved {
				t.Errorf("end %d: reserve gave reserved=%v ok=%v", i, reserved, ok)
				return
			}
			emit(Event{Port: uint16(i), Closed: true, reserved: true})
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("emit blocked on a stalled handler")
	}
	close(h.release)
	waitFor(t, func() bool { _, e := h.counts(); return e == ends })
	rules, _ := h.counts()
	if rules > ruleEventLimit+2 {
		t.Errorf("delivered %d rule events, want at most %d", rules, ruleEventLimit+2)
	}
	waitFor(t, func() bool { return pendingEnds.Load() == before })
}

// Source ports do not depend on event delivery: with a handler that never runs, a port is reusable as soon as its
// connection has ended, and nothing leaks over many short connections.
func TestPortsAreFreedWithoutEventDelivery(t *testing.T) {
	startCore(t, "MATCH,REJECT")
	stallEvents(t) // never released during the test
	port, _ := echoServer(t)

	for i := 0; i < 30; i++ {
		var conn net.Conn
		waitFor(t, func() bool { // the previous connection's port frees once its relay has unwound
			fd, err := OpenTCPFrom("127.0.0.1", uint16(port), barApp, 48000, uint64(i))
			if err != nil {
				return false
			}
			conn = swiftSide(t, fd)
			return true
		})
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = conn.Write([]byte("x"))
		_, _ = io.ReadAll(conn) // rejected: closes
		conn.Close()
	}

	const n = 400
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fd, err := OpenTCPFrom("127.0.0.1", uint16(port), barApp, 0, uint64(1000+i))
			if err != nil {
				t.Errorf("open %d: %v", i, err)
				return
			}
			swiftSide(t, fd).Close()
		}()
	}
	wg.Wait()
	waitFor(t, func() bool { return livePortCount() == 0 })
}

// A port still live in the core is refused (the extension then picks another), and the event of the connection that
// ended earlier is still tagged with its own token, not the new connection's.
func TestEventsAreJoinedByTokenAcrossPortReuse(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	events := collectEvents(t)
	port, _ := echoServer(t)

	first := dialFrom(t, "127.0.0.1", port, barApp, 49000)
	_, err := OpenTCPFrom("127.0.0.1", uint16(port), barApp, 49000, 7)
	if err != ErrPortInUse {
		t.Fatalf("want ErrPortInUse, got %v", err)
	}
	_, _ = first.Write([]byte("abc"))
	first.Close()
	waitFor(t, func() bool {
		return len(events.forPort(49000)) > 0 && events.forPort(49000)[len(events.forPort(49000))-1].Closed
	})

	// Reuse the port with a different token.
	var second net.Conn
	waitFor(t, func() bool {
		fd, err := OpenTCPFrom("127.0.0.1", uint16(port), barApp, 49000, 8)
		if err == nil {
			second = swiftSide(t, fd)
		}
		return err == nil
	})
	_, _ = second.Write([]byte("abcdef"))
	second.Close()
	waitFor(t, func() bool {
		n := 0
		for _, ev := range events.forPort(49000) {
			if ev.Closed {
				n++
			}
		}
		return n == 2
	})
	var tokens []uint64
	for _, ev := range events.forPort(49000) {
		if ev.Closed {
			tokens = append(tokens, ev.Token)
		}
	}
	if !reflect.DeepEqual(tokens, []uint64{49000, 8}) {
		t.Errorf("end event tokens %v, want [49000 8]", tokens)
	}
}

// Admission reserves the end event: once the handler is that far behind, new connections are refused (fail closed
// in the extension) instead of dropping events, and they are admitted again once it catches up.
func TestAdmissionRefusedWhenEndEventsBackUp(t *testing.T) {
	startCore(t, "MATCH,REJECT")
	h := stallEvents(t)
	port, _ := echoServer(t)
	old := maxPendingEnds
	maxPendingEnds = pendingEnds.Load() + 3
	t.Cleanup(func() { maxPendingEnds = old })

	for i := 0; i < 3; i++ {
		fd, err := OpenTCPFrom("127.0.0.1", uint16(port), barApp, 0, uint64(i))
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		swiftSide(t, fd).Close()
	}
	if _, err := OpenTCPFrom("127.0.0.1", uint16(port), barApp, 0, 9); err != ErrEventBacklog {
		t.Fatalf("want ErrEventBacklog, got %v", err)
	}
	if livePortCount() > 3 {
		t.Errorf("a refused connection kept its port: %d live", livePortCount())
	}
	close(h.release)
	waitFor(t, func() bool {
		fd, err := OpenTCPFrom("127.0.0.1", uint16(port), barApp, 0, 10)
		if err == nil {
			swiftSide(t, fd).Close()
		}
		return err == nil
	})
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
