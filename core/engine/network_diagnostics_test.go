package engine

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
)

func diagnosticValues(c *collector) []NetworkDiagnostic {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []NetworkDiagnostic
	for _, e := range c.events {
		if e.Diagnostic != nil {
			out = append(out, *e.Diagnostic)
		}
	}
	return out
}

func findDiagnostic(c *collector, event, result string) (NetworkDiagnostic, bool) {
	for _, d := range diagnosticValues(c) {
		if d.Event == event && (result == "" || d.Result == result) {
			return d, true
		}
	}
	return NetworkDiagnostic{}, false
}

func TestNetworkDiagnosticWireExcludesFlowContent(t *testing.T) {
	ev := Event{At: time.UnixMilli(123), Token: 42, Port: 99, Host: "private.example", DstIP: "198.51.100.1",
		HasDecision: true, Rule: "secret-rule", RulePayload: "private.example", Chain: []string{"secret-node"},
		Diagnostic: &NetworkDiagnostic{Schema: 1, RunID: 2, Sequence: 3, Generation: 0, Event: "probe-result", Trigger: "startup", Result: "ok"}}
	encoded := ev.JSON()
	for _, secret := range []string{"private.example", "198.51.100.1", "secret-rule", "secret-node", `"chain"`, `"host"`} {
		if strings.Contains(encoded, secret) {
			t.Fatalf("diagnostic leaked %q: %s", secret, encoded)
		}
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal([]byte(encoded), &wire); err != nil {
		t.Fatal(err)
	}
	if string(wire["token"]) != "0" || string(wire["port"]) != "0" || string(wire["at"]) != "123" || string(wire["kind"]) != `"network-diagnostic"` {
		t.Fatal(encoded)
	}
	var value map[string]json.RawMessage
	if err := json.Unmarshal(wire["diagnostic"], &value); err != nil {
		t.Fatal(err)
	}
	if string(value["generation"]) != "0" || string(value["runID"]) != "2" {
		t.Fatal(encoded)
	}
}

func TestNetworkDiagnosticTCPWindowsAndOldRun(t *testing.T) {
	Stop()
	events := collectEvents(t)
	d := newNetworkDiagnosticRun(100, NetOnline)
	activeDiagnostics.Store(d)
	t.Cleanup(Stop)
	// Observer hooks, not delivered flow events, feed the counters. No individual
	// diagnostic record is written for these 10,000 business dial outcomes.
	old := &flowState{diagnostics: d}
	for i := 0; i < 10000; i++ {
		onDialFailed(old, dialFailure{Chain: []string{"private-node"}, Kind: "timeout"})
	}
	onDialFailed(old, dialFailure{Kind: "dns"}) // no chain: cannot be called proxy failure
	onDialFailed(old, dialFailure{Chain: []string{"DIRECT"}, Kind: "strict-direct"})
	info := &ConnInfo{flow: &flowState{diagnostics: d}, Chain: []string{"DIRECT"}}
	onConnAdded(info)
	info.Download = 8
	onConnClosed(info)
	proxy := &ConnInfo{flow: &flowState{diagnostics: d}, Chain: []string{"private-node"}}
	onConnAdded(proxy)
	d.mu.Lock()
	d.flushLocked(d.began.Add(diagnosticWindow))
	d.mu.Unlock()
	waitUntil(t, time.Second, "aggregated TCP window", func() bool { _, ok := findDiagnostic(events, "tcp-window", ""); return ok })
	window, _ := findDiagnostic(events, "tcp-window", "")
	if window.Failed != 10002 || window.TimeoutFailures != 10000 || window.DNSFailures != 1 || window.RejectedFailures != 1 || window.ProxyFailed != 10000 || window.DirectFailed != 0 || window.Established != 2 || window.DirectEstablished != 1 || window.ProxyEstablished != 1 || window.ClosedWithData != 1 || window.ActiveConnections != 1 || window.MaxConsecutiveFailures != 10001 || window.ConsecutiveFailures != 0 || window.WindowMs != 10000 {
		t.Fatalf("wrong counters: %+v", window)
	}
	for _, v := range diagnosticValues(events) {
		if v.Event == "probe-start" {
			t.Fatal("observing failures started a readiness probe")
		}
	}
	// An existing flow without new outcomes still leaves an active-connection snapshot.
	d.mu.Lock()
	d.flushLocked(d.began.Add(diagnosticWindow))
	d.mu.Unlock()
	waitUntil(t, time.Second, "active snapshot", func() bool {
		n := 0
		for _, v := range diagnosticValues(events) {
			if v.Event == "tcp-window" {
				n++
			}
		}
		return n == 2
	})
	stopNetworkDiagnostics()
	d.waitStopped()
	next := newNetworkDiagnosticRun(200, NetOnline)
	activeDiagnostics.Store(next)
	onDialFailed(old, dialFailure{Chain: []string{"private-node"}, Kind: "timeout"})
	d.mu.Lock()
	oldFailures := d.counters.Failed
	d.mu.Unlock()
	next.mu.Lock()
	newFailures := next.counters.Failed
	next.mu.Unlock()
	if oldFailures != 0 || newFailures != 0 {
		t.Fatalf("late old-run outcome polluted counters: old=%d new=%d", oldFailures, newFailures)
	}
	if next.id <= d.id {
		t.Fatal("run ID did not advance")
	}
}

func TestNetworkDiagnosticProbeCompressionAndGeneration(t *testing.T) {
	Stop()
	events := collectEvents(t)
	d := newNetworkDiagnosticRun(1, NetOnline)
	activeDiagnostics.Store(d)
	t.Cleanup(Stop)
	p := beginDiagnosticProbe(1, "startup")
	p.result(probeFailed, time.Millisecond)
	for i := 0; i < 1000; i++ {
		p.result(probeFailed, time.Millisecond)
	}
	p.lastAt = time.Now().Add(-diagnosticRepeat)
	p.result(probeFailed, 2*time.Millisecond)
	p.result(probeOK, 3*time.Millisecond)
	p.cancel(true)
	waitUntil(t, time.Second, "probe cancellation", func() bool { _, ok := findDiagnostic(events, "probe-cancel", "stale"); return ok })
	count := 0
	suppressed := uint64(0)
	for _, v := range diagnosticValues(events) {
		if v.Event == "probe-result" {
			count++
			suppressed += v.Suppressed
			if v.Generation != 1 || v.Trigger != "startup" {
				t.Fatalf("wrong probe context %+v", v)
			}
		}
	}
	if count != 3 || suppressed != 1000 {
		t.Fatalf("records=%d suppressed=%d", count, suppressed)
	}
	stopNetworkDiagnostics()
	d.waitStopped()
	next := newNetworkDiagnosticRun(2, NetOnline)
	activeDiagnostics.Store(next)
	p.result(probeRedirect, time.Millisecond)
	next.mu.Lock()
	seq := next.sequence
	next.mu.Unlock()
	if seq != 1 {
		t.Fatalf("old probe entered new run: sequence=%d", seq)
	}
}

func TestNetworkDiagnosticActualStartupAndOwnedStop(t *testing.T) {
	Stop()
	events := collectEvents(t)
	target := newProbeTarget(t, true)
	useReadinessProbe(t, target.url)
	socks, _ := socksServer(t, 0)
	startCoreWithLinks(t, socksLink(socks, "Node"), "IN-USER,com.example.block,REJECT\nMATCH,DIRECT")
	waitUntil(t, time.Second, "startup readiness result", func() bool { _, ok := findDiagnostic(events, "probe-result", "ok"); return ok })
	started, ok := findDiagnostic(events, "probe-start", "")
	if !ok || started.Trigger != "startup" {
		t.Fatalf("missing startup context: %+v", diagnosticValues(events))
	}
	port, _ := echoServer(t)
	if err := echoOnce(port, fooApp); err != nil {
		t.Fatal(err)
	}
	if err := echoOnce(port, Identity{User: "com.example.block"}); err == nil {
		t.Fatal("REJECT unexpectedly echoed")
	}
	// This is the C ABI entry's real stop path. Handler delivery must finish before
	// StopOwned returns while the handler is free to reenter core Status.
	mu.Lock()
	owner := ownerGeneration
	mu.Unlock()
	SetEventHandler(func(ev Event) {
		if ev.Diagnostic != nil && ev.Diagnostic.Event == "core-stop" {
			_ = Status()
		}
		events.mu.Lock()
		events.events = append(events.events, ev)
		events.mu.Unlock()
	})
	StopOwned(owner)
	stop, ok := findDiagnostic(events, "core-stop", "")
	if !ok || stop.RunID != started.RunID {
		t.Fatalf("owned stop returned before final callback: %+v", diagnosticValues(events))
	}
	window, ok := findDiagnostic(events, "tcp-window", "")
	if !ok || window.Established != 1 || window.DirectEstablished != 1 || window.ClosedWithData != 1 || window.Failed != 1 || window.RejectedFailures != 1 {
		t.Fatalf("real TCP path missing: %+v", diagnosticValues(events))
	}
}

func TestNetworkDiagnosticQueueHasIndependentBound(t *testing.T) {
	// A stalled handler may fill ordinary flow slots; diagnostics have their own
	// small bounded allowance, without using connection-end reservations.
	b := &eventBus{}
	b.cond = sync.NewCond(&b.mu)
	for i := 0; i < ruleEventLimit; i++ {
		if !b.push(Event{}) {
			t.Fatal("ordinary queue filled early")
		}
	}
	for i := 0; i < diagnosticQueueLimit; i++ {
		if !b.push(Event{Diagnostic: &NetworkDiagnostic{Event: "probe-result"}}) {
			t.Fatal("diagnostic queue filled early")
		}
	}
	if b.push(Event{Diagnostic: &NetworkDiagnostic{Event: "probe-result"}}) {
		t.Fatal("diagnostic queue unbounded")
	}
	if len(b.queue) != ruleEventLimit+diagnosticQueueLimit {
		t.Fatal(len(b.queue))
	}
}

func TestNetworkDiagnosticDeliveryLossIsReported(t *testing.T) {
	Stop()
	gate, entered := make(chan struct{}), make(chan struct{})
	var once sync.Once
	events := &collector{}
	SetEventHandler(func(ev Event) {
		once.Do(func() { close(entered); <-gate })
		events.mu.Lock()
		events.events = append(events.events, ev)
		events.mu.Unlock()
	})
	released := false
	t.Cleanup(func() {
		if !released {
			close(gate)
		}
		Stop()
		SetEventHandler(nil)
	})
	emit(Event{})
	<-entered
	for i := 0; i < diagnosticQueueLimit; i++ {
		if !emitDiagnostic(Event{Diagnostic: &NetworkDiagnostic{Schema: 1, Event: "probe-result"}}) {
			t.Fatal("filled early")
		}
	}
	d := newNetworkDiagnosticRun(1, NetOnline)
	activeDiagnostics.Store(d)
	waitUntil(t, time.Second, "lost diagnostic count", func() bool { return d.dropped.Load() > 0 })
	close(gate)
	released = true
	waitUntil(t, time.Second, "drained backlog", func() bool {
		eventMu.RLock()
		b := eventSink
		eventMu.RUnlock()
		b.mu.Lock()
		defer b.mu.Unlock()
		return len(b.queue) == 0
	})
	d.record(NetworkDiagnostic{Event: "probe-result", Generation: 1, Result: "ok"})
	waitUntil(t, time.Second, "reported diagnostic loss", func() bool {
		for _, v := range diagnosticValues(events) {
			if v.RunID == d.id && v.DroppedEvents > 0 {
				return true
			}
		}
		return false
	})
}

func TestNetworkDiagnosticActualProbeCancellation(t *testing.T) {
	Stop()
	events := collectEvents(t)
	target := newProbeTarget(t, true)
	gate := make(chan struct{})
	target.gate = gate
	released := false
	t.Cleanup(func() {
		if !released {
			close(gate)
		}
	})
	useReadinessProbe(t, target.url)
	socks, _ := socksServer(t, 0)
	startCoreWithLinks(t, socksLink(socks, "Node"), "MATCH,DIRECT")
	waitUntil(t, time.Second, "blocked startup probe", func() bool { return target.hits.Load() > 0 })
	first, ok := findDiagnostic(events, "probe-start", "")
	if !ok {
		t.Fatal("no probe-start")
	}
	NetworkEvent(NetOffline, ChangeSame)
	waitUntil(t, time.Second, "stale cancelled probe", func() bool { _, ok := findDiagnostic(events, "probe-cancel", "stale"); return ok })
	NetworkEvent(NetOnline, ChangeSame)
	close(gate)
	released = true
	waitUntil(t, time.Second, "new generation result", func() bool {
		for _, v := range diagnosticValues(events) {
			if v.Event == "probe-result" && v.Result == "ok" && v.Generation > first.Generation {
				return true
			}
		}
		return false
	})
	for _, v := range diagnosticValues(events) {
		if v.Event == "probe-result" && v.Result == "ok" && v.Generation == first.Generation {
			t.Fatalf("old probe result accepted: %+v", v)
		}
	}
}

func TestNetworkDiagnosticCloseBeforeAddedDoesNotLeaveActive(t *testing.T) {
	Stop()
	events := collectEvents(t)
	d := newNetworkDiagnosticRun(1, NetOnline)
	activeDiagnostics.Store(d)
	t.Cleanup(Stop)
	// connRegistry.Join makes the row visible before invoking onConnAdded. A
	// simultaneous CloseAll can therefore deliver the close hook first.
	info := &ConnInfo{flow: &flowState{diagnostics: d}, Chain: []string{"DIRECT"}}
	onConnClosed(info)
	onConnAdded(info)
	stopNetworkDiagnostics()
	d.waitStopped()
	window, ok := findDiagnostic(events, "tcp-window", "")
	if !ok || window.ActiveConnections != 0 || window.Established != 1 || window.ClosedWithoutData != 1 {
		t.Fatalf("close/add inversion: %+v", window)
	}
}
