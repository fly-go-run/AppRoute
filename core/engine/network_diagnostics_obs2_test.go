package engine

import (
	"context"
	"fmt"
	"net/netip"
	"syscall"
	"testing"
	"time"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

func isolatedOBS2Diagnostics() *networkDiagnosticRun {
	return &networkDiagnosticRun{id: 1, generation: 2, connectivity: "online", began: time.Now(), queue: make(chan Event, diagnosticQueueLimit)}
}

func obs2Window(d *networkDiagnosticRun, at time.Time) []NetworkDiagnostic {
	d.mu.Lock()
	d.flushLocked(at)
	d.mu.Unlock()
	var out []NetworkDiagnostic
	for {
		select {
		case ev := <-d.queue:
			out = append(out, *ev.Diagnostic)
		default:
			return out
		}
	}
}

func TestOBS2PendingLifetimeAndRunOwnership(t *testing.T) {
	d := isolatedOBS2Diagnostics()
	one, two := d.beginPendingTCP(), d.beginPendingTCP()
	one.began = d.began.Add(-time.Second)
	two.began = d.began
	w := obs2Window(d, d.began.Add(time.Second))[0]
	if w.PendingTCPFlows != 2 || w.OldestPendingTCPMs != 2000 || w.Source != "core" {
		t.Fatalf("pending %+v", w)
	}
	one.end()
	one.end()
	w = obs2Window(d, d.began.Add(time.Second))[0]
	if w.PendingTCPFlows != 1 || w.OldestPendingTCPMs != 2000 {
		t.Fatalf("second setup %+v", w)
	}
	d.mu.Lock()
	d.stopped.Store(true)
	d.mu.Unlock()
	next := isolatedOBS2Diagnostics()
	nextPending := next.beginPendingTCP()
	previous := activeDiagnostics.Swap(next)
	t.Cleanup(func() { activeDiagnostics.Store(previous) })
	two.end()
	if d.pendingTCP.Len() != 0 || next.pendingTCP.Len() != 1 {
		t.Fatal("late completion affected next run")
	}
	if d.beginPendingTCP() != nil {
		t.Fatal("stopped run admitted a pending token")
	}
	bound := withDiagnosticOwner(context.Background(), d)
	if diagnosticOwner(bound) != d || diagnosticOwner(withDiagnosticOwner(context.Background(), nil)) != nil {
		t.Fatal("old or nil owner fell back to new run")
	}
	nextPending.end()
}

func TestOBS2PendingActualAdmissionAndDNSHandoff(t *testing.T) {
	Stop()
	publishNative(&snapshot{exits: map[string]V2X.Exit{"DIRECT": directWith(&timedSockets{hang: map[netip.Addr]bool{deadAddr: true}})}})
	startNetworkDiagnostics()
	running.Store(true)
	d := activeDiagnostics.Load()
	entered, gate := make(chan struct{}), make(chan struct{})
	beforeServeHook = func() { close(entered); <-gate }
	released := false
	t.Cleanup(func() {
		if !released {
			close(gate)
		}
		beforeServeHook = nil
		Stop()
	})
	fd, err := OpenTCPWithFlags(deadAddr.String(), 443, Identity{}, 49220, 49220, FlagDirect)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	<-entered
	d.mu.Lock()
	pending := d.pendingTCP.Len()
	d.mu.Unlock()
	if pending != 1 {
		t.Fatalf("admitted pending=%d", pending)
	}
	Stop()
	beforeServeHook = nil
	close(gate)
	released = true
	waitUntil(t, 3*time.Second, "old admission retires", func() bool { d.mu.Lock(); defer d.mu.Unlock(); return d.pendingTCP.Len() == 0 })
	// Port-53 strict DIRECT is handled as a DNS stream. Its idle socket must not
	// inflate TCP dial wait time for the stream's entire lifetime.
	publishNative(&snapshot{exits: map[string]V2X.Exit{"DIRECT": directWith(&timedSockets{})}})
	startNetworkDiagnostics()
	running.Store(true)
	d = activeDiagnostics.Load()
	dnsFD, err := OpenTCPWithFlags("203.0.113.53", 53, Identity{}, 49221, 49221, FlagStrict)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(dnsFD)
	waitUntil(t, time.Second, "DNS stream handoff", func() bool {
		active := false
		dnsStreams.Range(func(_, _ any) bool { active = true; return false })
		return active
	})
	d.mu.Lock()
	pending = d.pendingTCP.Len()
	d.mu.Unlock()
	if pending != 0 {
		t.Fatalf("DNS stream still counted as pending TCP: %d", pending)
	}
}

func TestOBS2UDPWindowsSeparatePathsAndDropReasons(t *testing.T) {
	d := isolatedOBS2Diagnostics()
	d.udpObservation(V2D.UDPDiagnostic{Event: V2D.UDPAssociationOpened, Exit: V2D.UDPExitDirect})
	d.udpObservation(V2D.UDPDiagnostic{Event: V2D.UDPAssociationOpened, Exit: V2D.UDPExitProxy})
	d.udpObservation(V2D.UDPDiagnostic{Event: V2D.UDPSent, Exit: V2D.UDPExitDirect, Bytes: 3})
	d.udpObservation(V2D.UDPDiagnostic{Event: V2D.UDPReceived, Exit: V2D.UDPExitDirect, Bytes: 0})
	d.udpObservation(V2D.UDPDiagnostic{Event: V2D.UDPWriteError, Exit: V2D.UDPExitProxy})
	d.udpObservation(V2D.UDPDiagnostic{Event: V2D.UDPAssociationFailed, Exit: V2D.UDPExitUnknown})
	d.udpDrop(V2D.DropRejected, 2)
	d.udpDrop(V2D.DropQUIC, 3)
	d.udpDrop(V2D.DropNoRoute, 4)
	d.udpDrop(V2D.DropQueueFull, 5)
	d.udpDrop(V2D.DropOversize, 6)
	d.udpDrop(V2D.DropWriteError, 1) // precise association observer owns this counter
	d.udpDeliveryError()
	values := obs2Window(d, d.began.Add(diagnosticWindow))
	if len(values) != 2 || values[1].Event != "udp-window" {
		t.Fatalf("windows %+v", values)
	}
	u := values[1].UDP
	if u.Direct.AssociationsOpened != 1 || u.Direct.ActiveAssociations != 1 || u.Direct.SentPackets != 1 || u.Direct.SentBytes != 3 || u.Direct.ReceivedPackets != 1 || u.Proxy.ActiveAssociations != 1 || u.Proxy.WriteErrors != 1 || u.Unknown.AssociationFailures != 1 || u.PolicyDrops != 2 || u.QUICDrops != 3 || u.NoRouteDrops != 4 || u.QueueDrops != 5 || u.OversizeDrops != 6 || u.DeliveryErrors != 1 {
		t.Fatalf("UDP %+v", u)
	}
	// Counters reset each window, while the active-association gauge persists.
	values = obs2Window(d, d.began.Add(diagnosticWindow))
	u = values[1].UDP
	if u.Direct.ActiveAssociations != 1 || u.Direct.AssociationsOpened != 0 || u.Direct.SentPackets != 0 {
		t.Fatalf("gauge/reset %+v", u)
	}
	d.udpObservation(V2D.UDPDiagnostic{Event: V2D.UDPAssociationClosed, Exit: V2D.UDPExitDirect, Close: V2D.UDPNetworkChange, HadReply: true})
	d.udpObservation(V2D.UDPDiagnostic{Event: V2D.UDPAssociationClosed, Exit: V2D.UDPExitProxy, Close: V2D.UDPIdle})
	u = obs2Window(d, d.began.Add(diagnosticWindow))[1].UDP
	if u.Direct.ClosedWithReply != 1 || u.Direct.NetworkChangeCloses != 1 || u.Proxy.ClosedWithoutReply != 1 || u.Proxy.IdleCloses != 1 || u.Direct.ActiveAssociations != 0 || u.Proxy.ActiveAssociations != 0 {
		t.Fatalf("closes %+v", u)
	}
	if values = obs2Window(d, d.began.Add(diagnosticWindow)); len(values) != 1 {
		t.Fatal("inactive UDP emitted heartbeat")
	}
	d.mu.Lock()
	d.stopped.Store(true)
	d.mu.Unlock()
	d.udpObservation(V2D.UDPDiagnostic{Event: V2D.UDPAssociationOpened, Exit: V2D.UDPExitProxy})
	d.udpObservation(V2D.UDPDiagnostic{Event: V2D.UDPSent, Exit: V2D.UDPExitProxy, Bytes: 7})
	d.udpDrop(V2D.DropNoRoute, 1)
	d.udpDeliveryError()
	if d.udp != (UDPDiagnosticCounters{}) || d.udpActive != [3]uint64{} ||
		d.udpAtomic.exits[V2D.UDPExitProxy].sentPackets.Load() != 0 ||
		d.udpAtomic.noRouteDrops.Load() != 0 || d.udpAtomic.deliveryErrors.Load() != 0 {
		t.Fatal("old run accepted late UDP observations")
	}
}

func TestOBS2UDPRealMixedFlowWiring(t *testing.T) {
	ssPort, _ := ssUDPServer(t, "secretpw")
	direct, proxy, rejected := newUDPEcho(t, "127.0.0.1"), newUDPEcho(t, "127.0.0.1"), newUDPEcho(t, "127.0.0.1")
	startCoreWithLinks(t, ssLink(ssPort, "SS"), fmt.Sprintf("DST-PORT,%d,SS\nDST-PORT,%d,REJECT\nMATCH,DIRECT", proxy.port, rejected.port))
	events := collectEvents(t)
	d := activeDiagnostics.Load()
	app := openUDPFlow(t, udpApp1, 49222, 0)
	app.expectEcho(lo(direct.port), []byte("direct"))
	app.expectEcho(lo(proxy.port), []byte("proxy"))
	app.sendTo(lo(rejected.port), []byte("blocked"))
	waitUntil(t, time.Second, "policy drop observed", func() bool { return d.udpAtomic.policyDrops.Load() == 1 })
	app.send([]byte{udpControl})
	events.end(t, 49222)
	d.mu.Lock()
	d.flushLocked(d.began.Add(diagnosticWindow))
	d.mu.Unlock()
	waitUntil(t, time.Second, "UDP diagnostic window delivered", func() bool { _, ok := findDiagnostic(events, "udp-window", ""); return ok })
	w, _ := findDiagnostic(events, "udp-window", "")
	u := w.UDP
	if u.Direct.AssociationsOpened != 1 || u.Proxy.AssociationsOpened != 1 || u.Direct.ClosedWithReply != 1 || u.Proxy.ClosedWithReply != 1 || u.Direct.FlowEndCloses != 1 || u.Proxy.FlowEndCloses != 1 || u.Direct.SentBytes != 6 || u.Direct.ReceivedBytes != 6 || u.Proxy.SentBytes != 5 || u.Proxy.ReceivedBytes != 5 || u.Direct.ActiveAssociations != 0 || u.Proxy.ActiveAssociations != 0 || u.PolicyDrops != 1 || u.Direct.AssociationFailures != 0 || u.Proxy.AssociationFailures != 0 || u.Unknown.AssociationFailures != 0 {
		t.Fatalf("real UDP path not reflected: %+v", u)
	}
	if len(rejected.sources()) != 0 {
		t.Fatal("observing policy changed blocking behavior")
	}
}
