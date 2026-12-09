package dispatch

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/rule"
)

type udpDiagnosticRecorder struct {
	mu     sync.Mutex
	values []UDPDiagnostic
}

func (r *udpDiagnosticRecorder) record(v UDPDiagnostic) {
	r.mu.Lock()
	r.values = append(r.values, v)
	r.mu.Unlock()
}

func (r *udpDiagnosticRecorder) matching(event UDPDiagnosticEvent) []UDPDiagnostic {
	r.mu.Lock()
	defer r.mu.Unlock()
	var values []UDPDiagnostic
	for _, value := range r.values {
		if value.Event == event {
			values = append(values, value)
		}
	}
	return values
}

// One session can carry both paths. An association being created or sent to is
// distinct from a reply; even a zero-length reply is evidence of a received packet.
func TestUDPDiagnosticsActualPathsAndZeroLengthReply(t *testing.T) {
	direct, proxy := &fakeUDPExit{name: "D", kind: LeafDirect}, &fakeUDPExit{name: "P"}
	r := newUDPRig(t, udpRigOptions{exits: map[string]Exit{"D": direct, "P": proxy}, rules: []fakeRule{matchPort(9000, "P"), matchAll("D")}})
	var seen udpDiagnosticRecorder
	r.s.o.Diagnostic = func(v UDPDiagnostic) {
		// Observers may reenter session APIs: callbacks must not hold the network mutex.
		r.s.mu.Lock()
		r.s.mu.Unlock()
		seen.record(v)
	}
	r.s.Send(ipAddr("203.0.113.1", 5000), []byte("abc"))
	r.s.Send(ipAddr("203.0.113.2", 9000), []byte("xy"))
	r.waitFor("sent observations", func() bool { return len(seen.matching(UDPSent)) == 2 })
	proxy.conn(0).in <- fakeDatagram{"", netip.MustParseAddrPort("203.0.113.2:9000")}
	r.reply()
	r.s.Close()
	opened, sent, received, closed := seen.matching(UDPAssociationOpened), seen.matching(UDPSent), seen.matching(UDPReceived), seen.matching(UDPAssociationClosed)
	if len(opened) != 2 || len(closed) != 2 || len(received) != 1 || received[0].Exit != UDPExitProxy || received[0].Bytes != 0 {
		t.Fatalf("opened=%+v received=%+v closed=%+v", opened, received, closed)
	}
	bytes := map[UDPDiagnosticExit]uint64{}
	for _, v := range sent {
		bytes[v.Exit] += v.Bytes
	}
	if bytes[UDPExitDirect] != 3 || bytes[UDPExitProxy] != 2 {
		t.Fatalf("sent bytes %+v", bytes)
	}
	for _, v := range closed {
		if v.Close != UDPFlowEnd || v.HadReply != (v.Exit == UDPExitProxy) {
			t.Fatalf("close %+v", v)
		}
	}
	if len(seen.matching(UDPAssociationFailed)) != 0 {
		t.Fatal("no-reply association counted as failure")
	}
}

func TestUDPDiagnosticsCloseReasonsAndOnce(t *testing.T) {
	for _, reason := range []UDPDiagnosticClose{UDPExternalClose, UDPNetworkChange, UDPFlowEnd, UDPReadError, UDPIdle} {
		t.Run(string(rune('a'+reason)), func(t *testing.T) {
			x := &fakeUDPExit{name: "A"}
			r := newUDPRig(t, udpRigOptions{exits: map[string]Exit{"A": x}, params: func(p *UDPParams) {
				if reason == UDPIdle {
					p.AssocTimeout = 25 * time.Millisecond
				}
			}})
			var seen udpDiagnosticRecorder
			r.s.o.Diagnostic = seen.record
			r.s.Send(ipAddr("203.0.113.1", 5000), []byte("data"))
			r.waitFor("successful send", func() bool { return len(seen.matching(UDPSent)) == 1 })
			switch reason {
			case UDPExternalClose:
				r.obs.mu.Lock()
				kill := r.obs.assoc[0].Kill
				r.obs.mu.Unlock()
				kill()
			case UDPNetworkChange:
				r.s.CloseAssociations()
			case UDPFlowEnd:
				r.s.Close()
			case UDPReadError:
				x.conn(0).Close()
			}
			r.waitFor("close observation", func() bool { return len(seen.matching(UDPAssociationClosed)) == 1 })
			r.s.Close()
			r.s.CloseAssociations()
			closed := seen.matching(UDPAssociationClosed)
			if len(closed) != 1 || closed[0].Close != reason || closed[0].HadReply {
				t.Fatalf("close %+v want %d", closed, reason)
			}
		})
	}
}

func TestUDPDiagnosticsGroupFailureDoesNotGuessPath(t *testing.T) {
	for _, group := range []bool{false, true} {
		x := &fakeUDPExit{name: "A", kind: LeafDirect, listen: func(context.Context, *Dial) (UDPDialResult, error) {
			return UDPDialResult{}, &DialError{Kind: KindTimeout, Final: true, Err: errors.New("dial failed")}
		}}
		if group {
			x.leaf = func() string { return "predicted-direct" }
		}
		r := newUDPRig(t, udpRigOptions{exits: map[string]Exit{"A": x}})
		var seen udpDiagnosticRecorder
		r.s.o.Diagnostic = seen.record
		r.s.Send(ipAddr("203.0.113.1", 5000), []byte("data"))
		r.waitFor("dial failure", func() bool { return len(r.obs.failures()) == 1 })
		values := seen.matching(UDPAssociationFailed)
		want := UDPExitDirect
		if group {
			want = UDPExitUnknown
		}
		if len(values) != 1 || values[0].Exit != want || len(seen.matching(UDPAssociationOpened)) != 0 {
			t.Fatalf("group=%v observations=%+v", group, values)
		}
	}
}

func TestUDPDiagnosticsUseActualGroupResult(t *testing.T) {
	x := &fakeUDPExit{name: "A", kind: LeafDirect, leaf: func() string { return "predicted-direct" }, listen: func(context.Context, *Dial) (UDPDialResult, error) {
		return UDPDialResult{Conn: newFakeUDPConn(), Chain: []string{"A", "actual-proxy"}, Direct: false}, nil
	}}
	r := newUDPRig(t, udpRigOptions{exits: map[string]Exit{"A": x}})
	var seen udpDiagnosticRecorder
	r.s.o.Diagnostic = seen.record
	r.s.Send(ipAddr("203.0.113.1", 5000), []byte("data"))
	r.waitFor("send", func() bool { return len(seen.matching(UDPSent)) == 1 })
	if v := seen.matching(UDPAssociationOpened); len(v) != 1 || v[0].Exit != UDPExitProxy {
		t.Fatalf("actual result lost: %+v", v)
	}
}

type observationContextKey struct{}
type contextResolver struct{ lookup func(context.Context) }

func (r contextResolver) Lookup(ctx context.Context, _ string) (netip.Addr, error) {
	r.lookup(ctx)
	return netip.MustParseAddr("203.0.113.7"), nil
}

func TestObservationContextDoesNotChangeIndependentCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), observationContextKey{}, "owner"))
	cancel()
	d := New(Options{LookupTimeout: time.Second})
	s := d.NewUDPSession(UDPSessionOptions{Context: ctx, Observer: &recUDPObserver{}, Deliver: func(netip.AddrPort, []byte) {}})
	defer s.Close()
	if s.ctx.Err() != nil || s.ctx.Value(observationContextKey{}) != "owner" {
		t.Fatal("parent cancellation or value propagation changed session semantics")
	}
	f := s.newFlow(ipAddr("203.0.113.1", 5000))
	if f.Context.Value(observationContextKey{}) != "owner" {
		t.Fatal("UDP rules lost owner")
	}
	var calls int
	d.o.Resolver = contextResolver{func(got context.Context) {
		calls++
		if got.Err() != nil {
			t.Fatal("run cancellation now cancels independent rule lookup")
		}
		if deadline, ok := got.Deadline(); !ok || time.Until(deadline) < 900*time.Millisecond {
			t.Fatal("rule lookup lost its own budget")
		}
		want := any(nil)
		if calls == 1 {
			want = "owner"
		}
		if got.Value(observationContextKey{}) != want {
			t.Fatal("owner leaked or disappeared")
		}
	}}
	cfg := &fakeConfig{exits: map[string]Exit{"A": &fakeUDPExit{name: "A"}}, rules: []fakeRule{{info: RuleInfo{Policy: "A"}, match: func(m *rule.Meta) bool { m.ResolveIP(); return true }}}}
	for _, flowCtx := range []context.Context{ctx, nil} {
		_, err := d.route(&Flow{Context: flowCtx, Meta: Meta{Host: "example.test", Port: 80}}, rule.TCP, cfg)
		if err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 {
		t.Fatalf("lookups=%d", calls)
	}
	// Omitted context remains compatible with existing users.
	empty := d.NewUDPSession(UDPSessionOptions{Observer: &recUDPObserver{}, Deliver: func(netip.AddrPort, []byte) {}})
	empty.Close()
	s.Close()
	if s.ctx.Err() != context.Canceled {
		t.Fatal("session's own Close no longer cancels")
	}
}
