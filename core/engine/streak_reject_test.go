package engine

import (
	"context"
	"net"
	"testing"
	"time"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

// streakTimeoutExit waits for a real dispatcher deadline. It substitutes only the
// outbound socket, not the dispatcher, observer, streak counter or readiness probe.
// No address is dialled by this fixture.
type streakTimeoutExit struct{ V2X.Exit }

func (x streakTimeoutExit) DialTCP(ctx context.Context, _ *V2X.Dial) (V2X.TCPResult, error) {
	<-ctx.Done()
	return V2X.TCPResult{}, &V2D.DialError{Kind: V2D.KindTimeout, Final: true, Err: ctx.Err()}
}

type streakObservedResult struct {
	established bool
	failure     string
}

type streakTestObserver struct{ results chan streakObservedResult }

func (o streakTestObserver) Established(f *V2D.Flow, e *V2D.Established) V2D.Tracker {
	tracker := (v2Observer{}).Established(f, e)
	o.results <- streakObservedResult{established: true}
	return tracker
}

func (o streakTestObserver) Failed(f *V2D.Flow, e *V2D.Failed) {
	(v2Observer{}).Failed(f, e)
	o.results <- streakObservedResult{failure: string(e.Kind)}
}

// streakDispatch runs a complete V2 flow. The positive DIRECT control uses the
// native direct exit and a local TCP echo server, so "established" is not faked.
func streakDispatch(t *testing.T, x V2X.Exit, destinationPort uint16, echo bool) streakObservedResult {
	t.Helper()
	app, peer := net.Pipe()
	defer peer.Close()
	observed := make(chan streakObservedResult, 1)
	dispatcher := V2D.New(V2D.Options{Source: fixedConfig{x: x}, Observer: streakTestObserver{observed}, DialTimeout: 100 * time.Millisecond})
	md := &flowMetadata{Network: "tcp", Meta: destinationMeta("127.0.0.1", destinationPort, fooApp, 0)}
	md.SrcPort = 59300
	st := &flowState{port: 59300, token: 59300, md: md}
	fl := &v2Flow{md: md, st: st}
	fl.flow = &V2D.Flow{Conn: app, Meta: md.Meta, Ext: fl}
	ended := make(chan struct{})
	go func() { dispatcher.Serve(fl.flow); close(ended) }()
	t.Cleanup(func() {
		peer.Close()
		select {
		case <-ended:
		case <-time.After(time.Second):
			t.Error("streak test dispatcher did not finish")
		}
	})
	var result streakObservedResult
	select {
	case result = <-observed:
	case <-time.After(2 * time.Second):
		t.Fatal("streak test observer did not complete")
	}
	if echo {
		if !result.established {
			t.Fatalf("DIRECT did not establish: %+v", result)
		}
		if _, err := tryEcho(peer, time.Second); err != nil {
			t.Fatalf("DIRECT did not return echo data: %v", err)
		}
	}
	peer.Close()
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("streak test flow did not finish")
	}
	return result
}

func streakRejectCount() int {
	streak.mu.Lock()
	defer streak.mu.Unlock()
	if streak.s == nil {
		return 0
	}
	return len(streak.s.times)
}

func streakRejectReadyCore(t *testing.T) *probeTarget {
	t.Helper()
	Stop()
	localProbes(t)
	target := newProbeTarget(t, true)
	useReadinessProbe(t, target.url)
	socks, _ := socksServer(t, 0)
	startCoreWithLinks(t, socksLink(socks, "Streak-Loopback"), "MATCH,DIRECT")
	waitUntil(t, 2*time.Second, "startup probe complete", func() bool { return target.hits.Load() > 0 && !probeRunning() })
	return target
}

func streakDeadlineFailure(t *testing.T) {
	t.Helper()
	result := streakDispatch(t, streakTimeoutExit{newDirect("DIRECT", directOptions{})}, 9, false)
	if result.established || result.failure != "timeout" {
		t.Fatalf("wanted actual dispatcher timeout, got %+v", result)
	}
}

func TestDialFailureStreakPolicyRejectDoesNotReset(t *testing.T) {
	for _, policy := range []string{"REJECT", "REJECT-DROP"} {
		t.Run(policy, func(t *testing.T) {
			target := streakRejectReadyCore(t)
			for range 4 {
				streakDeadlineFailure(t)
			}
			if n := streakRejectCount(); n != 4 {
				t.Fatalf("before policy decision: streak=%d, want4", n)
			}
			base := target.hits.Load()
			result := streakDispatch(t, &reject{name: policy}, 9, false)
			if !result.established {
				t.Fatalf("%s did not exercise the EOF Established path", policy)
			}
			if n := streakRejectCount(); n != 4 {
				t.Fatalf("%s reset genuine timeout streak: got%d,want4", policy, n)
			}
			if target.hits.Load() != base {
				t.Fatalf("policy rejection itself started readiness")
			}
			streakDeadlineFailure(t)
			waitUntil(t, time.Second, "fifth timeout starts readiness after policy rejection", func() bool { return target.hits.Load() > base })
			t.Logf("%s preserved four dispatcher timeout completions; fifth timeout started readiness: hits %d -> %d", policy, base, target.hits.Load())
		})
	}
}

func TestDialFailureStreakDirectSuccessStillResets(t *testing.T) {
	target := streakRejectReadyCore(t)
	for range 4 {
		streakDeadlineFailure(t)
	}
	if n := streakRejectCount(); n != 4 {
		t.Fatalf("before DIRECT success: streak=%d,want4", n)
	}
	base := target.hits.Load()
	port, _ := echoServer(t)
	direct, ok := exitNamed("DIRECT")
	if !ok {
		t.Fatal("running core has no DIRECT exit")
	}
	streakDispatch(t, direct, uint16(port), true)
	if n := streakRejectCount(); n != 0 {
		t.Fatalf("real DIRECT success did not reset: streak=%d", n)
	}
	streakDeadlineFailure(t)
	if n := streakRejectCount(); n != 1 {
		t.Fatalf("first failure after success: streak=%d,want1", n)
	}
	if target.hits.Load() != base {
		t.Fatalf("one failure after DIRECT success incorrectly started readiness")
	}
	t.Logf("local DIRECT TCP echo reset four failures; the next timeout remains one failure with probe hits=%d", base)
}
