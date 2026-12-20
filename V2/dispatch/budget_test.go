package dispatch

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/rule"
)

// A1: the dial's budget follows where it may end, the flow's context and the app's hangup end it, and the hangup watch is
// over before the relay starts.

func budgetRig(t *testing.T, x Exit, o Options, f *Flow) (*recObserver, chan struct{}) {
	t.Helper()
	src := &fakeSource{}
	src.cfg.Store(&fakeConfig{
		exits: map[string]Exit{x.Name(): x},
		rules: []fakeRule{{info: RuleInfo{Type: "Match", Policy: x.Name()}, match: func(*rule.Meta) bool { return true }}},
	})
	obs := newRecObserver()
	o.Source, o.Observer, o.IsLocal = src, obs, local
	d := New(o)
	done := make(chan struct{})
	go func() { d.Serve(f); close(done) }()
	return obs, done
}

// hangs is an exit whose attempt waits for its context and reports what bounded it.
func hangs(name string, direct bool, seen chan<- time.Duration, nodeTimeout *atomic.Int64) *fakeExit {
	return &fakeExit{name: name, direct: direct, dial: func(ctx context.Context, d *Dial) (DialResult, error) {
		if nodeTimeout != nil {
			nodeTimeout.Store(int64(d.NodeTimeout))
		}
		dl, _ := ctx.Deadline()
		seen <- time.Until(dl)
		<-ctx.Done()
		return DialResult{}, &DialError{Kind: KindTimeout, Final: true, Err: ctx.Err()}
	}}
}

func TestDialBudgetFollowsWhereTheExitMayEnd(t *testing.T) {
	const node, direct = 200 * time.Millisecond, 5 * time.Second
	for _, tc := range []struct {
		what   string
		x      func(seen chan time.Duration, nt *atomic.Int64) Exit
		strict bool
		want   time.Duration
	}{
		{"DIRECT", func(s chan time.Duration, nt *atomic.Int64) Exit { return hangs("DIRECT", true, s, nt) }, false, direct},
		{"a node", func(s chan time.Duration, nt *atomic.Int64) Exit { return hangs("Node", false, s, nt) }, false, node},
		{"a group at DIRECT", func(s chan time.Duration, nt *atomic.Int64) Exit {
			g := hangs("Group", false, s, nt)
			g.next = &fakeExit{name: "DIRECT", direct: true}
			return g
		}, false, direct},
		{"a group at DIRECT, strict", func(s chan time.Duration, nt *atomic.Int64) Exit {
			g := hangs("Group", false, s, nt)
			g.next = &fakeExit{name: "DIRECT", direct: true}
			return g
		}, true, node},
	} {
		seen := make(chan time.Duration, 1)
		var nt atomic.Int64
		_, core := tcpPair(t)
		ctx, cancel := context.WithCancel(context.Background())
		f := &Flow{Conn: core, Meta: ipMeta("203.0.113.1", 443), Context: ctx}
		f.Meta.Strict = tc.strict
		_, done := budgetRig(t, tc.x(seen, &nt), Options{DialTimeout: node, DirectTimeout: direct}, f)
		got := <-seen
		if got > tc.want || got < tc.want-150*time.Millisecond {
			t.Errorf("%s: the attempt's deadline is %v away, want about %v", tc.what, got, tc.want)
		}
		if time.Duration(nt.Load()) != node {
			t.Errorf("%s: Dial.NodeTimeout %v, want the node budget %v for the groups", tc.what, time.Duration(nt.Load()), node)
		}
		cancel()
		<-done
	}
}

func TestFlowContextEndsThePendingDial(t *testing.T) {
	seen := make(chan time.Duration, 1)
	_, core := tcpPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	f := &Flow{Conn: core, Meta: ipMeta("203.0.113.1", 443), Context: ctx}
	obs, done := budgetRig(t, hangs("DIRECT", true, seen, nil), Options{DialTimeout: time.Minute}, f)
	<-seen
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("the dial went on after the flow's context ended")
	}
	if len(obs.failures()) != 1 {
		t.Errorf("failures %v, want one", obs.failures())
	}
}

func TestHangupEndsTheDialAndItsWatchEndsBeforeTheRelay(t *testing.T) {
	var gone func()
	var watching atomic.Bool
	hook := func(c net.Conn, g func()) func() {
		gone = g
		watching.Store(true)
		return func() { watching.Store(false) }
	}

	// The app hangs up: the dial ends.
	seen := make(chan time.Duration, 1)
	_, core := tcpPair(t)
	obs, done := budgetRig(t, hangs("DIRECT", true, seen, nil), Options{DialTimeout: time.Minute, Hangup: hook},
		&Flow{Conn: core, Meta: ipMeta("203.0.113.1", 443)})
	<-seen
	gone()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("the dial went on after the hangup")
	}
	if watching.Load() || len(obs.failures()) != 1 {
		t.Errorf("watching %v, failures %v: want the watch stopped and one failure", watching.Load(), obs.failures())
	}

	// A dial that connects: the watch is stopped before the connection is reported (and the relay writes).
	var watchedAtEstablish atomic.Bool
	ok := &fakeExit{name: "DIRECT", direct: true, dial: func(context.Context, *Dial) (DialResult, error) {
		return DialResult{Conn: echoConn(t), Chain: []string{"DIRECT"}}, nil
	}}
	app, core := tcpPair(t)
	obs2 := newRecObserver()
	src := &fakeSource{}
	src.cfg.Store(&fakeConfig{exits: map[string]Exit{"DIRECT": ok},
		rules: []fakeRule{{info: RuleInfo{Type: "Match", Policy: "DIRECT"}, match: func(*rule.Meta) bool { return true }}}})
	d := New(Options{Source: src, Observer: &peekObserver{recObserver: obs2, at: func() { watchedAtEstablish.Store(watching.Load()) }}, IsLocal: local, Hangup: hook})
	done = make(chan struct{})
	go func() { d.Serve(&Flow{Conn: core, Meta: ipMeta("203.0.113.1", 443)}); close(done) }()
	<-obs2.estCh
	if watchedAtEstablish.Load() {
		t.Error("the hangup watch was still running when the connection was established")
	}
	app.Close()
	<-done
}

type peekObserver struct {
	*recObserver
	at func()
}

func (o *peekObserver) Established(f *Flow, e *Established) Tracker {
	o.at()
	return o.recObserver.Established(f, e)
}

func TestTCPRefusalRetryScope(t *testing.T) {
	for _, tc := range []struct {
		name          string
		direct, group bool
		kind          string
		want          int32
	}{
		{"DIRECT", true, false, KindRefused, 1},
		{"node", false, false, KindRefused, 2},
		{"group selecting DIRECT", false, true, KindRefused, 2},
		{"timeout", true, false, KindTimeout, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := &fakeExit{name: tc.name, direct: tc.direct}
			if tc.group {
				x.next = &fakeExit{direct: true}
			}
			x.dial = func(context.Context, *Dial) (DialResult, error) {
				return DialResult{}, &DialError{Kind: tc.kind, Final: x.calls.Load() >= 2, Err: net.ErrClosed}
			}
			_, _ = New(Options{}).dial(&Flow{Meta: ipMeta("203.0.113.2", 443)}, x, nil)
			if got := x.calls.Load(); got != tc.want {
				t.Fatalf("got %d attempts, want %d", got, tc.want)
			}
		})
	}
}
