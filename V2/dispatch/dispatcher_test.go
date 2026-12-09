package dispatch

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/rule"
)

// echoExit dials a fresh echo destination.
func echoExit(t testing.TB, name string) *fakeExit {
	return &fakeExit{name: name, dial: func(ctx context.Context, d *Dial) (DialResult, error) {
		return DialResult{Conn: echoConn(t), Chain: []string{name}}, nil
	}}
}

func TestRelayEchoCountsAndEnds(t *testing.T) {
	r := newRig(t, rigOptions{exit: echoExit(t, "A"), meta: defaultMeta("example.com", 443)})
	msg := []byte("hello through the dispatcher")
	if _, err := r.app.Write(msg); err != nil {
		t.Fatal(err)
	}
	if got := readN(t, r.app, len(msg)); !bytes.Equal(got, msg) {
		t.Fatalf("echo %q", got)
	}
	r.app.Close()
	r.wait()
	<-r.obs.tracker.closed
	if up, down := r.obs.tracker.up.Load(), r.obs.tracker.down.Load(); up != int64(len(msg)) || down != int64(len(msg)) {
		t.Errorf("counted %d up %d down, want %d each", up, down, len(msg))
	}
	if n := r.obs.tracker.closes.Load(); n != 1 {
		t.Errorf("tracker closed %d times", n)
	}
	est := r.obs.established()
	if len(est) != 1 || est[0].Rule != "Match" || len(est[0].Chain) != 1 || est[0].Chain[0] != "A" {
		t.Errorf("established %+v", est)
	}
	if f := r.obs.failures(); len(f) != 0 {
		t.Errorf("failures %+v", f)
	}
}

// Large transfers both ways at once arrive whole and counted.
func TestRelayLargeBothWays(t *testing.T) {
	r := newRig(t, rigOptions{exit: echoExit(t, "A"), meta: defaultMeta("example.com", 443)})
	payload := bytes.Repeat([]byte("0123456789abcdef"), 1<<16) // 1 MiB
	go func() {
		_, _ = r.app.Write(payload)
	}()
	got := readN(t, r.app, len(payload))
	if !bytes.Equal(got, payload) {
		t.Fatal("payload altered")
	}
	r.app.Close()
	r.wait()
	if up, down := r.obs.tracker.up.Load(), r.obs.tracker.down.Load(); up != int64(len(payload)) || down != int64(len(payload)) {
		t.Errorf("counted %d up %d down, want %d each", up, down, len(payload))
	}
}

// A destination that reads to EOF before it answers (a request followed by a half-close) is answered, and an answer
// that is followed by the destination's half-close reaches the app while the app is still allowed to send.
func TestHalfClosePassesThrough(t *testing.T) {
	remoteApp, remoteSrv := tcpPair(t)
	exit := &fakeExit{name: "A", dial: func(context.Context, *Dial) (DialResult, error) {
		return DialResult{Conn: remoteApp, Chain: []string{"A"}}, nil
	}}
	r := newRig(t, rigOptions{exit: exit, meta: defaultMeta("example.com", 80)})
	go func() {
		req, _ := io.ReadAll(remoteSrv) // returns only when the dispatcher half-closed its write side
		_, _ = remoteSrv.Write(append([]byte("answer to: "), req...))
		_ = remoteSrv.(*net.TCPConn).CloseWrite()
	}()
	_, _ = r.app.Write([]byte("request"))
	_ = r.app.(*net.TCPConn).CloseWrite()
	_ = r.app.SetReadDeadline(time.Now().Add(5 * time.Second))
	all, err := io.ReadAll(r.app)
	if err != nil || string(all) != "answer to: request" {
		t.Fatalf("got %q, %v", all, err)
	}
	r.app.Close()
	r.wait()
}

// Once the app half-closes and the remote stays silent past halfCloseRemoteIdle, the relay reaps the flow
// instead of leaking a goroutine and socket indefinitely.
func TestHalfCloseIdleTimeoutReapsStalledRemote(t *testing.T) {
	prev := halfCloseRemoteIdle
	halfCloseRemoteIdle = 120 * time.Millisecond
	t.Cleanup(func() { halfCloseRemoteIdle = prev })

	remoteApp, remoteSrv := tcpPair(t)
	defer remoteSrv.Close()
	exit := &fakeExit{name: "A", dial: func(context.Context, *Dial) (DialResult, error) {
		return DialResult{Conn: remoteApp, Chain: []string{"A"}}, nil
	}}
	r := newRig(t, rigOptions{exit: exit, meta: defaultMeta("example.com", 80)})
	_, _ = r.app.Write([]byte("req"))
	_ = r.app.(*net.TCPConn).CloseWrite()
	if got := readN(t, remoteSrv, 3); string(got) != "req" {
		t.Fatalf("remote got %q", got)
	}
	// Remote never replies and never closes; the half-close idle timer must end the relay promptly.
	done := make(chan struct{})
	go func() {
		r.wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stalled half-closed relay was not reaped within 2s")
	}
}

// The other direction: the destination finishes first and the app, still open, keeps sending.
func TestHalfCloseFromDestinationLeavesUplinkOpen(t *testing.T) {
	remoteApp, remoteSrv := tcpPair(t)
	exit := &fakeExit{name: "A", dial: func(context.Context, *Dial) (DialResult, error) {
		return DialResult{Conn: remoteApp, Chain: []string{"A"}}, nil
	}}
	r := newRig(t, rigOptions{exit: exit, meta: defaultMeta("example.com", 80)})
	_, _ = remoteSrv.Write([]byte("banner"))
	_ = remoteSrv.(*net.TCPConn).CloseWrite()
	if got := readN(t, r.app, 6); string(got) != "banner" {
		t.Fatalf("got %q", got)
	}
	// The app's end sees EOF now, and can still send.
	if _, err := r.app.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read after the destination's half-close: %v", err)
	}
	if _, err := r.app.Write([]byte("late")); err != nil {
		t.Fatal(err)
	}
	if got := readN(t, remoteSrv, 4); string(got) != "late" {
		t.Fatalf("destination got %q", got)
	}
	r.app.Close()
	r.wait()
}

// halfless hides CloseWrite, as a wrapper that forwards only net.Conn does.
type halfless struct{ net.Conn }

// A destination stream that cannot half-close is closed whole when the app finishes sending.
func TestNoHalfCloseClosesTheStream(t *testing.T) {
	remoteApp, remoteSrv := tcpPair(t)
	exit := &fakeExit{name: "A", dial: func(context.Context, *Dial) (DialResult, error) {
		return DialResult{Conn: halfless{remoteApp}, Chain: []string{"A"}}, nil
	}}
	r := newRig(t, rigOptions{exit: exit, meta: defaultMeta("example.com", 80)})
	_, _ = r.app.Write([]byte("x"))
	_ = r.app.(*net.TCPConn).CloseWrite()
	_ = remoteSrv.SetReadDeadline(time.Now().Add(5 * time.Second))
	all, err := io.ReadAll(remoteSrv)
	if err != nil || string(all) != "x" {
		t.Fatalf("destination got %q, %v", all, err)
	}
	// The whole stream is closed, so the app's read ends too without the destination saying anything.
	_ = r.app.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadAll(r.app); err != nil {
		t.Fatalf("app read: %v", err)
	}
	r.wait()
}

// A reset on the destination ends the connection, app side included, without the app closing anything.
func TestErrorEndsBothSides(t *testing.T) {
	remoteApp, remoteSrv := tcpPair(t)
	exit := &fakeExit{name: "A", dial: func(context.Context, *Dial) (DialResult, error) {
		return DialResult{Conn: remoteApp, Chain: []string{"A"}}, nil
	}}
	r := newRig(t, rigOptions{exit: exit, meta: defaultMeta("example.com", 80)})
	_, _ = r.app.Write([]byte("x"))
	readN(t, remoteSrv, 1)
	_ = remoteSrv.(*net.TCPConn).SetLinger(0)
	remoteSrv.Close() // RST
	r.wait()
	_ = r.app.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadAll(r.app); err != nil {
		var ne net.Error
		if !errors.As(err, &ne) || ne.Timeout() {
			t.Fatalf("app read: %v", err)
		}
	}
}

// Kill, the way a network change or a node removal ends a connection, wakes the relay and everything closes.
func TestKillFromOutside(t *testing.T) {
	r := newRig(t, rigOptions{exit: echoExit(t, "A"), meta: defaultMeta("example.com", 443)})
	_, _ = r.app.Write([]byte("hi"))
	readN(t, r.app, 2)
	est := r.obs.established()[0]
	est.Kill()
	est.Kill()
	r.wait()
	_ = r.app.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := r.app.Read(make([]byte, 1)); err == nil {
		t.Fatal("app side still open after Kill")
	}
	if n := r.obs.tracker.closes.Load(); n != 1 {
		t.Errorf("tracker closed %d times", n)
	}
}

// What the app wrote before the exit was ready reaches an exit that wants it, whole, exactly once: the bytes it wrote
// are gone from the stream and counted as sent, the rest follows in order.
func TestFirstPacketIsConsumedOnce(t *testing.T) {
	remoteApp, remoteSrv := tcpPair(t)
	exit := &fakeExit{name: "A", dial: func(ctx context.Context, d *Dial) (DialResult, error) {
		first := d.First.Bytes()
		if _, err := remoteApp.Write(append([]byte("HS:"), first...)); err != nil {
			return DialResult{}, err
		}
		return DialResult{Conn: remoteApp, Chain: []string{"A"}, Consumed: len(first)}, nil
	}}
	// The app speaks before the dial begins: write on the app side first, then start the flow.
	src := &fakeSource{}
	cfg := &fakeConfig{exits: map[string]Exit{"A": exit}, rules: []fakeRule{{info: RuleInfo{Type: "Match", Policy: "A"}, match: func(*rule.Meta) bool { return true }}}}
	src.cfg.Store(cfg)
	obs := newRecObserver()
	d := New(Options{Source: src, Observer: obs})
	app, core := tcpPair(t)
	_, _ = app.Write([]byte("CLIENTHELLO"))
	done := make(chan struct{})
	go func() { d.Serve(&Flow{Conn: core, Meta: defaultMeta("example.com", 443)}); close(done) }()
	if got := readN(t, remoteSrv, len("HS:CLIENTHELLO")); string(got) != "HS:CLIENTHELLO" {
		t.Fatalf("destination got %q", got)
	}
	<-obs.estCh
	_, _ = app.Write([]byte("-more"))
	if got := readN(t, remoteSrv, 5); string(got) != "-more" {
		t.Fatalf("destination then got %q (the first packet was sent twice or lost)", got)
	}
	if n := obs.established()[0].Initial; n != int64(len("CLIENTHELLO")) {
		t.Errorf("initial upload %d", n)
	}
	app.Close()
	remoteSrv.Close()
	<-done
	if up := obs.tracker.up.Load(); up != int64(len("-more")) {
		t.Errorf("relay counted %d up, want only the bytes it moved", up)
	}
}

// An exit that does not use the first packet leaves it in the stream: the relay sends it.
func TestFirstPacketLeftAloneIsRelayed(t *testing.T) {
	src := &fakeSource{}
	exit := echoExit(t, "A")
	src.cfg.Store(&fakeConfig{exits: map[string]Exit{"A": exit}, rules: []fakeRule{{info: RuleInfo{Policy: "A"}, match: func(*rule.Meta) bool { return true }}}})
	obs := newRecObserver()
	d := New(Options{Source: src, Observer: obs})
	app, core := tcpPair(t)
	_, _ = app.Write([]byte("first"))
	go d.Serve(&Flow{Conn: core, Meta: defaultMeta("example.com", 443)})
	if got := readN(t, app, 5); string(got) != "first" {
		t.Fatalf("echo %q", got)
	}
	app.Close()
	<-obs.tracker.closed
}

// A silent app does not stall an exit that asks for the first packet beyond the peek window.
func TestFirstPacketWaitIsBounded(t *testing.T) {
	var took time.Duration
	exit := &fakeExit{name: "A", dial: func(ctx context.Context, d *Dial) (DialResult, error) {
		start := time.Now()
		b := d.First.Bytes()
		took = time.Since(start)
		if len(b) != 0 {
			return DialResult{}, errors.New("unexpected bytes")
		}
		return DialResult{Conn: echoConn(t), Chain: []string{"A"}}, nil
	}}
	r := newRig(t, rigOptions{exit: exit, meta: defaultMeta("example.com", 443)})
	<-r.obs.estCh
	if took < peekWindow-50*time.Millisecond || took > peekWindow+500*time.Millisecond {
		t.Errorf("waited %v for a silent app, want about %v", took, peekWindow)
	}
	// And what the app sends afterwards still goes through.
	_, _ = r.app.Write([]byte("late"))
	if got := readN(t, r.app, 4); string(got) != "late" {
		t.Fatalf("echo %q", got)
	}
	r.app.Close()
	r.wait()
}

// Each caller of Bytes owns its copy: a candidate that lost may write its copy after the connection moved on.
func TestFirstPacketBytesAreStableCopies(t *testing.T) {
	var a, b []byte
	exit := &fakeExit{name: "A", dial: func(ctx context.Context, d *Dial) (DialResult, error) {
		a = d.First.Bytes()
		for i := range a {
			a[i] = 'X'
		}
		b = d.First.Bytes()
		return DialResult{Conn: echoConn(t), Chain: []string{"A"}}, nil
	}}
	src := &fakeSource{}
	src.cfg.Store(&fakeConfig{exits: map[string]Exit{"A": exit}, rules: []fakeRule{{info: RuleInfo{Policy: "A"}, match: func(*rule.Meta) bool { return true }}}})
	d := New(Options{Source: src})
	app, core := tcpPair(t)
	_, _ = app.Write([]byte("original"))
	done := make(chan struct{})
	go func() { d.Serve(&Flow{Conn: core, Meta: defaultMeta("example.com", 443)}); close(done) }()
	if got := readN(t, app, 8); string(got) != "original" {
		t.Fatalf("echo %q (a copy aliased the buffer)", got)
	}
	if string(b) != "original" {
		t.Fatalf("second copy %q", b)
	}
	app.Close()
	<-done
}

func dialErr(kind string, final bool) error {
	return &DialError{Kind: kind, Final: final, Err: errors.New("dial " + kind)}
}

func TestRetryUntilItWorks(t *testing.T) {
	var n int
	exit := &fakeExit{name: "A", dial: func(ctx context.Context, d *Dial) (DialResult, error) {
		n++
		if n < 3 {
			return DialResult{}, dialErr(KindTimeout, false)
		}
		return DialResult{Conn: echoConn(t), Chain: []string{"A"}}, nil
	}}
	r := newRig(t, rigOptions{exit: exit, meta: defaultMeta("example.com", 443)})
	<-r.obs.estCh
	if exit.calls.Load() != 3 {
		t.Errorf("%d attempts, want 3", exit.calls.Load())
	}
	r.app.Close()
	r.wait()
	if f := r.obs.failures(); len(f) != 0 {
		t.Errorf("failures %+v", f)
	}
}

func TestFinalErrorIsNotRetried(t *testing.T) {
	exit := &fakeExit{name: "G", next: &fakeExit{name: "A"}, dial: func(context.Context, *Dial) (DialResult, error) {
		return DialResult{}, &DialError{Kind: KindStrictDirect, Final: true, Err: errors.New("refused")}
	}}
	r := newRig(t, rigOptions{exit: exit, meta: defaultMeta("example.com", 443)})
	r.wait()
	if exit.calls.Load() != 1 {
		t.Errorf("%d attempts, want 1", exit.calls.Load())
	}
	f := r.obs.failures()
	if len(f) != 1 || f[0].Kind != KindStrictDirect || f[0].Rule != "Match" || strings.Join(f[0].Chain, ">") != "G>A" {
		t.Errorf("failed %+v", f)
	}
	if len(r.obs.established()) != 0 {
		t.Error("established after a failure")
	}
}

// Retries share one deadline: a dial that never works ends at the deadline, not after ten full waits, and the
// blocked attempt is cancelled.
func TestRetriesShareTheDeadline(t *testing.T) {
	exit := &fakeExit{name: "A", dial: func(ctx context.Context, d *Dial) (DialResult, error) {
		<-ctx.Done()
		return DialResult{}, &DialError{Kind: KindTimeout, Err: ctx.Err()}
	}}
	start := time.Now()
	r := newRig(t, rigOptions{exit: exit, meta: defaultMeta("example.com", 443), timeout: 300 * time.Millisecond})
	r.wait()
	if took := time.Since(start); took < 250*time.Millisecond || took > 2*time.Second {
		t.Errorf("took %v for a 300 ms deadline", took)
	}
	if n := exit.calls.Load(); n != 1 {
		t.Errorf("%d attempts after the deadline passed, want 1", n)
	}
	f := r.obs.failures()
	if len(f) != 1 || f[0].Kind != KindTimeout || f[0].Elapsed < 250*time.Millisecond {
		t.Errorf("failed %+v", f)
	}
}

// Quick failures are retried with a pause, at most maxAttempts times.
func TestRetryIsBounded(t *testing.T) {
	exit := &fakeExit{name: "A", dial: func(context.Context, *Dial) (DialResult, error) {
		return DialResult{}, dialErr(KindRefused, false)
	}}
	r := newRig(t, rigOptions{exit: exit, meta: defaultMeta("example.com", 443)})
	r.wait()
	if n := exit.calls.Load(); n != maxAttempts {
		t.Errorf("%d attempts, want %d", n, maxAttempts)
	}
	if f := r.obs.failures(); len(f) != 1 || f[0].Kind != KindRefused {
		t.Errorf("failed %+v", f)
	}
}

func TestStrictDirectFailsBeforeTheAttempt(t *testing.T) {
	cases := []struct {
		name   string
		meta   Meta
		strict bool
		dials  bool
	}{
		{"strict to a name", defaultMeta("example.com", 443), true, false},
		{"strict to a public address", ipMeta("93.184.216.34", 443), true, false},
		{"strict to the local network", ipMeta("192.168.1.5", 8080), true, true},
		{"strict DNS to the router", ipMeta("192.168.1.1", 53), true, false},
		{"strict to a name that is a local address", func() Meta { m := defaultMeta("nas", 80); m.IP = netip.MustParseAddr("192.168.1.9"); return m }(), true, false},
		{"not strict", defaultMeta("example.com", 443), false, true},
		{"strict to a name the hosts table gives a local address", defaultMeta("nas.corp", 80), true, true},
		{"strict to a name the hosts table gives a public address", defaultMeta("pub.example.com", 80), true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			exit := echoExit(t, "DIRECT")
			exit.direct = true
			c.meta.Strict = c.strict
			hosts := &fakeNames{addr: map[string]netip.Addr{"nas.corp": netip.MustParseAddr("192.168.1.7"), "pub.example.com": netip.MustParseAddr("93.184.216.34")}}
			r := newRig(t, rigOptions{exit: exit, meta: c.meta, names: hosts})
			if c.dials {
				<-r.obs.estCh
				r.app.Close()
				r.wait()
			} else {
				r.wait()
				f := r.obs.failures()
				if len(f) != 1 || f[0].Kind != KindStrictDirect {
					t.Fatalf("failed %+v", f)
				}
			}
			if got := exit.calls.Load() > 0; got != c.dials {
				t.Errorf("dialled=%v, want %v", got, c.dials)
			}
		})
	}
}

func TestNoConfigFails(t *testing.T) {
	r := newRig(t, rigOptions{meta: defaultMeta("example.com", 443)})
	r.src.cfg.Store(nil)
	r.wait()
	if f := r.obs.failures(); len(f) != 1 || f[0].Kind != KindUnknown {
		t.Errorf("failed %+v", f)
	}
}

func TestRulesPickTheExit(t *testing.T) {
	proxy, direct := echoExit(t, "P"), echoExit(t, "DIRECT")
	direct.direct = true
	rules := []fakeRule{
		{info: RuleInfo{Type: "Domain", Payload: "gone", Policy: "MISSING"}, match: func(m *rule.Meta) bool { return m.Domain == "a.example.com" }},
		{info: RuleInfo{Type: "DomainSuffix", Payload: "example.com", Policy: "P"}, match: func(m *rule.Meta) bool { return strings.HasSuffix(m.Domain, "example.com") }},
	}
	exits := map[string]Exit{"P": proxy, "DIRECT": direct}
	for host, want := range map[string]string{"a.example.com": "P", "other.net": "DIRECT"} {
		r := newRig(t, rigOptions{meta: defaultMeta(host, 443), rules: rules, exits: exits})
		<-r.obs.estCh
		est := r.obs.established()[0]
		if est.Chain[0] != want {
			t.Errorf("%s went to %v, want %s", host, est.Chain, want)
		}
		if host == "a.example.com" && est.Rule != "DomainSuffix" {
			t.Errorf("rule %q, the one naming a missing policy must be skipped", est.Rule)
		}
		if host == "other.net" && est.Rule != "" {
			t.Errorf("default exit reports rule %q", est.Rule)
		}
		r.app.Close()
		r.wait()
	}
	// FlagDirect: DIRECT without looking at the rules.
	m := defaultMeta("a.example.com", 443)
	m.Direct = true
	r := newRig(t, rigOptions{meta: m, rules: rules, exits: exits})
	<-r.obs.estCh
	if est := r.obs.established()[0]; est.Chain[0] != "DIRECT" || est.Rule != "" {
		t.Errorf("direct flow: %+v", est)
	}
	r.app.Close()
	r.wait()
}

// A rule that needs the address of a flow that has only a name asks the resolver once, and the address shows in the
// flow; a hosts entry answers without a lookup.
func TestRuleLookupsResolveOnce(t *testing.T) {
	res := &fakeResolver{ips: map[string]netip.Addr{"example.com": netip.MustParseAddr("203.0.113.7")}}
	var seen netip.Addr
	rules := []fakeRule{
		{info: RuleInfo{Policy: "A"}, match: func(m *rule.Meta) bool { m.ResolveIP(); m.ResolveIP(); seen = m.DstIP; return false }},
		{info: RuleInfo{Policy: "A"}, match: func(m *rule.Meta) bool { return true }},
	}
	exit := echoExit(t, "A")
	r := newRig(t, rigOptions{meta: defaultMeta("example.com", 443), rules: rules, exits: map[string]Exit{"A": exit}, resolve: res})
	<-r.obs.estCh
	if res.calls.Load() != 1 || seen.String() != "203.0.113.7" || r.flow.Meta.IP != seen {
		t.Errorf("lookups=%d seen=%v flow=%v", res.calls.Load(), seen, r.flow.Meta.IP)
	}
	r.app.Close()
	r.wait()

	hosts := &fakeNames{addr: map[string]netip.Addr{"example.com": netip.MustParseAddr("10.1.2.3")}}
	res2 := &fakeResolver{}
	r = newRig(t, rigOptions{meta: defaultMeta("example.com", 443), rules: rules, exits: map[string]Exit{"A": echoExit(t, "A")}, resolve: res2, names: hosts})
	<-r.obs.estCh
	if res2.calls.Load() != 0 || seen.String() != "10.1.2.3" {
		t.Errorf("hosts entry: lookups=%d seen=%v", res2.calls.Load(), seen)
	}
	r.app.Close()
	r.wait()
}

var fakeRange = netip.MustParsePrefix("198.18.0.0/15")

func fakeNamesFor(host string, ip string) *fakeNames {
	return &fakeNames{
		mapping: true,
		byIP:    map[netip.Addr]string{netip.MustParseAddr(ip): host},
		fake:    func(a netip.Addr) bool { return fakeRange.Contains(a) },
	}
}

func TestFakeIPIsRestoredBeforeTheRules(t *testing.T) {
	var domain string
	var ip netip.Addr
	rules := []fakeRule{{info: RuleInfo{Type: "Match", Policy: "A"}, match: func(m *rule.Meta) bool { domain, ip = m.Domain, m.DstIP; return true }}}
	r := newRig(t, rigOptions{meta: ipMeta("198.18.0.7", 443), names: fakeNamesFor("restored.example.com", "198.18.0.7"),
		rules: rules, exits: map[string]Exit{"A": echoExit(t, "A")}, sniff: true})
	<-r.obs.estCh
	if domain != "restored.example.com" || ip.IsValid() {
		t.Errorf("rules saw domain %q ip %v", domain, ip)
	}
	if m := r.flow.Meta; m.Host != "restored.example.com" || m.IP.IsValid() || m.Via != NameFake || m.OpenIP.String() != "198.18.0.7" {
		t.Errorf("meta %+v", m)
	}
	r.app.Close()
	r.wait()
}

// With a mapping the flow is not sniffed: it already has its name, and waiting for bytes would only delay it.
func TestMappedFlowIsNotSniffed(t *testing.T) {
	r := newRig(t, rigOptions{meta: ipMeta("198.18.0.7", 443), names: fakeNamesFor("restored.example.com", "198.18.0.7"),
		exit: echoExit(t, "A"), sniff: true})
	start := time.Now()
	<-r.obs.estCh
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("took %v: waited for bytes of a flow that had its name", took)
	}
	r.app.Close()
	r.wait()
}

func TestUnmappedFakeIPIsNeverDialled(t *testing.T) {
	exit := echoExit(t, "A")
	names := fakeNamesFor("x.example.com", "198.18.0.1")
	r := newRig(t, rigOptions{meta: ipMeta("198.18.0.99", 80), names: names, exit: exit, sniff: false})
	r.wait()
	f := r.obs.failures()
	if exit.calls.Load() != 0 || len(f) != 1 || f[0].Kind != KindDNS || f[0].Reason != ReasonFakeIPMissing || f[0].Rule != "" || len(f[0].Chain) != 0 {
		t.Errorf("dials=%d failed %+v", exit.calls.Load(), f)
	}
}

// An unmapped fake IP whose first bytes name the destination is dialled by that name, never by the fake address.
func TestUnmappedFakeIPRecoveredBySniff(t *testing.T) {
	var got *Dest
	exit := &fakeExit{name: "A", dial: func(ctx context.Context, d *Dial) (DialResult, error) {
		cp := d.Dest
		got = &cp
		return DialResult{Conn: echoConn(t), Chain: []string{"A"}}, nil
	}}
	src := &fakeSource{}
	src.cfg.Store(&fakeConfig{exits: map[string]Exit{"A": exit}, rules: []fakeRule{{info: RuleInfo{Policy: "A"}, match: func(*rule.Meta) bool { return true }}}})
	obs := newRecObserver()
	d := New(Options{Source: src, Observer: obs, Names: fakeNamesFor("other", "198.18.0.1"), Sniff: Sniffing{Active: func() bool { return true }}, IsLocal: local})
	app, core := tcpPair(t)
	hello := clientHello(t, "recovered.example.com", tls.VersionTLS13)
	_, _ = app.Write(hello)
	done := make(chan struct{})
	flow := &Flow{Conn: core, Meta: ipMeta("198.18.0.99", 443)}
	go func() { d.Serve(flow); close(done) }()
	if echoed := readN(t, app, len(hello)); !bytes.Equal(echoed, hello) {
		t.Fatal("hello altered")
	}
	if got == nil || got.Host != "recovered.example.com" || got.IP.IsValid() {
		t.Errorf("exit saw %+v", got)
	}
	app.Close()
	<-done
	if m := flow.Meta; m.Via != NameSniffed || m.SniffHost != "recovered.example.com" {
		t.Errorf("flow %+v", m)
	}
}

func TestMappingKeepsARealAddress(t *testing.T) {
	names := &fakeNames{
		mapping: true,
		byIP:    map[netip.Addr]string{netip.MustParseAddr("203.0.113.5"): "mapped.example.com"},
		fake:    func(netip.Addr) bool { return false },
	}
	r := newRig(t, rigOptions{meta: ipMeta("203.0.113.5", 443), names: names, exit: echoExit(t, "A")})
	<-r.obs.estCh
	if m := r.flow.Meta; m.Host != "mapped.example.com" || m.IP.String() != "203.0.113.5" || m.Via != NameMapping {
		t.Errorf("meta %+v", m)
	}
	r.app.Close()
	r.wait()
}

func TestSniffGivesRulesAndExitTheName(t *testing.T) {
	var domain string
	var dialled Dest
	exit := &fakeExit{name: "A", dial: func(ctx context.Context, d *Dial) (DialResult, error) {
		dialled = d.Dest
		return DialResult{Conn: echoConn(t), Chain: []string{"A"}}, nil
	}}
	rules := []fakeRule{{info: RuleInfo{Policy: "A"}, match: func(m *rule.Meta) bool { domain = m.Domain; return true }}}
	src := &fakeSource{}
	src.cfg.Store(&fakeConfig{exits: map[string]Exit{"A": exit}, rules: rules})
	d := New(Options{Source: src, Sniff: Sniffing{Active: func() bool { return true }}, IsLocal: local})
	app, core := tcpPair(t)
	req := "GET /x HTTP/1.1\r\nHost: Sniffed.Example.com\r\n\r\n"
	_, _ = app.Write([]byte(req))
	done := make(chan struct{})
	flow := &Flow{Conn: core, Meta: ipMeta("93.184.216.34", 80)}
	go func() { d.Serve(flow); close(done) }()
	if got := readN(t, app, len(req)); string(got) != req {
		t.Fatalf("the request reached the destination altered: %q", got)
	}
	if domain != "sniffed.example.com" || dialled.Host != "sniffed.example.com" || dialled.IP.IsValid() || dialled.AppAddr.String() != "93.184.216.34" || flow.Meta.OpenIP.String() != "93.184.216.34" {
		t.Errorf("rules saw %q, exit saw %+v", domain, dialled)
	}
	app.Close()
	<-done
}

// A destination the sniffer is told to leave alone, a flow that has a name, a port it does not know and a disabled
// sniffer all keep what they were opened with, and none waits for bytes.
func TestSniffLeavesTheRestAlone(t *testing.T) {
	skip := func(a netip.Addr) bool { return a.IsPrivate() }
	cases := []struct {
		name  string
		meta  Meta
		sniff bool
	}{
		{"skip range", ipMeta("192.168.1.9", 443), true},
		{"has a name", defaultMeta("named.example.com", 443), true},
		{"unknown port", ipMeta("93.184.216.34", 22), true},
		{"disabled", ipMeta("93.184.216.34", 443), false},
	}
	hello := clientHello(t, "should.not.be.read", tls.VersionTLS13)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, rigOptions{meta: c.meta, exit: echoExit(t, "A"), sniff: c.sniff, skip: skip})
			_, _ = r.app.Write(hello)
			readN(t, r.app, len(hello))
			if m := r.flow.Meta; m.SniffHost != "" || m.Host != c.meta.Host || m.IP != c.meta.IP {
				t.Errorf("meta changed: %+v", m)
			}
			r.app.Close()
			r.wait()
		})
	}
}

// A server-first protocol on a sniffed port costs the first second once, then the destination is left alone.
func TestSniffGivesUpOnSilentClientsAndRemembers(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the sniff timeout")
	}
	exit := echoExit(t, "A")
	src := &fakeSource{}
	src.cfg.Store(&fakeConfig{exits: map[string]Exit{"A": exit}, rules: []fakeRule{{info: RuleInfo{Policy: "A"}, match: func(*rule.Meta) bool { return true }}}})
	obs := newRecObserver()
	d := New(Options{Source: src, Observer: obs, Sniff: Sniffing{Active: func() bool { return true }}, IsLocal: local})
	serve := func() (took time.Duration) {
		app, core := tcpPair(t)
		start := time.Now()
		go d.Serve(&Flow{Conn: core, Meta: ipMeta("203.0.113.40", 443)})
		<-obs.estCh
		took = time.Since(start)
		app.Close()
		return
	}
	if took := serve(); took < 900*time.Millisecond || took > 2*time.Second {
		t.Fatalf("first flow took %v, want about the 1 s first-byte wait", took)
	}
	for i := 0; i < skipAfter; i++ {
		serve()
	}
	if took := serve(); took > 500*time.Millisecond {
		t.Errorf("after %d failures the destination was still waited for (%v)", skipAfter+1, took)
	}
}

// The matcher and the observer see consistent data under load, and nothing leaks when flows end in every way.
func TestManyFlowsInParallel(t *testing.T) {
	proxy := &fakeExit{name: "A", dial: func(ctx context.Context, d *Dial) (DialResult, error) {
		return DialResult{Conn: echoConn(t), Chain: []string{"A"}}, nil
	}}
	src := &fakeSource{}
	src.cfg.Store(&fakeConfig{exits: map[string]Exit{"A": proxy}, rules: []fakeRule{{info: RuleInfo{Policy: "A"}, match: func(m *rule.Meta) bool {
		m.ResolveIP()
		return true
	}}}})
	d := New(Options{Source: src, Observer: nopObserver{}, Resolver: &fakeResolver{ips: map[string]netip.Addr{"example.com": netip.MustParseAddr("203.0.113.1")}}, Sniff: Sniffing{Active: func() bool { return true }}, IsLocal: local})
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			app, core := tcpPair(t)
			meta := defaultMeta("example.com", 443)
			if i%3 == 0 {
				meta = ipMeta("203.0.113.9", 443)
			}
			done := make(chan struct{})
			go func() { d.Serve(&Flow{Conn: core, Meta: meta}); close(done) }()
			msg := bytes.Repeat([]byte{byte(i)}, 5000+i)
			if i%3 == 0 {
				msg = append(clientHello(t, "p.example.com", tls.VersionTLS13), msg...)
			}
			go app.Write(msg)
			if got := readN(t, app, len(msg)); !bytes.Equal(got, msg) {
				t.Errorf("flow %d altered", i)
			}
			if i%2 == 0 {
				app.Close()
			} else {
				_ = app.(*net.TCPConn).CloseWrite()
				_ = app.SetReadDeadline(time.Now().Add(5 * time.Second))
				_, _ = io.Copy(io.Discard, app)
				app.Close()
			}
			<-done
		}(i)
	}
	wg.Wait()
}

// An exit that reports success without a connection is a failure, never a flow with nothing on the other end.
func TestExitWithoutAConnectionFails(t *testing.T) {
	exit := &fakeExit{name: "A", dial: func(context.Context, *Dial) (DialResult, error) { return DialResult{}, nil }}
	r := newRig(t, rigOptions{exit: exit, meta: defaultMeta("example.com", 443)})
	r.wait()
	if f := r.obs.failures(); len(f) != 1 || f[0].Kind != KindUnknown || exit.calls.Load() != 1 {
		t.Errorf("failed %+v after %d attempts", f, exit.calls.Load())
	}
}

// stopPeek right after startPeek ends the background read at once, whichever of the two the scheduler runs first: the
// window is armed before the goroutine starts, so a stop can never be overwritten by a late start.
func TestStopPeekIsImmediate(t *testing.T) {
	_, core := tcpPair(t) // the app end stays silent
	pc := newPeekConn(core)
	for i := 0; i < 300; i++ {
		fp := &FirstPacket{}
		start := time.Now()
		pc.startPeek(fp)
		pc.stopPeek(fp)
		if took := time.Since(start); took > peekWindow/2 {
			t.Fatalf("round %d: stop took %v, the window is %v", i, took, peekWindow)
		}
	}
}

// On a shared CDN IP in real-ip mode, TLS SNI must override a colliding reverse-DNS mapping (NameMapping)
// rather than letting the stale reverse-DNS hostname skip sniffing and misroute the flow.
func TestSniffOverridesRealIPReverseMapping(t *testing.T) {
	var seenDomain string
	var dialled Dest
	proxyExit := &fakeExit{name: "PROXY", dial: func(ctx context.Context, d *Dial) (DialResult, error) {
		dialled = d.Dest
		return DialResult{Conn: echoConn(t), Chain: []string{"PROXY"}}, nil
	}}
	directExit := &fakeExit{name: "DIRECT", direct: true, dial: func(ctx context.Context, d *Dial) (DialResult, error) {
		return DialResult{Conn: echoConn(t), Chain: []string{"DIRECT"}}, nil
	}}
	names := &fakeNames{
		mapping: true,
		byIP:    map[netip.Addr]string{netip.MustParseAddr("104.18.10.20"): "direct-cdn.example.com"},
		fake:    func(netip.Addr) bool { return false },
	}
	rules := []fakeRule{
		{info: RuleInfo{Type: "Domain", Payload: "direct-cdn.example.com", Policy: "DIRECT"}, match: func(m *rule.Meta) bool {
			seenDomain = m.Domain
			return m.Domain == "direct-cdn.example.com"
		}},
		{info: RuleInfo{Type: "Domain", Payload: "proxy-cdn.example.com", Policy: "PROXY"}, match: func(m *rule.Meta) bool {
			seenDomain = m.Domain
			return m.Domain == "proxy-cdn.example.com"
		}},
	}
	src := &fakeSource{}
	src.cfg.Store(&fakeConfig{exits: map[string]Exit{"DIRECT": directExit, "PROXY": proxyExit}, rules: rules})
	d := New(Options{Source: src, Names: names, Sniff: Sniffing{Active: func() bool { return true }}, IsLocal: local})
	app, core := tcpPair(t)
	hello := clientHello(t, "proxy-cdn.example.com", tls.VersionTLS13)
	_, _ = app.Write(hello)
	done := make(chan struct{})
	flow := &Flow{Conn: core, Meta: ipMeta("104.18.10.20", 443)}
	go func() { d.Serve(flow); close(done) }()
	if got := readN(t, app, len(hello)); !bytes.Equal(got, hello) {
		t.Fatal("hello altered")
	}
	app.Close()
	<-done
	if seenDomain != "proxy-cdn.example.com" {
		t.Fatalf("rules saw %q, want proxy-cdn.example.com", seenDomain)
	}
	if directExit.calls.Load() != 0 || proxyExit.calls.Load() != 1 {
		t.Fatalf("direct=%d proxy=%d, want 0/1", directExit.calls.Load(), proxyExit.calls.Load())
	}
	if dialled.Host != "proxy-cdn.example.com" || dialled.AppAddr.String() != "104.18.10.20" || flow.Meta.Via != NameSniffed {
		t.Fatalf("unexpected dial/meta: dial=%+v meta=%+v", dialled, flow.Meta)
	}
}

// PrepareFlow runs after sniffing so a transparent TCP flow that arrives by IP can be upgraded to Strict
// once its SNI matches a strict destination domain, refusing DIRECT fail-closed.
func TestPrepareFlowEnforcesStrictAfterSniff(t *testing.T) {
	directExit := &fakeExit{name: "DIRECT", direct: true, dial: func(ctx context.Context, d *Dial) (DialResult, error) {
		return DialResult{Conn: echoConn(t), Chain: []string{"DIRECT"}}, nil
	}}
	src := &fakeSource{}
	src.cfg.Store(&fakeConfig{
		exits: map[string]Exit{"DIRECT": directExit},
		rules: []fakeRule{{info: RuleInfo{Type: "Match", Policy: "DIRECT"}, match: func(*rule.Meta) bool { return true }}},
	})
	obs := newRecObserver()
	d := New(Options{
		Source:   src,
		Observer: obs,
		Sniff:    Sniffing{Active: func() bool { return true }},
		IsLocal:  local,
		PrepareFlow: func(m *Meta) {
			if m.RuleHost() == "api.anthropic.com" {
				m.Strict = true
			}
		},
	})
	app, core := tcpPair(t)
	_, _ = app.Write(clientHello(t, "api.anthropic.com", tls.VersionTLS13))
	done := make(chan struct{})
	flow := &Flow{Conn: core, Meta: ipMeta("160.79.104.10", 443)}
	go func() { d.Serve(flow); close(done) }()
	<-done
	app.Close()
	if directExit.calls.Load() != 0 {
		t.Fatalf("DIRECT was dialled %d times for sniffed strict domain", directExit.calls.Load())
	}
	f := obs.failures()
	if len(f) != 1 || f[0].Kind != KindStrictDirect {
		t.Fatalf("failures = %+v, want KindStrictDirect", f)
	}
}
