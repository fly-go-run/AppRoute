package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	V2N "github.com/fly-go-run/AppRoute/V2/node"
	V2O "github.com/fly-go-run/AppRoute/V2/outbound"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

// SN1 (docs/specs/SN1-sniffed-flow-direct-dials-app-address.md): a name sniffed from a flow the app opened by address is
// dialled at the app's address first, and resolved only when that address does not connect. Fake sockets and resolvers.

var (
	appA = netip.MustParseAddr("116.131.226.9") // the edge the app chose
	resA = netip.MustParseAddr("109.244.227.1") // the edge the lookup answers
)

// appSockets judges a dial by its first address: fail answers at once with a refusal, hang waits for the context, after
// connects after the delay (or ends with the context), late connects after the delay whatever the context says (a SYN-ACK
// already on its way); anything else connects at once. Every dial and every connection it made are recorded.
type appSockets struct {
	mu    sync.Mutex
	fail  map[netip.Addr]bool
	hang  map[netip.Addr]bool
	after map[netip.Addr]time.Duration
	late  map[netip.Addr]time.Duration
	dials []*appDial
}

type appDial struct {
	addrs []netip.AddrPort
	start time.Time
	done  bool
	err   error
	conn  *closeConn
}

// closeConn is one end of a pipe that remembers being closed.
type closeConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeConn) Close() error { c.closed.Store(true); return c.Conn.Close() }

func (s *appSockets) dial(ctx context.Context, addrs []netip.AddrPort, _ familyPref) (net.Conn, error) {
	rec := &appDial{addrs: slices.Clone(addrs), start: time.Now()}
	s.mu.Lock()
	s.dials = append(s.dials, rec)
	s.mu.Unlock()
	finish := func(c *closeConn, err error) (net.Conn, error) {
		s.mu.Lock()
		rec.done, rec.err, rec.conn = true, err, c
		s.mu.Unlock()
		if c == nil {
			return nil, err
		}
		return c, nil
	}
	connect := func() (net.Conn, error) {
		a, peer := net.Pipe()
		go func() { _, _ = io.Copy(io.Discard, peer) }()
		return finish(&closeConn{Conn: a}, nil)
	}
	a := addrs[0].Addr()
	switch {
	case s.fail[a]:
		return finish(nil, syscallRefused())
	case s.hang[a]:
		<-ctx.Done()
		return finish(nil, ctx.Err())
	case s.late[a] > 0:
		time.Sleep(s.late[a])
		return connect()
	case s.after[a] > 0:
		select {
		case <-time.After(s.after[a]):
		case <-ctx.Done():
			return finish(nil, ctx.Err())
		}
	}
	return connect()
}

func (s *appSockets) listen(context.Context, string) (net.PacketConn, error) {
	return nil, errors.New("no UDP here")
}

func (s *appSockets) snapshot() []appDial {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]appDial, len(s.dials))
	for i, d := range s.dials {
		out[i] = *d
	}
	return out
}

// waitDone waits until every dial so far has ended.
func (s *appSockets) waitDone(t *testing.T, within time.Duration) []appDial {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		ds := s.snapshot()
		all := true
		for _, d := range ds {
			all = all && d.done
		}
		if all {
			return ds
		}
		if time.Now().After(deadline) {
			t.Fatalf("dials still running after %v: %+v", within, ds)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// appLookup is the direct resolver: after delay it answers ips or err; block waits for the context instead. Every call's
// context ends up in ctxs (when set), so a test can see it cancelled.
type appLookup struct {
	delay time.Duration
	block bool
	ips   []netip.Addr
	err   error
	calls atomic.Int32
	ended chan error // the context's error when a blocked lookup returns
}

func (l *appLookup) fn(ctx context.Context, _ string) ([]netip.Addr, error) {
	l.calls.Add(1)
	if l.block {
		<-ctx.Done()
		if l.ended != nil {
			l.ended <- ctx.Err()
		}
		return nil, ctx.Err()
	}
	if l.delay > 0 {
		select {
		case <-time.After(l.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return l.ips, l.err
}

func appRig() (*direct, *appSockets, *appLookup) {
	socks := &appSockets{}
	res := &appLookup{ips: []netip.Addr{resA}}
	x := newDirect("DIRECT", directOptions{
		socks:      socks,
		resolve:    res.fn,
		systemAddr: intranetDialAddr,
		hintOK:     func(h netip.Addr) bool { return !syntheticAddr(h) },
	})
	return x, socks, res
}

func appDest(host string) V2X.Dest { return V2X.Dest{Host: host, Port: 443, AppAddr: appA} }

func addrsOf(ds []appDial) [][]netip.AddrPort {
	out := make([][]netip.AddrPort, len(ds))
	for i, d := range ds {
		out[i] = d.addrs
	}
	return out
}

func connOf(t *testing.T, ds []appDial, c net.Conn) netip.Addr {
	t.Helper()
	for _, d := range ds {
		if d.conn != nil && net.Conn(d.conn) == c {
			return d.addrs[0].Addr()
		}
	}
	t.Fatalf("the connection %v is none of the dials' %+v", c, ds)
	return netip.Addr{}
}

func TestAppAddressThatConnectsIsDialledWithoutALookup(t *testing.T) {
	shortHeadStart(t, 100*time.Millisecond)
	x, socks, res := appRig()
	socks.after = map[netip.Addr]time.Duration{appA: 50 * time.Millisecond} // within the head start
	got, err := x.DialTCP(context.Background(), &V2X.Dial{Dest: appDest("shmmsns.qpic.cn")})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Conn.Close()
	time.Sleep(150 * time.Millisecond) // past the head start: nothing may start once the dial is over
	if ds := socks.snapshot(); len(ds) != 1 || !slices.Equal(ds[0].addrs, []netip.AddrPort{netip.AddrPortFrom(appA, 443)}) {
		t.Errorf("dials %v, want the app's address alone", addrsOf(ds))
	}
	if n := res.calls.Load(); n != 0 {
		t.Errorf("the resolver was asked %d times, want 0", n)
	}
}

func TestAppAddressThatFailsFallsBackToTheLookup(t *testing.T) {
	shortHeadStart(t, time.Second)
	x, socks, res := appRig()
	socks.fail = map[netip.Addr]bool{appA: true}
	start := time.Now()
	got, err := x.DialTCP(context.Background(), &V2X.Dial{Dest: appDest("shmmsns.qpic.cn")})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Conn.Close()
	if took := time.Since(start); took > 300*time.Millisecond {
		t.Errorf("took %v: a failed app address must not wait for the head start", took)
	}
	ds := socks.snapshot()
	if res.calls.Load() != 1 || len(ds) != 2 || ds[0].addrs[0].Addr() != appA || ds[1].addrs[0].Addr() != resA || connOf(t, ds, got.Conn) != resA {
		t.Errorf("lookups %d, dials %v, want the app's address, then the answer connected", res.calls.Load(), addrsOf(ds))
	}
}

func TestHangingAppAddressIsJoinedByTheLookupAfterTheHeadStart(t *testing.T) {
	shortHeadStart(t, 100*time.Millisecond)
	x, socks, res := appRig()
	socks.late = map[netip.Addr]time.Duration{appA: 300 * time.Millisecond} // connects after the answer did
	start := time.Now()
	got, err := x.DialTCP(context.Background(), &V2X.Dial{Dest: appDest("shmmsns.qpic.cn")})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Conn.Close()
	if took := time.Since(start); took < 100*time.Millisecond || took > 400*time.Millisecond {
		t.Errorf("connected after %v, want shortly after the head start (100ms)", took)
	}
	ds := socks.waitDone(t, time.Second)
	if res.calls.Load() != 1 || len(ds) != 2 || ds[0].addrs[0].Addr() != appA || ds[1].addrs[0].Addr() != resA ||
		ds[1].start.Sub(start) < 100*time.Millisecond || connOf(t, ds, got.Conn) != resA {
		t.Fatalf("lookups %d, dials %v, want the app's address, then the answer after the head start, the answer winning", res.calls.Load(), addrsOf(ds))
	}
	deadline := time.Now().Add(time.Second)
	for ds[0].conn == nil || !ds[0].conn.closed.Load() {
		if time.Now().After(deadline) {
			t.Fatal("the app address's late connection was not closed")
		}
		time.Sleep(5 * time.Millisecond)
		ds = socks.snapshot()
	}
}

func TestAppAddressStillWinsAfterTheLookupFailed(t *testing.T) {
	shortHeadStart(t, 50*time.Millisecond)
	x, socks, res := appRig()
	res.err = &net.DNSError{Err: "server misbehaving", Name: "shmmsns.qpic.cn"}
	socks.after = map[netip.Addr]time.Duration{appA: 250 * time.Millisecond}
	got, err := x.DialTCP(context.Background(), &V2X.Dial{Dest: appDest("shmmsns.qpic.cn")})
	if err != nil {
		t.Fatalf("the app's address was given up with the lookup: %v", err)
	}
	defer got.Conn.Close()
	ds := socks.snapshot()
	if res.calls.Load() != 1 || len(ds) != 1 || connOf(t, ds, got.Conn) != appA {
		t.Errorf("lookups %d, dials %v, want the lookup tried and the app's address connected", res.calls.Load(), addrsOf(ds))
	}
}

func TestAppAddressConnectingCancelsTheRunningLookup(t *testing.T) {
	shortHeadStart(t, 50*time.Millisecond)
	x, socks, res := appRig()
	res.block, res.ended = true, make(chan error, 1)
	socks.after = map[netip.Addr]time.Duration{appA: 200 * time.Millisecond}
	got, err := x.DialTCP(context.Background(), &V2X.Dial{Dest: appDest("shmmsns.qpic.cn")})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Conn.Close()
	if res.calls.Load() != 1 {
		t.Fatalf("the lookup was asked %d times, want 1 (after the head start)", res.calls.Load())
	}
	select {
	case e := <-res.ended:
		if !errors.Is(e, context.Canceled) {
			t.Errorf("the lookup ended with %v, want its context cancelled", e)
		}
	case <-time.After(time.Second):
		t.Fatal("the lookup still runs after the app's address connected")
	}
}

func TestLookupAnsweringTheAppAddressOpensNoSecondSocket(t *testing.T) {
	shortHeadStart(t, 50*time.Millisecond)
	x, socks, res := appRig()
	res.ips = []netip.Addr{appA}
	socks.after = map[netip.Addr]time.Duration{appA: 250 * time.Millisecond}
	got, err := x.DialTCP(context.Background(), &V2X.Dial{Dest: appDest("shmmsns.qpic.cn")})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Conn.Close()
	if ds := socks.snapshot(); res.calls.Load() != 1 || len(ds) != 1 {
		t.Errorf("lookups %d, dials %v, want one socket to the app's address", res.calls.Load(), addrsOf(ds))
	}
}

func TestAppAddressAndLookupBothFailing(t *testing.T) {
	shortHeadStart(t, time.Second)
	for _, tc := range []struct {
		what     string
		mk       func(s *appSockets, l *appLookup)
		want     string
		final    bool
		wantDial int
	}{
		{"the lookup fails", func(_ *appSockets, l *appLookup) {
			l.err = &net.DNSError{Err: "no such host", Name: "shmmsns.qpic.cn", IsNotFound: true}
		}, V2X.FailDNS, false, 1},
		{"no address", func(_ *appSockets, l *appLookup) { l.ips = nil }, V2X.FailDNS, true, 1},
		{"the answer is refused too", func(s *appSockets, _ *appLookup) { s.fail[resA] = true }, V2X.FailRefused, false, 2},
	} {
		x, socks, res := appRig()
		socks.fail = map[netip.Addr]bool{appA: true}
		tc.mk(socks, res)
		_, err := x.DialTCP(context.Background(), &V2X.Dial{Dest: appDest("shmmsns.qpic.cn")})
		var de *V2X.DialError
		if !errors.As(err, &de) || de.Kind != tc.want || de.Final != tc.final {
			t.Errorf("%s: %v (%+v), want kind %q final %v", tc.what, err, de, tc.want, tc.final)
		}
		if n := len(socks.snapshot()); n != tc.wantDial || res.calls.Load() != 1 {
			t.Errorf("%s: %d dials, %d lookups, want %d and 1", tc.what, n, res.calls.Load(), tc.wantDial)
		}
	}
}

func TestCancelledDialEndsBothBatches(t *testing.T) {
	shortHeadStart(t, 50*time.Millisecond)
	x, socks, _ := appRig()
	socks.hang = map[netip.Addr]bool{appA: true, resA: true}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	_, err := x.DialTCP(ctx, &V2X.Dial{Dest: appDest("shmmsns.qpic.cn")})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err %v, want context.Canceled", err)
	}
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("returned after %v, want at the cancel", took)
	}
	ds := socks.waitDone(t, time.Second)
	if len(ds) != 2 || !errors.Is(ds[0].err, context.Canceled) || !errors.Is(ds[1].err, context.Canceled) {
		t.Errorf("dials %+v, want both batches ended by the cancel", ds)
	}
}

// An Apple name keeps DNS6's order: the domestic answer first, the app's address where the system's hint would be.
func TestAppleNameKeepsTheDomesticOrderWithTheAppAddress(t *testing.T) {
	apple := func() (*direct, *appSockets, *fakeLookup, *fakeLookup) {
		socks := &appSockets{}
		sys, dom := &fakeLookup{ips: []netip.Addr{sysAddr}}, &fakeLookup{ips: []netip.Addr{domAddr}}
		x := newDirect("DIRECT", directOptions{
			socks: socks, resolve: sys.fn, domestic: dom.fn,
			domesticName: func(h string) bool { return h == appleHost },
			domesticWait: time.Second,
			hintOK:       func(h netip.Addr) bool { return !syntheticAddr(h) },
		})
		return x, socks, sys, dom
	}
	appAt := func(ds []appDial) int {
		for i, d := range ds {
			if slices.Equal(d.addrs, []netip.AddrPort{netip.AddrPortFrom(appA, 443)}) {
				return i
			}
		}
		return -1
	}

	// The domestic answer is dialled first; the app's address joins after the head start.
	shortHeadStart(t, 100*time.Millisecond)
	x, socks, _, dom := apple()
	socks.hang = map[netip.Addr]bool{domAddr: true, sysAddr: true}
	start := time.Now()
	got, err := x.DialTCP(context.Background(), &V2X.Dial{Dest: appDest(appleHost)})
	if err != nil {
		t.Fatal(err)
	}
	got.Conn.Close()
	ds := socks.waitDone(t, time.Second)
	if i := appAt(ds); dom.calls.Load() != 1 || ds[0].addrs[0].Addr() != domAddr || i < 1 || ds[i].start.Sub(start) < 100*time.Millisecond || connOf(t, ds, got.Conn) != appA {
		t.Errorf("dials %v, want the domestic answer, then the app's address after the head start, connected", addrsOf(ds))
	}

	// Everything before it failed: the app's address goes at once.
	shortHeadStart(t, time.Second)
	x, socks, _, _ = apple()
	socks.fail = map[netip.Addr]bool{domAddr: true, sysAddr: true}
	start = time.Now()
	got, err = x.DialTCP(context.Background(), &V2X.Dial{Dest: appDest(appleHost)})
	if err != nil {
		t.Fatal(err)
	}
	got.Conn.Close()
	if ds := socks.snapshot(); connOf(t, ds, got.Conn) != appA || time.Since(start) > 300*time.Millisecond || ds[0].addrs[0].Addr() != domAddr {
		t.Errorf("dials %v after %v, want the app's address at once after the rest failed", addrsOf(ds), time.Since(start))
	}

	// Both lookups fail: the app's address alone, at once.
	x, socks, sys, dom := apple()
	sys.err, dom.err = errors.New("down"), errors.New("down")
	start = time.Now()
	got, err = x.DialTCP(context.Background(), &V2X.Dial{Dest: appDest(appleHost)})
	if err != nil {
		t.Fatal(err)
	}
	got.Conn.Close()
	if ds := socks.snapshot(); len(ds) != 1 || connOf(t, ds, got.Conn) != appA || time.Since(start) > 300*time.Millisecond {
		t.Errorf("dials %v, want the app's address alone", addrsOf(ds))
	}

	// A local-network app address: no domestic lookup, the app's address first (and here alone).
	x, socks, sys, dom = apple()
	d := appDest(appleHost)
	d.AppAddr = privAddr
	got, err = x.DialTCP(context.Background(), &V2X.Dial{Dest: d})
	if err != nil {
		t.Fatal(err)
	}
	got.Conn.Close()
	if ds := socks.snapshot(); dom.calls.Load() != 0 || sys.calls.Load() != 0 || len(ds) != 1 || ds[0].addrs[0].Addr() != privAddr {
		t.Errorf("domestic %d system %d lookups, dials %v, want none and the app's address alone", dom.calls.Load(), sys.calls.Load(), addrsOf(ds))
	}
}

func TestIntranetNameDialsOnlyTheAppAddress(t *testing.T) {
	for _, fail := range []bool{false, true} {
		x, socks, res := appRig()
		if fail {
			socks.fail = map[netip.Addr]bool{privAddr: true}
		}
		d := V2X.Dest{Host: "nas.corp", Port: 445, AppAddr: privAddr}
		got, err := x.DialTCP(context.Background(), &V2X.Dial{Dest: d})
		var de *V2X.DialError
		switch {
		case !fail && err != nil:
			t.Fatal(err)
		case !fail:
			got.Conn.Close()
		case !errors.As(err, &de) || !de.Final:
			t.Errorf("failure %v, want final", err)
		}
		if ds := socks.snapshot(); res.calls.Load() != 0 || len(ds) != 1 || !slices.Equal(ds[0].addrs, []netip.AddrPort{netip.AddrPortFrom(privAddr, 445)}) {
			t.Errorf("fail=%v: %d lookups, dials %v, want the app's address only", fail, res.calls.Load(), addrsOf(ds))
		}
	}
}

func TestSyntheticOrUnspecifiedAppAddressIsIgnored(t *testing.T) {
	shortHeadStart(t, time.Second)
	for _, a := range []string{"198.18.0.5", "0.0.0.0", "::"} {
		x, socks, res := appRig()
		d := appDest("shmmsns.qpic.cn")
		d.AppAddr = netip.MustParseAddr(a)
		got, err := x.DialTCP(context.Background(), &V2X.Dial{Dest: d})
		if err != nil {
			t.Fatalf("%s: %v", a, err)
		}
		got.Conn.Close()
		if ds := socks.snapshot(); res.calls.Load() != 1 || len(ds) != 1 || ds[0].addrs[0].Addr() != resA {
			t.Errorf("%s: %d lookups, dials %v, want the name dialled as without an app address", a, res.calls.Load(), addrsOf(ds))
		}
	}
}

func TestStrictFlowWithAnAppAddressIsRefusedFirst(t *testing.T) {
	for _, d := range []V2X.Dest{
		{Host: "shmmsns.qpic.cn", Port: 443, AppAddr: appA, Strict: true},
		{Host: appleHost, Port: 443, AppAddr: appA, Strict: true},
		{Host: "nas.corp", Port: 445, AppAddr: privAddr, Strict: true},
	} {
		p := newProbe()
		_, err := p.x.DialTCP(context.Background(), &V2X.Dial{Dest: d})
		strictRefused(t, d.Host, err)
		p.nothingHappened(t, d.Host)
	}
}

// recordingOutbound is a node that records what it was asked to dial.
type recordingOutbound struct {
	V2O.Outbound
	mu    sync.Mutex
	hosts []string
}

func (o *recordingOutbound) DialTCP(_ context.Context, host string, port uint16) (net.Conn, error) {
	o.mu.Lock()
	o.hosts = append(o.hosts, net.JoinHostPort(host, strconv.Itoa(int(port))))
	o.mu.Unlock()
	a, peer := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, peer) }()
	return a, nil
}

func TestNodeExitDialsTheNameNotTheAppAddress(t *testing.T) {
	ob := &recordingOutbound{}
	n := &nodeExit{def: V2N.Def{Name: "N", Type: "vless"}, ob: ob}
	res, err := n.DialTCP(context.Background(), &V2X.Dial{Dest: appDest("shmmsns.qpic.cn")})
	if err != nil {
		t.Fatal(err)
	}
	res.Conn.Close()
	if !slices.Equal(ob.hosts, []string{"shmmsns.qpic.cn:443"}) {
		t.Errorf("the node was asked for %v, want the name", ob.hosts)
	}
}
