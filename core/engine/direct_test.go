package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	V2G "github.com/fly-go-run/AppRoute/V2/group"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

// The strict-refusal tests of the native DIRECT exit come first in this file on purpose (V2-R9 S4a): they say what DIRECT
// does with a strict flow, counting every resolution, socket and hook, and they must be green before DIRECT carries a flow.

// countingSockets is a fake sockets: it opens nothing and counts what it is asked. A dial answers with one end of a pipe,
// unless fail is set.
type countingSockets struct {
	dials, listens atomic.Int32
	mu             sync.Mutex
	dialed         [][]netip.AddrPort
	fail           error
	block          bool // a dial waits for its context
}

func (s *countingSockets) dial(ctx context.Context, addrs []netip.AddrPort, _ familyPref) (net.Conn, error) {
	s.dials.Add(1)
	s.mu.Lock()
	s.dialed = append(s.dialed, addrs)
	s.mu.Unlock()
	if s.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if s.fail != nil {
		return nil, s.fail
	}
	a, b := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, b) }()
	return a, nil
}

func (s *countingSockets) listen(_ context.Context, _ string) (net.PacketConn, error) {
	s.listens.Add(1)
	return net.ListenPacket("udp4", "127.0.0.1:0") // the family is not what these tests look at
}

func (s *countingSockets) opened() int32 { return s.dials.Load() + s.listens.Load() }

// probe is a DIRECT with every dependency counted.
type probe struct {
	x                        *direct
	socks                    *countingSockets
	resolves, hints, sources atomic.Int32
	answer                   []netip.Addr
	resolveErr               error
	hintAddr                 netip.Addr
	hintHost                 string
}

func newProbe() *probe {
	p := &probe{socks: &countingSockets{}, answer: []netip.Addr{netip.MustParseAddr("93.184.216.34")}}
	p.x = newDirect("DIRECT", directOptions{
		socks: p.socks,
		resolve: func(context.Context, string) ([]netip.Addr, error) {
			p.resolves.Add(1)
			return p.answer, p.resolveErr
		},
		systemAddr: func(host string, hint netip.Addr) (netip.Addr, bool) {
			p.hints.Add(1)
			if p.hintAddr.IsValid() && host == p.hintHost {
				return p.hintAddr, true
			}
			return netip.Addr{}, false
		},
		source: func(any) netip.AddrPort { p.sources.Add(1); return netip.AddrPort{} },
	})
	return p
}

// nothingHappened asserts that no name was resolved, no socket opened and no hook asked.
func (p *probe) nothingHappened(t *testing.T, what string) {
	t.Helper()
	if n := p.resolves.Load(); n != 0 {
		t.Errorf("%s: %d resolutions, want 0", what, n)
	}
	if n := p.socks.opened(); n != 0 {
		t.Errorf("%s: %d sockets opened, want 0", what, n)
	}
	if n := p.hints.Load(); n != 0 {
		t.Errorf("%s: the system-address hook was asked %d times, want 0", what, n)
	}
	if n := p.sources.Load(); n != 0 {
		t.Errorf("%s: the loopback check ran %d times, want 0 (the refusal comes first)", what, n)
	}
}

// strictRefused: err is the final, policy-level strict refusal that classification, retries and groups all understand.
func strictRefused(t *testing.T, what string, err error) {
	t.Helper()
	strictRefusedAs(t, what, err, true)
}

// strictRefusedAs: typed says the error must also be DIRECT's own typed answer (a group's pre-refusal is the policy's
// answer without it).
func strictRefusedAs(t *testing.T, what string, err error, typed bool) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: dial succeeded, want a strict refusal", what)
		return
	}
	var refusal *V2X.PolicyRefusal
	if typed && !errors.As(err, &refusal) {
		t.Errorf("%s: %v is not a policy refusal (a group would count it against DIRECT)", what, err)
	}
	if !errors.Is(err, V2X.ErrStrictDirect) {
		t.Errorf("%s: %v is not ErrStrictDirect", what, err)
	}
	var de *V2X.DialError
	if typed && (!errors.As(err, &de) || de.Kind != V2X.FailStrictDirect || !de.Final) {
		t.Errorf("%s: %+v is not a final strict-direct error", what, de)
	}
}

// The destinations a strict flow must not reach through DIRECT, each with the thing that makes it so.
var strictRefusedDests = []struct {
	what string
	dest V2X.Dest
}{
	{"a public address", V2X.Dest{IP: netip.MustParseAddr("8.8.8.8"), Port: 443}},
	{"a public IPv6 address", V2X.Dest{IP: netip.MustParseAddr("2001:4860:4860::8888"), Port: 443}},
	{"a private address, port 53", V2X.Dest{IP: netip.MustParseAddr("192.168.1.1"), Port: 53}},
	{"a private IPv6 address, port 53", V2X.Dest{IP: netip.MustParseAddr("fc00::1"), Port: 53}},
	{"a fake IP", V2X.Dest{IP: netip.MustParseAddr("198.18.0.7"), Port: 443}},
	{"the carrier-NAT / tailnet range", V2X.Dest{IP: netip.MustParseAddr("100.64.1.1"), Port: 443}},
	{"the tailnet's ULA", V2X.Dest{IP: netip.MustParseAddr("fd7a:115c:a1e0::1"), Port: 443}},
	{"loopback", V2X.Dest{IP: netip.MustParseAddr("127.0.0.1"), Port: 443}},
	{"a host name", V2X.Dest{Host: "example.com", Port: 443}},
	{"a host name that also carries a private address", V2X.Dest{Host: "nas", IP: netip.MustParseAddr("192.168.1.9"), Port: 443}},
	{"an intranet name with the system's address", V2X.Dest{Host: "nas.corp", Port: 443, SystemAddr: netip.MustParseAddr("10.1.2.3")}},
	{"nothing at all", V2X.Dest{Port: 443}},
}

func TestStrictDirectRefusesBeforeResolvingOrOpeningAnything(t *testing.T) {
	for _, tc := range strictRefusedDests {
		d := tc.dest
		d.Strict = true
		t.Run("TCP "+tc.what, func(t *testing.T) {
			p := newProbe()
			p.hintAddr, p.hintHost = netip.MustParseAddr("10.1.2.3"), "nas.corp"
			_, err := p.x.DialTCP(context.Background(), &V2X.Dial{Dest: d, Ext: "flow"})
			strictRefused(t, tc.what, err)
			p.nothingHappened(t, tc.what)
		})
		t.Run("UDP "+tc.what, func(t *testing.T) {
			p := newProbe()
			p.hintAddr, p.hintHost = netip.MustParseAddr("10.1.2.3"), "nas.corp"
			_, err := p.x.ListenUDP(context.Background(), &V2X.Dial{Dest: d, Ext: "flow"})
			strictRefused(t, tc.what, err)
			p.nothingHappened(t, tc.what)
		})
		t.Run("Resolve "+tc.what, func(t *testing.T) {
			// The packet connection of a flow that was allowed (not strict) is shared by later destinations; a strict one
			// asked for the same connection is refused before it resolves anything.
			p := newProbe()
			res, err := p.x.ListenUDP(context.Background(), &V2X.Dial{Dest: V2X.Dest{IP: netip.MustParseAddr("192.168.1.9"), Port: 5000}})
			if err != nil {
				t.Fatal(err)
			}
			defer res.Conn.Close()
			before := p.resolves.Load()
			_, err = res.Conn.Resolve(context.Background(), &d)
			strictRefused(t, tc.what, err)
			if p.resolves.Load() != before {
				t.Errorf("%s: Resolve looked the name up before refusing", tc.what)
			}
		})
	}
}

func TestStrictDirectAllowsTheLocalNetworkByAddress(t *testing.T) {
	for _, text := range []string{
		"10.1.2.3", "172.16.5.5", "172.31.255.1", "192.168.1.9", "169.254.10.10", "224.0.0.251", "255.255.255.255",
		"fe80::1", "fc00::1", "fd00::5", "fdff::1", "ff02::fb", "::ffff:192.168.1.9",
	} {
		d := V2X.Dest{IP: netip.MustParseAddr(text), Port: 8080, Strict: true}
		if text == "fe80::1" {
			d.Zone = "lo0"
		}
		p := newProbe()
		if _, err := p.x.DialTCP(context.Background(), &V2X.Dial{Dest: d}); err != nil {
			t.Errorf("TCP %s: %v", text, err)
		} else if p.socks.dials.Load() != 1 {
			t.Errorf("TCP %s: %d dials, want 1", text, p.socks.dials.Load())
		}
		if p.resolves.Load() != 0 {
			t.Errorf("TCP %s: a literal was resolved", text)
		}
		res, err := p.x.ListenUDP(context.Background(), &V2X.Dial{Dest: d})
		if err != nil {
			t.Errorf("UDP %s: %v", text, err)
			continue
		}
		res.Conn.Close()
		if p.socks.listens.Load() != 1 {
			t.Errorf("UDP %s: %d sockets, want 1", text, p.socks.listens.Load())
		}
	}
}

// A refusal must not depend on how the caller reached DIRECT: through a group that hides nothing, through a wrapper whose
// kind is not DIRECT (so a group's own shortcut does not apply), and through retries.
type hiddenKind struct{ V2X.Exit }

func (hiddenKind) Kind() V2X.Kind { return V2X.KindProxy }

func TestStrictDirectIsRefusedInsideGroupsAndAfterRetries(t *testing.T) {
	p := newProbe()
	strict := V2X.Dest{IP: netip.MustParseAddr("8.8.8.8"), Port: 443, Strict: true}

	// 1. DIRECT itself, as every retry of a dial meets it.
	var attempts int
	for i := 0; i < 5; i++ {
		attempts++
		_, err := p.x.DialTCP(context.Background(), &V2X.Dial{Dest: strict})
		strictRefused(t, "retry", err)
		if de := (*V2X.DialError)(nil); errors.As(err, &de) && !de.Final {
			t.Fatal("not final: the dispatcher would retry")
		}
	}

	// 2. A select group whose current member is DIRECT.
	sel, err := V2G.NewSelect("S", []V2G.Member{p.x}, V2G.SelectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = sel.DialTCP(context.Background(), &V2X.Dial{Dest: strict})
	strictRefusedAs(t, "select group", err, false)
	_, err = sel.ListenUDP(context.Background(), &V2X.Dial{Dest: strict})
	strictRefusedAs(t, "select group UDP", err, false)

	// 3. A group whose member hides that it is DIRECT: the refusal is DIRECT's own.
	hidden, err := V2G.NewSelect("H", []V2G.Member{hiddenKind{p.x}}, V2G.SelectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = hidden.DialTCP(context.Background(), &V2X.Dial{Dest: strict})
	strictRefused(t, "hidden member", err)

	// 4. A group nested in a group, as a fallback list would build.
	outer, err := V2G.NewSelect("O", []V2G.Member{sel}, V2G.SelectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = outer.DialTCP(context.Background(), &V2X.Dial{Dest: strict})
	strictRefusedAs(t, "nested group", err, false)

	p.nothingHappened(t, "groups and retries")
	_ = attempts
}

func TestNonStrictDirectDialsWhatItIsGiven(t *testing.T) {
	p := newProbe()
	// A public address, a name, a name with a private address; none strict.
	for _, d := range []V2X.Dest{
		{IP: netip.MustParseAddr("8.8.8.8"), Port: 443},
		{Host: "example.com", Port: 443},
		{IP: netip.MustParseAddr("192.168.1.1"), Port: 53},
	} {
		res, err := p.x.DialTCP(context.Background(), &V2X.Dial{Dest: d})
		if err != nil {
			t.Fatalf("%+v: %v", d, err)
		}
		res.Conn.Close()
		if len(res.Chain) != 1 || res.Chain[0] != "DIRECT" {
			t.Errorf("chain %v", res.Chain)
		}
	}
	if p.socks.dials.Load() != 3 || p.resolves.Load() != 1 {
		t.Errorf("%d dials, %d resolutions; want 3 and 1 (only the name is resolved)", p.socks.dials.Load(), p.resolves.Load())
	}
	if got := p.socks.dialed[1]; len(got) != 1 || got[0] != netip.MustParseAddrPort("93.184.216.34:443") {
		t.Errorf("the name was dialled at %v, want the resolver's answer", got)
	}
}

func TestDirectOrderOfTargets(t *testing.T) {
	hint := netip.MustParseAddr("10.1.2.3")

	// The system's address for an intranet name is dialled, and the name is not resolved.
	p := newProbe()
	p.hintAddr, p.hintHost = hint, "nas.corp"
	if _, err := p.x.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{Host: "nas.corp", Port: 445, SystemAddr: hint}}); err != nil {
		t.Fatal(err)
	}
	if p.resolves.Load() != 0 || len(p.socks.dialed) != 1 || p.socks.dialed[0][0] != netip.AddrPortFrom(hint, 445) {
		t.Errorf("hinted dial: resolutions %d, dialled %v", p.resolves.Load(), p.socks.dialed)
	}

	// Its failure is final and does not fall back to resolving the name.
	p = newProbe()
	p.hintAddr, p.hintHost = hint, "nas.corp"
	p.socks.fail = syscallRefused()
	_, err := p.x.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{Host: "nas.corp", Port: 445, SystemAddr: hint}})
	var de *V2X.DialError
	if !errors.As(err, &de) || !de.Final || de.Kind != V2X.FailRefused {
		t.Errorf("hinted dial failure %+v: want final, refused", de)
	}
	if p.resolves.Load() != 0 || p.socks.dials.Load() != 1 {
		t.Errorf("hinted failure: %d resolutions, %d dials; want 0 and 1", p.resolves.Load(), p.socks.dials.Load())
	}

	// A hint for a name the hook does not accept is ignored: the name is resolved.
	p = newProbe()
	if _, err := p.x.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{Host: "example.com", Port: 443, SystemAddr: hint}}); err != nil {
		t.Fatal(err)
	}
	if p.resolves.Load() != 1 || p.hints.Load() != 1 {
		t.Errorf("declined hint: %d resolutions, %d hook calls; want 1 and 1", p.resolves.Load(), p.hints.Load())
	}

	// A link-local literal keeps its zone and its failure is final.
	p = newProbe()
	p.socks.fail = syscallRefused()
	_, err = p.x.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{IP: netip.MustParseAddr("fe80::1"), Zone: "en0", Port: 80}})
	if !errors.As(err, &de) || !de.Final {
		t.Errorf("zoned dial failure %+v: want final", de)
	}
	if got := p.socks.dialed[0][0]; got.Addr().Zone() != "en0" || got.Addr().WithZone("") != netip.MustParseAddr("fe80::1") {
		t.Errorf("zoned dial at %v, want fe80::1%%en0", got)
	}

	// A plain failure is not final: the dispatcher retries it.
	p = newProbe()
	p.socks.fail = syscallRefused()
	_, err = p.x.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{IP: netip.MustParseAddr("8.8.8.8"), Port: 80}})
	if !errors.As(err, &de) || de.Final || de.Kind != V2X.FailRefused {
		t.Errorf("plain failure %+v: want not final, refused", de)
	}
}

func TestDirectFailuresKeepTheirKinds(t *testing.T) {
	check := func(name string, mk func(p *probe), want string, final bool) {
		t.Helper()
		p := newProbe()
		mk(p)
		_, err := p.x.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{Host: "example.com", Port: 443}})
		var de *V2X.DialError
		if !errors.As(err, &de) {
			t.Errorf("%s: %v is untyped", name, err)
			return
		}
		if de.Kind != want || de.Final != final {
			t.Errorf("%s: kind %q final %v, want %q and %v", name, de.Kind, de.Final, want, final)
		}
	}
	check("no address", func(p *probe) { p.answer = nil }, V2X.FailDNS, true)
	check("resolver failure", func(p *probe) {
		p.resolveErr = &net.DNSError{Err: "no such host", Name: "example.com", IsNotFound: true}
	}, V2X.FailDNS, false)
	check("a refused connection", func(p *probe) { p.socks.fail = syscallRefused() }, V2X.FailRefused, false)
	check("offline", func(p *probe) {
		p.socks.fail = &net.OpError{Op: "dial", Err: errors.New("connect: network is unreachable")}
	}, V2X.FailOffline, false)
	check("timeout", func(p *probe) { p.socks.fail = context.DeadlineExceeded }, V2X.FailTimeout, false)
}

func TestDirectCancellationUnblocksTheDial(t *testing.T) {
	p := newProbe()
	p.socks.block = true
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := p.x.DialTCP(ctx, &V2X.Dial{Dest: V2X.Dest{IP: netip.MustParseAddr("203.0.113.1"), Port: 80}})
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("error %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the dial did not return after its context was cancelled")
	}
}

func TestLoopbackIsRefusedBeforeTheDial(t *testing.T) {
	p := newProbe()
	src := netip.MustParseAddrPort("127.0.0.1:50000")
	p.x.o.source = func(any) netip.AddrPort { return src }
	p.x.loop.conns.Store(src, struct{}{}) // a connection this process opened has that local address
	_, err := p.x.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{IP: netip.MustParseAddr("203.0.113.1"), Port: 80}})
	var de *V2X.DialError
	if !errors.As(err, &de) || de.Kind != V2X.FailRejected || !de.Final {
		t.Errorf("loopback %+v, want final rejected", de)
	}
	if p.socks.dials.Load() != 0 {
		t.Error("dialled for a looping flow")
	}
}

func TestRejectAndRejectDrop(t *testing.T) {
	for _, name := range []string{"REJECT", "REJECT-DROP"} {
		r := &reject{name: name}
		if r.Kind() != V2X.KindReject || r.Name() != name {
			t.Fatalf("%s: kind/name", name)
		}
		res, err := r.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{Strict: true, Host: "x", Port: 1}})
		if err != nil || len(res.Chain) != 1 || res.Chain[0] != name {
			t.Fatalf("%s: %v %v", name, res.Chain, err)
		}
		if n, err := res.Conn.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			t.Errorf("%s: read %d %v, want EOF", name, n, err)
		}
		if _, err := res.Conn.Write([]byte("x")); err == nil {
			t.Errorf("%s: write succeeded", name)
		}
		u, err := r.ListenUDP(context.Background(), &V2X.Dial{})
		if err != nil {
			t.Fatal(err)
		}
		if n, err := u.Conn.WriteTo([]byte("abc"), netip.MustParseAddrPort("1.2.3.4:5")); n != 3 || err != nil {
			t.Errorf("%s: UDP write %d %v", name, n, err)
		}
		if _, _, _, err := u.Conn.ReadFrom(); err != io.EOF {
			t.Errorf("%s: UDP read %v", name, err)
		}
		if r.Close() != nil {
			t.Error("close")
		}
	}
}

func syscallRefused() error {
	return &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
}
