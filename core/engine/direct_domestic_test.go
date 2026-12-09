package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2S "github.com/fly-go-run/AppRoute/V2/ruleset"
)

// DNS6 tests: fake resolvers (with short delays) and fake sockets; no network.

const appleHost = "aod.itunes.apple.com"

var (
	sysAddr  = netip.MustParseAddr("17.253.61.1")     // the far edge the office DNS answers
	domAddr  = netip.MustParseAddr("211.154.235.192") // the domestic CDN
	privAddr = netip.MustParseAddr("10.1.2.3")
)

// fakeLookup is one resolver: after delay it answers ips or err, and counts its calls.
type fakeLookup struct {
	delay time.Duration
	ips   []netip.Addr
	err   error
	calls atomic.Int32
}

func (f *fakeLookup) fn(ctx context.Context, _ string) ([]netip.Addr, error) {
	f.calls.Add(1)
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return f.ips, f.err
}

// scriptedSockets records every dial; an address in bad fails, any other connects.
type scriptedSockets struct {
	countingSockets
	bad map[netip.Addr]bool
	// hang: a dial to an address in it waits for its context (a SYN that is never answered).
	hang map[netip.Addr]bool
}

func (s *scriptedSockets) dial(ctx context.Context, addrs []netip.AddrPort, _ familyPref) (net.Conn, error) {
	s.mu.Lock()
	s.dialed = append(s.dialed, addrs)
	s.mu.Unlock()
	for _, a := range addrs {
		if s.hang[a.Addr()] {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if !s.bad[a.Addr()] {
			c, peer := net.Pipe()
			go func() { _, _ = io.Copy(io.Discard, peer) }()
			return c, nil
		}
	}
	return nil, errors.New("connection refused")
}

func (s *scriptedSockets) dials() [][]netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.dialed)
}

// domesticRig is a DIRECT with a system and a domestic lookup. names says which names use the domestic one.
type domesticRig struct {
	x        *direct
	sys, dom *fakeLookup
	socks    *scriptedSockets
	names    func(string) bool
}

func newDomesticRig(grace time.Duration) *domesticRig {
	r := &domesticRig{
		sys:   &fakeLookup{ips: []netip.Addr{sysAddr}},
		dom:   &fakeLookup{ips: []netip.Addr{domAddr}},
		socks: &scriptedSockets{},
		names: func(h string) bool { return h == appleHost },
	}
	r.x = newDirect("DIRECT", directOptions{
		socks:        r.socks,
		resolve:      func(ctx context.Context, h string) ([]netip.Addr, error) { return r.sys.fn(ctx, h) },
		domestic:     func(ctx context.Context, h string) ([]netip.Addr, error) { return r.dom.fn(ctx, h) },
		domesticName: func(h string) bool { return r.names(h) },
		domesticWait: grace,
	})
	return r
}

// tcp dials host and returns the addresses of the last dial (the one that connected, or the last that failed).
func (r *domesticRig) tcp(t *testing.T, d V2X.Dest) ([]netip.AddrPort, error) {
	t.Helper()
	d.Port = 443
	res, err := r.x.DialTCP(context.Background(), &V2X.Dial{Dest: d})
	if err == nil {
		res.Conn.Close()
	}
	dials := r.socks.dials()
	if len(dials) == 0 {
		return nil, err
	}
	return dials[len(dials)-1], err
}

func (r *domesticRig) udp(t *testing.T, d V2X.Dest) (netip.AddrPort, error) {
	t.Helper()
	d.Port = 3478
	res, err := r.x.ListenUDP(context.Background(), &V2X.Dial{Dest: d})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Conn.Close()
	return res.Conn.Resolve(context.Background(), &d)
}

func TestDomesticGraceIs300ms(t *testing.T) {
	if domesticGrace != 300*time.Millisecond {
		t.Errorf("grace %v, want 300ms", domesticGrace)
	}
}

func TestAppleNameDialsTheDomesticAnswer(t *testing.T) {
	r := newDomesticRig(0)
	if got, err := r.tcp(t, V2X.Dest{Host: appleHost}); err != nil || len(got) != 1 || got[0].Addr() != domAddr {
		t.Errorf("TCP dialled %v, %v, want the domestic %v", got, err, domAddr)
	}
	if ap, err := r.udp(t, V2X.Dest{Host: appleHost}); err != nil || ap.Addr() != domAddr {
		t.Errorf("UDP resolved %v, %v, want the domestic %v", ap, err, domAddr)
	}
}

func TestOtherNamesAskOnlyTheSystem(t *testing.T) {
	r := newDomesticRig(0)
	for _, host := range []string{"www.baidu.com", "example.org"} {
		if got, err := r.tcp(t, V2X.Dest{Host: host}); err != nil || got[0].Addr() != sysAddr {
			t.Errorf("TCP %s dialled %v, %v, want the system's", host, got, err)
		}
		if ap, err := r.udp(t, V2X.Dest{Host: host}); err != nil || ap.Addr() != sysAddr {
			t.Errorf("UDP %s resolved %v, %v, want the system's", host, ap, err)
		}
	}
	if n := r.dom.calls.Load(); n != 0 {
		t.Errorf("the domestic resolver was asked %d times", n)
	}
}

func TestDomesticFailureOrEmptyFallsBackToTheSystem(t *testing.T) {
	for name, dom := range map[string]*fakeLookup{
		"error": {err: errors.New("timeout")},
		"empty": {},
	} {
		r := newDomesticRig(0)
		r.dom = dom
		r.sys.delay = 20 * time.Millisecond // the domestic failure is in first: the system's answer is waited for
		if got, err := r.tcp(t, V2X.Dest{Host: appleHost}); err != nil || got[0].Addr() != sysAddr {
			t.Errorf("TCP, domestic %s: dialled %v, %v, want the system's", name, got, err)
		}
		if ap, err := r.udp(t, V2X.Dest{Host: appleHost}); err != nil || ap.Addr() != sysAddr {
			t.Errorf("UDP, domestic %s: %v, %v, want the system's", name, ap, err)
		}
	}
}

func TestBothLookupsFailingGivesTheSystemsError(t *testing.T) {
	r := newDomesticRig(0)
	r.dom.err = errors.New("domestic down")
	r.sys.err = errors.New("system down")
	if _, err := r.tcp(t, V2X.Dest{Host: appleHost}); err == nil || !errors.Is(err, r.sys.err) {
		t.Errorf("err %v, want the system's", err)
	}
	r2 := newDomesticRig(0)
	r2.dom.ips, r2.sys.ips = nil, nil
	if _, err := r2.tcp(t, V2X.Dest{Host: appleHost}); !errors.Is(err, V2X.ErrNoAddress) {
		t.Errorf("err %v, want no address", err)
	}
}

func TestSystemFirstWaitsOnlyTheGraceForTheDomesticAnswer(t *testing.T) {
	const grace = 150 * time.Millisecond
	for _, tc := range []struct {
		what     string
		domDelay time.Duration
		want     netip.Addr
	}{
		{"within the grace", 40 * time.Millisecond, domAddr},
		{"after the grace", 600 * time.Millisecond, sysAddr},
	} {
		r := newDomesticRig(grace)
		r.dom.delay = tc.domDelay
		start := time.Now()
		got, err := r.tcp(t, V2X.Dest{Host: appleHost})
		if err != nil || got[0].Addr() != tc.want {
			t.Errorf("TCP, domestic %s: dialled %v, %v, want %v", tc.what, got, err, tc.want)
		}
		if took := time.Since(start); tc.want == sysAddr && took > 450*time.Millisecond {
			t.Errorf("TCP, domestic %s: took %v, the wait is not bounded by the grace", tc.what, took)
		}
		if ap, err := r.udp(t, V2X.Dest{Host: appleHost}); err != nil || ap.Addr() != tc.want {
			t.Errorf("UDP, domestic %s: %v, %v, want %v", tc.what, ap, err, tc.want)
		}
	}
}

func TestSystemErrorDoesNotShortenTheDomesticWait(t *testing.T) {
	r := newDomesticRig(50 * time.Millisecond)
	r.sys.err = errors.New("servfail")
	r.dom.delay = 200 * time.Millisecond // well past the grace
	got, err := r.tcp(t, V2X.Dest{Host: appleHost})
	if err != nil || got[0].Addr() != domAddr {
		t.Errorf("dialled %v, %v, want the domestic answer that came late", got, err)
	}
}

func TestLocalSystemAnswerBeatsTheDomesticOne(t *testing.T) {
	// UDP, and TCP without a hint: the system answer holds a 10.x address, so it is the one used, at once.
	r := newDomesticRig(time.Second)
	r.sys.ips = []netip.Addr{sysAddr, privAddr}
	r.dom.delay = 30 * time.Millisecond
	start := time.Now()
	if got, err := r.tcp(t, V2X.Dest{Host: appleHost}); err != nil || !slices.ContainsFunc(got, func(a netip.AddrPort) bool { return a.Addr() == privAddr }) || len(got) != 2 {
		t.Errorf("TCP dialled %v, %v, want the system's addresses", got, err)
	}
	if ap, err := r.udp(t, V2X.Dest{Host: appleHost}); err != nil || (ap.Addr() != sysAddr && ap.Addr() != privAddr) {
		t.Errorf("UDP resolved %v, %v, want one of the system's", ap, err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Error("a local answer waited for the domestic one")
	}
	// The domestic answer already in loses to nothing: when it comes first, it is used (the system answer was not in).
	r2 := newDomesticRig(time.Second)
	r2.sys.ips = []netip.Addr{privAddr}
	r2.sys.delay = 80 * time.Millisecond
	if got, _ := r2.tcp(t, V2X.Dest{Host: appleHost}); got[0].Addr() != domAddr {
		t.Errorf("dialled %v, want the domestic answer that was in first", got)
	}
}

func TestDomesticConnectFailureTriesTheSystemAddressesOnce(t *testing.T) {
	r := newDomesticRig(0)
	r.socks.bad = map[netip.Addr]bool{domAddr: true}
	r.sys.delay = 30 * time.Millisecond // not in yet when the domestic answer is chosen: it is looked up (waited for) then
	got, err := r.tcp(t, V2X.Dest{Host: appleHost})
	dials := r.socks.dials()
	if err != nil || len(dials) != 2 || dials[0][0].Addr() != domAddr || dials[1][0].Addr() != sysAddr || got[0].Addr() != sysAddr {
		t.Errorf("dials %v, err %v, want the domestic then the system address", dials, err)
	}

	r = newDomesticRig(0)
	r.socks.bad = map[netip.Addr]bool{domAddr: true, sysAddr: true}
	_, err = r.tcp(t, V2X.Dest{Host: appleHost})
	if err == nil || len(r.socks.dials()) != 2 {
		t.Errorf("both unreachable: err %v after %d dials, want an error after exactly 2", err, len(r.socks.dials()))
	}

	// The system's answer is not asked for a name that connected, and UDP never connects: no fallback there.
	r = newDomesticRig(0)
	if _, err := r.tcp(t, V2X.Dest{Host: appleHost}); err != nil || len(r.socks.dials()) != 1 {
		t.Errorf("a connected dial dialled %d times, err %v", len(r.socks.dials()), err)
	}
}

func TestSystemChosenHasNoConnectFallback(t *testing.T) {
	r := newDomesticRig(0)
	r.dom.err = errors.New("down")
	r.socks.bad = map[netip.Addr]bool{sysAddr: true}
	if _, err := r.tcp(t, V2X.Dest{Host: appleHost}); err == nil || len(r.socks.dials()) != 1 {
		t.Errorf("err %v after %d dials, want one failed dial", err, len(r.socks.dials()))
	}
}

func TestTCPWithALocalSystemAddressKeepsTheSystemResolver(t *testing.T) {
	r := newDomesticRig(0)
	got, err := r.tcp(t, V2X.Dest{Host: appleHost, SystemAddr: privAddr})
	if err != nil || got[0].Addr() != sysAddr || r.dom.calls.Load() != 0 {
		t.Errorf("dialled %v, %v; domestic asked %d times, want the system's and 0", got, err, r.dom.calls.Load())
	}
	// A public system hint does not exclude the name.
	r = newDomesticRig(0)
	if got, _ := r.tcp(t, V2X.Dest{Host: appleHost, SystemAddr: sysAddr}); got[0].Addr() != domAddr {
		t.Errorf("dialled %v, want the domestic answer", got)
	}
}

func TestStrictFlowIsRefusedBeforeAnyDomesticLookup(t *testing.T) {
	r := newDomesticRig(0)
	_, err := r.x.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{Host: appleHost, Port: 443, Strict: true}})
	strictRefused(t, "an Apple name", err)
	res, err := r.x.ListenUDP(context.Background(), &V2X.Dial{Dest: V2X.Dest{IP: privAddr, Port: 5000}})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Conn.Close()
	_, err = res.Conn.Resolve(context.Background(), &V2X.Dest{Host: appleHost, Port: 443, Strict: true})
	strictRefused(t, "an Apple name over UDP", err)
	if r.sys.calls.Load()+r.dom.calls.Load() != 0 || len(r.socks.dials()) != 0 {
		t.Error("a strict flow's name was looked up or dialled")
	}
}

// --- which names count (the engine's appleName, on a published snapshot) ---

// publishSets publishes a snapshot holding the given sets (name -> URL, entries) for the length of the test.
func publishSets(t *testing.T, sets map[string][2]string) {
	t.Helper()
	m := map[string]*ruleSet{}
	for name, u := range sets {
		d := ruleSetDef{Name: name, URL: u[0], Behavior: "domain", Format: formatText}
		set, err := V2S.Load([]byte(u[1]), V2S.Behavior(d.Behavior), V2S.Format(d.Format), ruleSetLoadOptions)
		if err != nil {
			t.Fatal(err)
		}
		rs := &ruleSet{def: d}
		rs.data.Store(&ruleSetData{set: set})
		m[name] = rs
	}
	old := cur.Load()
	cur.Store(&snapshot{sets: m})
	t.Cleanup(func() { cur.Store(old) })
}

const (
	appleList = "+.apple.com\n+.itunes.apple.com\n+.icloud.com\n"
	cnList    = "+.baidu.com\n+.58corp.com\n"
)

func TestAppleNameIsTheSetWithTheBuiltInAppleURL(t *testing.T) {
	SetSplitDNSZones(nil)
	t.Cleanup(func() { SetSplitDNSZones(nil); setIntranetUser(nil) })
	publishSets(t, map[string][2]string{
		"geosite-apple": {appleRuleSetURL, appleList},
		"geosite-cn":    {ruleRepoBase + "/geosite/cn.txt", cnList},
	})
	for host, want := range map[string]bool{
		appleHost:               true,
		"AOD.itunes.apple.com.": true,
		"a.icloud.com":          true,
		"www.baidu.com":         false, // geosite-cn: not Apple
		"example.org":           false,
		"":                      false,
		// the captive-portal probes stay on the local DNS
		"captive.apple.com": false,
		"www.apple.com":     false,
	} {
		if got := appleName(host); got != want {
			t.Errorf("appleName(%q) = %v, want %v", host, got, want)
		}
	}
	// An intranet name and a split-DNS zone, even when the Apple set lists them.
	publishSets(t, map[string][2]string{"geosite-apple": {appleRuleSetURL, appleList + "+.corp\n+.office.example\n"}})
	SetSplitDNSZones([]string{"office.example"})
	for _, host := range []string{"mail.corp", "git.office.example"} {
		if appleName(host) {
			t.Errorf("appleName(%q) = true, want false (intranet / split zone)", host)
		}
	}
}

func TestAppleNameFollowsTheURLNotTheName(t *testing.T) {
	publishSets(t, map[string][2]string{"苹果": {appleRuleSetURL, appleList}})
	if !appleName(appleHost) {
		t.Error("a renamed set with the built-in Apple URL did not count")
	}
	publishSets(t, map[string][2]string{"geosite-apple": {ruleRepoBase + "/geosite/other.txt", appleList}})
	if appleName(appleHost) {
		t.Error("a set named geosite-apple with another URL counted")
	}
	old := cur.Load()
	cur.Store(nil)
	defer cur.Store(old)
	if appleName(appleHost) {
		t.Error("counted with no snapshot published")
	}
}

// The engine's options wire the Apple selection and the domestic resolver; the resolver is a member of the set a network
// change clears, and the hosts table still answers first.
func TestDomesticResolverIsWired(t *testing.T) {
	o := engineDirectOptions()
	if o.domestic == nil || o.domesticName == nil {
		t.Fatal("the engine's DIRECT has no domestic lookup")
	}
	set, err := newDNSSetFromConfig(nativeDNSConfig(nodeSet{}))
	if err != nil {
		t.Fatal(err)
	}
	defer set.close()
	if set.domestic == nil || !slices.Contains(set.all(), set.domestic) || len(set.all()) != 4 {
		t.Error("domestic is not one of dnsSet.all()")
	}
	host := "pinned.apple.test"
	pinned := netip.MustParseAddr("192.0.2.9")
	names := newNames()
	names.hosts = map[string][]netip.Addr{host: {pinned}}
	s := &snapshot{dns: set, names: names}
	ips, err := s.lookup(context.Background(), "domestic", host, 0)
	if err != nil || len(ips) != 1 || ips[0] != pinned {
		t.Errorf("domestic lookup of a hosts-table name: %v, %v", ips, err)
	}
}

// Domestic addresses that never answer must not use up the flow's deadline: the system's addresses join after the head
// start (A1; TestSystemAddressesJoinAfterTheHeadStartNotHalfTheDeadline has the long deadline).
func TestBlackholedDomesticAddressesLeaveTimeForTheSystemOnes(t *testing.T) {
	shortHeadStart(t, 100*time.Millisecond)
	r := newDomesticRig(0)
	r.socks.hang = map[netip.Addr]bool{domAddr: true}
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	start := time.Now()
	res, err := r.x.DialTCP(ctx, &V2X.Dial{Dest: V2X.Dest{Host: appleHost, Port: 443}})
	if err != nil {
		t.Fatalf("dial failed after %v: %v", time.Since(start), err)
	}
	res.Conn.Close()
	dials := r.socks.dials()
	if len(dials) != 2 || dials[1][0].Addr() != sysAddr {
		t.Errorf("dials %v, want the domestic then the system address", dials)
	}
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("took %v, the domestic dial used more than its share of the deadline", took)
	}
}

// Both answers ready at once, the system's holding a local address: whichever way select goes, the system's wins.
func TestLocalSystemAnswerWinsWhenBothAreReadyAtOnce(t *testing.T) {
	var r *domesticRig
	afterLookupsStarted = func() {
		for i := 0; i < 200 && r.sys.calls.Load()+r.dom.calls.Load() < 2; i++ {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(20 * time.Millisecond) // both fakes answer at once: both answers sit in their channels
	}
	defer func() { afterLookupsStarted = func() {} }()
	for i := 0; i < 50; i++ {
		r = newDomesticRig(time.Second)
		r.sys.ips = []netip.Addr{privAddr}
		got, err := r.tcp(t, V2X.Dest{Host: appleHost})
		if err != nil || got[0].Addr() != privAddr {
			t.Fatalf("run %d: dialled %v, %v, want the system's local address", i, got, err)
		}
	}
}
