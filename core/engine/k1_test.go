package engine

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	V2D "github.com/fly-go-run/AppRoute/V2/dns"

	D "github.com/miekg/dns"
)

// endOf opens a connection through the core, pushes a byte and waits for the end event.
func endOf(t *testing.T, events *collector, host string, port int, id Identity, srcPort uint16) Event {
	t.Helper()
	conn := dialFrom(t, host, port, id, srcPort)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = conn.Write([]byte("x"))
	_, _ = io.ReadAll(conn)
	evs := events.end(t, srcPort)
	return evs[len(evs)-1]
}

// listenSocks starts a SOCKS5 "node" whose behaviour on each accepted connection is handler (it closes the conn after).
func listenSocks(t *testing.T, handler func(c net.Conn)) (port int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handler(c) }()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func TestDialFailureKinds(t *testing.T) {
	mute := listenSocks(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }) // accepts, never answers
	needsAuth := listenSocks(t, func(c net.Conn) {
		_, _ = io.ReadFull(c, make([]byte, 3))
		_, _ = c.Write([]byte{5, 0xFF}) // no acceptable method
	})
	links := socksLink(mute, "Mute") + "\n" + socksLink(needsAuth, "NeedsAuth")
	startCoreWithLinks(t, links, "IN-USER,com.example.mute,Mute\nIN-USER,com.example.auth,NeedsAuth\nIN-USER,com.example.rej,REJECT\nMATCH,DIRECT")
	events := collectEvents(t)
	echo, _ := echoServer(t)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := l.Addr().(*net.TCPAddr).Port
	l.Close()

	type failureCase struct {
		name      string
		host      string
		port      int
		user      string
		want      string
		rule      string
		last      string // last entry of the chain
		minElapse time.Duration
	}
	cases := []failureCase{
		{"refused", "127.0.0.1", closedPort, "com.example.other", "refused", "Match", "DIRECT", 0},
		{"timeout", "127.0.0.1", echo, "com.example.mute", "timeout", "InUser", "Mute", nodeDialTimeout - time.Second},
		{"auth", "127.0.0.1", echo, "com.example.auth", "auth", "InUser", "NeedsAuth", 0},
		{"dns", "name-that-does-not-exist.invalid", 80, "com.example.other", "dns", "Match", "DIRECT", 0},
		{"rejected", "127.0.0.1", echo, "com.example.rej", "rejected", "InUser", "REJECT", 0},
	}
	var wg sync.WaitGroup // each case waits for mihomo's dial retries; run them side by side
	for i, c := range cases {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ev := endOf(t, events, c.host, c.port, Identity{Process: "p", User: c.user}, uint16(47000+i))
			if ev.Failure != c.want {
				t.Errorf("%s: failure %q, want %q", c.name, ev.Failure, c.want)
			}
			if n := len(ev.Chain); ev.Rule != c.rule || n == 0 || ev.Chain[n-1] != c.last {
				t.Errorf("%s: decision %s %v, want %s ... %s", c.name, ev.Rule, ev.Chain, c.rule, c.last)
			}
			if c.want != "rejected" && (!ev.HasElapsed || time.Duration(ev.ElapsedMs)*time.Millisecond < c.minElapse) {
				t.Errorf("%s: elapsed %dms (has %v), want at least %v", c.name, ev.ElapsedMs, ev.HasElapsed, c.minElapse)
			}
		}()
	}
	wg.Wait()
	// A connection that worked has no failure.
	conn := dialFrom(t, "127.0.0.1", echo, Identity{Process: "p", User: "com.example.other"}, 47100)
	expectEcho(t, conn)
	conn.Close()
	if evs := events.end(t, 47100); evs[len(evs)-1].Failure != "" {
		t.Errorf("a working connection reports failure %q", evs[len(evs)-1].Failure)
	}
}

func TestEventJSONCarriesFailure(t *testing.T) {
	js := Event{Port: 7, At: time.UnixMilli(1), Closed: true, Failure: "timeout", HasElapsed: true, ElapsedMs: 5000}.JSON()
	for _, want := range []string{`"failure":"timeout"`, `"elapsedMs":5000`} {
		if !contains(js, want) {
			t.Errorf("%s missing %s", js, want)
		}
	}
	if js := (Event{Port: 7, Closed: true}).JSON(); contains(js, "failure") || contains(js, "elapsedMs") {
		t.Errorf("no-failure event carries failure fields: %s", js)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// The quiet-window switch keeps failed dials from starting group health checks, also in a group that is created while
// it is off (a policy change adds fallback groups at runtime).
func TestQuietSwitchCoversGroupsCreatedDuringTheWindow(t *testing.T) {
	localProbes(t)
	oldFBI, oldAutoI := fallbackCheckInterval, autoCheckInterval
	fallbackCheckInterval, autoCheckInterval = 3600, 3600
	t.Cleanup(func() { fallbackCheckInterval, autoCheckInterval = oldFBI, oldAutoI })
	probeHits := new(atomic.Int32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		probeHits.Add(1)
		time.Sleep(20 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	fallbackProbeURL = srv.URL + "/"

	echoPort, _ := echoServer(t)
	socks, _ := socksServer(t, 0)
	flakyA, _ := tcpForwarder(t, socks)
	flakyB, breakB := tcpForwarder(t, socks)
	links := socksLink(flakyA, "FlakyA") + "\n" + socksLink(flakyB, "FlakyB")
	startCoreWithLinks(t, links, policyBlock("IN-USER,com.example.foo,FlakyA"+FallbackSuffix)+"MATCH,DIRECT")

	// mihomo retries a refused dial for seconds: run the failing flows side by side.
	failFlows := func(port int) {
		var flows sync.WaitGroup
		for i := 0; i < 5; i++ {
			flows.Add(1)
			go func() { defer flows.Done(); _ = echoOnce(port, barApp) }()
		}
		flows.Wait()
	}
	shortQuietWindow(t, time.Hour)
	NetworkChanged(true) // switch off
	// Creates the "FlakyB · 可回退" group now, while the switch is off.
	if _, err := Reload(policyBlock("IN-USER,com.example.foo,FlakyA"+FallbackSuffix, "IN-USER,com.example.bar,FlakyB"+FallbackSuffix) + "MATCH,DIRECT"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second) // the new group's first check
	breakB()
	before := probeHits.Load()
	failFlows(echoPort)
	time.Sleep(500 * time.Millisecond)
	if n := probeHits.Load(); n != before {
		t.Fatalf("%d probes ran for a group created while failure checks were off", n-before)
	}
	// Switch back on: the same failures now start a check.
	setBackgroundChecks(true)
	failFlows(echoPort)
	waitUntil(t, 5*time.Second, "a failure-triggered health check once the switch is on", func() bool { return probeHits.Load() > before })
}

// fakeDNS answers every A query with ip and counts them.
func fakeDNS(t *testing.T, network, addr, ip string) (port string, queries *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket(network, addr)
	if err != nil {
		t.Skipf("cannot listen on %s: %v", addr, err)
	}
	queries = new(atomic.Int32)
	srv := &D.Server{PacketConn: pc, Handler: D.HandlerFunc(func(w D.ResponseWriter, r *D.Msg) {
		queries.Add(1)
		m := new(D.Msg)
		m.SetReply(r)
		if r.Question[0].Qtype == D.TypeA {
			m.Answer = append(m.Answer, &D.A{Hdr: D.RR_Header{Name: r.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 0}, A: net.ParseIP(ip)})
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	_, port, _ = net.SplitHostPort(pc.LocalAddr().String())
	return port, queries
}

// The system resolver's server list used to be cached for minutes (ResetConnection was a no-op): after the network
// changes, DIRECT lookups must go to the new network's DNS server.
func TestNetworkChangedRefreshesSystemDNSServers(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	// Two loopback families stand for the DNS servers of two networks; both listen on the same port.
	portA, queriesA := fakeDNS(t, "udp4", "127.0.0.1:0", "192.0.2.1")
	_, queriesB := fakeDNS(t, "udp6", "[::1]:"+portA, "192.0.2.2")
	conf := filepath.Join(t.TempDir(), "resolv.conf")
	write := func(ns string) {
		if err := os.WriteFile(conf, []byte("nameserver "+ns+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	setSystemDNSSource(t, conf, portA)
	lookup := func(name string) string {
		ips, err := lookupNative(t.Context(), "direct", name, V2D.V4)
		if err != nil || len(ips) == 0 {
			t.Fatalf("lookup %s: %v", name, err)
		}
		return ips[0].String()
	}

	write("127.0.0.1") // office network
	if got := lookup("a.test"); got != "192.0.2.1" {
		t.Fatalf("office DNS answered %s", got)
	}
	write("::1") // the café's DNS server, same file
	if got := lookup("b.test"); got != "192.0.2.1" {
		t.Fatalf("before the network change the cached server list is expected, got %s", got)
	}
	NetworkEvent(NetOnline, ChangeMajor)
	waitUntil(t, 3*time.Second, "the system DNS servers to be re-read", func() bool {
		return lookup("c"+strconv.FormatInt(time.Now().UnixNano(), 10)+".test") == "192.0.2.2"
	})
	if queriesB.Load() == 0 || queriesA.Load() == 0 {
		t.Fatalf("queries A=%d B=%d", queriesA.Load(), queriesB.Load())
	}

	// The minor tier (DNS servers or IPv6 changed only) re-reads the list too: back to the office's server.
	write("127.0.0.1")
	if got := lookup("d.test"); got != "192.0.2.2" {
		t.Fatalf("before the minor change the cached server list is expected, got %s", got)
	}
	NetworkDNSChanged()
	waitUntil(t, 3*time.Second, "the system DNS servers to be re-read after the minor change", func() bool {
		return lookup("e"+strconv.FormatInt(time.Now().UnixNano(), 10)+".test") == "192.0.2.1"
	})
}
