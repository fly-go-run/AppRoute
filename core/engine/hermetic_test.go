package engine

import (
	"context"
	"errors"
	"fmt"
	rand "math/rand/v2"

	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	V2D "github.com/fly-go-run/AppRoute/V2/dns"

	D "github.com/miekg/dns"
)

// Hermetic DNS for the whole test binary (owner, 2026-10-10: tests and benchmarks sent about 65,000 DNS flows in 40 minutes
// through the live transparent proxy). A test core never resolves through the product's public nameservers
// (config.go: 223.5.5.5, 119.29.29.29 and the DoH servers), nor the system's resolvers, nor strict mode's 1.1.1.1 / 8.8.8.8:
//
//   - one stub on loopback (UDP and TCP) answers localhost and refuses or NXDOMAINs the rest at once;
//   - the executor's DNS hook swaps the product's default servers for the stub in every core a test starts, and records a
//     violation for any other server off loopback;
//   - the resolvers' sockets go through dnsDial, which refuses an address off loopback and records a violation;
//   - the system resolv.conf the core reads points at the stub, the strict DoH servers are a guard, and the health-check and
//     geodata URLs point at a loopback server;
//   - TestMain fails the run when a violation was recorded, naming each one, so a test cannot silently go back to the
//     internet. Tests with their own local servers (newTestDNS, newTestDoH, setSystemDNSSource) are unaffected: they are on
//     loopback already.
//
// Not guarded (review 2026-10-10, noted): mihomo's own system-DNS client (useV2DNS off, or a configuration V2 does not take)
// and dns.go's forwardExchange dial directly, not through dnsDial; no test reaches the internet through them today (a full
// run under `sandbox-exec` with outbound limited to loopback passes), but a new test could.

var hermetic struct {
	stub   *dnsStub
	resolv string // the stub's resolv.conf

	// The production health-check URLs, for the tests that assert them (useProductionProbes).
	prodFallbackProbeURL, prodAutoTestURL string

	mu         sync.Mutex
	violations []string
	silent     bool // the guard's own test raises violations on purpose
	// substituted counts, per server, the product defaults the hook swapped for the stub (reported, never a failure).
	substituted map[string]int
}

// dnsStub answers on one loopback port, UDP and TCP, below the ephemeral range (a UDP server on a port the kernel may
// give another socket loses replies on macOS, see V2/outbound/vless/vlesstest/lowport.go).
type dnsStub struct {
	port int
	udp  *D.Server
	tcp  *D.Server

	mu    sync.Mutex
	asked map[string]int
}

func newDNSStub() (*dnsStub, error) {
	s := &dnsStub{asked: map[string]int{}}
	for try := 0; try < 500; try++ {
		port := 20000 + rand.IntN(20000)
		pc, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			if errors.Is(err, syscall.EADDRINUSE) {
				continue
			}
			return nil, err
		}
		l, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			_ = pc.Close()
			if errors.Is(err, syscall.EADDRINUSE) {
				continue
			}
			return nil, err
		}
		s.port = port
		s.udp = &D.Server{PacketConn: pc, Handler: s}
		s.tcp = &D.Server{Listener: l, Handler: s}
		go func() { _ = s.udp.ActivateAndServe() }()
		go func() { _ = s.tcp.ActivateAndServe() }()
		return s, nil
	}
	return nil, errors.New("no DNS port free below the ephemeral range")
}

func (s *dnsStub) addr() string { return fmt.Sprintf("127.0.0.1:%d", s.port) }

// ServeDNS: localhost has its loopback addresses. Names that cannot exist (the reserved TLDs of RFC 6761 / 2606, and every
// name under example.com / .net / .org, which the tests use as "a host that is not there") are NXDOMAIN. Anything else is
// REFUSED at once, and counted so a run can list what the tests asked.
func (s *dnsStub) ServeDNS(w D.ResponseWriter, req *D.Msg) {
	resp := new(D.Msg)
	resp.SetReply(req)
	resp.RecursionAvailable = true
	if len(req.Question) != 1 {
		resp.Rcode = D.RcodeFormatError
		_ = w.WriteMsg(resp)
		return
	}
	q := req.Question[0]
	name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	s.mu.Lock()
	s.asked[name]++
	s.mu.Unlock()
	hdr := D.RR_Header{Name: q.Name, Class: D.ClassINET, Ttl: 60}
	switch {
	case name == "localhost" || strings.HasSuffix(name, ".localhost"):
		switch q.Qtype {
		case D.TypeA:
			h := hdr
			h.Rrtype = D.TypeA
			resp.Answer = []D.RR{&D.A{Hdr: h, A: net.IPv4(127, 0, 0, 1).To4()}}
		case D.TypeAAAA:
			h := hdr
			h.Rrtype = D.TypeAAAA
			resp.Answer = []D.RR{&D.AAAA{Hdr: h, AAAA: net.IPv6loopback}}
		}
	case isNonexistentName(name):
		resp.Rcode = D.RcodeNameError
	default:
		resp.Rcode = D.RcodeRefused
	}
	_ = w.WriteMsg(resp)
}

func isNonexistentName(name string) bool {
	for _, zone := range []string{"invalid", "test", "example", "example.com", "example.net", "example.org"} {
		if name == zone || strings.HasSuffix(name, "."+zone) {
			return true
		}
	}
	return false
}

// questions lists what the stub was asked, most asked first.
func (s *dnsStub) questions() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.asked))
	for n, c := range s.asked {
		out = append(out, fmt.Sprintf("%6d %s", c, n))
	}
	sort.Sort(sort.Reverse(sort.StringSlice(out)))
	return out
}

// violation records a test core's attempt to reach the internet's DNS and says so on stderr at once.
func violation(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	hermetic.mu.Lock()
	hermetic.violations = append(hermetic.violations, msg)
	silent := hermetic.silent
	hermetic.mu.Unlock()
	if !silent {
		fmt.Fprintf(os.Stderr, "\nHERMETIC DNS VIOLATION: %s\n", msg)
	}
}

// isLoopbackHost: an IP literal on loopback. A name is not (it would be resolved by the system).
func isLoopbackHost(host string) bool {
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func addrHost(addr string) string {
	if strings.Contains(addr, "://") { // a DoH server keeps its URL in Addr
		if u, err := url.Parse(addr); err == nil {
			return u.Hostname()
		}
	}
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// guardDial is dnsDial in tests: the resolvers' sockets reach loopback only.
func guardDial(ctx context.Context, network, address string) (net.Conn, error) {
	if !isLoopbackHost(addrHost(address)) {
		violation("a resolver dialled %s %s", network, address)
		return nil, errors.New("hermetic test: DNS off loopback refused")
	}
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}

// productDNSHosts are the hosts of the nameservers the product starts a core with, read from nativeDNSConfig (candidate.go),
// the configuration Start builds its resolvers from, so that stays the only place that lists them.
func productDNSHosts() (map[string]bool, error) {
	c := nativeDNSConfig(nodeSet{})
	hosts := map[string]bool{}
	for _, s := range append(append([]V2D.Server(nil), c.Main...), c.Bootstrap...) {
		hosts[addrHost(s.Addr)] = true
	}
	if len(hosts) == 0 {
		return nil, errors.New("the product configuration lists no nameserver")
	}
	return hosts, nil
}

// hermeticDNS rewrites the servers of a core's DNS configuration: the product's defaults become the stub, loopback servers
// and the system source stay, any other server is a violation.
// useProductionProbes gives a test the production health-check URLs back, for the tests that assert what the configuration
// carries by default. Nothing is dialled: a core started with them could not resolve the names anyway.
func useProductionProbes(t *testing.T) {
	t.Helper()
	oldFB, oldAuto := fallbackProbeURL, autoTestURL
	fallbackProbeURL, autoTestURL = hermetic.prodFallbackProbeURL, hermetic.prodAutoTestURL
	t.Cleanup(func() { fallbackProbeURL, autoTestURL = oldFB, oldAuto })
}

// pointSystemDNS makes "the system's resolvers" the stub for V2's system source and mihomo's.
func pointSystemDNS(conf, port string) {
	systemDNS.mu.Lock()
	systemDNS.path, systemDNS.port = conf, port
	systemDNS.mu.Unlock()
}

// setupHermeticNetwork is called first by TestMain; it returns the function that ends it and reports the violations.
func setupHermeticNetwork(dir string) (finish func() int) {
	stub, err := newDNSStub()
	if err != nil {
		panic(err)
	}
	hermetic.stub = stub
	hermetic.substituted = map[string]int{}
	defaults, err := productDNSHosts()
	if err != nil {
		panic(err)
	}

	hermetic.resolv = filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(hermetic.resolv, []byte("nameserver 127.0.0.1\n"), 0o600); err != nil {
		panic(err)
	}
	pointSystemDNS(hermetic.resolv, strconv.Itoa(stub.port))

	dnsDial = guardDial
	prepareDNSTestHook = func(c *dnsConfig) {
		fix := func(in []V2D.Server) []V2D.Server {
			var out []V2D.Server
			swapped := false
			for _, ns := range in {
				switch {
				case ns.Kind == V2D.System:
					out = append(out, ns)
				case isLoopbackHost(addrHost(ns.Addr)):
					out = append(out, ns)
				case defaults[addrHost(ns.Addr)]:
					if !swapped {
						out = append(out, V2D.Server{Kind: V2D.UDP, Addr: hermetic.stub.addr()})
						swapped = true
					}
				default:
					violation("a native resolver is configured with %s", ns.Addr)
				}
			}
			return out
		}
		c.Main = fix(c.Main)
		c.Direct = fix(c.Direct)
		c.Bootstrap = fix(c.Bootstrap)
		c.Node = fix(c.Node)
		for i := range c.Policy {
			c.Policy[i].Servers = fix(c.Policy[i].Servers)
		}
	}

	// Strict flows resolve by DoH through their exit at 1.1.1.1 / 8.8.8.8 unless the test serves its own (useDoH). A test that
	// reaches the default has gone to the internet's DNS.
	strictDoHServers = func() []V2D.Server {
		violation("a strict lookup used the default DoH servers; call useDoH")
		return []V2D.Server{{Kind: V2D.HTTPS, Addr: "https://" + net.JoinHostPort("127.0.0.1", "1") + "/dns-query"}}
	}

	// The health-check URLs (www.apple.com, gstatic) and the geodata host (jsdelivr) are on loopback too. Without the
	// internet's DNS those probes could not resolve, DIRECT would look dead to every fallback group, and which member a group
	// picks (and whether a UDP test sees its echo) would depend on timing; with the internet they used to pass by luck. A
	// test that needs other timing sets its own (localProbes, the intervals stay the product's).
	hermetic.prodFallbackProbeURL, hermetic.prodAutoTestURL = fallbackProbeURL, autoTestURL
	probes := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// mihomo records delays in whole milliseconds and treats 0 as "unknown": a loopback answer must take a while.
		time.Sleep(20 * time.Millisecond)
		switch {
		case r.URL.Path == "/204":
			w.WriteHeader(http.StatusNoContent)
		case strings.HasPrefix(r.URL.Path, "/geo/"):
			http.NotFound(w, r)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	fallbackProbeURL = probes.URL + "/"
	autoTestURL = probes.URL + "/204"

	return func() int {
		probes.Close()
		_ = stub.udp.Shutdown()
		_ = stub.tcp.Shutdown()
		hermetic.mu.Lock()
		defer hermetic.mu.Unlock()
		if os.Getenv("APPROUTE_TEST_DNS_REPORT") != "" {
			fmt.Fprintf(os.Stderr, "hermetic DNS: product servers swapped for the stub: %v\nstub questions:\n%s\n",
				hermetic.substituted, strings.Join(stub.questions(), "\n"))
		}
		if len(hermetic.violations) == 0 {
			return 0
		}
		fmt.Fprintf(os.Stderr, "\nFAIL: %d test core(s) tried to reach the internet's DNS (see HERMETIC DNS VIOLATION above):\n  %s\n",
			len(hermetic.violations), strings.Join(hermetic.violations, "\n  "))
		return 1
	}
}

// The guard itself: a resolver is refused off loopback, a configuration with a foreign server is a violation, and the product
// defaults become the stub. Violations raised on purpose are taken back out so TestMain does not fail the run.
func TestHermeticDNSGuard(t *testing.T) {
	expect := func(want int, f func()) {
		t.Helper()
		hermetic.mu.Lock()
		before := len(hermetic.violations)
		hermetic.silent = true
		hermetic.mu.Unlock()
		f()
		hermetic.mu.Lock()
		hermetic.silent = false
		// Only the entries about the servers this test names are taken back out; a real violation from a core running at the
		// same time stays.
		kept, got := hermetic.violations[:before], 0
		for _, v := range hermetic.violations[before:] {
			if strings.Contains(v, "223.5.5.5") || strings.Contains(v, "dns.alidns.com") || strings.Contains(v, "8.8.8.8") || strings.Contains(v, "dns.google") {
				got++
			} else {
				kept = append(kept, v)
			}
		}
		hermetic.violations = kept
		hermetic.mu.Unlock()
		if got != want {
			t.Fatalf("%d violations, want %d", got, want)
		}
	}
	expect(1, func() {
		if _, err := guardDial(t.Context(), "udp", "223.5.5.5:53"); err == nil {
			t.Error("a public resolver address was dialled")
		}
	})
	expect(1, func() {
		if _, err := guardDial(t.Context(), "tcp", "dns.alidns.com:443"); err == nil {
			t.Error("a DoH host name was dialled")
		}
	})
	expect(0, func() {
		c, err := guardDial(t.Context(), "tcp", hermetic.stub.addr())
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
	})

	defaults, err := productDNSHosts()
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"119.29.29.29", "180.76.76.76"} {
		if !defaults[h] {
			t.Errorf("the product default %s is not in nativeDNSConfig", h)
		}
	}
	expect(0, func() {
		c := nativeDNSConfig(nodeSet{})
		prepareDNSTestHook(&c)
		if len(c.Main) != 1 || c.Main[0].Addr != hermetic.stub.addr() {
			t.Fatal(c.Main)
		}
	})
	expect(1, func() { prepareDNSTestHook(&dnsConfig{Main: []V2D.Server{{Kind: V2D.UDP, Addr: "8.8.8.8:53"}}}) })
	expect(1, func() {
		prepareDNSTestHook(&dnsConfig{Main: []V2D.Server{{Kind: V2D.HTTPS, Addr: "https://dns.google/dns-query"}}})
	})

}

// The stub answers what the tests rely on and refuses the rest at once, over UDP and TCP.
func TestHermeticDNSStub(t *testing.T) {
	ask := func(network, name string, qtype uint16) *D.Msg {
		t.Helper()
		c := &D.Client{Net: network, Timeout: 2 * time.Second}
		q := new(D.Msg)
		q.SetQuestion(D.Fqdn(name), qtype)
		began := time.Now()
		r, _, err := c.Exchange(q, hermetic.stub.addr())
		if err != nil {
			t.Fatalf("%s %s: %v", network, name, err)
		}
		if time.Since(began) > time.Second {
			t.Errorf("%s answered in %v, want at once", name, time.Since(began))
		}
		return r
	}
	for _, network := range []string{"udp", "tcp"} {
		if r := ask(network, "localhost", D.TypeA); r.Rcode != D.RcodeSuccess || len(r.Answer) != 1 || r.Answer[0].(*D.A).A.String() != "127.0.0.1" {
			t.Errorf("%s localhost A: %v", network, r)
		}
		if r := ask(network, "localhost", D.TypeAAAA); len(r.Answer) != 1 || !r.Answer[0].(*D.AAAA).AAAA.IsLoopback() {
			t.Errorf("%s localhost AAAA: %v", network, r)
		}
		for _, name := range []string{"hk.example.com", "name-that-does-not-exist.invalid", "wiki.corp.test"} {
			if r := ask(network, name, D.TypeA); r.Rcode != D.RcodeNameError {
				t.Errorf("%s %s: rcode %d, want NXDOMAIN", network, name, r.Rcode)
			}
		}
		if r := ask(network, "www.apple.com", D.TypeA); r.Rcode != D.RcodeRefused {
			t.Errorf("%s www.apple.com: rcode %d, want REFUSED", network, r.Rcode)
		}
	}
}
