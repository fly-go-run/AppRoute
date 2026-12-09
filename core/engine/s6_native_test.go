package engine

import (
	V2D "github.com/fly-go-run/AppRoute/V2/dns"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	D "github.com/miekg/dns"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A start with no fakeip.v2 gives an empty pool; a damaged one moves to .bad and also gives an empty pool.
func TestNativeFakeStateStartsEmptyAndSetsDamageAside(t *testing.T) {
	enableEnhanced(t)
	home := t.TempDir()
	state := filepath.Join(home, fakeStateFile)
	pool, e := openFakeState(home)
	if e != nil {
		t.Fatal(e)
	}
	if pool.Len() != 0 {
		t.Fatal("names from nowhere")
	}
	pool.Close()
	bad := []byte("bad native state")
	_ = os.WriteFile(state, bad, 0600)
	pool, e = openFakeState(home)
	if e != nil {
		t.Fatalf("bad state stopped the start: %v", e)
	}
	if pool.Len() != 0 {
		t.Fatal("names from a bad state")
	}
	pool.Close()
	got, _ := os.ReadFile(state + ".bad")
	if string(got) != string(bad) {
		t.Fatal("bad state not kept as .bad")
	}
}
func TestNativeDNSExchangeIsLocalAndApplyKeepsResources(t *testing.T) {
	plain, doh := newTestDNS(t, "192.0.2.1"), newTestDoH(t, "192.0.2.2")
	useDoH(t, doh)
	// IP-literal nodes: the health checks of the started core never resolve a name, so they do not read the resolver this
	// test swaps below.
	startEnhancedCore(t, socksLink(freePort(t), "Quiet"), "MATCH,DIRECT")
	useCoreResolver(t, plain)
	first := cur.Load()
	ip := fakeIPOf(t, "local-only.test")
	for _, typ := range []uint16{D.TypeAAAA, D.TypeHTTPS, D.TypeSVCB, D.TypeMX, D.TypeCNAME, D.TypeTXT} {
		_, _ = DNSExchange(mkQuery(9, "local-only.test", typ, 1232))
	}
	if plain.total() != 0 || doh.hits.Load() != 0 {
		t.Fatal("DNSExchange used an upstream")
	}
	if _, e := Apply(current.ShareLinks, "NOT-A-RULE", current.Profile); e == nil {
		t.Fatal("invalid Apply succeeded")
	}
	if cur.Load() != first {
		t.Fatal("failed Apply published resources")
	}
	if _, e := Apply(current.ShareLinks, "MATCH,REJECT", current.Profile); e != nil {
		t.Fatal(e)
	}
	second := cur.Load()
	if first.dns != second.dns || first.names != second.names || first.names.pool != second.names.pool {
		t.Fatal("Apply rebuilt DNS resources")
	}
	if h, _ := second.names.HostByIP(ip); h != "local-only.test" {
		t.Fatal("Apply lost mapping")
	}
}
func TestNativeNamesMappingExpiresAndIsBounded(t *testing.T) {
	n := newNames()
	ip := netip.MustParseAddr("192.0.2.1")
	n.Remember(ip, "one.test")
	n.mapped[ip] = rememberedName{"one.test", time.Now().Add(-time.Second)}
	if _, ok := n.HostByIP(ip); ok {
		t.Fatal("expired mapping served")
	}
	for i := 0; i < 4200; i++ {
		a := netip.AddrFrom4([4]byte{192, 0, byte(i >> 8), byte(i)})
		n.Remember(a, "bounded.test")
	}
	if len(n.mapped) > 4096 {
		t.Fatal(len(n.mapped))
	}
}
func TestStrictDNSCacheRevalidatesNodeAndChainIdentity(t *testing.T) {
	doh := newTestDoH(t, "192.0.2.2")
	useDoH(t, doh)
	landingPort, _ := socksServer(t, doh.port)
	entryA, countA := socksServer(t, landingPort)
	entryB, countB := socksServer(t, landingPort)
	makeNode := func(name string, port int, entry string) *nodeExit {
		t.Helper()
		m := map[string]any{"name": name, "type": "socks5", "server": "127.0.0.1", "port": port}
		if entry != "" {
			m["dialer-proxy"] = entry
		}
		n, e := nativeNodeOf(m)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { n.Close() })
		return n
	}
	landing := makeNode("Landing", landingPort, "Entry")
	a := makeNode("Entry", entryA, "")
	b := makeNode("Entry", entryB, "")
	old := cur.Load()
	t.Cleanup(func() { resetDoHResolvers(); cur.Store(old) })
	publishExits := func(l, e V2X.Exit) { cur.Store(&snapshot{exits: map[string]V2X.Exit{"Landing": l, "Entry": e}}) }
	publishExits(landing, a)
	ask := func(wantError bool) {
		t.Helper()
		r, e := strictResolver("Landing")
		if e == nil {
			_, e = r.LookupIP(t.Context(), "strict-cached.test", V2D.V4)
		}
		if (e != nil) != wantError {
			t.Fatalf("error=%v wantError=%v", e, wantError)
		}
	}
	ask(false)
	hits := doh.hits.Load()
	ask(false)
	if doh.hits.Load() != hits || countA.Load() == 0 {
		t.Fatal("cold/hot counts")
	}
	publishExits(landing, b)
	ask(false)
	if doh.hits.Load() != hits+1 || countB.Load() == 0 {
		t.Fatal("entry change reused cache")
	}
	hits = doh.hits.Load()
	publishExits(landing, theDirect)
	ask(true)
	publishExits(landing, theReject)
	ask(true)
	publishExits(landing, nil)
	ask(true)
	if doh.hits.Load() != hits {
		t.Fatal("invalid entry reached DoH")
	}
	replacement := makeNode("Landing", landingPort, "Entry")
	publishExits(replacement, b)
	ask(false)
	if doh.hits.Load() != hits+1 {
		t.Fatal("same-name replacement reused cache")
	}
	cur.Store(&snapshot{exits: map[string]V2X.Exit{}})
	ask(true)
}
