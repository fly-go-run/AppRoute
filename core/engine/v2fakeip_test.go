package engine

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"testing"

	V2F "github.com/fly-go-run/AppRoute/V2/fakeip"

	D "github.com/miekg/dns"
)

// V2-R6b: V2's fake-IP pool (v2fakeip.go). The enhanced-mode tests in enhanced_test.go run on it; the tests here are the
// ones about the state file.

func fakeStatePath() string { return filepath.Join(homeDir, fakeStateFile) }

// cleanFakeState empties the state file, so a test starts from nothing whatever ran before it.
func cleanFakeState(t *testing.T) {
	t.Helper()
	Stop()
	_ = os.Remove(fakeStatePath())
}

func hostOf(t *testing.T, ip netip.Addr) string {
	t.Helper()
	h, _ := liveNames().HostByIP(ip)
	return h
}

// A kill leaves the file as the running pool wrote it: every allocation is already in it, with the cursor.
func TestV2FakeStateIsCurrentWithoutAStop(t *testing.T) {
	cleanFakeState(t)
	enableEnhanced(t)
	startCore(t, "MATCH,DIRECT")
	a := fakeIPOf(t, "kill-a.example.com")
	b := fakeIPOf(t, "kill-b.example.com")

	// Read the file without stopping: this is what a restart after a kill finds.
	raw, err := os.ReadFile(fakeStatePath())
	if err != nil {
		t.Fatal(err)
	}
	copyPath := filepath.Join(t.TempDir(), fakeStateFile)
	if err := os.WriteFile(copyPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, rng := enhancedSettings()
	seen, err := V2F.Open(V2F.Options{Prefix: netip.MustParsePrefix(rng), Path: copyPath})
	if err != nil {
		t.Fatal(err)
	}
	entries, cursor, cycle := seen.Snapshot()
	seen.Close()
	got := map[netip.Addr]string{}
	for _, e := range entries {
		got[e.Addr] = e.Host
	}
	if len(got) != 2 || got[a] != "kill-a.example.com" || got[b] != "kill-b.example.com" || cursor != b || cycle {
		t.Fatalf("state %v cursor %v cycle %v", got, cursor, cycle)
	}

	// Simulate the kill: put that copy back after the clean stop wrote its own, and start again.
	Stop()
	if err := os.WriteFile(fakeStatePath(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	startCore(t, "MATCH,DIRECT")
	if hostOf(t, a) != "kill-a.example.com" || hostOf(t, b) != "kill-b.example.com" {
		t.Fatal("the mappings did not come back after a kill")
	}
	if c := fakeIPOf(t, "kill-c.example.com"); c != b.Next() {
		t.Fatalf("the cursor did not continue: %v after %v", c, b)
	}
}

// The end of the file torn by a kill in the middle of a write: the complete records come back, the core starts.
func TestV2FakeStateTornTailStillStarts(t *testing.T) {
	cleanFakeState(t)
	enableEnhanced(t)
	startCore(t, "MATCH,DIRECT")
	a := fakeIPOf(t, "torn-a.example.com")
	b := fakeIPOf(t, "torn-b.example.com")
	Stop()
	raw, err := os.ReadFile(fakeStatePath())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fakeStatePath(), raw[:len(raw)-3], 0o600); err != nil {
		t.Fatal(err)
	}
	startCore(t, "MATCH,DIRECT")
	if hostOf(t, a) != "torn-a.example.com" || hostOf(t, b) != "" {
		t.Fatalf("a %q b %q", hostOf(t, a), hostOf(t, b))
	}
	if c := fakeIPOf(t, "torn-c.example.com"); c != a.Next() {
		t.Fatalf("the cursor is at %v, want %v", c, a.Next())
	}
}

// Flushing the DNS caches (the resolvers' answers) never clears the fake mappings; the explicit fake-ip flush does.
func TestClearingDNSCacheKeepsFakeMappings(t *testing.T) {
	startEnhancedCore(t, "", "MATCH,DIRECT")
	ip := fakeIPOf(t, "keep.example.com")
	clearNativeDNS()
	resetNativeDNS()
	if set := currentDNSSet(); set != nil {
		set.clear()
		set.reset()
	}
	resetDoHResolvers()
	if hostOf(t, ip) != "keep.example.com" {
		t.Fatal("clearing the DNS caches lost a fake mapping")
	}
	if err := liveNames().pool.Flush(); err != nil {
		t.Fatal(err)
	}
	if hostOf(t, ip) != "" {
		t.Fatal("the explicit flush kept the mapping")
	}
}

// What the DNS proxy answers is the same on both paths (shape only: the fake address itself differs).
func TestNativeFakeAnswerShapes(t *testing.T) {
	type shape struct {
		Rcode          int
		Types          []uint16
		TTLs           []uint32
		AA, RA, HasOPT bool
		InFake         bool
	}
	collect := func(v2 bool) map[string]shape {
		cleanFakeState(t)
		startEnhancedCore(t, "", "MATCH,DIRECT")
		out := map[string]shape{}
		prefix := netip.MustParsePrefix("198.18.0.0/16")
		for _, c := range []struct {
			name  string
			qtype uint16
			edns  bool
		}{
			{"shape.example.com", D.TypeA, false}, {"shape.example.com", D.TypeA, true}, {"shape.example.com", D.TypeAAAA, false},
			{"shape.example.com", D.TypeHTTPS, true}, {"shape.example.com", D.TypeSVCB, false},
			{"use-application-dns.net", D.TypeA, false}, {"localhost", D.TypeA, false}, {"localhost", D.TypeAAAA, false},
		} {
			m := new(D.Msg)
			m.SetQuestion(D.Fqdn(c.name), c.qtype)
			if c.edns {
				m.SetEdns0(4096, true)
			}
			raw, _ := m.Pack()
			rawResp, err := DNSExchange(raw)
			if err != nil {
				t.Fatalf("%s %d: %v", c.name, c.qtype, err)
			}
			var r D.Msg
			if err := r.Unpack(rawResp); err != nil {
				t.Fatal(err)
			}
			s := shape{Rcode: r.Rcode, AA: r.Authoritative, RA: r.RecursionAvailable, HasOPT: r.IsEdns0() != nil}
			for _, rr := range r.Answer {
				s.Types = append(s.Types, rr.Header().Rrtype)
				s.TTLs = append(s.TTLs, rr.Header().Ttl)
				if a, ok := rr.(*D.A); ok {
					ip, _ := netip.AddrFromSlice(a.A)
					s.InFake = prefix.Contains(ip)
				}
			}
			out[fmt.Sprintf("%s/%d/%v", c.name, c.qtype, c.edns)] = s
		}
		// A hosts answer is remembered so a flow to it is judged by the name.
		if h, ok := liveNames().HostByIP(netip.MustParseAddr("127.0.0.1")); !ok || h != "localhost" {
			t.Errorf("v2=%v: 127.0.0.1 maps to %q (%v), want localhost", v2, h, ok)
		}
		Stop()
		return out
	}
	v2 := collect(true)
	if s := v2["shape.example.com/1/false"]; !s.InFake || len(s.Types) != 1 || s.TTLs[0] != 1 {
		t.Errorf("A answer %+v", s)
	}
	if s := v2["localhost/1/false"]; s.InFake || len(s.Types) != 1 || s.TTLs[0] != 10 {
		t.Errorf("hosts answer %+v", s)
	}
}

// updateDNS installs a new service every time it runs. The pool must stay the same object: a query served by the old
// service while the new one is being built must be persisted and must not be handed to another name afterwards.
