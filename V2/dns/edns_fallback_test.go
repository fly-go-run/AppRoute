package dns

import (
	"context"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Some gateways put OPT before the address while leaving ANCOUNT=ARCOUNT=1.
func misplacedOPT(req *dns.Msg, authority bool) *dns.Msg {
	m := new(dns.Msg).SetReply(req).SetEdns0(ednsSize, false)
	if authority {
		m.Ns = m.Extra
	} else {
		m.Answer = m.Extra
	}
	m.Extra = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: []byte{192, 0, 2, 99}}}
	return m
}

func TestEDNSMisplacedOPT(t *testing.T) {
	for _, kind := range []string{"answer", "authority", "system"} {
		t.Run(kind, func(t *testing.T) {
			s := startUDP(t)
			s.setScript(func(req *dns.Msg) *dns.Msg {
				if req.IsEdns0() != nil {
					return misplacedOPT(req, kind == "authority")
				}
				return nil
			})
			opts := Options{Servers: udpOf(s)}
			if kind == "system" {
				opts.Servers = []Server{{Kind: System}}
				opts.System = func() ([]string, string, error) { return []string{s.addr}, "", nil }
			}
			r := newTestResolver(opts)
			defer r.Close()
			for _, name := range []string{"first.test", "first.test", "second.test"} {
				m := ask(t, r, name, dns.TypeA)
				if firstA(t, m) != "192.0.2.1" || len(m.Extra)+len(m.Ns) != 0 {
					t.Fatalf("bad reply: %v", m)
				}
			}
			qs := s.questions()
			if len(qs) != 3 || qs[0].IsEdns0() == nil || qs[1].IsEdns0() != nil || qs[2].IsEdns0() != nil || r.Hits() != 1 {
				t.Fatalf("expected EDNS, plain retry, cache hit, plain query: %v", qs)
			}
			r.Reset()
			ask(t, r, "after-reset.test", dns.TypeAAAA)
			if s.count() != 5 || s.questions()[3].IsEdns0() == nil {
				t.Fatalf("did not re-probe after reset: %v", s.questions())
			}
		})
	}
}

func TestEDNSInvalidRetryAndDNSSEC(t *testing.T) {
	s := startUDP(t)
	s.setScript(func(req *dns.Msg) *dns.Msg { return misplacedOPT(req, false) })
	r := newTestResolver(Options{Servers: udpOf(s)})
	defer r.Close()
	q := query1("broken.test", dns.TypeA, 1)
	for i := 1; i <= 2; i++ {
		if m, err := r.Exchange(context.Background(), q); err == nil || s.count() != 2*i || s.questions()[2*i-2].IsEdns0() == nil {
			t.Fatalf("invalid retry accepted or cached: %v %v, %d queries", m, err, s.count())
		}
	}
	s.setScript(func(req *dns.Msg) *dns.Msg {
		if req.IsEdns0() != nil {
			return misplacedOPT(req, false)
		}
		return nil
	})
	ask(t, r, "broken.test", dns.TypeA)
	q.SetEdns0(ednsSize, true)
	if m, err := r.Exchange(context.Background(), q); err == nil || s.count() != 7 || s.last().IsEdns0() == nil || !s.last().IsEdns0().Do() {
		t.Fatalf("DO downgraded: %v %v, %d queries", m, err, s.count())
	}
}

func TestEDNSFallbackPerServer(t *testing.T) {
	broken, healthy := startUDP(t), startUDP(t)
	broken.setScript(func(req *dns.Msg) *dns.Msg {
		if req.IsEdns0() != nil {
			return misplacedOPT(req, false)
		}
		return nil
	})
	r := newTestResolver(Options{Servers: udpOf(broken), Policy: []Policy{{Match: func(n string) bool { return n == "other.test" }, Servers: udpOf(healthy)}}})
	defer r.Close()
	ask(t, r, "first.test", dns.TypeA)
	ask(t, r, "other.test", dns.TypeA)
	if healthy.last().IsEdns0() == nil {
		t.Fatal("healthy upstream lost EDNS")
	}
	r.genMu.Lock()
	r.noEDNSUntil[udpOf(broken)[0]] = time.Now().Add(-time.Second)
	r.genMu.Unlock()
	ask(t, r, "expired.test", dns.TypeA)
	if broken.count() != 4 || broken.questions()[2].IsEdns0() == nil {
		t.Fatalf("did not re-probe after expiry: %v", broken.questions())
	}
}

func TestEDNSValidNegativeDoesNotRetry(t *testing.T) {
	s := startUDP(t)
	s.setScript(func(req *dns.Msg) *dns.Msg {
		m := new(dns.Msg).SetReply(req).SetEdns0(ednsSize, false)
		m.Ns = []dns.RR{soa("test.", 600, 600)}
		return m
	})
	r := newTestResolver(Options{Servers: udpOf(s)})
	defer r.Close()
	for i := 0; i < 2; i++ {
		m := ask(t, r, "empty.test", dns.TypeAAAA)
		if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 || len(m.Ns) != 1 || m.IsEdns0() != nil {
			t.Fatalf("unexpected NODATA: %v", m)
		}
	}
	if s.count() != 1 || r.Hits() != 1 {
		t.Fatalf("queries=%d hits=%d", s.count(), r.Hits())
	}
}

func TestEDNSMalformedServerCannotWinRace(t *testing.T) {
	broken, healthy := startUDP(t), startUDP(t)
	broken.setScript(func(req *dns.Msg) *dns.Msg { return misplacedOPT(req, false) })
	healthy.setScript(func(req *dns.Msg) *dns.Msg {
		time.Sleep(35 * time.Millisecond)
		return nil
	})
	r := newTestResolver(Options{Servers: append(udpOf(broken), udpOf(healthy)...)})
	defer r.Close()
	if got := firstA(t, ask(t, r, "race.test", dns.TypeA)); got != "192.0.2.1" {
		t.Fatalf("unexpected address %s", got)
	}
}
