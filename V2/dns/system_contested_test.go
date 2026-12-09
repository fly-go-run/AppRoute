package dns

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// nxdomainSOA is NXDOMAIN with the zone's SOA, whose record TTL and MINIMUM are both ttl seconds.
func nxdomainSOA(q *query, ttl uint32) *dns.Msg {
	m := nxdomain(q)
	m.Ns = []dns.RR{soaRR(ttl)}
	return m
}

func nodataSOA(q *query, ttl uint32) *dns.Msg {
	m := nodata(q)
	m.Ns = []dns.RR{soaRR(ttl)}
	return m
}

// nodataCNAME is NOERROR whose answer is only a CNAME (no record of the asked type), with the zone's SOA; both TTLs ttl.
func nodataCNAME(q *query, ttl uint32) *dns.Msg {
	m := nodata(q)
	m.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: q.q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: ttl}, Target: "alias.test."}}
	m.Ns = []dns.RR{soaRR(ttl)}
	return m
}

func soaRR(ttl uint32) *dns.SOA {
	return &dns.SOA{
		Hdr: dns.RR_Header{Name: "test.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttl},
		Ns:  "ns.test.", Mbox: "hostmaster.test.", Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, Minttl: ttl,
	}
}

// soaTTLs returns the record TTL and MINIMUM of m's only SOA.
func soaTTLs(t *testing.T, m *dns.Msg) (uint32, uint32) {
	t.Helper()
	for _, rr := range m.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			return soa.Hdr.Ttl, soa.Minttl
		}
	}
	t.Fatalf("no SOA in %v", m)
	return 0, 0
}

func assertCapped(t *testing.T, what string, m *dns.Msg) {
	t.Helper()
	ttl, minttl := soaTTLs(t, m)
	limit := uint32(contestedNegativeTTL / time.Second)
	if ttl > limit || minttl > limit {
		t.Errorf("%s: SOA TTL %d, MINIMUM %d; want both at most %d", what, ttl, minttl, limit)
	}
	if got := cacheTTL(m); got <= 0 || got > contestedNegativeTTL {
		t.Errorf("%s: cached for %v, want (0, %v]", what, got, contestedNegativeTTL)
	}
}

func TestContestedNegativeBySilenceIsCapped(t *testing.T) {
	q := newQuery(dns.Question{Name: "corp.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, false, false, true)
	for name, neg := range map[string]*dns.Msg{"NXDOMAIN": nxdomainSOA(q, 600), "NODATA": nodataSOA(q, 600), "NODATA with CNAME": nodataCNAME(q, 600)} {
		start := time.Now()
		m, err := raceFakes(context.Background(), q, []fakeReply{{0, neg, nil}, {10 * time.Second, positive(q), nil}})
		took := time.Since(start)
		if err != nil || !isNegative(m, dns.TypeA) {
			t.Fatalf("%s: %v %v", name, m, err)
		}
		if took < systemNegativeGrace || took > systemNegativeGrace+time.Second {
			t.Errorf("%s: returned after %v, want about %v", name, took, systemNegativeGrace)
		}
		assertCapped(t, name, m)
	}
}

func TestContestedNegativeByFailureIsCapped(t *testing.T) {
	q := newQuery(dns.Question{Name: "corp.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, false, false, true)
	start := time.Now()
	m, err := raceFakes(context.Background(), q, []fakeReply{{0, nxdomainSOA(q, 600), nil}, {10 * time.Millisecond, nil, errors.New("refused")}})
	if err != nil || m.Rcode != dns.RcodeNameError {
		t.Fatalf("%v %v", m, err)
	}
	if time.Since(start) >= systemNegativeGrace {
		t.Error("every server had replied, yet the negative answer waited for the grace")
	}
	assertCapped(t, "failed peer", m)
}

func TestAgreedNegativeKeepsItsTTL(t *testing.T) {
	q := newQuery(dns.Question{Name: "gone.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, false, false, true)
	for _, delays := range [][2]time.Duration{{0, systemNegativeGrace / 3}, {systemNegativeGrace / 3, 0}} {
		start := time.Now()
		m, err := raceFakes(context.Background(), q, []fakeReply{{delays[0], nxdomainSOA(q, 600), nil}, {delays[1], nxdomainSOA(q, 600), nil}})
		if err != nil || m.Rcode != dns.RcodeNameError {
			t.Fatalf("%v: %v %v", delays, m, err)
		}
		if time.Since(start) >= systemNegativeGrace {
			t.Errorf("%v: both servers had replied, yet the answer waited for the grace", delays)
		}
		if ttl, minttl := soaTTLs(t, m); ttl != 600 || minttl != 600 {
			t.Errorf("%v: agreed SOA changed to TTL %d, MINIMUM %d", delays, ttl, minttl)
		}
	}
}

func TestSingleServerNegativeKeepsItsTTL(t *testing.T) {
	q := newQuery(dns.Question{Name: "gone.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, false, false, true)
	start := time.Now()
	m, err := raceFakes(context.Background(), q, []fakeReply{{0, nxdomainSOA(q, 600), nil}})
	if err != nil || m.Rcode != dns.RcodeNameError || time.Since(start) >= systemNegativeGrace {
		t.Fatalf("single server: %v %v after %v", m, err, time.Since(start))
	}
	if ttl, minttl := soaTTLs(t, m); ttl != 600 || minttl != 600 {
		t.Errorf("single server SOA changed to TTL %d, MINIMUM %d", ttl, minttl)
	}
	if got := cacheTTL(m); got != 600*time.Second {
		t.Errorf("single server cached for %v, want 600s", got)
	}
}

func TestCapNegativeTTLLowersOnlyWhatIsLonger(t *testing.T) {
	m := new(dns.Msg)
	short := soaRR(10)
	short.Minttl = 5
	m.Ns = []dns.RR{soaRR(600), short}
	capNegativeTTL(m, contestedNegativeTTL)
	if a := m.Ns[0].(*dns.SOA); a.Hdr.Ttl != 30 || a.Minttl != 30 {
		t.Errorf("long SOA: TTL %d, MINIMUM %d", a.Hdr.Ttl, a.Minttl)
	}
	if b := m.Ns[1].(*dns.SOA); b.Hdr.Ttl != 10 || b.Minttl != 5 {
		t.Errorf("short SOA raised: TTL %d, MINIMUM %d", b.Hdr.Ttl, b.Minttl)
	}
	// A NODATA with a CNAME chain is cached by its answer TTLs, so those are capped too.
	q := newQuery(dns.Question{Name: "corp.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, false, false, true)
	chain := nodataCNAME(q, 600)
	capNegativeTTL(chain, contestedNegativeTTL)
	if ttl := chain.Answer[0].Header().Ttl; ttl > 30 {
		t.Errorf("CNAME TTL %d after the cap", ttl)
	}
	if ttl, minttl := soaTTLs(t, chain); ttl > 30 || minttl > 30 {
		t.Errorf("CNAME answer's SOA: TTL %d, MINIMUM %d", ttl, minttl)
	}
	if got := cacheTTL(chain); got <= 0 || got > contestedNegativeTTL {
		t.Errorf("CNAME answer cached for %v", got)
	}
	// No SOA: nothing to cap, and the answer stays uncached.
	none := new(dns.Msg)
	none.Rcode = dns.RcodeNameError
	capNegativeTTL(none, contestedNegativeTTL)
	if cacheTTL(none) != 0 {
		t.Error("an answer without an SOA became cacheable")
	}
}

// scriptedUpstream answers every question with what reply makes of it, after delay.
type scriptedUpstream struct {
	mu    sync.Mutex
	delay time.Duration
	reply func(q *query) *dns.Msg
	asked int
}

func (u *scriptedUpstream) set(delay time.Duration, reply func(q *query) *dns.Msg) {
	u.mu.Lock()
	u.delay, u.reply = delay, reply
	u.mu.Unlock()
}

func (u *scriptedUpstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.asked
}

func (u *scriptedUpstream) exchange(ctx context.Context, q *query) (*dns.Msg, error) {
	u.mu.Lock()
	u.asked++
	delay, reply := u.delay, u.reply
	u.mu.Unlock()
	select {
	case <-time.After(delay):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	m := reply(q)
	m.Response = true
	m.Id = q.id
	return m, nil
}

func (u *scriptedUpstream) reset() {}

// The audit's scenario through the resolver: the public resolver says NXDOMAIN (SOA 600) at once while the company's is
// slow for a moment; the NXDOMAIN wins by the clock, is still served from the cache for a while, and is gone within
// contestedNegativeTTL, after which the recovered company resolver answers.
func TestContestedNegativeExpiresWithinTheCapEndToEnd(t *testing.T) {
	public, company := &scriptedUpstream{}, &scriptedUpstream{}
	public.set(0, func(q *query) *dns.Msg { return nxdomainSOA(q, 600) })
	company.set(2*systemNegativeGrace, positive)
	r := newTestResolver(Options{Servers: []Server{{Kind: System}}, System: func() ([]string, string, error) {
		return []string{"192.0.2.53", "198.51.100.53"}, "53", nil
	}})
	defer r.Close()
	r.mu.Lock()
	r.ups[Server{Kind: UDP, Addr: "192.0.2.53:53"}] = public
	r.ups[Server{Kind: UDP, Addr: "198.51.100.53:53"}] = company
	r.mu.Unlock()

	before := time.Now()
	if m := ask(t, r, "corp.test", dns.TypeA); m.Rcode != dns.RcodeNameError {
		t.Fatalf("first lookup: %v, want NXDOMAIN from the fast public resolver", m)
	}
	k := keyOf(query1("corp.test", dns.TypeA, 0x1234))
	r.cache.mu.Lock()
	el := r.cache.byID[k]
	var expires time.Time
	if el != nil {
		expires = el.Value.(*entry).expires
	}
	r.cache.mu.Unlock()
	if el == nil {
		t.Fatal("the contested NXDOMAIN was not cached at all; the cap is a cap, not a drop")
	}
	if limit := time.Now().Add(contestedNegativeTTL); expires.After(limit) || !expires.After(before) {
		t.Fatalf("cache entry expires %v after the lookup, want at most %v", time.Until(expires), contestedNegativeTTL)
	}

	company.set(0, positive)
	asked := public.count() + company.count()
	if m := ask(t, r, "corp.test", dns.TypeA); m.Rcode != dns.RcodeNameError {
		t.Fatalf("second lookup inside the cap: %v, want the cached NXDOMAIN", m)
	}
	if r.Hits() != 1 || public.count()+company.count() != asked {
		t.Errorf("second lookup inside the cap went upstream (hits %d)", r.Hits())
	}

	// Let the cap pass: the entry's own deadline is moved to now, as the clock would after contestedNegativeTTL.
	r.cache.mu.Lock()
	r.cache.byID[k].Value.(*entry).expires = time.Now()
	r.cache.mu.Unlock()
	if got := firstA(t, ask(t, r, "corp.test", dns.TypeA)); got != "192.0.2.7" {
		t.Errorf("after the cap: %s, want the company resolver's answer", got)
	}
	if public.count()+company.count() == asked {
		t.Error("the lookup after the cap did not ask upstream")
	}
}

// A caller that gives up during the grace leaves nothing in the cache: the flight is cancelled with its last waiter and
// the race ends with the context's error, not with the negative answer it held.
func TestContestedNegativeCancelledIsNotCached(t *testing.T) {
	public, company := &scriptedUpstream{}, &scriptedUpstream{}
	public.set(0, func(q *query) *dns.Msg { return nxdomainSOA(q, 600) })
	company.set(10*time.Second, positive)
	r := newTestResolver(Options{Servers: []Server{{Kind: System}}, System: func() ([]string, string, error) {
		return []string{"192.0.2.53", "198.51.100.53"}, "53", nil
	}})
	defer r.Close()
	r.mu.Lock()
	r.ups[Server{Kind: UDP, Addr: "192.0.2.53:53"}] = public
	r.ups[Server{Kind: UDP, Addr: "198.51.100.53:53"}] = company
	r.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), systemNegativeGrace/3)
	defer cancel()
	if _, err := r.Exchange(ctx, query1("corp.test", dns.TypeA, 0x1234)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cancelled lookup: %v", err)
	}
	// Past the point where the grace would have returned the negative answer.
	time.Sleep(2 * systemNegativeGrace)
	if n := r.cache.len(); n != 0 {
		t.Errorf("%d entries cached after a cancelled lookup", n)
	}
}
