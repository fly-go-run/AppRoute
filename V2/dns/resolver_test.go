package dns

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Message contract: the reply carries the query's ID and question as asked, the cached copy included.
func TestExchangeRestoresIDAndQuestion(t *testing.T) {
	s := startUDP(t)
	r := newTestResolver(Options{Servers: udpOf(s)})
	defer r.Close()

	q1 := query1("Example.Test", dns.TypeA, 0x1111)
	q1.RecursionDesired = true
	m, err := r.Exchange(context.Background(), q1)
	if err != nil {
		t.Fatal(err)
	}
	if m.Id != 0x1111 || !m.Response || !m.RecursionAvailable || !m.RecursionDesired || m.Question[0].Name != "Example.Test." || firstA(t, m) != "192.0.2.1" {
		t.Fatalf("reply %v", m)
	}
	// The second one is answered from the cache under its own ID, with the case it asked in.
	m2, err := r.Exchange(context.Background(), query1("EXAMPLE.test", dns.TypeA, 0x2222))
	if err != nil || m2.Id != 0x2222 || m2.Question[0].Name != "EXAMPLE.test." {
		t.Fatalf("cached reply %v err %v", m2, err)
	}
	if s.count() != 1 || r.Hits() != 1 {
		t.Errorf("server asked %d times, cache hits %d; want 1 and 1", s.count(), r.Hits())
	}
	// The upstream never sees the client's ID.
	if s.last().Id == 0x1111 {
		t.Error("the client's ID went upstream")
	}
}

func TestExchangeRejectsOddQueries(t *testing.T) {
	r := newTestResolver(Options{Servers: []Server{{Kind: UDP, Addr: "127.0.0.1:1"}}})
	defer r.Close()
	if _, err := r.Exchange(context.Background(), new(dns.Msg)); err == nil {
		t.Error("a query without a question was accepted")
	}
	q := query1("a.test", dns.TypeA, 1)
	q.Question[0].Qclass = dns.ClassCHAOS
	if _, err := r.Exchange(context.Background(), q); err == nil {
		t.Error("a CHAOS query was accepted")
	}
}

// RCODEs: NXDOMAIN and NODATA are answers; SERVFAIL and REFUSED are failures that the other servers may beat.
func TestRcodes(t *testing.T) {
	good, bad := startUDP(t), startUDP(t)
	bad.setScript(func(req *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeServerFailure)
		return m
	})
	r := newTestResolver(Options{Servers: append(udpOf(bad), udpOf(good)...)})
	defer r.Close()
	if m := ask(t, r, "a.test", dns.TypeA); firstA(t, m) != "192.0.2.1" {
		t.Errorf("the failing server's answer won: %v", m)
	}

	only := newTestResolver(Options{Servers: udpOf(bad)})
	defer only.Close()
	if _, err := only.Exchange(context.Background(), query1("b.test", dns.TypeA, 1)); err == nil {
		t.Error("SERVFAIL from the only server was passed on as an answer")
	}

	nx := startUDP(t)
	nx.setScript(func(req *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeNameError)
		return m
	})
	rn := newTestResolver(Options{Servers: udpOf(nx)})
	defer rn.Close()
	if m := ask(t, rn, "nx.test", dns.TypeA); m.Rcode != dns.RcodeNameError || len(m.Answer) != 0 {
		t.Errorf("NXDOMAIN: %v", m)
	}
}

// Negative answers are cached for the SOA's negative TTL, failures and answers without a time not at all.
func TestNegativeCache(t *testing.T) {
	s := startUDP(t)
	s.setScript(func(req *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		switch req.Question[0].Name {
		case "nx.test.":
			m.SetRcode(req, dns.RcodeNameError)
			m.Ns = []dns.RR{soa("test.", 300, 30)}
		case "nodata.test.":
			m.SetReply(req)
			m.Ns = []dns.RR{soa("test.", 20, 300)}
		case "nosoa.test.":
			m.SetRcode(req, dns.RcodeNameError)
		}
		return m
	})
	r := newTestResolver(Options{Servers: udpOf(s)})
	defer r.Close()
	for _, name := range []string{"nx.test", "nodata.test", "nosoa.test"} {
		ask(t, r, name, dns.TypeA)
		ask(t, r, name, dns.TypeA)
	}
	asked := map[string]int{}
	for _, m := range s.questions() {
		asked[m.Question[0].Name]++
	}
	if asked["nx.test."] != 1 || asked["nodata.test."] != 1 || asked["nosoa.test."] != 2 {
		t.Errorf("questions per name: %v (SOA-backed negatives are cached once, the one without SOA is not)", asked)
	}
	// The cached negative keeps its rcode.
	if m := ask(t, r, "nx.test", dns.TypeA); m.Rcode != dns.RcodeNameError {
		t.Errorf("cached NXDOMAIN lost its rcode: %v", m)
	}
}

func TestCacheTTLAndBound(t *testing.T) {
	now := time.Now()
	c := newCache(2)
	mk := func(ttl uint32) *dns.Msg {
		m := new(dns.Msg)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "a.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.ParseIP("192.0.2.1").To4()}}
		return m
	}
	k := func(n string) cacheKey { return cacheKey{name: n, qtype: dns.TypeA, class: dns.ClassINET} }

	c.put(k("a"), mk(10), now)
	if m := c.get(k("a"), now.Add(4*time.Second)); m == nil || m.Answer[0].Header().Ttl != 6 {
		t.Errorf("TTL after 4 s: %v", m)
	}
	if m := c.get(k("a"), now.Add(10*time.Second)); m != nil {
		t.Error("an answer outlived its TTL")
	}
	c.put(k("zero"), mk(0), now)
	if c.len() != 0 {
		t.Error("a TTL of 0 was cached")
	}
	c.put(k("long"), mk(86400*3), now)
	if m := c.get(k("long"), now.Add(61*time.Minute)); m != nil {
		t.Error("an answer outlived the cap")
	}
	// Least recently used goes first.
	c.put(k("x"), mk(60), now)
	c.put(k("y"), mk(60), now)
	c.get(k("x"), now) // x is the most recent
	c.put(k("z"), mk(60), now)
	if c.get(k("y"), now) != nil || c.get(k("x"), now) == nil || c.get(k("z"), now) == nil || c.len() != 2 {
		t.Errorf("eviction order wrong (len %d)", c.len())
	}
}

// The cache and the merging are keyed by the DNSSEC bits: a DO answer is not handed to a query that did not ask for one.
func TestCacheKeyIncludesDO(t *testing.T) {
	s := startUDP(t)
	r := newTestResolver(Options{Servers: udpOf(s)})
	defer r.Close()
	plain := query1("a.test", dns.TypeA, 1)
	do := query1("a.test", dns.TypeA, 2)
	do.SetEdns0(4096, true)
	for _, q := range []*dns.Msg{plain, do, plain, do} {
		if _, err := r.Exchange(context.Background(), q); err != nil {
			t.Fatal(err)
		}
	}
	if s.count() != 2 {
		t.Errorf("%d upstream questions for a plain and a DO query asked twice, want 2", s.count())
	}
	if o := s.questions()[1].IsEdns0(); o == nil || !o.Do() {
		t.Error("the DO bit was not passed on")
	}
}

// 20 identical queries at once cost one upstream question.
func TestIdenticalQueriesAreMerged(t *testing.T) {
	s := startUDP(t)
	hold := make(chan struct{})
	s.setScript(func(req *dns.Msg) *dns.Msg { <-hold; return nil })
	r := newTestResolver(Options{Servers: udpOf(s)})
	defer r.Close()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m, err := r.Exchange(context.Background(), query1("m.test", dns.TypeA, uint16(100+i)))
			if err != nil || m.Id != uint16(100+i) {
				t.Errorf("caller %d: %v %v", i, m, err)
			}
		}()
	}
	waitFor(t, "the question to arrive", func() bool { return s.count() >= 1 })
	time.Sleep(50 * time.Millisecond) // let the others join
	close(hold)
	wg.Wait()
	if s.count() != 1 {
		t.Errorf("%d upstream questions, want 1", s.count())
	}
}

// One caller giving up does not end the lookup the others wait for; when all give up it is cancelled.
func TestCancelOfMergedQueries(t *testing.T) {
	s := startUDP(t)
	hold := make(chan struct{})
	s.setScript(func(req *dns.Msg) *dns.Msg { <-hold; return nil })
	r := newTestResolver(Options{Servers: udpOf(s)})
	defer r.Close()

	ctxA, cancelA := context.WithCancel(context.Background())
	errA := make(chan error, 1)
	go func() { _, err := r.Exchange(ctxA, query1("c.test", dns.TypeA, 1)); errA <- err }()
	waitFor(t, "the question", func() bool { return s.count() == 1 })
	resB := make(chan error, 1)
	go func() { _, err := r.Exchange(context.Background(), query1("c.test", dns.TypeA, 2)); resB <- err }()
	time.Sleep(30 * time.Millisecond)
	cancelA()
	if err := <-errA; !errors.Is(err, context.Canceled) {
		t.Errorf("caller A: %v", err)
	}
	close(hold)
	if err := <-resB; err != nil {
		t.Errorf("caller B lost its answer when A left: %v", err)
	}

	// Everybody leaves: nothing keeps running.
	s2 := startUDP(t)
	s2.setScript(func(req *dns.Msg) *dns.Msg { time.Sleep(time.Second); return nil })
	r2 := newTestResolver(Options{Servers: udpOf(s2)})
	defer r2.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := r2.Exchange(ctx, query1("d.test", dns.TypeA, 1)); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("deadline: %v", err)
	}
	waitFor(t, "the abandoned lookup to end", func() bool {
		r2.flights.mu.Lock()
		defer r2.flights.mu.Unlock()
		return len(r2.flights.m) == 0
	})
}

// A silent server ends at the deadline, not at some longer default; a lost datagram is sent once more.
func TestTimeoutAndRetransmit(t *testing.T) {
	s := startUDP(t)
	s.drop.Store(1) // the first datagram is lost
	r := newTestResolver(Options{Servers: udpOf(s)})
	defer r.Close()
	start := time.Now()
	m := ask(t, r, "lost.test", dns.TypeA)
	if firstA(t, m) != "192.0.2.1" || time.Since(start) < udpRetry || time.Since(start) > udpRetry+time.Second {
		t.Errorf("answer after %v (want one retransmit at %v)", time.Since(start), udpRetry)
	}

	mute := startUDP(t)
	mute.drop.Store(1000)
	rm := newTestResolver(Options{Servers: udpOf(mute), Timeout: 400 * time.Millisecond})
	defer rm.Close()
	start = time.Now()
	if _, err := rm.Exchange(context.Background(), query1("silent.test", dns.TypeA, 1)); err == nil || time.Since(start) > time.Second {
		t.Errorf("silent server: err %v after %v", err, time.Since(start))
	}
}

// Replies that do not answer the question (another ID, another name) are ignored, not believed.
func TestSpoofedRepliesAreIgnored(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var req dns.Msg
			if req.Unpack(buf[:n]) != nil {
				continue
			}
			wrongID := new(dns.Msg)
			wrongID.SetReply(&req)
			wrongID.Id++
			wrongID.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("203.0.113.9").To4()}}
			wrongName := wrongID.Copy()
			wrongName.Id = req.Id
			wrongName.Question[0].Name = "other.test."
			right := wrongID.Copy()
			right.Id = req.Id
			right.Answer[0].(*dns.A).A = net.ParseIP("192.0.2.7").To4()
			for _, m := range []*dns.Msg{wrongID, wrongName, right} {
				b, _ := m.Pack()
				_, _ = pc.WriteTo(b, from)
			}
		}
	}()
	r := newTestResolver(Options{Servers: []Server{{Kind: UDP, Addr: pc.LocalAddr().String()}}})
	defer r.Close()
	if got := firstA(t, ask(t, r, "spoof.test", dns.TypeA)); got != "192.0.2.7" {
		t.Errorf("accepted %s", got)
	}
}

// EDNS: we send our own OPT, copy the DO bit, never return the upstream's OPT, and fall back to no OPT for a server that
// answers FORMERR to it.
func TestEDNS(t *testing.T) {
	s := startUDP(t)
	s.setScript(func(req *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(req)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.1").To4()}}
		m.SetEdns0(512, true) // the server's own OPT
		return m
	})
	r := newTestResolver(Options{Servers: udpOf(s)})
	defer r.Close()
	q := query1("e.test", dns.TypeA, 1)
	q.SetEdns0(4096, true)
	m, err := r.Exchange(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if m.IsEdns0() != nil {
		t.Error("the upstream's OPT reached the reply")
	}
	o := s.last().IsEdns0()
	if o == nil || o.UDPSize() != ednsSize || !o.Do() || !s.last().RecursionDesired {
		t.Errorf("upstream saw %v", s.last())
	}

	old := startUDP(t)
	old.setScript(func(req *dns.Msg) *dns.Msg {
		if req.IsEdns0() != nil {
			m := new(dns.Msg)
			m.SetRcode(req, dns.RcodeFormatError)
			return m
		}
		return nil
	})
	ro := newTestResolver(Options{Servers: udpOf(old)})
	defer ro.Close()
	if got := firstA(t, ask(t, ro, "old.test", dns.TypeA)); got != "192.0.2.1" {
		t.Errorf("EDNS-less retry: %s", got)
	}
	if old.count() != 2 || old.last().IsEdns0() != nil {
		t.Errorf("%d questions, last with OPT: %v", old.count(), old.last().IsEdns0() != nil)
	}
}

// A truncated UDP reply is asked again over TCP at the same address.
func TestTruncationRetriesOverTCP(t *testing.T) {
	var tcp *tcpServer
	var udp *udpServer
	for i := 0; ; i++ {
		udp = startUDP(t)
		l, err := net.Listen("tcp4", udp.addr)
		if err != nil {
			if i > 20 {
				t.Skip("no port free for both UDP and TCP")
			}
			continue
		}
		l.Close()
		tcp = startTCP(t, udp.addr, false)
		break
	}
	udp.setScript(func(req *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(req)
		m.Truncated = true
		return m
	})
	r := newTestResolver(Options{Servers: udpOf(udp)})
	defer r.Close()
	m := ask(t, r, "big.test", dns.TypeA)
	if firstA(t, m) != "192.0.2.1" || m.Truncated || tcp.count() != 1 {
		t.Errorf("reply %v, tcp questions %d", m, tcp.count())
	}
}

// Plain TCP and DoT keep the connection; Reset closes it; a connection the server closed is replaced without an error.
func TestStreamReuseAndReset(t *testing.T) {
	for _, tc := range []struct {
		name string
		kind Kind
		tls  bool
	}{{"tcp", TCP, false}, {"dot", TLS, true}} {
		t.Run(tc.name, func(t *testing.T) {
			s := startTCP(t, "127.0.0.1:0", tc.tls)
			r := newTestResolver(Options{Servers: []Server{{Kind: tc.kind, Addr: s.addr, SkipVerify: true}}, CacheSize: 1})
			defer r.Close()
			ask(t, r, "one.test", dns.TypeA)
			ask(t, r, "two.test", dns.TypeA)
			ask(t, r, "three.test", dns.TypeA)
			if n := s.l.accepted.Load(); n != 1 {
				t.Fatalf("%d connections for 3 queries, want 1", n)
			}
			r.Reset()
			ask(t, r, "four.test", dns.TypeA)
			if n := s.l.accepted.Load(); n != 2 {
				t.Errorf("%d connections after Reset, want 2", n)
			}
			// The server drops idle connections: the next query must not fail.
			r.conns.closeAll() // as if the server had dropped it: the pool does not know yet
			ask(t, r, "five.test", dns.TypeA)
		})
	}
}

// A lookup that was in flight when the network changed (Reset) is not joined by the queries after it, and its answer from
// the old network is not cached when it finally arrives.
func TestResetStartsANewGenerationOfLookups(t *testing.T) {
	a, b := startUDP(t), startUDP(t)
	hold := make(chan struct{})
	a.setScript(func(req *dns.Msg) *dns.Msg { <-hold; return nil }) // A answers 192.0.2.1, late
	b.setScript(func(req *dns.Msg) *dns.Msg {
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.99").To4()}}
		return resp
	})
	_, portA, _ := net.SplitHostPort(a.addr)
	_, portB, _ := net.SplitHostPort(b.addr)
	var port atomic.Value
	port.Store(portA)
	r := newTestResolver(Options{Servers: []Server{{Kind: System}}, System: func() ([]string, string, error) {
		return []string{"127.0.0.1"}, port.Load().(string), nil
	}})
	defer r.Close()

	old := make(chan string, 1)
	go func() {
		m, err := r.Exchange(context.Background(), query1("g.test", dns.TypeA, 1))
		if err != nil {
			old <- err.Error()
			return
		}
		old <- firstA(t, m)
	}()
	waitFor(t, "the question to reach A", func() bool { return a.count() == 1 })
	port.Store(portB)
	r.Reset()
	if got := firstA(t, ask(t, r, "g.test", dns.TypeA)); got != "192.0.2.99" || b.count() != 1 {
		t.Fatalf("after Reset the query got %s (B asked %d times), want B's answer", got, b.count())
	}
	close(hold)
	if got := <-old; got != "192.0.2.1" {
		t.Errorf("the caller of the old lookup got %s", got)
	}
	waitFor(t, "both lookups to end", func() bool {
		r.flights.mu.Lock()
		defer r.flights.mu.Unlock()
		return len(r.flights.m) == 0
	})
	// The cache holds B's answer, not the one that arrived late from A.
	if got := firstA(t, ask(t, r, "g.test", dns.TypeA)); got != "192.0.2.99" || b.count() != 1 {
		t.Errorf("cached answer %s (B asked %d times), want B's from the cache", got, b.count())
	}
}
