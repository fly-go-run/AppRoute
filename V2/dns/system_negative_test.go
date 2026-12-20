package dns

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// fakeReply is what one fake system resolver answers after delay.
type fakeReply struct {
	delay time.Duration
	m     *dns.Msg
	err   error
}

func nxdomain(q *query) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(q.q.Name, q.q.Qtype)
	m.Rcode = dns.RcodeNameError
	return m
}

func nodata(q *query) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(q.q.Name, q.q.Qtype)
	return m
}

func positive(q *query) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(q.q.Name, q.q.Qtype)
	m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.7").To4()}}
	return m
}

func raceFakes(ctx context.Context, q *query, replies []fakeReply) (*dns.Msg, error) {
	return raceHoldingNegative(ctx, len(replies), q.q.Qtype, func(ctx context.Context, i int) (*dns.Msg, error) {
		select {
		case <-time.After(replies[i].delay):
			return replies[i].m, replies[i].err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
}

func TestSystemNegativeThenPositiveWithinGraceWins(t *testing.T) {
	q := newQuery(dns.Question{Name: "corp.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, false, false, true)
	for name, neg := range map[string]*dns.Msg{"NXDOMAIN": nxdomain(q), "NODATA": nodata(q)} {
		start := time.Now()
		m, err := raceFakes(context.Background(), q, []fakeReply{{0, neg, nil}, {systemNegativeGrace / 3, positive(q), nil}})
		if err != nil || m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
			t.Fatalf("%s then positive: %v %v", name, m, err)
		}
		if time.Since(start) >= systemNegativeGrace {
			t.Errorf("%s: the positive answer waited for the grace to end", name)
		}
	}
}

func TestSystemNegativeAloneWaitsTheGrace(t *testing.T) {
	q := newQuery(dns.Question{Name: "corp.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, false, false, true)
	start := time.Now()
	// The second server stays silent for far longer than the grace.
	m, err := raceFakes(context.Background(), q, []fakeReply{{0, nxdomain(q), nil}, {10 * time.Second, positive(q), nil}})
	took := time.Since(start)
	if err != nil || m.Rcode != dns.RcodeNameError {
		t.Fatalf("negative only: %v %v", m, err)
	}
	if took < systemNegativeGrace || took > systemNegativeGrace+time.Second {
		t.Errorf("the negative answer came after %v, want about %v", took, systemNegativeGrace)
	}
}

func TestSystemNegativeReturnsAtOnceWhenOthersFailed(t *testing.T) {
	q := newQuery(dns.Question{Name: "corp.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, false, false, true)
	start := time.Now()
	m, err := raceFakes(context.Background(), q, []fakeReply{{0, nxdomain(q), nil}, {10 * time.Millisecond, nil, errors.New("refused")}})
	if err != nil || m.Rcode != dns.RcodeNameError {
		t.Fatalf("%v %v", m, err)
	}
	if time.Since(start) >= systemNegativeGrace {
		t.Error("every server had replied, yet the negative answer waited for the grace")
	}
	// Positive after a failure still wins at once, and all failing stays a failure.
	if m, err := raceFakes(context.Background(), q, []fakeReply{{0, nil, errors.New("x")}, {5 * time.Millisecond, positive(q), nil}}); err != nil || len(m.Answer) != 1 {
		t.Errorf("positive after failure: %v %v", m, err)
	}
	if _, err := raceFakes(context.Background(), q, []fakeReply{{0, nil, errors.New("x")}, {0, nil, errors.New("y")}}); err == nil {
		t.Error("every server failing returned no error")
	}
}

func TestSystemPositiveWinsAtOnce(t *testing.T) {
	q := newQuery(dns.Question{Name: "corp.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, false, false, true)
	start := time.Now()
	m, err := raceFakes(context.Background(), q, []fakeReply{{0, positive(q), nil}, {10 * time.Second, nxdomain(q), nil}})
	if err != nil || len(m.Answer) != 1 || time.Since(start) > time.Second {
		t.Fatalf("%v %v after %v", m, err, time.Since(start))
	}
}

func TestSystemSingleServerUnchanged(t *testing.T) {
	q := newQuery(dns.Question{Name: "corp.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, false, false, true)
	start := time.Now()
	m, err := raceFakes(context.Background(), q, []fakeReply{{0, nxdomain(q), nil}})
	if err != nil || m.Rcode != dns.RcodeNameError || time.Since(start) >= systemNegativeGrace {
		t.Errorf("single server: %v %v after %v", m, err, time.Since(start))
	}
	boom := errors.New("boom")
	if _, err := raceFakes(context.Background(), q, []fakeReply{{0, nil, boom}}); !errors.Is(err, boom) {
		t.Errorf("single server error: %v", err)
	}
}

func TestSystemNegativeWaitEndsOnCancel(t *testing.T) {
	q := newQuery(dns.Question{Name: "corp.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, false, false, true)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(systemNegativeGrace / 3); cancel() }()
	start := time.Now()
	_, err := raceFakes(ctx, q, []fakeReply{{0, nxdomain(q), nil}, {10 * time.Second, positive(q), nil}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled wait: %v", err)
	}
	if time.Since(start) >= systemNegativeGrace {
		t.Error("cancellation did not end the wait")
	}
}

// End to end through the resolver: the first listed server (IPv4 loopback) says NXDOMAIN at once, the second (IPv6
// loopback, same port) has the company name a moment later.
func TestSystemResolverPrefersLateAnswerOverNXDOMAIN(t *testing.T) {
	wrong := startUDP(t)
	wrong.setScript(func(req *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeNameError)
		return m
	})
	_, port, _ := net.SplitHostPort(wrong.addr)
	pc, err := net.ListenPacket("udp6", "[::1]:"+port)
	if err != nil {
		t.Skip("no IPv6 loopback or the port is taken")
	}
	right := &answerer{}
	right.setScript(func(req *dns.Msg) *dns.Msg { time.Sleep(systemNegativeGrace / 3); return nil })
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(right.handle)}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })

	r := newTestResolver(Options{Servers: []Server{{Kind: System}}, System: func() ([]string, string, error) { return []string{"127.0.0.1", "::1"}, port, nil }})
	defer r.Close()
	if got := firstA(t, ask(t, r, "corp.test", dns.TypeA)); got != "192.0.2.1" {
		t.Errorf("answer %s", got)
	}
}
