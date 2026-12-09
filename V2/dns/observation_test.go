package dns

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type observationUpstream struct {
	call func(context.Context, *query) (*dns.Msg, error)
}

func (u observationUpstream) exchange(ctx context.Context, q *query) (*dns.Msg, error) {
	return u.call(ctx, q)
}
func (observationUpstream) reset() {}

func observedResolver(t *testing.T, observe QueryObserver, call func(context.Context, *query) (*dns.Msg, error)) *Resolver {
	t.Helper()
	server := Server{Kind: UDP, Addr: "127.0.0.1:1"}
	r := New(Options{Servers: []Server{server}, Observe: observe, Timeout: 100 * time.Millisecond})
	r.ups[server] = observationUpstream{call: call}
	t.Cleanup(r.Close)
	return r
}

func TestQueryObservationClassifiesRepliesWithoutChangingThem(t *testing.T) {
	for _, tc := range []struct {
		name   string
		rcode  int
		answer bool
		result QueryResult
		noData bool
	}{
		{"positive", dns.RcodeSuccess, true, QueryNoError, false},
		{"nodata", dns.RcodeSuccess, false, QueryNoError, true},
		{"nxdomain", dns.RcodeNameError, false, QueryNXDomain, false},
		// The resolver's existing upstream policy converts these into errors. Observation must not revive the message.
		{"servfail-is-error", dns.RcodeServerFailure, false, QueryServfail, false},
		{"refused-is-error", dns.RcodeRefused, false, QueryRefused, false},
		{"formerr-is-error", dns.RcodeFormatError, false, QueryOtherResponse, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var seen []QueryObservation
			call := func(_ context.Context, q *query) (*dns.Msg, error) {
				m := nodata(q)
				m.Rcode = tc.rcode
				if tc.answer {
					m = positive(q)
				}
				return m, nil
			}
			observed := observedResolver(t, func(context.Context) func(QueryObservation) {
				return func(o QueryObservation) { seen = append(seen, o) }
			}, call)
			plain := observedResolver(t, nil, call)
			q := query1("private.example", dns.TypeA, 123)
			a, ae := observed.Exchange(context.Background(), q)
			b, be := plain.Exchange(context.Background(), q)
			if (ae == nil) != (be == nil) || (a == nil) != (b == nil) || a != nil && a.String() != b.String() {
				t.Fatalf("observation changed answer: observed=%v/%v plain=%v/%v", a, ae, b, be)
			}
			if len(seen) != 1 || seen[0].Result != tc.result || seen[0].NoData != tc.noData || seen[0].CacheHit || seen[0].Elapsed < 0 {
				t.Fatalf("observation: %+v", seen)
			}
		})
	}
}

func TestQueryObservationIncludesCacheHitsAndMalformedCalls(t *testing.T) {
	var seen []QueryObservation
	var calls atomic.Int32
	r := observedResolver(t, func(context.Context) func(QueryObservation) {
		return func(o QueryObservation) { seen = append(seen, o) }
	}, func(_ context.Context, q *query) (*dns.Msg, error) {
		calls.Add(1)
		m := nxdomain(q)
		m.Ns = []dns.RR{soa("example.", 600, 600)}
		return m, nil
	})
	for range 2 {
		m, err := r.Exchange(context.Background(), query1("private.example", dns.TypeA, 7))
		if err != nil || m.Rcode != dns.RcodeNameError {
			t.Fatalf("%v/%v", m, err)
		}
	}
	_, _ = r.Exchange(context.Background(), new(dns.Msg))
	if calls.Load() != 1 || r.Hits() != 1 || len(seen) != 3 || seen[0].CacheHit || !seen[1].CacheHit || seen[1].Result != QueryNXDomain || seen[2].Result != QueryMalformed {
		t.Fatalf("calls=%d hits=%d observations=%+v", calls.Load(), r.Hits(), seen)
	}
}

func TestQueryObservationTimeoutCancellationAndTypedErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want QueryResult
	}{
		{"deadline", context.DeadlineExceeded, QueryTimeout},
		{"cancel", context.Canceled, QueryCancelled},
		{"network-timeout", &net.DNSError{IsTimeout: true}, QueryTimeout},
		{"wrapped-servfail", errors.Join(errors.New("private error text"), rcodeError(dns.RcodeServerFailure)), QueryServfail},
		{"cancel-before-rcode", errors.Join(rcodeError(dns.RcodeRefused), context.Canceled), QueryCancelled},
		{"deadline-before-rcode", errors.Join(rcodeError(dns.RcodeRefused), context.DeadlineExceeded), QueryTimeout},
		{"network-timeout-before-rcode", errors.Join(rcodeError(dns.RcodeRefused), &net.DNSError{IsTimeout: true}), QueryTimeout},
		{"other", errors.New("private error text"), QueryError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got QueryObservation
			r := observedResolver(t, func(context.Context) func(QueryObservation) { return func(o QueryObservation) { got = o } },
				func(context.Context, *query) (*dns.Msg, error) { return nil, tc.err })
			_, _ = r.Exchange(context.Background(), query1("private.example", dns.TypeA, 1))
			if got.Result != tc.want {
				t.Fatalf("%+v", got)
			}
		})
	}
}

func waitFlightCallers(t *testing.T, r *Resolver, count int) {
	t.Helper()
	deadline := time.After(time.Second)
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		r.flights.mu.Lock()
		found := false
		for _, f := range r.flights.m {
			found = found || f.waiters == count
		}
		r.flights.mu.Unlock()
		if found {
			return
		}
		select {
		case <-tick.C:
		case <-deadline:
			t.Fatalf("no shared flight with %d callers", count)
		}
	}
}

func TestQueryObservationSharedFlightPreservesOwnerWithoutCallerCancellation(t *testing.T) {
	type ownerKey struct{}
	for _, deadline := range []bool{false, true} {
		t.Run(map[bool]string{false: "cancel", true: "deadline"}[deadline], func(t *testing.T) {
			started := make(chan context.Context, 1)
			release := make(chan struct{})
			observed := make(chan struct {
				owner string
				value QueryObservation
			}, 2)
			r := observedResolver(t, func(ctx context.Context) func(QueryObservation) {
				owner := ctx.Value(ownerKey{}).(string)
				return func(o QueryObservation) {
					observed <- struct {
						owner string
						value QueryObservation
					}{owner, o}
				}
			}, func(ctx context.Context, q *query) (*dns.Msg, error) {
				started <- ctx
				select {
				case <-release:
					return positive(q), nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			})
			r.o.Timeout = time.Second
			base := context.WithValue(context.Background(), ownerKey{}, "first")
			var first context.Context
			var cancel context.CancelFunc
			if deadline {
				first, cancel = context.WithTimeout(base, 40*time.Millisecond)
			} else {
				first, cancel = context.WithCancel(base)
			}
			defer cancel()
			firstDone, secondDone := make(chan error, 1), make(chan error, 1)
			go func() { _, err := r.Exchange(first, query1("same.example", dns.TypeA, 1)); firstDone <- err }()
			upstream := <-started
			if upstream.Value(ownerKey{}) != "first" {
				t.Fatal("shared flight lost observation owner")
			}
			go func() {
				_, err := r.Exchange(context.WithValue(context.Background(), ownerKey{}, "second"), query1("same.example", dns.TypeA, 2))
				secondDone <- err
			}()
			waitFlightCallers(t, r, 2)
			if !deadline {
				cancel()
			}
			if err := <-firstDone; err == nil {
				t.Fatal("first caller did not leave")
			}
			if upstream.Err() != nil {
				t.Fatalf("first caller cancelled the other caller's flight: %v", upstream.Err())
			}
			close(release)
			if err := <-secondDone; err != nil {
				t.Fatal(err)
			}
			results := map[string]QueryObservation{}
			for range 2 {
				x := <-observed
				results[x.owner] = x.value
			}
			want := QueryCancelled
			if deadline {
				want = QueryTimeout
			}
			if results["first"].Result != want || results["second"].Result != QueryNoError || results["second"].CacheHit || r.Sent() != 1 {
				t.Fatalf("observations=%+v sent=%d", results, r.Sent())
			}
		})
	}
}

func TestQueryObservationResetSeparatesFlightOwner(t *testing.T) {
	type ownerKey struct{}
	firstStarted := make(chan struct{})
	release := make(chan struct{})
	r := observedResolver(t, nil, func(ctx context.Context, q *query) (*dns.Msg, error) {
		if ctx.Value(ownerKey{}) == "old" {
			close(firstStarted)
			<-release
			return positive(q), nil
		}
		m := nxdomain(q)
		m.Ns = []dns.RR{soa("example.", 60, 60)}
		return m, nil
	})
	oldDone := make(chan struct{})
	go func() {
		_, _ = r.Exchange(context.WithValue(context.Background(), ownerKey{}, "old"), query1("same.example", dns.TypeA, 1))
		close(oldDone)
	}()
	<-firstStarted
	r.Reset()
	m, err := r.Exchange(context.WithValue(context.Background(), ownerKey{}, "new"), query1("same.example", dns.TypeA, 2))
	if err != nil || m.Rcode != dns.RcodeNameError {
		t.Fatalf("new generation joined old owner's flight: %v/%v", m, err)
	}
	close(release)
	<-oldDone
	cached, err := r.Exchange(context.Background(), query1("same.example", dns.TypeA, 3))
	if err != nil || cached.Rcode != dns.RcodeNameError {
		t.Fatalf("old owner overwrote new generation cache: %v/%v", cached, err)
	}
}

func TestLookupIPCacheFastPathAndSessionCache(t *testing.T) {
	var calls atomic.Int32
	var observed atomic.Int32
	r := observedResolver(t, func(context.Context) func(QueryObservation) {
		return func(o QueryObservation) {
			if o.CacheHit {
				observed.Add(1)
			}
		}
	}, func(_ context.Context, q *query) (*dns.Msg, error) {
		calls.Add(1)
		m := new(dns.Msg)
		m.SetReply(&dns.Msg{Question: []dns.Question{q.q}})
		switch q.q.Qtype {
		case dns.TypeA:
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.10").To4()}}
		case dns.TypeAAAA:
			m.Answer = []dns.RR{&dns.AAAA{Hdr: dns.RR_Header{Name: q.q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8::10")}}
		}
		return m, nil
	})
	// Prime both A and AAAA.
	ips, err := r.LookupIP(context.Background(), "cached.example", Any)
	if err != nil || len(ips) != 2 || calls.Load() != 2 {
		t.Fatalf("prime: ips=%v err=%v calls=%d", ips, err, calls.Load())
	}
	// Cached hit: zero upstream calls, both families returned, hits and observer updated.
	ips, err = r.LookupIP(context.Background(), "cached.example", Any)
	if err != nil || len(ips) != 2 || !ips[0].Is4() || !ips[1].Is6() {
		t.Fatalf("cached Any: ips=%v err=%v", ips, err)
	}
	if calls.Load() != 2 || r.Hits() != 2 || observed.Load() != 2 {
		t.Fatalf("calls=%d hits=%d observed=%d, want 2/2/2", calls.Load(), r.Hits(), observed.Load())
	}
	// V4-only cached hit.
	v4, err := r.LookupIP(context.Background(), "cached.example", V4)
	if err != nil || len(v4) != 1 || !v4[0].Is4() || calls.Load() != 2 || r.Hits() != 3 {
		t.Fatalf("cached V4: ips=%v err=%v calls=%d hits=%d", v4, err, calls.Load(), r.Hits())
	}
	// Closed resolver refuses even cached names.
	r.Close()
	if _, err := r.LookupIP(context.Background(), "cached.example", Any); !errors.Is(err, ErrClosed) {
		t.Fatalf("after Close: %v, want ErrClosed", err)
	}

	// Verify TLS ClientSessionCache is configured on both DoH and DoT upstreams.
	u, err := New(Options{}).upstream(Server{Kind: TLS, Addr: "1.1.1.1:853"})
	if err != nil {
		t.Fatal(err)
	}
	if su, ok := u.(*streamUpstream); !ok || su.tls == nil || su.tls.ClientSessionCache == nil {
		t.Fatalf("DoT upstream missing TLS ClientSessionCache: %#v", u)
	}
	du, err := New(Options{}).upstream(Server{Kind: HTTPS, Addr: "https://1.1.1.1/dns-query"})
	if err != nil {
		t.Fatal(err)
	}
	if doh, ok := du.(*dohUpstream); !ok {
		t.Fatalf("unexpected DoH type %T", du)
	} else if tr, ok := doh.client.Transport.(*http.Transport); !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.ClientSessionCache == nil {
		t.Fatalf("DoH upstream missing TLS ClientSessionCache")
	}
}

func BenchmarkLookupIPCached(b *testing.B) {
	server := Server{Kind: UDP, Addr: "127.0.0.1:1"}
	r := New(Options{Servers: []Server{server}})
	r.ups[server] = observationUpstream{call: func(_ context.Context, q *query) (*dns.Msg, error) {
		m := new(dns.Msg)
		m.SetReply(&dns.Msg{Question: []dns.Question{q.q}})
		if q.q.Qtype == dns.TypeA {
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 3600}, A: net.ParseIP("192.0.2.10").To4()}}
		} else {
			m.Answer = []dns.RR{&dns.AAAA{Hdr: dns.RR_Header{Name: q.q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 3600}, AAAA: net.ParseIP("2001:db8::10")}}
		}
		return m, nil
	}}
	defer r.Close()
	if _, err := r.LookupIP(context.Background(), "bench.example", Any); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := r.LookupIP(context.Background(), "bench.example", Any); err != nil {
			b.Fatal(err)
		}
	}
}
