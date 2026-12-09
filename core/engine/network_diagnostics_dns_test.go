package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	V2DNS "github.com/fly-go-run/AppRoute/V2/dns"
	"github.com/miekg/dns"
)

func isolatedDNSDiagnostics(generation uint64) *networkDiagnosticRun {
	return &networkDiagnosticRun{id: 123, generation: generation, began: time.Now(), connectivity: "online",
		queue: make(chan Event, diagnosticQueueLimit)}
}

func flushDNSDiagnosticValues(d *networkDiagnosticRun, at time.Time) []NetworkDiagnostic {
	d.mu.Lock()
	d.flushDNSLocked(at, at.Sub(d.began).Milliseconds())
	d.mu.Unlock()
	var values []NetworkDiagnostic
	for {
		select {
		case event := <-d.queue:
			values = append(values, *event.Diagnostic)
		default:
			return values
		}
	}
}

func TestDNSDiagnosticPendingCompletionAndBound(t *testing.T) {
	d := isolatedDNSDiagnostics(4)
	ctx := withDiagnosticOwner(context.Background(), d)
	begin := observeDNS("direct")
	first := begin(ctx)
	values := flushDNSDiagnosticValues(d, time.Now().Add(2*time.Second))
	if len(values) != 1 || values[0].DNSRole != "direct" || values[0].DNS.Started != 1 || values[0].DNS.Pending != 1 || values[0].DNS.OldestPendingMs < 2000 {
		t.Fatalf("pending: %+v", values)
	}
	first(V2DNS.QueryObservation{Result: V2DNS.QueryNXDomain, CacheHit: true, Elapsed: 12 * time.Millisecond})
	first(V2DNS.QueryObservation{Result: V2DNS.QueryTimeout}) // a duplicate completion cannot count twice
	values = flushDNSDiagnosticValues(d, time.Now())
	if len(values) != 1 || values[0].DNS.Completed != 1 || values[0].DNS.Pending != 0 || values[0].DNS.CacheHits != 1 || values[0].DNS.NXDomain != 1 || values[0].DNS.Timeouts != 0 || values[0].DNS.ElapsedSumMs != 12 {
		t.Fatalf("completed: %+v", values)
	}
	if values := flushDNSDiagnosticValues(d, time.Now()); len(values) != 0 {
		t.Fatal("idle resolver emitted a redundant heartbeat")
	}
	finish := make([]func(V2DNS.QueryObservation), 0, diagnosticDNSLimit)
	for range diagnosticDNSLimit {
		finish = append(finish, begin(ctx))
	}
	if excess := begin(ctx); excess != nil {
		t.Fatal("tracking limit admitted another token")
	}
	values = flushDNSDiagnosticValues(d, time.Now())
	if len(values) != 1 || values[0].DNS.Started != diagnosticDNSLimit || values[0].DNS.Pending != diagnosticDNSLimit || values[0].DNS.TrackingDrops != 1 || values[0].DroppedEvents != 0 {
		t.Fatalf("bounded tracking: %+v", values)
	}
	for _, done := range finish {
		done(V2DNS.QueryObservation{Result: V2DNS.QueryCancelled})
	}
	if d.dns.pending != 0 {
		t.Fatalf("pending entries leaked: %d", d.dns.pending)
	}
}

func TestDNSDiagnosticRunAndGenerationIsolation(t *testing.T) {
	old := isolatedDNSDiagnostics(1)
	next := isolatedDNSDiagnostics(2)
	previous := activeDiagnostics.Swap(next)
	t.Cleanup(func() { activeDiagnostics.Store(previous) })
	begin := observeDNS("direct")
	bound := withDiagnosticOwner(context.Background(), old)
	stale := begin(bound)
	old.mu.Lock()
	old.generation++
	old.mu.Unlock()
	stale(V2DNS.QueryObservation{Result: V2DNS.QueryTimeout, Elapsed: time.Second})
	v := flushDNSDiagnosticValues(old, time.Now())[0].DNS
	if v.Completed != 1 || v.Pending != 0 || v.StaleCompletions != 1 || v.Timeouts != 0 || v.Errors != 0 {
		t.Fatalf("old network counted as new failure: %+v", v)
	}
	late := begin(bound)
	old.mu.Lock()
	old.stopped.Store(true)
	old.mu.Unlock()
	late(V2DNS.QueryObservation{Result: V2DNS.QueryNoError})
	if old.dns.pending != 0 || next.dns.pending != 0 || next.dns.roles[1].counters != (DNSDiagnosticCounters{}) {
		t.Fatal("old run completed into replacement counters")
	}
	if begin(bound) != nil || begin(withDiagnosticOwner(context.Background(), nil)) != nil {
		t.Fatal("ended/explicitly absent owner fell back into active run")
	}
	fresh := begin(context.Background())
	if fresh == nil {
		t.Fatal("unbound operation did not capture active run")
	}
	fresh(V2DNS.QueryObservation{Result: V2DNS.QueryNoError, NoData: true})
	v = flushDNSDiagnosticValues(next, time.Now())[0].DNS
	if v.NoError != 1 || v.NoData != 1 {
		t.Fatalf("new query: %+v", v)
	}
}

func TestDNSDiagnosticConcurrentCompletionsAndPrivacy(t *testing.T) {
	d := isolatedDNSDiagnostics(1)
	ctx := withDiagnosticOwner(context.Background(), d)
	begin := observeDNS("private-node.example") // unrecognized free text becomes the fixed unknown role
	var wg sync.WaitGroup
	for range 100 {
		done := begin(ctx)
		wg.Add(1)
		go func() {
			defer wg.Done()
			done(V2DNS.QueryObservation{Result: V2DNS.QueryError})
		}()
	}
	wg.Wait()
	values := flushDNSDiagnosticValues(d, time.Now())
	if len(values) != 1 || values[0].DNSRole != "unknown" || values[0].DNS.Errors != 100 || values[0].DNS.Completed != 100 || values[0].DNS.Pending != 0 {
		t.Fatalf("concurrent accounting: %+v", values)
	}
	wire, err := json.Marshal(values)
	if err != nil || strings.Contains(string(wire), "private") || strings.Contains(string(wire), "address") || strings.Contains(string(wire), "host") {
		t.Fatalf("diagnostic wire: %s/%v", wire, err)
	}
}

func TestDNSDiagnosticRejectedUpstreamRcodes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rcode int
	}{
		{"servfail", dns.RcodeServerFailure},
		{"refused", dns.RcodeRefused},
		{"formerr", dns.RcodeFormatError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ready := make(chan struct{})
			server := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(ready) },
				Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
					m := new(dns.Msg)
					m.SetRcode(q, tc.rcode)
					_ = w.WriteMsg(m)
				})}
			served := make(chan error, 1)
			go func() { served <- server.ActivateAndServe() }()
			t.Cleanup(func() {
				_ = server.Shutdown()
				_ = pc.Close()
				<-served
			})
			select {
			case <-ready:
			case <-time.After(time.Second):
				t.Fatal("local DNS fixture did not start")
			}
			d := isolatedDNSDiagnostics(1)
			r := V2DNS.New(V2DNS.Options{
				Servers: []V2DNS.Server{{Kind: V2DNS.UDP, Addr: pc.LocalAddr().String()}},
				Timeout: time.Second, Observe: observeDNS("direct"),
			})
			t.Cleanup(r.Close)
			ctx := withDiagnosticOwner(context.Background(), d)
			q := new(dns.Msg)
			q.SetQuestion("private.example.", dns.TypeA)
			for range 2 {
				m, err := r.Exchange(ctx, q)
				if m != nil || err == nil {
					t.Fatalf("rejected upstream reply changed Exchange behavior: %v/%v", m, err)
				}
			}
			values := flushDNSDiagnosticValues(d, time.Now())
			if len(values) != 1 {
				t.Fatalf("windows: %+v", values)
			}
			v := values[0].DNS
			if v.Started != 2 || v.Completed != 2 || v.Pending != 0 || v.CacheHits != 0 || v.Errors != 0 || v.NoError != 0 || v.NoData != 0 {
				t.Fatalf("terminal accounting: %+v", v)
			}
			want := DNSDiagnosticCounters{}
			switch tc.rcode {
			case dns.RcodeServerFailure:
				want.Servfail = 2
			case dns.RcodeRefused:
				want.Refused = 2
			default:
				want.OtherResponses = 2
			}
			if v.Servfail != want.Servfail || v.Refused != want.Refused || v.OtherResponses != want.OtherResponses {
				t.Fatalf("RCODE classification: %+v", v)
			}
			wantSent := int64(2)
			if tc.rcode == dns.RcodeFormatError {
				wantSent = 4 // the existing EDNS fallback still sends twice per Exchange
			}
			if r.Sent() != wantSent {
				t.Fatalf("upstream/cache behavior changed: sent=%d, want %d", r.Sent(), wantSent)
			}
		})
	}
}

func TestDNSDiagnosticNativeRolesCaptureRunWhenQueryBegins(t *testing.T) {
	oldDial := dnsDial
	dnsDial = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("private upstream failure")
	}
	t.Cleanup(func() { dnsDial = oldDial })
	previous := activeDiagnostics.Swap(nil)
	t.Cleanup(func() { activeDiagnostics.Store(previous) })
	set, err := newDNSSetFromConfig(dnsConfig{Main: []V2DNS.Server{{Kind: V2DNS.UDP, Addr: "127.0.0.1:1"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer set.close()
	// Native resolvers were constructed before diagnostics began. Their observers must not retain that nil owner.
	d := isolatedDNSDiagnostics(1)
	activeDiagnostics.Store(d)
	for _, resolver := range set.all() {
		q := new(dns.Msg)
		q.SetQuestion("private.example.", dns.TypeA)
		if _, err := resolver.Exchange(context.Background(), q); err == nil {
			t.Fatal("fixture should return its transport error")
		}
	}
	values := flushDNSDiagnosticValues(d, time.Now())
	roles := map[string]bool{}
	for _, value := range values {
		roles[value.DNSRole] = true
		if value.DNS.Started != 1 || value.DNS.Completed != 1 || value.DNS.Errors != 1 {
			t.Fatalf("native role counts: %+v", value.DNS)
		}
	}
	for _, role := range []string{"plain", "direct", "bootstrap", "domestic"} {
		if !roles[role] {
			t.Fatalf("missing native resolver role %q: %v", role, roles)
		}
	}
}
