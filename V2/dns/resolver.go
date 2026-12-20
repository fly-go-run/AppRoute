// Package dns is V2's name resolver: UDP, TCP, DNS-over-TLS and DNS-over-HTTPS upstreams, a bounded cache that merges
// concurrent identical queries, and the system's own resolvers re-read on demand. It knows nothing of rules, nodes or
// flows. How its sockets are made is the caller's: a Resolver built with a Dial reaches its servers only through that
// function, which is how a strict flow's lookups are kept on the flow's exit (the caller makes one Resolver per exit, so
// caches and connections never mix).
//
// Contract of Exchange, the single entry point everything else is built on:
//   - the reply carries the query's ID and question as asked, RA set, and the upstream's RCODE; NXDOMAIN and NODATA are
//     answers, SERVFAIL and REFUSED from an upstream are failures (the next upstream's answer is used, or an error returned);
//   - the upstream sees a fresh random ID, RD set and an OPT of our own (UDP size 1232, DO copied from the query); an upstream
//     that answers FORMERR or misplaces OPT is retried without EDNS unless DO is set. A successful fallback is
//     remembered briefly for that server. OPT never reaches the cache or the reply;
//   - a truncated UDP reply is asked again over TCP at the same address, and an unusable one is an error;
//   - answers are cached for the smallest TTL of the answer section, NXDOMAIN and NODATA for the SOA's negative TTL, never
//     longer than an hour; failures are not cached; the cache is bounded and evicts the least recently used;
//   - identical concurrent queries share one upstream round trip; it is cancelled when every caller gave up and bounded by
//     Options.Timeout otherwise;
//   - Reset closes every connection the resolver opened and forgets what it knew of the system's resolvers.
package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Kind is how a Server is spoken to.
type Kind uint8

const (
	UDP   Kind = iota + 1 // Addr is "host:port"
	TCP                   // Addr is "host:port"
	TLS                   // DNS over TLS; Addr is "host:port"
	HTTPS                 // DNS over HTTPS; Addr is the URL
	// System is the resolvers the operating system is configured with, read through Options.System.
	System
)

// Server is one upstream.
type Server struct {
	Kind Kind
	Addr string
	// ServerName is the name the certificate must carry (TLS, HTTPS); the host of Addr when empty.
	ServerName string
	// SkipVerify accepts any certificate. For tests and for servers the user explicitly trusts.
	SkipVerify bool
}

// Policy sends the queries for the names it matches to its own servers instead of the main ones. name is lower case
// without the trailing dot.
type Policy struct {
	Match   func(name string) bool
	Servers []Server
}

// DialFunc makes the sockets of a Resolver. network is "udp" or "tcp"; address is "host:port" with an IP literal or, when
// the Resolver has Bootstrap servers, a name the Resolver resolved first.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// SystemSource reads the operating system's resolvers: addresses as text (an IPv6 link-local one may carry its zone) and
// the port to ask them on.
type SystemSource func() (servers []string, port string, err error)

// SystemExchangeFunc handles a Kind==System query directly through a platform resolver (such as iOS's per-interface
// DNSServiceQueryRecord bound to the active physical interface). Returning ErrSystemExchangeFallback falls back to
// querying Options.System over UDP.
type SystemExchangeFunc func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error)

// Options configures a Resolver. The zero value of every field but Servers has a working default.
type Options struct {
	// Servers are asked in parallel; the first usable answer wins.
	Servers []Server
	Policy  []Policy
	// Bootstrap are UDP servers by IP literal that resolve the host names of Servers (a DoH host). Without them a server
	// must be given by IP: no name is ever resolved by anything the caller did not name.
	Bootstrap []Server
	// Dial makes every socket; nil dials directly. A Dial that cannot carry UDP makes UDP and System servers fail.
	Dial           DialFunc
	System         SystemSource
	SystemExchange SystemExchangeFunc
	// CacheSize bounds the cache in entries (4096).
	CacheSize int
	// Timeout bounds one lookup, retries across servers included (5 s).
	Timeout time.Duration
	// IPv6Wait is how long LookupIP waits for the AAAA answer once the A answer is in (100 ms).
	IPv6Wait time.Duration
	// Observe begins passive bookkeeping for each Exchange caller, including cache hits and callers sharing a flight.
	// It receives no query data. Neither callback may block on I/O; nil leaves queries unobserved.
	Observe QueryObserver
}

var (
	// ErrNoServers: nothing to ask (no server for the name, or the system has no resolver).
	ErrNoServers = errors.New("dns: no server to ask")
	// ErrNoAddress: the name exists but has no address of the family asked for, or does not exist.
	ErrNoAddress = errors.New("dns: no address")
	// ErrClosed: the Resolver was closed.
	ErrClosed = errors.New("dns: resolver closed")
	// ErrSystemExchangeFallback tells askSystem to fall back from Options.SystemExchange to Options.System.
	ErrSystemExchangeFallback = errors.New("dns: fall back to system server list")
	errBadQuery               = errors.New("dns: query must have exactly one question of class IN")
)

// Resolver is safe for concurrent use.
type Resolver struct {
	o       Options
	cache   *cache
	flights flightGroup
	conns   connSet
	boot    *Resolver     // nil without Bootstrap
	gen     atomic.Uint64 // bumped by Reset: an answer fetched under an older one is not cached
	genMu   sync.Mutex    // makes Reset's bump and fetch's check-and-put one step each, so no stale answer lands after a bump

	noEDNSUntil map[Server]time.Time // protected by genMu, scoped to this network

	mu     sync.Mutex
	ups    map[Server]upstream
	sys    systemList
	closed atomic.Bool

	// Counters for tests and measurements.
	sent atomic.Int64 // questions sent to an upstream (a retry counts again)
	hits atomic.Int64 // answers served from the cache
}

// New makes a Resolver.
func New(o Options) *Resolver {
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	if o.IPv6Wait <= 0 {
		o.IPv6Wait = 100 * time.Millisecond
	}
	r := &Resolver{o: o, cache: newCache(o.CacheSize), ups: map[Server]upstream{}}
	if len(o.Bootstrap) > 0 {
		r.boot = New(Options{Servers: o.Bootstrap, Dial: o.Dial, CacheSize: 256, Timeout: o.Timeout, IPv6Wait: o.IPv6Wait})
	}
	return r
}

// Sent is how many questions went to an upstream, Hits how many answers came from the cache.
func (r *Resolver) Sent() int64 { return r.sent.Load() }
func (r *Resolver) Hits() int64 { return r.hits.Load() }

// ClearCache forgets every cached answer.
func (r *Resolver) ClearCache() {
	r.cache.clear()
	if r.boot != nil {
		r.boot.ClearCache()
	}
}

// Reset closes every connection the Resolver opened, so the next query makes new ones (the network under them changed),
// and makes it read the system's resolvers again.
func (r *Resolver) Reset() {
	r.genMu.Lock()
	r.gen.Add(1)
	r.noEDNSUntil = nil
	r.genMu.Unlock()
	r.mu.Lock()
	ups := make([]upstream, 0, len(r.ups))
	for _, u := range r.ups {
		ups = append(ups, u)
	}
	r.sys = systemList{}
	r.mu.Unlock()
	for _, u := range ups {
		u.reset()
	}
	r.conns.closeAll()
	if r.boot != nil {
		r.boot.Reset()
	}
}

// Close resets the Resolver and refuses every later query.
func (r *Resolver) Close() {
	r.closed.Store(true)
	r.Reset()
	r.ClearCache()
	if r.boot != nil {
		r.boot.Close()
	}
}

// Exchange answers one query; see the package comment.
func (r *Resolver) Exchange(ctx context.Context, q *dns.Msg) (reply *dns.Msg, err error) {
	cacheHit := false
	if r.o.Observe != nil {
		began := time.Now()
		if complete := r.o.Observe(ctx); complete != nil {
			defer func() { complete(observeQuery(reply, err, cacheHit, time.Since(began))) }()
		}
	}
	if len(q.Question) != 1 || q.Question[0].Qclass != dns.ClassINET {
		return nil, errBadQuery
	}
	if err := r.err(); err != nil {
		return nil, err
	}
	k := keyOf(q)
	if m, age := r.cache.getRaw(k, time.Now()); m != nil {
		r.hits.Add(1)
		cacheHit = true
		return finishCached(m, age, q), nil
	}
	gen := r.gen.Load()
	m, err := r.flights.do(ctx, flightKey{k, gen}, r.o.Timeout, func(ctx context.Context) (*dns.Msg, error) { return r.fetch(ctx, k, q, gen) })
	if err != nil {
		return nil, err
	}
	return finish(m, q), nil
}

func (r *Resolver) err() error {
	if r.closed.Load() {
		return ErrClosed
	}
	return nil
}

// finish makes the reply to q from a message that may be shared: a private copy with q's ID, question and RD.
func finish(m *dns.Msg, q *dns.Msg) *dns.Msg {
	out := m.Copy()
	out.Id = q.Id
	out.Response, out.Opcode = true, dns.OpcodeQuery
	out.Question = []dns.Question{q.Question[0]}
	out.RecursionDesired, out.RecursionAvailable = q.RecursionDesired, true
	out.Authoritative, out.Truncated = false, false
	return out
}

func finishCached(m *dns.Msg, age uint32, q *dns.Msg) *dns.Msg {
	out := finish(m, q)
	ageTTL(out, age)
	return out
}

func (r *Resolver) fetch(ctx context.Context, k cacheKey, q *dns.Msg, gen uint64) (*dns.Msg, error) {
	servers := r.serversFor(q.Question[0].Name)
	if len(servers) == 0 {
		return nil, ErrNoServers
	}
	do := k.do
	m, err := r.race(ctx, len(servers), func(ctx context.Context, i int) (*dns.Msg, error) {
		if servers[i].Kind == System {
			return r.askSystem(ctx, q, do, gen)
		}
		return r.ask(ctx, servers[i], q, do, gen)
	})
	if err != nil {
		return nil, err
	}
	// A Reset since the question was asked means the network changed under it: the caller that waited gets the answer, the
	// cache does not keep it.
	r.genMu.Lock()
	if r.gen.Load() == gen {
		r.cache.put(k, m, time.Now())
	}
	r.genMu.Unlock()
	return m, nil
}

func (r *Resolver) serversFor(name string) []Server {
	if len(r.o.Policy) > 0 {
		n := strings.TrimSuffix(strings.ToLower(name), ".")
		for _, p := range r.o.Policy {
			if p.Match != nil && p.Match(n) {
				return p.Servers
			}
		}
	}
	return r.o.Servers
}

type rcodeError int

func (e rcodeError) Error() string { return "dns: server answered " + dns.RcodeToString[int(e)] }

const ednsFallbackTTL = 5 * time.Minute

var errMisplacedOPT = errors.New("dns: OPT outside additional section")

// Retry only the affected endpoint. EDNS carries DO, so a DNSSEC query must never be downgraded (RFC 6891 §6.2.2).
func (r *Resolver) ask(ctx context.Context, server Server, q *dns.Msg, do bool, gen uint64) (*dns.Msg, error) {
	u, err := r.upstream(server)
	if err != nil {
		return nil, err
	}
	if !do {
		r.genMu.Lock()
		until := r.noEDNSUntil[server]
		r.genMu.Unlock()
		if !until.IsZero() && time.Now().Before(until) {
			return r.askOnce(ctx, u, q, do, false)
		}
	}
	m, err := r.askOnce(ctx, u, q, do, true)
	if do || (err != errMisplacedOPT && err != rcodeError(dns.RcodeFormatError)) {
		return m, err
	}
	m, err = r.askOnce(ctx, u, q, do, false)
	if err == nil {
		r.genMu.Lock()
		if r.gen.Load() == gen {
			if r.noEDNSUntil == nil {
				r.noEDNSUntil = make(map[Server]time.Time)
			}
			r.noEDNSUntil[server] = time.Now().Add(ednsFallbackTTL)
		}
		r.genMu.Unlock()
	}
	return m, err
}

func (r *Resolver) askOnce(ctx context.Context, u upstream, q *dns.Msg, do, edns bool) (*dns.Msg, error) {
	wire := newQuery(q.Question[0], q.CheckingDisabled, do, edns)
	r.sent.Add(1)
	m, err := u.exchange(ctx, wire)
	if err != nil {
		return nil, err
	}
	return checkedReply(m)
}

func checkedReply(m *dns.Msg) (*dns.Msg, error) {
	// A misplaced OPT shifts section boundaries. Never treat the result as NODATA
	// or promote an address from Additional into the answer.
	for _, section := range [][]dns.RR{m.Answer, m.Ns} {
		for _, rr := range section {
			if rr.Header().Rrtype == dns.TypeOPT {
				return nil, errMisplacedOPT
			}
		}
	}
	if m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError {
		return nil, rcodeError(m.Rcode)
	}
	m.Extra = stripOPT(m.Extra)
	m.Id, m.Truncated = 0, false
	return m, nil
}

func stripOPT(rrs []dns.RR) []dns.RR {
	out := rrs[:0:0]
	for _, rr := range rrs {
		if rr.Header().Rrtype != dns.TypeOPT {
			out = append(out, rr)
		}
	}
	return out
}

// race runs call for each of n upstreams at once and returns the first success, cancelling the rest.
func (r *Resolver) race(ctx context.Context, n int, call func(ctx context.Context, i int) (*dns.Msg, error)) (*dns.Msg, error) {
	if n == 1 {
		return call(ctx, 0)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		m   *dns.Msg
		err error
	}
	ch := make(chan result, n)
	for i := 0; i < n; i++ {
		go func() {
			m, err := call(ctx, i)
			ch <- result{m, err}
		}()
	}
	var first error
	for i := 0; i < n; i++ {
		select {
		case res := <-ch:
			if res.err == nil {
				return res.m, nil
			}
			if first == nil {
				first = res.err
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, fmt.Errorf("dns: every server failed: %w", first)
}

// ---- addresses ----

// Family selects the record types LookupIP asks for.
type Family uint8

const (
	Any Family = iota // A and AAAA, IPv4 first
	V4
	V6
)

// LookupIP resolves a host name. For Any it asks A and AAAA at once and, once A is in, waits only IPv6Wait for AAAA; if A
// failed or is empty it waits for AAAA as long as the context allows.
func (r *Resolver) LookupIP(ctx context.Context, host string, f Family) ([]netip.Addr, error) {
	switch f {
	case V4:
		return r.lookup(ctx, host, dns.TypeA)
	case V6:
		return r.lookup(ctx, host, dns.TypeAAAA)
	}
	v4, hit4, err4 := r.lookupCached(ctx, host, dns.TypeA)
	if hit4 && err4 != nil && !errors.Is(err4, ErrNoAddress) {
		return nil, err4
	}
	v6c, hit6, err6 := r.lookupCached(ctx, host, dns.TypeAAAA)
	if hit6 && err6 != nil && !errors.Is(err6, ErrNoAddress) {
		if hit4 && err4 == nil {
			return v4, nil
		}
		return nil, err6
	}
	if hit4 && hit6 {
		if err4 == nil {
			return append(v4, v6c...), nil
		}
		if err6 == nil {
			return v6c, nil
		}
		return nil, err4
	}
	type result struct {
		ips []netip.Addr
		err error
	}
	v6 := make(chan result, 1)
	if hit6 {
		v6 <- result{v6c, err6}
	} else {
		go func() {
			ips, err := r.lookup(ctx, host, dns.TypeAAAA)
			v6 <- result{ips, err}
		}()
	}
	var err error
	if !hit4 {
		v4, err = r.lookup(ctx, host, dns.TypeA)
	} else {
		err = err4
	}
	if err == nil {
		select {
		case res := <-v6:
			v4 = append(v4, res.ips...)
			return v4, nil
		default:
		}
		t := time.NewTimer(r.o.IPv6Wait)
		defer t.Stop()
		select {
		case res := <-v6:
			v4 = append(v4, res.ips...)
		case <-t.C:
		}
		return v4, nil
	}
	select {
	case res := <-v6:
		if res.err == nil {
			return res.ips, nil
		}
	case <-ctx.Done():
	}
	return nil, err
}

func (r *Resolver) lookupCached(ctx context.Context, host string, qtype uint16) (ips []netip.Addr, hit bool, err error) {
	if err := r.err(); err != nil {
		return nil, true, err
	}
	k := cacheKey{name: strings.ToLower(dns.Fqdn(host)), qtype: qtype, class: dns.ClassINET}
	msg, _ := r.cache.getRaw(k, time.Now())
	if msg == nil {
		return nil, false, nil
	}
	r.hits.Add(1)
	if r.o.Observe != nil {
		began := time.Now()
		if complete := r.o.Observe(ctx); complete != nil {
			complete(observeQuery(msg, nil, true, time.Since(began)))
		}
	}
	ips = AddrsOf(msg)
	if len(ips) == 0 {
		return nil, true, ErrNoAddress
	}
	return ips, true, nil
}

func (r *Resolver) lookup(ctx context.Context, host string, qtype uint16) ([]netip.Addr, error) {
	if ips, hit, err := r.lookupCached(ctx, host, qtype); hit {
		return ips, err
	}
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(host), qtype)
	m, err := r.Exchange(ctx, q)
	if err != nil {
		return nil, err
	}
	ips := AddrsOf(m)
	if len(ips) == 0 {
		return nil, ErrNoAddress
	}
	return ips, nil
}

// AddrsOf is the A and AAAA addresses of an answer, in order.
func AddrsOf(m *dns.Msg) []netip.Addr {
	var ips []netip.Addr
	for _, rr := range m.Answer {
		var ip netip.Addr
		switch a := rr.(type) {
		case *dns.A:
			ip, _ = netip.AddrFromSlice(a.A)
		case *dns.AAAA:
			ip, _ = netip.AddrFromSlice(a.AAAA)
		}
		if ip.IsValid() {
			ips = append(ips, ip.Unmap())
		}
	}
	return ips
}
