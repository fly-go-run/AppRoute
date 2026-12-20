package dispatch

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/fly-go-run/AppRoute/V2/exit"
	"github.com/fly-go-run/AppRoute/V2/rule"
)

// Dispatcher serves flows. It is safe for concurrent use; one is made per core run.
type Dispatcher struct {
	o     Options
	skips sniffSkips
	match sync.Pool // *matchState
}

// New makes a Dispatcher. Source is required; a missing Observer drops the events, a missing DialTimeout is 5 s, a
// missing DirectTimeout is DialTimeout.
func New(o Options) *Dispatcher {
	if o.DialTimeout <= 0 {
		o.DialTimeout = 5 * time.Second
	}
	if o.DirectTimeout <= 0 {
		o.DirectTimeout = o.DialTimeout
	}
	if o.LookupTimeout <= 0 {
		o.LookupTimeout = 5 * time.Second
	}
	if o.Observer == nil {
		o.Observer = nopObserver{}
	}
	d := &Dispatcher{o: o}
	d.match.New = func() any {
		st := &matchState{d: d}
		st.rm.Resolve = st.resolve
		return st
	}
	return d
}

type nopObserver struct{}

func (nopObserver) Established(*Flow, *Established) Tracker { return nopTracker{} }
func (nopObserver) Failed(*Flow, *Failed)                   {}

type nopTracker struct{}

func (nopTracker) AddUp(int64)   {}
func (nopTracker) AddDown(int64) {}
func (nopTracker) Close() error  { return nil }

var emptyFirstPacket FirstPacket

// Serve runs one flow to its end and closes its app side. It returns when the connection is over (or never was).
func (d *Dispatcher) Serve(f *Flow) {
	pc := newPeekConn(f.Conn)
	defer func() {
		pc.release()
		_ = f.Conn.Close()
	}()
	m := &f.Meta
	cfg := d.o.Source.Current()
	if cfg == nil {
		d.o.Observer.Failed(f, &Failed{Kind: KindUnknown})
		return
	}

	// 1. Names the engine knows: fake IPs and the hosts table.
	d.restoreNames(m, cfg)

	// 2. Sniff TLS SNI / HTTP Host when the flow has no app-supplied name (including heuristic real-IP reverse
	// mappings, which can collide on shared CDN IPs), unless it goes where a rewrite would do harm.
	if d.CanSniffTCP(*m) {
		if host, ok := d.sniff(pc, m); ok {
			m.SniffHost, m.Host, m.IP, m.Via = host, host, netip.Addr{}, NameSniffed
		}
	}

	// 3. A fake IP that nobody could turn back into its name is not an address of anything: never dial it.
	if m.Host == "" && m.IP.IsValid() && m.names != nil && m.names.IsFake(m.IP) {
		d.o.Observer.Failed(f, &Failed{Kind: KindDNS, Reason: ReasonFakeIPMissing})
		return
	}

	// 3b. Re-evaluate destination-based policy flags (e.g. strict domains, node bypass) now that names are known.
	if d.o.PrepareFlow != nil {
		d.o.PrepareFlow(m)
	}

	// 4. The rules, and the exit they name, from one published configuration.
	rt, err := d.route(f, rule.TCP, cfg)
	if err != nil {
		d.o.Observer.Failed(f, &Failed{Kind: KindUnknown})
		return
	}
	ri := rt.info

	// 5. Strict: the plain case fails before any attempt. The exit's own DIRECT dial refuses too, which is what makes
	// the rule hold for groups, retries and chains; this only saves the attempt.
	if rt.exit.Kind() == exit.KindDirect && d.strictRefuses(m) {
		d.o.Observer.Failed(f, &Failed{Rule: ri.Type, Payload: ri.Payload, Chain: exit.PredictChain(rt.exit, exit.TCP), Kind: KindStrictDirect})
		return
	}

	// 6. The first bytes of the stream are read while the exit dials; a client that speaks first has usually written by
	// the time the exit wants them. DIRECT and REJECT never inspect FirstPacket, so skip spawning a peek goroutine.
	fp := &emptyFirstPacket
	if k := rt.exit.Kind(); k != exit.KindDirect && k != exit.KindReject {
		fp = &FirstPacket{}
		pc.startPeek(fp)
		defer pc.stopPeek(fp)
	}

	// 7. Dial.
	start := time.Now()
	res, err := d.dial(f, rt.exit, fp)
	if err != nil {
		fail := &Failed{Rule: ri.Type, Payload: ri.Payload, Chain: exit.PredictChain(rt.exit, exit.TCP), Elapsed: time.Since(start), Kind: KindUnknown}
		var de *DialError
		if errors.As(err, &de) {
			fail.Kind, fail.Reason = de.Kind, de.Reason
		}
		d.o.Observer.Failed(f, fail)
		return
	}

	// 8. Connected. The bytes the exit wrote of the first packet leave the stream; the peek ends; the relay takes over.
	pc.stopPeek(fp)
	consumed := min(res.Consumed, len(pc.buffered()))
	pc.discard(consumed)
	s := &session{app: pc, remote: res.Conn}
	s.tr = d.o.Observer.Established(f, &Established{
		Rule: ri.Type, Payload: ri.Payload, Chain: res.Chain, Entry: res.Entry,
		Initial: int64(consumed), Remote: res.Conn, Kill: s.kill,
	})
	if s.tr == nil {
		s.tr = nopTracker{}
	}
	s.run()
}

// CanSniffTCP reports whether the flow is eligible for Host or SNI extraction.
// A fast-path routing decision must leave these flows to Serve for the full rule match.
func (d *Dispatcher) CanSniffTCP(m Meta) bool {
	return (m.Host == "" || m.Via == NameMapping) && sniffProtoFor(m.Port) != protoNone &&
		d.o.Sniff.Active != nil && d.o.Sniff.Active() &&
		(!m.IP.IsValid() || d.o.Sniff.Skip == nil || !d.o.Sniff.Skip(m.IP))
}

// strictRefuses says a strict flow must not take the DIRECT exit: anything but a local-network address given as an
// address (a name is resolved somewhere, and where it ends up is the rules' business), and not a DNS query. A name the
// hosts table gives an address is dialled by that address, so it is judged by it, as the exit's own dial does.
func (d *Dispatcher) strictRefuses(m *Meta) bool {
	if !m.Strict {
		return false
	}
	dst := d.tcpDest(m)
	return dst.Strict
}

// tcpDest is the TCP destination as the exits get it. A name the hosts table answers is dialled by that address, as an
// address: the exit never resolves it, and the strict judgement is made on the address the exit will dial (looked up once,
// so a name with several addresses cannot be judged on one and dialled on another). A name sniffed from a flow the app
// opened by a real address carries that address as AppAddr, for DIRECT to dial first (SN1); Meta.IP is not it, since a
// rule's lookup may have written the name's address there.
func (d *Dispatcher) tcpDest(m *Meta) exit.Dest {
	dst := exit.Dest{Host: m.Host, IP: m.IP, Port: m.Port, Zone: m.Zone, SystemAddr: m.SystemAddr}
	if m.Host != "" && m.names != nil {
		if ip, ok := m.names.HostAddr(m.Host); ok && !m.names.IsFake(ip) {
			dst.Host, dst.IP = "", ip
		}
	}
	if dst.Host != "" && m.Via == NameSniffed && m.OpenHost == "" && m.OpenIP.IsValid() &&
		(m.names == nil || !m.names.IsFake(m.OpenIP)) {
		dst.AppAddr = m.OpenIP
	}
	if m.Strict {
		dst.Strict = dst.Host != "" || dst.Port == exit.LocalNetworkDNSPort || d.o.IsLocal == nil || !d.o.IsLocal(dst.IP)
		dst.Exempt = !dst.Strict
	}
	return dst
}

// dest is the destination of one attempt as the exits get it. Strict is judged here, once, so a group can refuse DIRECT
// without knowing the local-network rule: for TCP by tcpDest; for UDP a mapped real address is judged as an address
// (its name is dropped, as the engine's metadata did).
func (d *Dispatcher) dest(m *Meta, nw exit.Network) exit.Dest {
	if nw == exit.TCP {
		return d.tcpDest(m)
	}
	dst := exit.Dest{Host: m.Host, IP: m.IP, Port: m.Port, Zone: m.Zone, SystemAddr: m.SystemAddr}
	if m.Via == NameMapping && m.IP.IsValid() {
		// A real address that stands for a name is the destination as an address: the name is dropped, so the judgement
		// below, the socket and the send all use this one IP (the exit would otherwise resolve the name again, and a hosts
		// entry with several addresses can answer with another).
		dst.Host = ""
	}
	if m.Strict {
		dst.Strict = !(dst.Host == "" && m.Port != exit.LocalNetworkDNSPort && d.o.IsLocal != nil && d.o.IsLocal(m.IP))
		dst.Exempt = !dst.Strict
	}
	return dst
}

func (d *Dispatcher) restoreNames(m *Meta, cfg Config) { d.restoreNamesUnless(m, cfg, false) }

// restoreNamesUnless is restoreNames; with noRestore it only sets m.names (for the hosts-table and IsFake checks) and restores
// no name: HostByIP takes the fake pool's and the name table's locks, which a flow that must not wait (Flow.NoLookup) never takes.
func (d *Dispatcher) restoreNamesUnless(m *Meta, cfg Config, noRestore bool) {
	n, _ := d.resources(cfg)
	m.names = n
	if n == nil || noRestore {
		return
	}
	if n.Mapping() && m.Host == "" && m.IP.IsValid() {
		host, ok := n.HostByIP(m.IP)
		if !ok {
			return // an unmapped fake IP is refused after the sniffer had its chance
		}
		m.Host, m.Via = host, NameMapping
		switch {
		case n.IsFake(m.IP):
			// Only an address confirmed fake is dropped: a mapped real address stays as the destination's address.
			m.IP, m.Via = netip.Addr{}, NameFake
		default:
			if ip, ok := n.HostAddr(host); ok {
				m.IP = ip // the hosts table gives this name an address of its own
			}
		}
	}
}

type route struct {
	// cfg is the published configuration the match and the exit lookup used.
	cfg  Config
	info RuleInfo
	exit Exit
	// noUDP: a UDP flow's rule picked an exit that carries no UDP. Matching stops at that rule (a later one that would
	// carry it must not win), and the caller says where the datagram would have gone.
	noUDP bool
}

// matchState is one match call's working set, pooled so a match allocates nothing.
type matchState struct {
	d        *Dispatcher
	context  context.Context
	m        *Meta
	rm       rule.Meta
	resolver Resolver
	// noLookup: Flow.NoLookup. A rule's request for the address is refused and remembered in wanted instead of served.
	noLookup, wanted bool
}

// resolve is the rule matcher's lookup: the name of the flow, once, within LookupTimeout. The address it finds also
// becomes the flow's IP, so the connection list shows it.
func (st *matchState) resolve() netip.Addr {
	if st.noLookup {
		st.wanted = true
		return netip.Addr{}
	}
	r := st.resolver
	// A strict flow is not resolved here: no exit is known while the rules are still being matched, and the name must not
	// be looked up by the plain resolvers (an IP rule then simply does not match).
	if r == nil || st.m.Host == "" || st.m.Strict {
		return netip.Addr{}
	}
	parent := context.Background()
	if st.context != nil {
		// Carry observation ownership, keeping the rule lookup's existing independent budget.
		parent = context.WithoutCancel(st.context)
	}
	ctx, cancel := context.WithTimeout(parent, st.d.o.LookupTimeout)
	defer cancel()
	ip, err := r.Lookup(ctx, st.m.Host)
	if err != nil || !ip.IsValid() {
		return netip.Addr{}
	}
	ip = ip.Unmap()
	st.m.IP = ip
	return ip
}

// route runs the rules over the flow and returns the exit of the first rule whose policy exists. A rule that names a
// policy the configuration does not have is skipped, as it always was; with no rule left the flow goes DIRECT (and the
// exit then refuses a strict flow).
func (d *Dispatcher) route(f *Flow, nw rule.Network, cfg Config) (route, error) {
	if cfg == nil {
		return route{}, ErrNoConfig
	}
	m := &f.Meta
	if m.Direct {
		x, ok := cfg.Exit("DIRECT")
		if !ok {
			return route{}, ErrNoConfig
		}
		return route{cfg: cfg, exit: x}, nil
	}
	st := d.match.Get().(*matchState)
	defer func() {
		st.m, st.context, st.rm.Ext, st.resolver = nil, nil, nil, nil
		st.noLookup, st.wanted = false, false
		d.match.Put(st)
	}()
	st.m = m
	st.context = f.Context
	st.noLookup = f.NoLookup
	_, st.resolver = d.resources(cfg)
	rm := &st.rm
	rm.Reset()
	rm.Network = nw
	rm.Domain = m.RuleHost()
	rm.DstIP, rm.SrcIP = m.IP, m.SrcIP
	rm.DstPort, rm.SrcPort, rm.InPort = m.Port, m.SrcPort, 0
	rm.InType = "TUNNEL"
	rm.InUser, rm.InName = m.InUser, m.InName
	rm.Process, rm.ProcessPath = m.Process, m.ProcessPath
	rm.Ext = f.Ext
	// A name the hosts table maps to an address is matched by that address, with no lookup.
	if m.names != nil && m.Host != "" && !m.IP.IsValid() {
		if ip, ok := m.names.HostAddr(m.Host); ok {
			m.IP, rm.DstIP = ip, ip
		}
	}
	for i := 0; ; {
		j := cfg.Next(rm, i)
		if st.wanted {
			// A rule asked for the address and got none: whatever Next answered rests on a guess.
			return route{}, ErrUndecidable
		}
		if j < 0 {
			break
		}
		ri := cfg.Rule(j)
		if x, ok := cfg.Exit(ri.Policy); ok {
			// Not under NoLookup (BP2): an auto group's SupportsUDP takes its health and pick locks, and a caller that must not wait
			// accepts only DIRECT and select groups down to it, which carry UDP.
			if nw == rule.UDP && !st.noLookup && !x.SupportsUDP() {
				return route{cfg: cfg, info: ri, exit: x, noUDP: true}, nil
			}
			return route{cfg: cfg, info: ri, exit: x}, nil
		}
		i = j + 1
	}
	x, ok := cfg.Exit("DIRECT")
	if !ok {
		return route{}, ErrNoConfig
	}
	return route{cfg: cfg, exit: x}, nil
}

// maxAttempts is how many times a dial is tried; the deadline of the whole dial still applies.
const maxAttempts = 10

// dial tries the exit until it connects, fails for good, the shared deadline passes, or nobody waits any more (the core
// stopped, the app closed the flow). A failed attempt writes nothing into the stream that a later one would miss: the
// first packet is only ever consumed after an attempt succeeded.
func (d *Dispatcher) dial(f *Flow, x Exit, fp *FirstPacket) (DialResult, error) {
	parent := f.Context
	if parent == nil {
		parent = context.Background()
	}
	dest := d.dest(&f.Meta, exit.TCP)
	budget := d.o.DialTimeout
	if !dest.Strict && exit.MayEndDirect(x, exit.TCP) {
		budget = d.o.DirectTimeout
	}
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	if d.o.Hangup != nil {
		// Deferred after cancel, so it runs first: the watch is over before the relay may write to the app side.
		stop := d.o.Hangup(f.Conn, cancel)
		defer stop()
	}
	var (
		res DialResult
		err error
		bo  backoff
	)
	for i := 0; i < maxAttempts; i++ {
		dl := &Dial{Dest: dest, First: fp, Ext: f.Ext, NodeTimeout: d.o.DialTimeout}
		actx, acancel := exit.AttemptContext(ctx, x, dl)
		res, err = x.DialTCP(actx, dl)
		acancel()
		if err != nil && d.o.Classify != nil {
			err = d.o.Classify(exit.TCP, f, x, err)
		}
		if err == nil && res.Conn == nil {
			err = &DialError{Kind: KindUnknown, Final: true, Err: errors.New("dispatch: exit returned no connection")}
		}
		if err == nil {
			return res, nil
		}
		var de *DialError
		// A bare DIRECT dial already tried its candidate addresses. A proxy
		// or group can still recover by changing nodes on the next attempt.
		if errors.As(err, &de) && (de.Final || (x.Kind() == exit.KindDirect && de.Kind == KindRefused)) {
			break
		}
		if i+1 == maxAttempts || !bo.wait(ctx) {
			break
		}
	}
	return DialResult{}, err
}

func (d *Dispatcher) resources(cfg Config) (Names, Resolver) {
	if c, ok := cfg.(NameConfig); ok {
		return c.Names(), c.Resolver()
	}
	return d.o.Names, d.o.Resolver
}
