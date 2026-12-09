package dispatch

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fly-go-run/AppRoute/V2/exit"
	"github.com/fly-go-run/AppRoute/V2/rule"
)

// UDP (docs/specs/V2-R4b-udp-dispatcher.md). One UDPSession is one app UDP flow: the datagrams the app sends to any
// number of destinations, and the replies that come back. The app side (a socket pair and its address header) belongs
// to the caller; the session decides what happens to each datagram:
//
//   - the rules are matched for every new destination endpoint of the flow, not once per flow, because a flow that talks
//     to two peers may be routed to two exits;
//   - destinations whose rule ends at the same exit share one association (one packet connection of that exit, so the
//     app keeps one source address there); different exits get separate ones;
//   - an association lives until it has seen no traffic in either direction for AssocTimeout, or its connection fails;
//     the next datagram to a destination of a dead association matches the rules again and dials a new one;
//   - a destination whose route failed drops its datagrams for FailedTTL, then the rules are matched again, so a changed
//     selection or rule takes effect without a new flow;
//   - a node that carries no UDP gives KindUDPUnsupported, never DIRECT; UDP/443 whose exit is a proxy ends the flow so
//     the client falls back to TCP; a strict flow never rides a shared DIRECT association to a destination outside the
//     local network.

// The failure kinds of UDP the TCP kinds do not cover, as the events carry them.
const (
	KindUDPUnsupported = exit.FailUDPUnsupported // the matched node cannot carry UDP (never retried on another rule or DIRECT)
	KindQUICBlocked    = exit.FailQUICBlocked    // UDP/443 whose final policy is a proxy

	// ReasonLinkLocalViaProxy: a link-local IPv6 neighbour is only reachable directly.
	ReasonLinkLocalViaProxy = exit.ReasonLinkLocalViaProxy
)

const (
	udpMaxPayload   = 65535
	udpPendingQueue = 32  // datagrams held while a new destination's route is being decided, per destination
	udpMaxDest      = 256 // distinct destinations per flow; more are dropped (a flow is not a peer-to-peer swarm)
)

// LeafKind is what an exit ends at once its groups are unwrapped.
type LeafKind uint8

const (
	LeafProxy LeafKind = iota
	LeafDirect
	LeafReject
)

// UDPDialResult is a successful attempt (Chain is the exits the association really went through, outermost first, node
// last, never the prediction; Direct says the node it ended at is DIRECT). UDPConn is an exit's packet connection.
type (
	UDPDialResult = exit.UDPResult
	UDPConn       = exit.PacketConn
)

// leafOf is the name and kind of the exit x currently ends at for UDP, groups unwrapped without counting as a use of them.
func leafOf(x Exit) (string, LeafKind) {
	l := exit.Leaf(x, exit.UDP)
	switch l.Kind() {
	case exit.KindDirect:
		return l.Name(), LeafDirect
	case exit.KindReject:
		return l.Name(), LeafReject
	}
	return l.Name(), LeafProxy
}

// UDPAddr is a destination as the app gave it: a name or an address, and a port.
type UDPAddr struct {
	Host string     // a name (empty when IP is valid)
	IP   netip.Addr // the plain address
	// Zone: the interface of a link-local IPv6 IP, kept beside the plain address so rules see the plain IP. Part of the
	// key: the same fe80:: address on two interfaces is two peers.
	Zone string
	Port uint16
}

// Scoped is the address with its zone, what a socket and a reply carry.
func (a UDPAddr) Scoped() netip.Addr {
	if a.Zone != "" {
		return a.IP.WithZone(a.Zone)
	}
	return a.IP
}

// Key identifies the destination within a flow.
func (a UDPAddr) Key() string {
	if a.IP.IsValid() {
		return netip.AddrPortFrom(a.Scoped(), a.Port).String()
	}
	return fmt.Sprintf("%s:%d", a.Host, a.Port)
}

// norm returns a canonical map key for a without allocating a string.
func (a UDPAddr) norm() UDPAddr {
	if a.IP.IsValid() {
		a.IP = a.IP.Unmap()
		if a.Zone == "" && a.IP.Zone() != "" {
			a.Zone = a.IP.Zone()
		}
		if a.IP.Zone() != "" {
			a.IP = a.IP.WithZone("")
		}
		a.Host = ""
	}
	return a
}

// UDPParams are the timings and the QUIC port; read when used, so a caller can change them while it runs.
type UDPParams struct {
	AssocTimeout   time.Duration // an association without traffic in either direction for this long is closed
	FailedTTL      time.Duration // a failed destination drops its datagrams this long before its rules are matched again
	DialTimeout    time.Duration // bounds opening an association, retries included
	ResolveTimeout time.Duration // bounds resolving a name at the exit
	QUICPort       uint16
}

// UDPConfig is what the dispatcher needs for UDP besides what TCP needs.
type UDPConfig struct {
	Params func() UDPParams
	// IsDNS says a destination is a DNS server address whose queries the caller may answer itself.
	IsDNS func(UDPAddr) bool
	// DNSQueryHost extracts the queried domain name from a raw DNS datagram payload ("" when not a DNS query).
	// Used when a non-strict, non-direct DNS destination routed DIRECT may still carry a query for a domain the
	// rules route through a proxy.
	DNSQueryHost func([]byte) string
	// HostName normalises a name the app gave (case, trailing dot) into the name rules judge; nil keeps it.
	HostName func(string) string
	// BeforeDial runs after an association is registered and before it dials (tests switch a group here).
	BeforeDial func(key string)
}

func (d *Dispatcher) udpParams() UDPParams {
	p := UDPParams{AssocTimeout: 60 * time.Second, FailedTTL: 5 * time.Second, DialTimeout: 5 * time.Second, ResolveTimeout: 6 * time.Second, QUICPort: 443}
	if f := d.o.UDP.Params; f != nil {
		p = f()
	}
	return p
}

// DropKind says why a datagram was not forwarded; the caller counts them.
type DropKind uint8

const (
	DropRejected   DropKind = iota // the policy is REJECT, the node cannot carry UDP, or a strict flow reached DIRECT
	DropNoRoute                    // the destination could not be routed or the association was gone
	DropOversize                   // larger than a datagram can be
	DropQueueFull                  // a bounded queue was full
	DropWriteError                 // the exit refused the datagram
	DropQUIC                       // UDP/443 whose policy is a proxy
)

// UDPRouteInfo is what is known of a destination's route when it fails, for the event.
type UDPRouteInfo struct {
	Rule    RuleInfo // Type is empty when no rule matched
	HasExit bool
	Chain   []string // the exit and what its groups currently resolve to, outermost first (the prediction)
}

// UDPAssoc describes an association that exists.
type UDPAssoc struct {
	Rule   RuleInfo
	Chain  []string // outermost first, node last
	Conn   UDPConn
	Direct bool
	// Kill ends the association from outside. Safe to call at any time, any number of times.
	Kill func()
}

// UDPObserver receives what the session found out. It is called without any session lock held.
type UDPObserver interface {
	// RouteFailed: the destination's route ended without an association; its datagrams drop for FailedTTL.
	RouteFailed(f *Flow, addr UDPAddr, r UDPRouteInfo, kind, reason string)
	// QUICBlocked: UDP/443 whose exit is a proxy. The caller ends the flow.
	QUICBlocked(f *Flow, addr UDPAddr, r UDPRouteInfo)
	// Hijack: the destination is a DNS server address the caller may answer. A non-nil handler takes this destination's
	// datagrams from now on (nothing is sent to it); nil leaves the route failed.
	Hijack(f *Flow, addr UDPAddr, r UDPRouteInfo, x Exit) UDPQueryHandler
	// Associated: a new association exists. The tracker counts its bytes and is closed when it ends.
	Associated(f *Flow, addr UDPAddr, a *UDPAssoc) Tracker
}

// UDPQueryHandler answers the datagrams of a hijacked destination. It must not keep payload.
type UDPQueryHandler func(dst UDPAddr, payload []byte)

// UDPMeta is what is the same for every destination of a flow.
type UDPMeta struct {
	SrcIP       netip.Addr
	SrcPort     uint16
	InName      string
	InUser      string
	Process     string
	ProcessPath string
	Strict      bool
	Direct      bool
}

// UDPSessionOptions configures a session.
type UDPSessionOptions struct {
	Base UDPMeta
	// The system may supply a name for the initial socket peer. Match it only for that address, zone and port.
	InitialPeer     netip.AddrPort
	InitialHostname string
	// Context supplies values only; the session retains its own cancellation/lifetime.
	Context context.Context
	// Diagnostic receives only enums and counts, outside session/association locks.
	Diagnostic func(UDPDiagnostic)
	// Ext makes the caller's own state for a destination's flow (the dispatcher hands it back in every call that concerns it).
	Ext      func(f *Flow) any
	Observer UDPObserver
	// Deliver hands a reply to the app; src is where it came from (a destination that was a fake IP is reported as that
	// fake IP). It must copy data.
	Deliver func(src netip.AddrPort, data []byte)
	// Touch records activity of the flow in either direction.
	Touch func()
	Count func(k DropKind, n int64)
	// MaxDest caps distinct tracked destinations in this session before dead/idle/LRU eviction runs.
	// Zero uses the default (udpMaxDest = 256).
	MaxDest int
}

// UDPSession is one app UDP flow.
type UDPSession struct {
	d      *Dispatcher
	o      UDPSessionOptions
	ctx    context.Context
	cancel context.CancelFunc

	mu               sync.Mutex
	closed           bool
	resolving        int
	drained          chan struct{} // created only if EOF arrives during routing or its queued writes
	dests            map[UDPAddr]*udpDest
	assocs           map[string]*udpAssoc // by exit (the node the dial really ended at)
	upDone, downDone int64                // bytes of closed associations
}

// NewUDPSession starts the session of one flow.
func (d *Dispatcher) NewUDPSession(o UDPSessionOptions) *UDPSession {
	if o.Observer == nil || o.Deliver == nil {
		panic("dispatch: a UDP session needs an observer and a deliver function")
	}
	if o.Touch == nil {
		o.Touch = func() {}
	}
	if o.Count == nil {
		o.Count = func(DropKind, int64) {}
	}
	parent := context.Background()
	if o.Context != nil {
		parent = context.WithoutCancel(o.Context)
	}
	ctx, cancel := context.WithCancel(parent)
	return &UDPSession{d: d, o: o, ctx: ctx, cancel: cancel, dests: map[UDPAddr]*udpDest{}, assocs: map[string]*udpAssoc{}}
}

type destState int

const (
	destPending destState = iota // the route is being decided / the association dialled; datagrams wait in queue
	destReady                    // assoc and target are set
	destFailed                   // the route failed; datagrams drop until failedAt + FailedTTL
	destDNS                      // the caller answers this destination's datagrams itself
)

type udpDest struct {
	addr     UDPAddr
	state    destState
	queue    [][]byte
	assoc    *udpAssoc
	target   netip.AddrPort
	failedAt time.Time
	lastUsed int64 // unix nanos, guarded by UDPSession.mu
	dns      UDPQueryHandler
}

// Send routes one datagram of the app. It never blocks on rule matching, name lookup or dialling: a destination seen for
// the first time is decided on its own goroutine while its datagrams wait in a short queue.
func (s *UDPSession) Send(dst UDPAddr, payload []byte) {
	key := dst.norm()
	now := time.Now()
	nowNano := now.UnixNano()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	d := s.dests[key]
	switch {
	case d == nil:
		limit := s.o.MaxDest
		if limit <= 0 {
			limit = udpMaxDest
		}
		if len(s.dests) >= limit {
			s.evictDestsLocked(now, limit)
		}
		if len(s.dests) >= limit {
			s.mu.Unlock()
			s.o.Count(DropQueueFull, 1)
			return
		}
		d = &udpDest{addr: dst, lastUsed: nowNano}
		s.dests[key] = d
		s.startResolve(d, payload)
	case d.state == destDNS:
		d.lastUsed = nowNano
		h := d.dns
		s.mu.Unlock()
		h(dst, payload)
		return
	case d.state == destPending:
		d.lastUsed = nowNano
		if len(d.queue) < udpPendingQueue {
			d.queue = append(d.queue, append([]byte(nil), payload...))
		} else {
			s.o.Count(DropQueueFull, 1)
		}
	case d.state == destFailed:
		d.lastUsed = nowNano
		if now.Sub(d.failedAt) < s.d.udpParams().FailedTTL {
			s.o.Count(DropRejected, 1)
		} else {
			s.startResolve(d, payload)
		}
	case d.assoc.isDead():
		// The association timed out or its connection failed: match the rules again and dial a new one.
		d.lastUsed = nowNano
		s.startResolve(d, payload)
	default:
		d.lastUsed = nowNano
		a, target := d.assoc, d.target
		s.mu.Unlock()
		a.write(payload, target)
		return
	}
	s.mu.Unlock()
}

// evictDestsLocked reclaims space in s.dests when the table reaches limit.
// First it purges expired failures, dead associations, and destinations idle past AssocTimeout;
// if still full, it evicts the least-recently-used non-pending destination so long-lived P2P/game
// UDP sockets never get permanently stuck at limit. s.mu is held.
func (s *UDPSession) evictDestsLocked(now time.Time, limit int) {
	p := s.d.udpParams()
	idleCutoff := now.Add(-p.AssocTimeout).UnixNano()
	for k, v := range s.dests {
		switch v.state {
		case destPending:
			continue
		case destFailed:
			if now.Sub(v.failedAt) >= p.FailedTTL {
				delete(s.dests, k)
			}
		case destReady:
			if v.assoc == nil || v.assoc.isDead() || v.lastUsed < idleCutoff {
				delete(s.dests, k)
			}
		case destDNS:
			if v.lastUsed < idleCutoff {
				delete(s.dests, k)
			}
		}
	}
	if len(s.dests) < limit {
		return
	}
	var oldestKey UDPAddr
	var oldestUsed int64 = 1<<63 - 1
	found := false
	for k, v := range s.dests {
		if v.state == destPending {
			continue
		}
		if !found || v.lastUsed < oldestUsed {
			oldestKey = k
			oldestUsed = v.lastUsed
			found = true
		}
	}
	if found {
		delete(s.dests, oldestKey)
	}
}

// startResolve puts d back into the pending state with the first datagram queued and decides its route in the background.
// s.mu is held.
func (s *UDPSession) startResolve(d *udpDest, first []byte) {
	d.state, d.assoc = destPending, nil
	d.queue = [][]byte{append([]byte(nil), first...)}
	s.resolveAsyncLocked(d)
}

// resolveAsyncLocked tracks the entire worker, including writes from its pending queue.
// A replacement worker is registered before the old one returns. s.mu is held.
func (s *UDPSession) resolveAsyncLocked(d *udpDest) {
	s.resolving++
	go func() {
		s.resolve(d)
		s.mu.Lock()
		s.resolving--
		if s.resolving == 0 && s.drained != nil {
			close(s.drained)
			s.drained = nil
		}
		s.mu.Unlock()
	}()
}

// PendingWrites returns nil if all admitted datagrams have finished dispatch.
// The flow's single input reader calls this after EOF, once it has stopped admitting data.
func (s *UDPSession) PendingWrites() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.resolving == 0 {
		return nil
	}
	if s.drained == nil {
		s.drained = make(chan struct{})
	}
	return s.drained
}

// newFlow is the flow one resolve judges: the destination as the app gave it plus what the whole flow shares.
func (s *UDPSession) newFlow(a UDPAddr) *Flow {
	b := s.o.Base
	host := a.Host
	if s.d.o.UDP.HostName != nil && host != "" {
		host = s.d.o.UDP.HostName(host)
	}
	f := &Flow{Context: s.ctx, Meta: Meta{
		OpenHost: a.Host, OpenIP: a.IP, Host: host, IP: a.IP, Port: a.Port, Zone: a.Zone,
		SrcIP: b.SrcIP, SrcPort: b.SrcPort,
		InName: b.InName, InUser: b.InUser, Process: b.Process, ProcessPath: b.ProcessPath,
		Strict: b.Strict, Direct: b.Direct,
	}}
	if s.o.Ext != nil {
		f.Ext = s.o.Ext(f)
	}
	return f
}

func (s *UDPSession) routeInfo(f *Flow, rt *route) UDPRouteInfo {
	if rt == nil {
		return UDPRouteInfo{}
	}
	ri := UDPRouteInfo{Rule: rt.info}
	if rt.exit != nil {
		ri.HasExit = true
		ri.Chain = exit.PredictChain(rt.exit, exit.UDP)
	}
	return ri
}

// resolve decides the route of one destination, finds or dials the association of its exit and flushes the datagrams that
// waited for it.
func (s *UDPSession) resolve(d *udpDest) {
	f := s.newFlow(d.addr)
	m := &f.Meta
	cfg := s.d.o.Source.Current()
	s.d.restoreNames(m, cfg)
	// A fake IP that nobody could turn back into its name is not an address of anything.
	if m.Host == "" && m.IP.IsValid() && m.names != nil && m.names.IsFake(m.IP) {
		s.fail(d, f, nil, KindDNS, ReasonFakeIPMissing, DropNoRoute)
		return
	}
	// A real-address datagram retains its original socket destination and reply source. The system's
	// peer-specific name takes precedence over a reverse mapping shared by other flows to the same IP.
	if s.o.InitialHostname != "" && d.addr.IP.IsValid() && d.addr.Port != exit.LocalNetworkDNSPort &&
		netip.AddrPortFrom(d.addr.Scoped(), d.addr.Port) == s.o.InitialPeer && m.Via != NameFake {
		m.Host, m.IP, m.Via = s.o.InitialHostname, d.addr.IP, NameMapping
	}
	if s.d.o.PrepareFlow != nil {
		s.d.o.PrepareFlow(m)
	}
	rt, err := s.d.route(f, rule.UDP, cfg)
	if err != nil {
		s.fail(d, f, nil, KindUnknown, "", DropNoRoute)
		return
	}
	p := s.d.udpParams()
	isDNS := s.d.o.UDP.IsDNS != nil && s.d.o.UDP.IsDNS(d.addr)
	ux := rt.exit

	if rt.noUDP {
		// A node without UDP still carries a hijacked DNS destination: the answer is the caller's, over DoH (TCP) or its resolvers.
		if isDNS {
			if _, k := leafOf(ux); k == LeafProxy && s.hijack(d, f, &rt) {
				return
			}
		}
		if d.addr.Port == p.QUICPort {
			// A node without UDP cannot carry QUIC either; ending the flow lets the client retry over TCP at once.
			s.blockQUIC(d, f, &rt)
			return
		}
		s.fail(d, f, &rt, KindUDPUnsupported, "", DropRejected)
		return
	}
	_, kind := leafOf(ux)
	if isDNS && (kind == LeafProxy || kind == LeafDirect && m.Strict) {
		// A strict flow whose route is DIRECT is answered SERVFAIL per query (never forwarded, the flow is not cut).
		if s.hijack(d, f, &rt) {
			return
		}
		s.fail(d, f, &rt, KindUnknown, "", DropNoRoute)
		return
	}
	if isDNS && kind == LeafDirect && !m.Strict && !m.Direct {
		if qf, qrt, ok := s.dnsByQueryRoute(d, cfg); ok {
			if s.hijack(d, qf, &qrt) {
				return
			}
			s.fail(d, qf, &qrt, KindUnknown, "", DropNoRoute)
			return
		}
	}
	if d.addr.Zone != "" && kind == LeafProxy {
		// A link-local neighbour is only reachable directly. Refused here as well as in the exit: a flow that already
		// holds an association at this exit would otherwise reuse it and never reach the exit's check.
		s.fail(d, f, &rt, KindRefused, ReasonLinkLocalViaProxy, DropRejected)
		return
	}
	switch kind {
	case LeafReject:
		s.fail(d, f, &rt, KindRejected, "", DropRejected)
		return
	case LeafProxy:
		if d.addr.Port == p.QUICPort {
			s.blockQUIC(d, f, &rt)
			return
		}
	}

	a, err := s.association(f, &rt, ux, d.addr)
	if err != nil {
		kind, reason, drop := KindUnknown, "", DropNoRoute
		var de *DialError
		if errors.As(err, &de) {
			kind, reason = de.Kind, de.Reason
			if kind == KindStrictDirect {
				drop = DropRejected
			}
		}
		s.fail(d, f, &rt, kind, reason, drop)
		return
	}
	// The destination at the exit: a name is resolved there, an address is used as it is.
	var target netip.AddrPort
	if m.Host != "" || !m.IP.IsValid() {
		ctx, cancel := context.WithTimeout(s.ctx, p.ResolveTimeout)
		dst := s.d.dest(m, exit.UDP)
		ap, err := a.conn.Resolve(ctx, &dst)
		cancel()
		if err != nil || !ap.IsValid() {
			s.fail(d, f, &rt, KindDNS, "", DropNoRoute)
			return
		}
		target = ap
	} else {
		ip := m.IP
		if m.Zone != "" {
			ip = ip.WithZone(m.Zone)
		}
		target = netip.AddrPortFrom(ip, m.Port)
	}
	a.mapReply(target, d.addr)

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	d.assoc, d.target = a, target
	// The queue is written without the lock (a write that stalls, typically right at a network change, must not hold up
	// CloseAssociations or the flow's other datagrams). The destination stays pending meanwhile, so a datagram that
	// arrives is appended behind the queued ones; it is ready only when a pass finds the queue empty. An association that
	// was closed meanwhile does not get the rest: the queue is routed again, as a datagram to a dead association would be.
	for {
		if len(d.queue) == 0 {
			d.state = destReady
			s.mu.Unlock()
			return
		}
		if a.isDead() {
			s.resolveAsyncLocked(d)
			s.mu.Unlock()
			return
		}
		queue := d.queue
		d.queue = nil
		s.mu.Unlock()
		i := 0
		for ; i < len(queue) && !a.isDead(); i++ {
			a.write(queue[i], target)
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		if i < len(queue) {
			d.queue = append(queue[i:len(queue):len(queue)], d.queue...)
		}
	}
}

// fail marks the destination failed (its pending datagrams are dropped and counted) and reports it.
func (s *UDPSession) fail(d *udpDest, f *Flow, rt *route, kind, reason string, drop DropKind) {
	info := s.routeInfo(f, rt)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.o.Count(drop, int64(len(d.queue)))
	d.state, d.queue, d.failedAt = destFailed, nil, time.Now()
	s.mu.Unlock()
	s.o.Observer.RouteFailed(f, d.addr, info, kind, reason)
}

func (s *UDPSession) blockQUIC(d *udpDest, f *Flow, rt *route) {
	info := s.routeInfo(f, rt)
	s.mu.Lock()
	if !s.closed {
		d.state, d.queue, d.failedAt = destFailed, nil, time.Now()
	}
	s.mu.Unlock()
	s.o.Count(DropQUIC, 1)
	s.o.Observer.QUICBlocked(f, d.addr, info)
}

// dnsByQueryRoute checks whether a DNS flow whose resolver address routed DIRECT is carrying a query for a domain
// that the rules explicitly route to a proxy or REJECT (without doing any lookup). When it does, the destination is
// hijacked so each query is resolved through its matched proxy exit instead of leaking to the local resolver.
func (s *UDPSession) dnsByQueryRoute(d *udpDest, cfg Config) (*Flow, route, bool) {
	var qname string
	if s.d.o.UDP.DNSQueryHost != nil {
		s.mu.Lock()
		var first []byte
		if len(d.queue) > 0 {
			first = d.queue[0]
		}
		s.mu.Unlock()
		if len(first) > 0 {
			qname = s.d.o.UDP.DNSQueryHost(first)
		}
	}
	if qname == "" && s.o.InitialHostname != "" && d.addr.IP.IsValid() &&
		netip.AddrPortFrom(d.addr.Scoped(), d.addr.Port) == s.o.InitialPeer {
		qname = s.o.InitialHostname
	}
	if qname == "" {
		return nil, route{}, false
	}
	qf := s.newFlow(UDPAddr{Host: qname, Port: d.addr.Port})
	qf.NoLookup = true
	qrt, err := s.d.route(qf, rule.UDP, cfg)
	if err != nil || qrt.exit == nil {
		return nil, route{}, false
	}
	_, qkind := leafOf(qrt.exit)
	if qkind != LeafProxy && qkind != LeafReject {
		return nil, route{}, false
	}
	return qf, qrt, true
}

// hijack hands the destination to the caller's DNS answerer: no association is made and nothing is sent to it. The
// queries that waited for the route are answered now.
func (s *UDPSession) hijack(d *udpDest, f *Flow, rt *route) bool {
	h := s.o.Observer.Hijack(f, d.addr, s.routeInfo(f, rt), rt.exit)
	if h == nil {
		return false
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return true
	}
	d.dns, d.state = h, destDNS
	queue := d.queue
	d.queue = nil
	s.mu.Unlock()
	for _, q := range queue {
		h(d.addr, q)
	}
	return true
}

// strictDirectRefused: a strict flow may leave DIRECT only for a local-network address given as an address (a name is
// resolved somewhere, and where it ends up is the rules' business), and not for a DNS query. Judged as the first dial
// judges it, so a mapped real address (whose name is dropped) agrees with the association that carried its first datagram.
func (s *UDPSession) strictDirectRefused(m *Meta) bool {
	return s.d.dest(m, exit.UDP).Strict
}

var errStrictReuse = &DialError{Kind: KindStrictDirect, Final: true, Err: errors.New("dispatch: a strict flow may not use a shared DIRECT association for this destination")}

// association returns the live association of the exit the dial ends at, dialling one when there is none. Datagrams of
// every destination that matches the same exit share it; concurrent first uses wait for one dial.
func (s *UDPSession) association(f *Flow, rt *route, ux Exit, addr UDPAddr) (*udpAssoc, error) {
	// The key is the exit that will dial (the node the groups currently resolve to), not the group the rule named: a group
	// switched from DIRECT to a node must not hand its new destinations the old DIRECT socket. A destination that was a
	// fake IP also keys by itself, so every reply can be attributed to the address its app used (two fake IPs for one real
	// endpoint would otherwise share a reverse table that can only name one of them).
	exitName, kind := leafOf(ux)
	key := exitName
	fake := f.Meta.Via == NameFake
	if fake {
		key += "|" + addr.Key()
	}
	var a *udpAssoc
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return nil, context.Canceled
		}
		if found := s.assocs[key]; found != nil && !found.isDead() {
			s.mu.Unlock()
			<-found.ready
			if found.err != nil {
				return nil, found.err
			}
			// The dial that was predicted to end at `key` may have ended elsewhere (a group switched meanwhile and the
			// association was filed under the exit that really dialled): ask again for the exit this destination needs.
			if found.exit != key {
				continue
			}
			// A DIRECT association may exist for a local-network destination of this strict flow (exempt from the refusal);
			// a later destination must not ride on it, or the exit's strict check would never run for it. Judged by the
			// association's own exit, not by re-reading a group that may have switched since the key was chosen.
			if found.direct && s.strictDirectRefused(&f.Meta) {
				return nil, errStrictReuse
			}
			return found, nil
		}
		a = newUDPAssoc(s, key, kind == LeafDirect)
		s.assocs[key] = a
		s.mu.Unlock()
		break
	}
	if hook := s.d.o.UDP.BeforeDial; hook != nil {
		hook(key)
	}

	res, err := s.dialUDP(f, ux)
	if err == nil && res.Conn == nil {
		err = &DialError{Kind: KindUnknown, Final: true, Err: errors.New("dispatch: exit returned no packet connection")}
	}
	if err == nil {
		a.conn, a.direct = res.Conn, res.Direct
		// The dial may have picked another member than the one predicted (a url-test choice changed meanwhile): the
		// association belongs under the exit that really dialled.
		if n := len(res.Chain); n > 0 {
			actual := res.Chain[n-1]
			if fake {
				actual += "|" + addr.Key()
			}
			if actual != key {
				s.mu.Lock()
				if s.assocs[key] == a {
					delete(s.assocs, key)
				}
				a.exit = actual
				if other := s.assocs[actual]; other == nil || other.isDead() {
					s.assocs[actual] = a
				} else {
					actual += "#" + strconv.FormatInt(time.Now().UnixNano(), 36)
					s.assocs[actual] = a
				}
				a.key = actual
				s.mu.Unlock()
				key = actual
			}
		}
	}
	if err == nil {
		s.mu.Lock()
		closed := s.closed
		s.mu.Unlock()
		if closed {
			_ = a.conn.Close()
			err = context.Canceled
		}
	}
	if err != nil {
		if !udpDiagnosticPolicyFailure(err) {
			s.diagnostic(UDPDiagnostic{Event: UDPAssociationFailed, Exit: udpDiagnosticExit(ux.Kind())})
		}
		a.err = err
		a.dead.Store(true)
		s.mu.Lock()
		if s.assocs[a.key] == a {
			delete(s.assocs, a.key)
		}
		s.mu.Unlock()
		close(a.ready)
		return nil, err
	}
	a.diagnosticExit = UDPExitProxy
	if res.Direct {
		a.diagnosticExit = UDPExitDirect
	}
	s.diagnostic(UDPDiagnostic{Event: UDPAssociationOpened, Exit: a.diagnosticExit})
	tr := s.o.Observer.Associated(f, addr, &UDPAssoc{Rule: rt.info, Chain: res.Chain, Conn: res.Conn, Direct: res.Direct, Kill: a.close})
	if tr == nil {
		tr = nopTracker{}
	}
	a.setTracker(tr)
	close(a.ready)
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		a.closeWithReason(UDPFlowEnd) // Close ran while this dial was in flight and did not see the association as ready
		return nil, context.Canceled
	}
	go a.readLoop()
	return a, nil
}

// dialUDP tries the exit until it connects, fails for good, or the deadline passes (the retry policy of a TCP dial).
func (s *UDPSession) dialUDP(f *Flow, ux Exit) (UDPDialResult, error) {
	ctx, cancel := context.WithTimeout(s.ctx, s.d.udpParams().DialTimeout)
	defer cancel()
	var (
		res UDPDialResult
		err error
		bo  backoff
	)
	for i := 0; i < maxAttempts; i++ {
		res, err = ux.ListenUDP(ctx, &Dial{Dest: s.d.dest(&f.Meta, exit.UDP), Ext: f.Ext})
		if err == nil {
			return res, nil
		}
		if s.d.o.Classify != nil {
			err = s.d.o.Classify(exit.UDP, f, ux, err)
		}
		var de *DialError
		if errors.As(err, &de) && de.Final {
			break
		}
		if i+1 == maxAttempts || !bo.wait(ctx) {
			break
		}
	}
	return UDPDialResult{}, err
}

// Close ends the session once: associations are closed, and the bytes moved over all of them are returned.
func (s *UDPSession) Close() (up, down int64) {
	s.mu.Lock()
	if s.closed {
		up, down = s.upDone, s.downDone
		s.mu.Unlock()
		return up, down
	}
	s.closed = true
	assocs := make([]*udpAssoc, 0, len(s.assocs))
	for _, a := range s.assocs {
		assocs = append(assocs, a)
	}
	s.mu.Unlock()
	s.cancel()
	for _, a := range assocs {
		select {
		case <-a.ready:
			if a.err == nil {
				a.closeWithReason(UDPFlowEnd)
			}
		default: // still dialling: the dial's own check closes it
		}
	}
	s.mu.Lock()
	up, down = s.upDone, s.downDone
	s.mu.Unlock()
	return up, down
}

// CloseAssociations closes every association without ending the session (a network change: one that keeps sending would
// never notice that its path is dead). The next datagram of a destination matches the rules again and dials a new one.
// It returns how many were closed.
func (s *UDPSession) CloseAssociations() int {
	s.mu.Lock()
	assocs := make([]*udpAssoc, 0, len(s.assocs))
	for _, a := range s.assocs {
		assocs = append(assocs, a)
	}
	s.mu.Unlock()
	n := 0
	for _, a := range assocs {
		select {
		case <-a.ready:
			if a.err == nil && !a.isDead() {
				a.closeWithReason(UDPNetworkChange)
				n++
			}
		default: // still dialling: it dials on the current network
		}
	}
	return n
}

// udpAssoc is one packet connection at one exit, shared by the flow's destinations that matched it.
type udpAssoc struct {
	s     *UDPSession
	key   string
	exit  string        // the exit (and fake destination) it really dialled; differs from the predicted one when a group switched
	ready chan struct{} // closed when the dial finished (conn and tracker, or err, are set)
	err   error
	conn  UDPConn
	// direct: the exit is DIRECT. A strict flow reuses such an association only for a local-network destination.
	direct          bool
	diagnosticExit  UDPDiagnosticExit
	receivedPackets atomic.Uint64

	dead       atomic.Bool
	closed     atomic.Bool
	lastActive atomic.Int64 // unix nanoseconds of the last datagram in either direction
	up, down   atomic.Int64
	// lastTarget: where the latest datagram went, the source given to a reply when the exit does not report one.
	lastTarget atomic.Pointer[netip.AddrPort]
	tr         atomic.Pointer[trackerBox]
	hasReverse atomic.Bool

	mu      sync.Mutex
	reverse map[netip.AddrPort]netip.AddrPort // the exit's address of a destination -> the address the app used
}

type trackerBox struct{ tr Tracker }

func newUDPAssoc(s *UDPSession, key string, direct bool) *udpAssoc {
	a := &udpAssoc{s: s, key: key, exit: key, direct: direct, ready: make(chan struct{})}
	a.lastActive.Store(time.Now().UnixNano())
	return a
}

func (a *udpAssoc) isDead() bool { return a.dead.Load() }

func (a *udpAssoc) setTracker(t Tracker) {
	if t == nil {
		a.tr.Store(nil)
		return
	}
	a.tr.Store(&trackerBox{tr: t})
}

func (a *udpAssoc) tracker() Tracker {
	if b := a.tr.Load(); b != nil {
		return b.tr
	}
	return nil
}

func (a *udpAssoc) touch() {
	a.lastActive.Store(time.Now().UnixNano())
	a.s.o.Touch()
}

// mapReply remembers that datagrams from exit are replies to the app's destination dst when dst is an IP the exit's
// address differs from (a fake IP); names have no address to give back.
func (a *udpAssoc) mapReply(exit netip.AddrPort, dst UDPAddr) {
	if !dst.IP.IsValid() {
		return
	}
	origin := netip.AddrPortFrom(dst.Scoped(), dst.Port)
	exit = netip.AddrPortFrom(exit.Addr().Unmap(), exit.Port())
	if exit == origin {
		return
	}
	a.mu.Lock()
	if a.reverse == nil {
		a.reverse = map[netip.AddrPort]netip.AddrPort{}
	}
	if _, ok := a.reverse[exit]; !ok { // the first destination wins
		a.reverse[exit] = origin
		a.hasReverse.Store(true)
	}
	a.mu.Unlock()
}

func (a *udpAssoc) restore(from netip.AddrPort) netip.AddrPort {
	if !a.hasReverse.Load() {
		return from
	}
	a.mu.Lock()
	origin, ok := a.reverse[from]
	a.mu.Unlock()
	if ok {
		return origin
	}
	return from
}

// write sends one datagram to the exit and counts as activity.
func (a *udpAssoc) write(payload []byte, target netip.AddrPort) {
	if a.isDead() {
		a.s.o.Count(DropNoRoute, 1)
		return
	}
	n, err := a.conn.WriteTo(payload, target)
	if err != nil {
		a.s.diagnostic(UDPDiagnostic{Event: UDPWriteError, Exit: a.diagnosticExit})
		a.s.o.Count(DropWriteError, 1)
		return
	}
	if cur := a.lastTarget.Load(); cur == nil || *cur != target {
		t := target
		a.lastTarget.Store(&t)
	}
	a.touch()
	a.up.Add(int64(n))
	a.s.diagnostic(UDPDiagnostic{Event: UDPSent, Exit: a.diagnosticExit, Bytes: uint64(max(n, 0))})
	if tr := a.tracker(); tr != nil {
		tr.AddUp(int64(n))
	}
}

// readLoop carries replies back to the app until the association times out or its connection ends.
func (a *udpAssoc) readLoop() {
	reason := UDPReadError
	defer func() { a.closeWithReason(reason) }()
	var (
		lastDLSet   time.Time
		lastTimeout time.Duration
		needDL      = true
	)
	for {
		timeout := a.s.d.udpParams().AssocTimeout
		refresh := min(timeout/4, 5*time.Second)
		if needDL || timeout != lastTimeout || time.Since(lastDLSet) >= refresh {
			now := time.Now()
			_ = a.conn.SetReadDeadline(time.Unix(0, a.lastActive.Load()).Add(timeout))
			lastDLSet = now
			lastTimeout = timeout
			needDL = false
		}
		data, done, from, err := a.conn.ReadFrom()
		if err != nil {
			// A write moved the idle point since the deadline was set: the association is not idle yet.
			if isTimeout(err) && time.Now().Before(time.Unix(0, a.lastActive.Load()).Add(timeout)) {
				needDL = true
				continue
			}
			if isTimeout(err) {
				reason = UDPIdle
			}
			return
		}
		src := from
		if !src.IsValid() {
			// A node that does not report the source: the destination the latest datagram went to.
			if t := a.lastTarget.Load(); t != nil {
				src = *t
			}
		}
		src = a.restore(netip.AddrPortFrom(src.Addr().Unmap(), src.Port()))
		a.down.Add(int64(len(data)))
		a.receivedPackets.Add(1)
		a.s.diagnostic(UDPDiagnostic{Event: UDPReceived, Exit: a.diagnosticExit, Bytes: uint64(len(data))})
		if tr := a.tracker(); tr != nil {
			tr.AddDown(int64(len(data)))
		}
		if len(data) > udpMaxPayload || !src.IsValid() {
			a.s.o.Count(DropOversize, 1)
		} else {
			a.touch()
			a.s.o.Deliver(src, data)
		}
		if done != nil {
			done()
		}
	}
}

func isTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// close ends the association once: the exit's connection closes, the tracker leaves the connection list and its byte
// counts are added to the flow's.
func (a *udpAssoc) close() {
	a.closeWithReason(UDPExternalClose)
}

func (a *udpAssoc) closeWithReason(reason UDPDiagnosticClose) {
	if !a.closed.CompareAndSwap(false, true) {
		return
	}
	a.dead.Store(true)
	if a.conn != nil {
		_ = a.conn.Close()
	}
	if tr := a.tracker(); tr != nil {
		_ = tr.Close() // after the connection closed: its last bytes are counted
	}
	s := a.s
	s.mu.Lock()
	s.upDone += a.up.Load()
	s.downDone += a.down.Load()
	if s.assocs[a.key] == a {
		delete(s.assocs, a.key)
	}
	s.mu.Unlock()
	s.diagnostic(UDPDiagnostic{Event: UDPAssociationClosed, Exit: a.diagnosticExit, Close: reason, HadReply: a.receivedPackets.Load() > 0})
}
