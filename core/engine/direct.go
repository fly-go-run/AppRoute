package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

// DIRECT and REJECT as V2 exits (V2-R9 S4a, docs/specs/V2-R9-S0-interfaces.md §2.3). DIRECT is the one exit that opens
// sockets for the destination of an app's flow, so it is where strict mode is enforced last: whatever a rule, a group, a
// retry or a chain did to get here, a strict flow's dial is refused before anything is resolved or opened.

// directOptions is what a DIRECT exit is given.
type directOptions struct {
	// socks opens the sockets (netSockets in production; the tests count what a fake one is asked).
	socks sockets
	// resolve is the lookup of the direct role: the names a DIRECT connection dials, by the network's own DNS.
	resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// isLocal says an address is on the local network: the strict exception. nil: V2X.IsLocalAddr.
	isLocal func(netip.Addr) bool
	// systemAddr: the address to dial instead of resolving host, only for an intranet name and a real hint (intranetDialAddr).
	systemAddr func(host string, hint netip.Addr) (netip.Addr, bool)
	// hintOK says the system's address for a name may be dialled beside (or, when the lookup fails, instead of) the direct
	// resolver's answer: not a synthetic one. nil: any valid, specified address.
	hintOK func(hint netip.Addr) bool
	// source is the address the flow came from, for the loopback check; nil: no check.
	source func(ext any) netip.AddrPort
	// domestic is the lookup of the domestic role (DNS6): public resolvers that answer a name with a nearby edge where the
	// network's own DNS forwards abroad. domesticName says which names use it, besides the system lookup (the Apple set,
	// less the names whose answer must come from the local network). Either nil: every name uses resolve only.
	domestic     func(ctx context.Context, host string) ([]netip.Addr, error)
	domesticName func(host string) bool
	// domesticWait is how long a system answer waits for the domestic one; 0: domesticGrace.
	domesticWait time.Duration
}

// direct is the DIRECT exit.
type direct struct {
	record V2X.Record
	name   string
	o      directOptions
	loop   loopbackGuard
}

var _ V2X.Exit = (*direct)(nil)

func newDirect(name string, o directOptions) *direct {
	if o.isLocal == nil {
		o.isLocal = V2X.IsLocalAddr
	}
	return &direct{name: name, o: o}
}

func (x *direct) Name() string                      { return x.name }
func (x *direct) Kind() V2X.Kind                    { return V2X.KindDirect }
func (x *direct) SupportsUDP() bool                 { return true }
func (x *direct) Unwrap(V2X.Network, bool) V2X.Exit { return nil }
func (x *direct) ResetSession()                     {}
func (x *direct) Close() error                      { return nil } // a process-wide singleton: it never closes
func (x *direct) chain() []string                   { return []string{x.name} }
func (x *direct) literal(t *V2X.Dest) bool {
	return V2X.LocalLiteral(t.Host, t.IP, t.Port, x.o.isLocal)
}

// sourceOf is the address the flow came from (invalid when the options have no hook, or it has none). A hook that panics
// must not take the dial down.
func (x *direct) sourceOf(ext any) (ap netip.AddrPort) {
	if x.o.source == nil {
		return
	}
	defer func() { _ = recover() }()
	return x.o.source(ext)
}

// refuse is the strict check: a strict flow's destination must be a local-network literal (no name, not port 53). It is the
// first statement of every dial, before any resolution or socket. The error is a policy answer (a group does not count it
// against DIRECT) and final (retrying cannot change it).
func (x *direct) refuse(t *V2X.Dest) error {
	if (t.Strict || t.Exempt) && !x.literal(t) {
		return &V2X.PolicyRefusal{Err: &V2X.DialError{Kind: V2X.FailStrictDirect, Final: true, Err: V2X.ErrStrictDirect}}
	}
	return nil
}

func (x *direct) DialTCP(ctx context.Context, d *V2X.Dial) (V2X.TCPResult, error) {
	if err := x.refuse(&d.Dest); err != nil {
		return V2X.TCPResult{}, err
	}
	t := &d.Dest
	if src := x.sourceOf(d.Ext); src.IsValid() && x.loop.hasConn(src) {
		return V2X.TCPResult{}, x.fail(fmt.Errorf("%w to: %s", V2X.ErrLoopback, targetText(t)), true)
	}
	var conn net.Conn
	var err error
	if addrs, final, ok := x.fixedTargets(t); ok {
		if conn, err = x.o.socks.dial(ctx, addrs, preferNone); err != nil {
			return V2X.TCPResult{}, x.fail(err, final)
		}
	} else if t.Host == "" {
		return V2X.TCPResult{}, x.fail(errors.New("no destination"), true)
	} else if conn, err = x.dialName(ctx, t); err != nil {
		return V2X.TCPResult{}, err
	}
	return V2X.TCPResult{Conn: x.loop.track(conn), Chain: x.chain()}, nil
}

// fixedTargets are the addresses of a dial of t that resolves nothing, and whether a failure there is final; ok is false
// for a name the direct resolver looks up (dialName) and for no destination at all. The order decides what is dialled, and
// a later step never runs when an earlier one applies: an intranet name's system address (final: the name is not resolved
// by the core's resolvers, N4 C), then a link-local literal with its zone (final: the interface is gone or the neighbour
// absent), then any other literal.
func (x *direct) fixedTargets(t *V2X.Dest) (addrs []netip.AddrPort, final, ok bool) {
	known := x.appAddr(t) // the app's own address stands where the system's would (SN1)
	if !known.IsValid() {
		known = t.SystemAddr
	}
	if t.Host != "" && known.IsValid() && t.Port != 0 && x.o.systemAddr != nil {
		if ip, ok := x.o.systemAddr(t.Host, known); ok && ip.IsValid() {
			return []netip.AddrPort{netip.AddrPortFrom(ip, t.Port)}, true, true
		}
	}
	if t.Host == "" && t.IP.IsValid() {
		return []netip.AddrPort{scoped(t.IP, t.Zone, t.Port)}, t.Zone != "", true
	}
	return nil, false, false
}

// systemHint is the address the system resolved for t's name when DIRECT may dial it (A1): a real one, never an
// unspecified or synthetic (fake-IP) address; the app's own address of a sniffed name takes its place (SN1). Invalid: none.
func (x *direct) systemHint(t *V2X.Dest) netip.Addr {
	if a := x.appAddr(t); a.IsValid() {
		return a
	}
	return x.usableHint(t.SystemAddr, t.Port)
}

// appAddr is the address the app connected to before its name was sniffed, when DIRECT may dial it: the same test as the
// system's hint. Invalid: none, and the dial is the one of a name the app used.
func (x *direct) appAddr(t *V2X.Dest) netip.Addr {
	return x.usableHint(t.AppAddr, t.Port)
}

func (x *direct) usableHint(h netip.Addr, port uint16) netip.Addr {
	if !h.IsValid() || h.IsUnspecified() || port == 0 {
		return netip.Addr{}
	}
	if x.o.hintOK != nil && !x.o.hintOK(h) {
		return netip.Addr{}
	}
	return h
}

// systemHeadStart is how long the core's own answer for a name (the domestic one for an Apple name, DNS6; the direct
// resolver's otherwise) is dialled alone before the system's addresses join: the system lookup's answer when the domestic
// one was chosen, and the address the system resolved for the app. A fixed head start, not a share of the deadline: under
// the long DIRECT budget a share would hold a reachable system address back for half a minute. A variable for the tests.
var systemHeadStart = 2 * time.Second

// waveResult is the outcome of one batch of addresses dialled together.
type waveResult struct {
	conn net.Conn
	err  error
}

// dialName dials t's name (A1 §2). The direct resolver's answer is dialled as soon as it is in; the system's addresses
// (the system lookup's answer when the domestic one was chosen, and the hint) join systemHeadStart later, or at once when
// everything before them failed. When the core's lookup fails, the hint is dialled alone. The hint is always a batch of
// its own, also when the core's answer has it: a batch handed to sockets.dial may still hold that address in raceDial's
// queue behind attempts that hang, so its being in the answer does not mean it was tried (one duplicate socket at most).
// The first connection wins; the other batches are cancelled and a connection one still produces is closed. Every batch
// runs under ctx.
//
// A name sniffed from a flow the app opened by address (SN1, not an Apple name: those keep the order above with the app's
// address as the hint) goes the other way round: the app's address is dialled first and alone, and the name is looked up
// only when that attempt failed or systemHeadStart passed. The attempt is not cancelled then and can still win; the
// lookup's addresses are a second batch. The app chose an address that works from where it is, and a lookup here may
// answer with another edge that connects and then stalls.
func (x *direct) dialName(ctx context.Context, t *V2X.Dest) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	type lookedUp struct {
		ips []netip.Addr
		alt *systemLater
		err error
	}
	var lookups chan lookedUp
	lookUp := func() {
		lookups = make(chan lookedUp, 1)
		go func(out chan<- lookedUp) {
			ips, alt, err := x.resolveName(ctx, t, true)
			out <- lookedUp{ips, alt, err}
		}(lookups)
	}

	results := make(chan waveResult, 3) // the core's answer, the system lookup's and the hint (or the app's address and the answer)
	var (
		dialled  = map[netip.AddrPort]bool{}
		inFlight int
		hint     netip.AddrPort   // the address the system resolved for the app, never deduplicated; held back like late
		late     []netip.AddrPort // the system lookup's addresses, held back until the head start is over
		lateOpen bool
		altCh    <-chan lookupAnswer
		lastErr  error
		// lookupLater: the app's address is being dialled first, and the lookup waits until it failed or the head start passed.
		lookupLater bool
	)
	app := x.appAddr(t)
	appFirst := app.IsValid() && !x.domesticFor(t, true)
	if h := x.systemHint(t); h.IsValid() && !appFirst {
		hint = netip.AddrPortFrom(h, t.Port)
	}
	launch := func(addrs []netip.AddrPort) {
		inFlight++
		go func() {
			c, err := x.o.socks.dial(ctx, addrs, preferNone)
			results <- waveResult{c, err}
		}()
	}
	start := func(addrs []netip.AddrPort) {
		fresh := addrs[:0:0]
		for _, a := range addrs {
			if !dialled[a] {
				dialled[a] = true
				fresh = append(fresh, a)
			}
		}
		if len(fresh) > 0 {
			launch(fresh)
		}
	}
	openLate := func() {
		if !lateOpen {
			return
		}
		if hint.IsValid() {
			dialled[hint] = true // the hint's own attempt covers it for the batches still to come
			launch([]netip.AddrPort{hint})
			hint = netip.AddrPort{}
		}
		if len(late) > 0 {
			start(late)
			late = nil
		}
	}
	addLate := func(a lookupAnswer) {
		ips, err := x.answered(a.ips, a.err)
		if err != nil {
			return
		}
		for _, ip := range ips {
			late = append(late, netip.AddrPortFrom(ip, t.Port))
		}
	}
	// lookUpNow starts the lookup the app's address was dialled ahead of.
	lookUpNow := func() {
		if lookupLater {
			lookupLater = false
			lookUp()
		}
	}
	if appFirst {
		a := netip.AddrPortFrom(app, t.Port)
		dialled[a] = true // a lookup that answers with it does not open a second socket to it
		launch([]netip.AddrPort{a})
		lookupLater = true
	} else {
		lookUp()
	}
	headStart := time.NewTimer(systemHeadStart)
	defer headStart.Stop()
	// win hands back c and closes whatever the other batches still produce.
	win := func(c net.Conn) net.Conn {
		if rest := inFlight; rest > 0 {
			go func() {
				for ; rest > 0; rest-- {
					if r := <-results; r.conn != nil {
						_ = r.conn.Close()
					}
				}
			}()
		}
		return c
	}
	for {
		if inFlight == 0 {
			lookUpNow() // the app's address failed: the name is what is left
		}
		if lookups == nil && altCh == nil && inFlight == 0 {
			if hint.IsValid() || len(late) > 0 {
				lateOpen = true // nothing else can succeed: the system's addresses need not wait
				openLate()
				continue
			}
			if lastErr == nil {
				lastErr = x.fail(V2X.ErrNoAddress, true)
			}
			return nil, lastErr
		}
		select {
		case l := <-lookups:
			lookups = nil
			if l.err != nil {
				// The core could not resolve the name. The address the system resolved for the app is dialled alone, as
				// the OS would; without one the lookup's own error stands (typed, final for a name with no address).
				lastErr = l.err
				lateOpen = true
				openLate()
				continue
			}
			if l.alt != nil {
				defer l.alt.close()
				if l.alt.got != nil {
					addLate(*l.alt.got)
				} else {
					altCh = l.alt.ch
				}
			}
			addrs := make([]netip.AddrPort, len(l.ips))
			for i, ip := range l.ips {
				addrs[i] = netip.AddrPortFrom(ip, t.Port)
			}
			start(addrs)
			openLate()
		case a := <-altCh:
			altCh = nil
			addLate(a)
			openLate()
		case <-headStart.C:
			lookUpNow() // the app's address is still trying, and keeps trying beside the answer
			lateOpen = true
			openLate()
		case r := <-results:
			inFlight--
			if r.err == nil {
				return win(r.conn), nil
			}
			lastErr = x.fail(r.err, false)
			if inFlight == 0 && lookups == nil {
				lateOpen = true // everything the core's answer had failed: the system's go now
				openLate()
			}
		case <-ctx.Done():
			win(nil)
			return nil, x.fail(ctx.Err(), false)
		}
	}
}

// lookup resolves a name through the direct resolver. A name that has no address is final.
func (x *direct) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{unmapKeepZone(ip)}, nil
	}
	if x.o.resolve == nil {
		return nil, x.fail(V2X.ErrNoAddress, true)
	}
	ips, err := x.o.resolve(ctx, host)
	return x.answered(ips, err)
}

// answered types a lookup's answer: an error is retryable, an empty answer is final.
func (x *direct) answered(ips []netip.Addr, err error) ([]netip.Addr, error) {
	if err != nil {
		return nil, x.fail(fmt.Errorf("dns resolve failed: %w", err), false)
	}
	out := ips[:0:0]
	for _, ip := range ips {
		out = append(out, unmapKeepZone(ip))
	}
	if len(out) == 0 {
		return nil, x.fail(V2X.ErrNoAddress, true)
	}
	return out, nil
}

// fail types an error of this exit; final says no retry can change it.
func (x *direct) fail(err error, final bool) error {
	if final {
		return V2X.MarkFinal(err, V2X.KindDirect)
	}
	return V2X.Classify(err, V2X.KindDirect)
}

// scoped is the address of a literal destination, with its interface zone when it is a link-local IPv6 neighbour.
func scoped(ip netip.Addr, zone string, port uint16) netip.AddrPort {
	ip = unmapKeepZone(ip)
	if zone != "" && ip.Is6() {
		ip = ip.WithZone(zone)
	}
	return netip.AddrPortFrom(ip, port)
}

// targetText names a destination for an error: the name or the address, as the log lines of a dial show it.
func targetText(t *V2X.Dest) string {
	host := t.Host
	if host == "" {
		host = t.IP.String()
	}
	return net.JoinHostPort(host, fmt.Sprint(t.Port))
}

// ErrDirectUDPSocketLimit is returned when the configured cap on concurrent DIRECT upstream UDP sockets is reached.
var ErrDirectUDPSocketLimit = errors.New("direct udp socket limit reached")

// DirectUDPSocketStatsSnapshot reports active, peak, limit, and rejected counts for DIRECT upstream UDP sockets.
type DirectUDPSocketStatsSnapshot struct {
	Active   int64 `json:"active"`
	Limit    int64 `json:"limit"`
	Peak     int64 `json:"peak"`
	Rejected int64 `json:"rejected"`
}

var (
	directUDPSocketLimit    atomic.Int64 // 0 disables the cap (default for desktop/mobile; router daemon sets a bound)
	directUDPSocketActive   atomic.Int64
	directUDPSocketPeak     atomic.Int64
	directUDPSocketRejected atomic.Int64
)

var directUDPPorts struct {
	mu     sync.RWMutex
	counts map[uint16]int
}

func trackDirectUDPPort(pc net.PacketConn) uint16 {
	if pc == nil {
		return 0
	}
	ua, ok := pc.LocalAddr().(*net.UDPAddr)
	if !ok || ua == nil || ua.Port <= 0 || ua.Port > 65535 {
		return 0
	}
	port := uint16(ua.Port)
	directUDPPorts.mu.Lock()
	if directUDPPorts.counts == nil {
		directUDPPorts.counts = make(map[uint16]int)
	}
	directUDPPorts.counts[port]++
	directUDPPorts.mu.Unlock()
	return port
}

func untrackDirectUDPPort(port uint16) {
	if port == 0 {
		return
	}
	directUDPPorts.mu.Lock()
	if n := directUDPPorts.counts[port]; n <= 1 {
		delete(directUDPPorts.counts, port)
	} else {
		directUDPPorts.counts[port] = n - 1
	}
	directUDPPorts.mu.Unlock()
}

// IsDirectUDPOutboundPort reports whether port is currently bound by an active DIRECT upstream UDP socket.
// Combined with a router-local source IP check, this detects transparent-proxy UDP loopback without false positives on LAN clients.
func IsDirectUDPOutboundPort(port uint16) bool {
	if port == 0 {
		return false
	}
	directUDPPorts.mu.RLock()
	ok := directUDPPorts.counts[port] > 0
	directUDPPorts.mu.RUnlock()
	return ok
}

// SetDirectUDPSocketLimit sets the maximum number of concurrent DIRECT upstream UDP sockets (<= 0 disables).
func SetDirectUDPSocketLimit(limit int) {
	if limit <= 0 {
		directUDPSocketLimit.Store(0)
		return
	}
	directUDPSocketLimit.Store(int64(limit))
}

// DirectUDPSocketStats returns current and cumulative telemetry for DIRECT upstream UDP sockets.
func DirectUDPSocketStats() DirectUDPSocketStatsSnapshot {
	return DirectUDPSocketStatsSnapshot{
		Active:   directUDPSocketActive.Load(),
		Limit:    directUDPSocketLimit.Load(),
		Peak:     directUDPSocketPeak.Load(),
		Rejected: directUDPSocketRejected.Load(),
	}
}

func acquireDirectUDPSocket() error {
	limit := directUDPSocketLimit.Load()
	for {
		cur := directUDPSocketActive.Load()
		if limit > 0 && cur >= limit {
			directUDPSocketRejected.Add(1)
			return ErrDirectUDPSocketLimit
		}
		next := cur + 1
		if directUDPSocketActive.CompareAndSwap(cur, next) {
			for {
				peak := directUDPSocketPeak.Load()
				if next <= peak || directUDPSocketPeak.CompareAndSwap(peak, next) {
					break
				}
			}
			return nil
		}
	}
}

func releaseDirectUDPSocket(n int64) {
	if n <= 0 {
		return
	}
	for {
		cur := directUDPSocketActive.Load()
		next := cur - n
		if next < 0 {
			next = 0
		}
		if directUDPSocketActive.CompareAndSwap(cur, next) {
			return
		}
	}
}

func (x *direct) ListenUDP(ctx context.Context, d *V2X.Dial) (V2X.UDPResult, error) {
	if err := x.refuse(&d.Dest); err != nil {
		return V2X.UDPResult{}, err
	}
	if err := acquireDirectUDPSocket(); err != nil {
		return V2X.UDPResult{}, x.fail(err, true)
	}
	// A UDP socket's family is its destination's, never a dual-stack wildcard: on macOS the kernel picks the ephemeral port
	// of a dual-stack socket without looking at the IPv4 sockets, so it can collide with one, and the IPv4 replies then go
	// to that other socket. The first socket takes the family of this destination (a name is not resolved here; Resolve does
	// that once per destination, and a name that turns out to be IPv6 gets its socket on its first datagram); the other
	// family's socket is opened when the association first sends to it (a STUN / ICE flow sends to both).
	is4 := !d.Dest.IP.IsValid() || unmapKeepZone(d.Dest.IP).Is4()
	pc, err := x.o.socks.listen(ctx, udpNetwork(is4))
	if err != nil {
		releaseDirectUDPSocket(1)
		return V2X.UDPResult{}, x.fail(err, false)
	}
	return V2X.UDPResult{Conn: newDirectPacketConn(x, pc, is4), Chain: x.chain(), Direct: true}, nil
}

func udpNetwork(is4 bool) string {
	if is4 {
		return "udp4"
	}
	return "udp6"
}

// On mobile, a blocked native UDP read must not pin a maximum-size buffer for
// the whole association lifetime. Tests exercise the same path on the host.
var mobileUDPReads atomic.Bool

func init() { mobileUDPReads.Store(runtime.GOOS == "ios") }

// udpSlot is one socket of a directPacketConn and the family it serves.
type udpSlot struct {
	pc  net.PacketConn
	udp *net.UDPConn // native socket, when available
	is4 bool
	raw syscall.RawConn
}

func newUDPSlot(pc net.PacketConn, is4 bool) *udpSlot {
	s := &udpSlot{pc: pc, is4: is4}
	s.udp, _ = pc.(*net.UDPConn)
	if mobileUDPReads.Load() && s.udp != nil {
		s.raw, _ = s.udp.SyscallConn()
	}
	return s
}

func (s *udpSlot) writeTo(p []byte, to netip.AddrPort) (int, error) {
	if s.udp != nil {
		return s.udp.WriteToUDPAddrPort(p, to)
	}
	return s.pc.WriteTo(p, net.UDPAddrFromAddrPort(to))
}

func (s *udpSlot) readFrom(buf []byte) (int, netip.AddrPort, error) {
	if s.udp != nil {
		n, from, err := s.udp.ReadFromUDPAddrPort(buf)
		return n, netip.AddrPortFrom(unmapKeepZone(from.Addr()), from.Port()), err
	}
	n, addr, err := s.pc.ReadFrom(buf)
	var from netip.AddrPort
	if u, ok := addr.(*net.UDPAddr); ok && u != nil {
		from = u.AddrPort()
	}
	return n, from, err
}

// The poller and framed transports both take callbacks. Cache their method
// values with the scratch state instead of allocating closures on every read.
// A blocked read owns only this small state, never a full packet buffer.
type udpReadState struct {
	attempt func(uintptr) bool
	acquire func() []byte
	bp      *[]byte
	n       int
	addr    syscall.Sockaddr
	err     error
}

var udpReadStates = sync.Pool{New: func() any {
	r := new(udpReadState)
	r.attempt = r.recv
	r.acquire = r.borrow
	return r
}}

func (r *udpReadState) borrow() []byte {
	r.bp = udpBufs.Get().(*[]byte)
	return *r.bp
}

func (r *udpReadState) recycle() {
	r.bp, r.n, r.addr, r.err = nil, 0, nil, nil
	udpReadStates.Put(r)
}

func (r *udpReadState) recv(fd uintptr) bool {
	buf := r.borrow()
	for {
		r.n, r.addr, r.err = syscall.Recvfrom(int(fd), buf, 0)
		if r.err != syscall.EINTR {
			break
		}
	}
	if r.err == syscall.EAGAIN || r.err == syscall.EWOULDBLOCK {
		udpBufs.Put(r.bp)
		r.bp = nil
		return false
	}
	return true
}

// readPacket transfers buffer ownership only on success. RawConn.Read parks
// in Go's poller between attempts and observes the socket's deadline and Close.
// Keep the normal PacketConn path for wrapped/test sockets and other platforms.
func (s *udpSlot) readPacket() (*[]byte, int, netip.AddrPort, error) {
	if s.raw == nil {
		bp := udpBufs.Get().(*[]byte)
		n, from, err := s.readFrom(*bp)
		if err != nil {
			udpBufs.Put(bp)
			return nil, 0, netip.AddrPort{}, err
		}
		return bp, n, from, nil
	}
	r := udpReadStates.Get().(*udpReadState)
	err := s.raw.Read(r.attempt)
	if err == nil {
		err = r.err
	}
	bp, n, addr := r.bp, r.n, r.addr
	r.recycle()
	if err != nil {
		if bp != nil {
			udpBufs.Put(bp)
		}
		return nil, 0, netip.AddrPort{}, err
	}
	switch a := addr.(type) {
	case *syscall.SockaddrInet4:
		return bp, n, netip.AddrPortFrom(netip.AddrFrom4(a.Addr), uint16(a.Port)), nil
	case *syscall.SockaddrInet6:
		ip := netip.AddrFrom16(a.Addr).Unmap()
		if a.ZoneId != 0 && ip.Is6() {
			ip = ip.WithZone(canonicalZone(strconv.Itoa(int(a.ZoneId))))
		}
		return bp, n, netip.AddrPortFrom(ip, uint16(a.Port)), nil
	default:
		udpBufs.Put(bp)
		return nil, 0, netip.AddrPort{}, syscall.EAFNOSUPPORT
	}
}

// directPacketConn is DIRECT's packet connection: unconnected sockets that serve every destination of the association, one
// per address family. With one family in use, which is nearly always, ReadFrom reads that socket itself. When the second
// socket opens, the connection switches (once) to one reader goroutine per socket feeding a channel, because a read cannot
// wait on two sockets.
type directPacketConn struct {
	x         *direct
	first     *udpSlot
	firstPort uint16

	mu         sync.Mutex // guards second, secondPort, the switch to multi mode and the deadline hand-over
	second     *udpSlot
	secondPort uint16
	multi      atomic.Bool // set under mu, after second and the channels exist
	closed     atomic.Bool

	// Made when the second socket opens (before multi is set), so an association in one family pays for none of them.
	in       chan udpDatagram // what the readers got
	quit     chan struct{}    // closed by Close
	wake     chan struct{}    // the read deadline changed
	deadline atomic.Int64     // the read deadline as the caller set it, unix nanoseconds, 0 for none
	pumpOnce sync.Once        // starts the first socket's reader, from ReadFrom: nobody else may read that socket meanwhile
}

// udpDatagram is one datagram a reader goroutine received (err set: its socket failed).
type udpDatagram struct {
	bp   *[]byte
	n    int
	from netip.AddrPort
	err  error
}

func newDirectPacketConn(x *direct, pc net.PacketConn, is4 bool) *directPacketConn {
	return &directPacketConn{
		x:         x,
		first:     newUDPSlot(pc, is4),
		firstPort: trackDirectUDPPort(pc),
	}
}

// udpBufs holds the read buffers of the packet connections; a datagram is at most 65535 bytes.
var udpBufs = sync.Pool{New: func() any { b := make([]byte, 65535); return &b }}

// slotFor is the socket for a destination's family, opening the second one on first use.
func (c *directPacketConn) slotFor(is4 bool) (*udpSlot, error) {
	if c.first.is4 == is4 {
		return c.first, nil
	}
	if c.multi.Load() {
		return c.second, nil // set before multi, never changes
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return nil, net.ErrClosed
	}
	if err := acquireDirectUDPSocket(); err != nil {
		return nil, err
	}
	pc, err := c.x.o.socks.listen(context.Background(), udpNetwork(is4))
	if err != nil {
		releaseDirectUDPSocket(1)
		return nil, err
	}
	c.second = newUDPSlot(pc, is4)
	c.secondPort = trackDirectUDPPort(pc)
	c.in, c.quit, c.wake = make(chan udpDatagram, 16), make(chan struct{}), make(chan struct{}, 1)
	c.multi.Store(true)
	go c.pump(c.second)
	afterMultiSet()
	// A ReadFrom blocked on the first socket must come back to read both: an expired deadline wakes it, and it starts the
	// first socket's reader itself (with the deadline reset) before it waits on the channel.
	_ = c.first.pc.SetReadDeadline(time.Unix(1, 0))
	c.nudge()
	return c.second, nil
}

// afterMultiSet is a test hook between "multi is set" and "the first socket's read is woken": a ReadFrom that enters in that
// window must wait for the switch to finish (see ReadFrom).
var afterMultiSet = func() {}

func (c *directPacketConn) nudge() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// pump reads one socket for the multi mode until the connection closes or the socket fails.
func (c *directPacketConn) pump(s *udpSlot) {
	for {
		bp, n, from, err := s.readPacket()
		if err != nil {
			if c.closed.Load() {
				return
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				// In multi mode only readMulti owns deadlines; the wake-up deadline of the switch is not the end of a reader.
				_ = s.pc.SetReadDeadline(time.Time{})
				continue
			}
			select {
			case c.in <- udpDatagram{err: err}:
			case <-c.quit:
			}
			return
		}
		select {
		case c.in <- udpDatagram{bp: bp, n: n, from: from}:
		case <-c.quit:
			udpBufs.Put(bp)
			return
		}
	}
}

func (c *directPacketConn) WriteTo(p []byte, to netip.AddrPort) (int, error) {
	to = netip.AddrPortFrom(unmapKeepZone(to.Addr()), to.Port())
	s, err := c.slotFor(to.Addr().Is4())
	if err != nil {
		return 0, err
	}
	return s.writeTo(p, to)
}

func (c *directPacketConn) ReadFrom() ([]byte, func(), netip.AddrPort, error) {
	if !c.multi.Load() {
		bp, n, from, err := c.first.readPacket()
		if err == nil {
			return (*bp)[:n], func() { udpBufs.Put(bp) }, from, nil
		}
		if !c.multi.Load() {
			return nil, nil, netip.AddrPort{}, err
		}
		// Woken by the switch to two sockets (or failed just as it happened: the reader below sees the failure again).
	}
	// Under mu: slotFor sets multi first and the waking deadline after it, and both are done once mu is free. Resetting the
	// deadline earlier would let the switch set it again after the reader started, and that reader would get a timeout.
	c.pumpOnce.Do(func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		_ = c.first.pc.SetReadDeadline(time.Time{})
		go c.pump(c.first)
	})
	return c.readMulti()
}

// readMulti waits for the next datagram of either socket, until the read deadline.
func (c *directPacketConn) readMulti() ([]byte, func(), netip.AddrPort, error) {
	for {
		select { // what is already there needs no timer
		case d := <-c.in:
			return c.deliver(d)
		default:
		}
		var timer *time.Timer
		var expired <-chan time.Time
		if dl := c.deadline.Load(); dl != 0 {
			wait := time.Until(time.Unix(0, dl))
			if wait <= 0 {
				return nil, nil, netip.AddrPort{}, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(wait)
			expired = timer.C
		}
		select {
		case d := <-c.in:
			if timer != nil {
				timer.Stop()
			}
			return c.deliver(d)
		case <-expired:
			return nil, nil, netip.AddrPort{}, os.ErrDeadlineExceeded
		case <-c.wake:
			if timer != nil {
				timer.Stop()
			}
		case <-c.quit:
			if timer != nil {
				timer.Stop()
			}
			return nil, nil, netip.AddrPort{}, net.ErrClosed
		}
	}
}

func (c *directPacketConn) deliver(d udpDatagram) ([]byte, func(), netip.AddrPort, error) {
	if d.err != nil {
		return nil, nil, netip.AddrPort{}, d.err
	}
	return (*d.bp)[:d.n], func() { udpBufs.Put(d.bp) }, d.from, nil
}

func (c *directPacketConn) LocalAddr() net.Addr { return c.first.pc.LocalAddr() }

// SetReadDeadline applies to the next ReadFrom: on the first socket itself while it is the only one, else to the wait for
// either socket's datagrams.
func (c *directPacketConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if t.IsZero() {
		c.deadline.Store(0)
	} else {
		c.deadline.Store(t.UnixNano())
	}
	if c.multi.Load() {
		c.nudge()
		return nil
	}
	return c.first.pc.SetReadDeadline(t)
}

// Close closes every socket and ends the readers.
func (c *directPacketConn) Close() error {
	c.mu.Lock()
	if c.closed.Swap(true) {
		c.mu.Unlock()
		return nil
	}
	second := c.second
	secondPort := c.secondPort
	if c.quit != nil {
		close(c.quit)
	}
	c.mu.Unlock()
	untrackDirectUDPPort(c.firstPort)
	untrackDirectUDPPort(secondPort)
	released := int64(1)
	if second != nil {
		released = 2
	}
	releaseDirectUDPSocket(released)
	err := c.first.pc.Close()
	if second != nil {
		_ = second.pc.Close()
	}
	return err
}

// Resolve is the address a datagram for d goes to: the literal as it is, or the name through the direct resolver (an IPv4
// address first; an Apple name also through the domestic one, with no connect fallback, since nothing here connects). The
// strict check comes first, so a strict flow's name is never looked up on this machine.
func (c *directPacketConn) Resolve(ctx context.Context, d *V2X.Dest) (netip.AddrPort, error) {
	if err := c.x.refuse(d); err != nil {
		return netip.AddrPort{}, err
	}
	if d.Host == "" {
		if !d.IP.IsValid() {
			return netip.AddrPort{}, c.x.fail(errors.New("no destination"), true)
		}
		return scoped(d.IP, d.Zone, d.Port), nil
	}
	ips, _, err := c.x.resolveName(ctx, d, false)
	if err != nil {
		return netip.AddrPort{}, err
	}
	// IPv4 first, as the resolver's callers always chose; the socket carries either family.
	best := ips[0]
	for _, ip := range ips {
		if ip.Is4() {
			best = ip
			break
		}
	}
	return netip.AddrPortFrom(best, d.Port), nil
}

// --- the loopback check ---

// loopbackGuard remembers the local addresses of the TCP connections DIRECT opened, so a flow whose source is one of them
// (a connection that comes back into this process) is refused instead of dialled again. TCP only: the source of a UDP flow
// here is the flow's synthetic address (127.0.0.1 and a counter port), so matching its port against the sockets DIRECT
// opened would refuse an innocent flow whenever the counter met a socket's ephemeral port.
type loopbackGuard struct{ conns sync.Map } // netip.AddrPort -> struct{}

func (g *loopbackGuard) hasConn(src netip.AddrPort) bool {
	_, ok := g.conns.Load(src)
	return ok
}

// track registers conn until it closes. The returned connection is the same socket with a close hook: it keeps
// SyscallConn and CloseWrite of the *net.TCPConn, which the relay uses to wait without a buffer and to half-close.
func (g *loopbackGuard) track(conn net.Conn) net.Conn {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return conn
	}
	local, ok := tc.LocalAddr().(*net.TCPAddr)
	if !ok {
		return conn
	}
	key := local.AddrPort()
	key = netip.AddrPortFrom(key.Addr().Unmap(), key.Port())
	g.conns.Store(key, struct{}{})
	return &trackedConn{TCPConn: tc, release: func() { g.conns.Delete(key) }}
}

type trackedConn struct {
	*net.TCPConn
	once    sync.Once
	release func()
}

func (c *trackedConn) Close() error {
	c.once.Do(c.release)
	return c.TCPConn.Close()
}

// --- REJECT ---

// reject is REJECT (and REJECT-DROP): the policy's answer. A TCP dial "succeeds" with a connection that is already at its
// end, so the flow is registered, shown as rejected and closed; a packet connection swallows what it is given.
type reject struct {
	name   string
	record V2X.Record
}

var _ V2X.Exit = (*reject)(nil)

func (r *reject) Name() string                      { return r.name }
func (r *reject) Kind() V2X.Kind                    { return V2X.KindReject }
func (r *reject) SupportsUDP() bool                 { return true }
func (r *reject) Unwrap(V2X.Network, bool) V2X.Exit { return nil }
func (r *reject) ResetSession()                     {}
func (r *reject) Close() error                      { return nil }

func (r *reject) DialTCP(context.Context, *V2X.Dial) (V2X.TCPResult, error) {
	return V2X.TCPResult{Conn: endedConn{}, Chain: []string{r.name}}, nil
}

func (r *reject) ListenUDP(context.Context, *V2X.Dial) (V2X.UDPResult, error) {
	return V2X.UDPResult{Conn: swallowingConn{}, Chain: []string{r.name}}, nil
}

// endedConn is a stream at its end: reads give EOF, writes fail.
type endedConn struct{}

func (endedConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (endedConn) Write([]byte) (int, error)        { return 0, io.EOF }
func (endedConn) Close() error                     { return nil }
func (endedConn) LocalAddr() net.Addr              { return nil }
func (endedConn) RemoteAddr() net.Addr             { return nil }
func (endedConn) SetDeadline(time.Time) error      { return nil }
func (endedConn) SetReadDeadline(time.Time) error  { return nil }
func (endedConn) SetWriteDeadline(time.Time) error { return nil }

// swallowingConn takes every datagram and answers none.
type swallowingConn struct{}

func (swallowingConn) WriteTo(p []byte, _ netip.AddrPort) (int, error) { return len(p), nil }
func (swallowingConn) ReadFrom() ([]byte, func(), netip.AddrPort, error) {
	return nil, nil, netip.AddrPort{}, io.EOF
}
func (swallowingConn) SetReadDeadline(time.Time) error { return nil }
func (swallowingConn) Resolve(_ context.Context, d *V2X.Dest) (netip.AddrPort, error) {
	if d.IP.IsValid() {
		return netip.AddrPortFrom(d.IP, d.Port), nil
	}
	return netip.AddrPortFrom(netip.IPv4Unspecified(), d.Port), nil
}
func (swallowingConn) Close() error { return nil }
