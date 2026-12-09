package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

// UDP by rules (docs/specs/U1-udp-by-rules.md). One app UDP flow (an NEAppProxyUDPFlow) is one SOCK_DGRAM socket pair;
// every message on it is one datagram with a small header:
//
//	data   byte 0 = address type (1 IPv4, 3 domain, 4 IPv6), the address (4 bytes, 1 length byte + name, 16 bytes),
//	       the port (2 bytes, big endian), then the payload (possibly empty).
//	       app -> core: where the app sent it (a name, an IP or a fake IP of enhanced mode). A link-local IPv6 address with
//	       an interface (L1) is a name, the literal "fe80::1%en0".
//	       core -> app: where the reply came from (always an IP; a destination that was a fake IP is reported as that fake IP;
//	       a link-local IPv6 source that carries its interface zone is, as above, the literal "fe80::1%en0" as a name).
//	close  byte 0 = 0, optionally followed by one byte, the reason (udpClose*).
//	       app -> core: a single zero drains pending writes; a reason byte aborts immediately. core -> app: the core ended it (the app maps the reason to a flow error).
//
// Closing is explicit: a peer that vanishes shows up as ECONNRESET on one read at most (not as EOF), so the flow also
// ends after udpFlowIdle without traffic in either direction.
//
// The rules are matched for every new destination endpoint of the flow, by V2's UDP session (V2/dispatch, v2udp.go): a NAT
// that decides on the first packet only would send every later destination to the first one's exit. Destinations whose
// rule picks the same exit share one association (one packet connection of that exit, so the app keeps one source
// address at it, and STUN-style servers see the same mapping); different exits get separate associations.
// An association lives until it has seen no traffic in either direction for udpAssocTimeout or its connection fails; the
// next datagram to a destination of a dead association matches the rules again and dials a new one (the exit port may
// change).

const (
	udpAtypIPv4   = 1
	udpAtypDomain = 3
	udpAtypIPv6   = 4
	udpControl    = 0

	// Reasons in a close message (core -> app).
	udpCloseNormal      = 0 // ended without a fault (idle, core stopped)
	udpCloseRefused     = 1 // refused by policy (QUIC blocked)
	udpCloseUnreachable = 2 // a strict flow whose policy resolves to DIRECT
	udpCloseAborted     = 3 // anything else

	udpMaxPayload = 65535
	// Header of a domain destination at most: type, length, 255 bytes, port.
	udpMaxMessage = 1 + 1 + 255 + 2 + udpMaxPayload

	udpToAppQueue   = 256       // datagrams waiting for the app side of the socket pair, per flow
	udpSocketBuffer = 256 << 10 // the default of 2 KB would refuse datagrams larger than 2 KB
)

// beforeUDPDial runs after an association is registered and before it dials (tests block here to switch a group).
var beforeUDPDial func(exit string)

var (
	// udpQUICPort: UDP to this port is QUIC. A variable so tests can use a port they may bind.
	udpQUICPort uint16 = 443
	// udpAssocTimeout: an association with no datagram in either direction for this long is closed (mihomo's NAT timeout).
	udpAssocTimeout = 60 * time.Second
	// udpFlowIdle: the flow ends when nothing moved in either direction for this long.
	udpFlowIdle = 300 * time.Second
	// udpFailedTTL: how long a destination whose route failed (rejected, udp-unsupported, strict, no mapping) keeps
	// dropping before the rules are matched again, so a changed selection or rule takes effect without a new flow.
	udpFailedTTL = 5 * time.Second
	// udpDialTimeout bounds opening an association and resolving a name at its exit.
	udpDialTimeout = 6 * time.Second
)

// UDPCounters counts datagrams the core did not forward, by cause. Dropping is how UDP signals overload and policy.
type UDPCounters struct {
	Rejected   int64 // the rule's policy is REJECT, or the node cannot carry UDP, or a strict flow reached DIRECT
	NoRoute    int64 // the destination could not be routed (fake IP without a mapping, unknown policy, dial failed)
	Oversize   int64 // larger than a datagram can be, or truncated by the receive buffer
	QueueFull  int64 // a bounded queue was full (waiting for a route, towards the app, too many destinations)
	Malformed  int64 // not a valid message
	WriteError int64 // the exit refused the datagram
	QUIC       int64 // UDP/443 whose policy is a proxy (the flow is closed)
}

var udpDrops struct{ rejected, noRoute, oversize, queueFull, malformed, writeError, quic atomic.Int64 }

// UDPStats returns the drop counters since the process started.
func UDPStats() UDPCounters {
	return UDPCounters{
		Rejected: udpDrops.rejected.Load(), NoRoute: udpDrops.noRoute.Load(), Oversize: udpDrops.oversize.Load(),
		QueueFull: udpDrops.queueFull.Load(), Malformed: udpDrops.malformed.Load(), WriteError: udpDrops.writeError.Load(),
		QUIC: udpDrops.quic.Load(),
	}
}

// Failure kinds of UDP the tunnel does not classify.
const (
	FailureUDPUnsupported = "udp-unsupported" // the matched node cannot carry UDP (never retried on another rule or DIRECT)
	FailureQUICBlocked    = "quic-blocked"    // UDP/443 whose final policy is a proxy: closed so the client falls back to TCP
)

// udpFlows are the open UDP flows; Stop closes them (their associations are closed with the trackers, but the flow itself
// would otherwise wait for its idle timeout).
var udpFlows sync.Map // *udpFlow -> struct{}

func closeAllUDPFlows() {
	udpFlows.Range(func(k, _ any) bool {
		k.(*udpFlow).close(udpCloseNormal, "")
		return true
	})
}

// OpenUDP hands one app UDP flow to the core and returns the Swift side of the datagram socket pair (see the format
// above). srcPort and token play the roles they have for OpenTCPFrom (the synthetic source port of the flow's
// associations, unique among live connections; the token its events carry). flags: FlagStrict refuses every exit through
// DIRECT; FlagDirect sends every destination to DIRECT without matching rules (enhanced mode's direct flag). Matching and
// dialling happen asynchronously per destination: the call does no rule matching and no DNS.
func OpenUDP(id Identity, srcPort uint16, token uint64, flags Flags) (int, error) {
	return OpenUDPWithHint(id, srcPort, token, flags, "", "", 0)
}

// OpenUDPWithHint supplies a rule-matching name for the initial peer reported by the system.
func OpenUDPWithHint(id Identity, srcPort uint16, token uint64, flags Flags, hostname, initialIP string, initialPort uint16) (int, error) {
	life := theRun.Load()
	if !running.Load() {
		return -1, errors.New("core is not running")
	}
	if flags&FlagStrict != 0 && flags&FlagDirect != 0 {
		return -1, ErrStrictDirect
	}
	reserved, ok := reserveEnd()
	if !ok {
		return -1, ErrEventBacklog
	}
	srcPort, ok = claimPort(srcPort)
	if !ok {
		releaseEnd(reserved)
		return -1, ErrPortInUse
	}
	swiftFD, coreConn, err := datagramPair()
	if err != nil {
		livePorts.Delete(srcPort)
		releaseEnd(reserved)
		return -1, err
	}
	owner := life.diagnostics.Load()
	ctx, cancel := context.WithCancel(withDiagnosticOwner(context.Background(), owner))
	f := &udpFlow{
		diagnostics: owner,
		token:       token, port: srcPort, reserved: reserved, id: id, flags: flags,
		conn: coreConn, ctx: ctx, cancel: cancel,
		toApp: make(chan udpReplyBuf, udpToAppQueue),
	}
	f.dns.token, f.dns.port = token, srcPort
	peer := netip.AddrPortFrom(systemAddrFor(initialIP), initialPort)
	f.sess = newV2UDPSession(f, peer, ruleHost(hostname))
	f.touch()
	udpFlows.Store(f, struct{}{})
	go f.writeLoop()
	go f.readLoop()
	return swiftFD, nil
}

// datagramPair returns a descriptor for the caller and a net.Conn for the core, both with buffers large enough for the
// biggest UDP datagram (a full queue shows up as ENOBUFS, not as blocking).
func datagramPair() (int, net.Conn, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return -1, nil, err
	}
	for _, fd := range fds {
		syscall.CloseOnExec(fd)
		setNoSigPipe(fd)
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, udpSocketBuffer)
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, udpSocketBuffer)
	}
	if err := syscall.SetNonblock(fds[1], true); err != nil {
		_ = syscall.Close(fds[0])
		_ = syscall.Close(fds[1])
		return -1, nil, err
	}
	file := os.NewFile(uintptr(fds[1]), "approute-core-udp")
	conn, err := net.FileConn(file) // dups the descriptor
	_ = file.Close()
	if err != nil {
		_ = syscall.Close(fds[0])
		return -1, nil, err
	}
	return fds[0], conn, nil
}

// udpAddr is a destination as the app gave it: a name or an address, and a port.
type udpAddr struct {
	host string // a name (empty when ip is valid)
	ip   netip.Addr
	// zone: the interface of a link-local IPv6 ip (L1), kept beside the plain address so rules see the plain IP. Part of
	// the key: the same fe80:: address on two interfaces is two peers.
	zone string
	port uint16
}

// scoped is the address with its zone, what a socket and a reply carry.
func (a udpAddr) scoped() netip.Addr {
	if a.zone != "" {
		return a.ip.WithZone(a.zone)
	}
	return a.ip
}

func (a udpAddr) key() string {
	if a.ip.IsValid() {
		return netip.AddrPortFrom(a.scoped(), a.port).String()
	}
	return fmt.Sprintf("%s:%d", a.host, a.port)
}

// parseUDPMessage splits a data message. Control messages (byte 0 = udpControl) are handled by the caller.
func parseUDPMessage(b []byte) (dst udpAddr, payload []byte, ok bool) {
	if len(b) < 1 {
		return dst, nil, false
	}
	rest := b[1:]
	switch b[0] {
	case udpAtypIPv4:
		if len(rest) < 4+2 {
			return dst, nil, false
		}
		dst.ip = netip.AddrFrom4([4]byte(rest[:4]))
		rest = rest[4:]
	case udpAtypIPv6:
		if len(rest) < 16+2 {
			return dst, nil, false
		}
		dst.ip = netip.AddrFrom16([16]byte(rest[:16])).Unmap()
		rest = rest[16:]
	case udpAtypDomain:
		if len(rest) < 1 || len(rest) < 1+int(rest[0])+2 || rest[0] == 0 {
			return dst, nil, false
		}
		n := int(rest[0])
		dst.host = string(rest[1 : 1+n])
		rest = rest[1+n:]
		// A name that is an IP literal is an IP (the same normalisation OpenTCP applies).
		host, zone := splitZone(dst.host)
		if ip, err := netip.ParseAddr(host); err == nil {
			dst.ip, dst.host = ip.Unmap(), ""
			dst.zone = linkLocalZone(dst.ip, zone) // any other zoned literal loses its zone, as before
		}
	default:
		return dst, nil, false
	}
	dst.port = uint16(rest[0])<<8 | uint16(rest[1])
	return dst, rest[2:], dst.port != 0
}

// appendUDPSource encodes a reply: the source address of the datagram and its payload.
func appendUDPSource(out []byte, src netip.AddrPort, payload []byte) []byte {
	if src.Addr().Zone() != "" {
		// A link-local peer with its interface (L1): the app needs the zone to rebuild the endpoint it sent to.
		name := src.Addr().String()
		if len(name) <= 255 {
			out = append(out, udpAtypDomain, byte(len(name)))
			out = append(out, name...)
			out = append(out, byte(src.Port()>>8), byte(src.Port()))
			return append(out, payload...)
		}
		src = netip.AddrPortFrom(src.Addr().WithZone(""), src.Port())
	}
	if src.Addr().Is4() {
		out = append(out, udpAtypIPv4)
		a := src.Addr().As4()
		out = append(out, a[:]...)
	} else {
		out = append(out, udpAtypIPv6)
		a := src.Addr().As16()
		out = append(out, a[:]...)
	}
	out = append(out, byte(src.Port()>>8), byte(src.Port()))
	return append(out, payload...)
}

type udpFlow struct {
	diagnostics *networkDiagnosticRun
	token       uint64
	port        uint16
	reserved    bool
	id          Identity
	flags       Flags
	conn        net.Conn
	ctx         context.Context
	cancel      context.CancelFunc
	toApp       chan udpReplyBuf
	// Queries to a hijacked DNS server address (dns.go): the ones in flight, and the flow's DNS counters.
	dnsSlots atomic.Int32
	dns      dnsFlowStats

	lastActive atomic.Int64 // unix nanoseconds of the last datagram in either direction

	mu       sync.Mutex
	closed   bool
	upDone   int64 // bytes of the session's closed associations, set when the flow ends
	downDone int64
	// The decision the final event reports: the latest association, or when none was ever made, the latest failed route.
	good     *Event
	bad      *Event
	quic     bool // closed because UDP/443 goes to a proxy
	closeWhy string

	// sess decides the flow's destinations and carries them (v2udp.go).
	sess     *V2D.UDPSession
	hijacked []*dnsRoute // the DNS destinations the session handed to the answerer (tests read the routes)
}

func (f *udpFlow) touch() { f.lastActive.Store(time.Now().UnixNano()) }

const udpReplySmallCap = 2048

var (
	udpReadBufPool    = sync.Pool{New: func() any { b := make([]byte, udpMaxMessage+1); return &b }}
	udpReplySmallPool = sync.Pool{New: func() any { b := make([]byte, 0, udpReplySmallCap); return &b }}
	udpReplyLargePool = sync.Pool{New: func() any { b := make([]byte, 0, udpMaxMessage); return &b }}
)

type udpReplyBuf struct {
	bp   *[]byte
	data []byte
}

func getUDPReplyBuf(need int) udpReplyBuf {
	var bp *[]byte
	switch {
	case need <= udpReplySmallCap:
		bp = udpReplySmallPool.Get().(*[]byte)
	case need <= udpMaxMessage:
		bp = udpReplyLargePool.Get().(*[]byte)
	default:
		return udpReplyBuf{data: make([]byte, 0, need)}
	}
	return udpReplyBuf{bp: bp, data: (*bp)[:0]}
}

func (b udpReplyBuf) release() {
	if b.bp == nil {
		return
	}
	c := cap(*b.bp)
	*b.bp = (*b.bp)[:0]
	switch c {
	case udpReplySmallCap:
		udpReplySmallPool.Put(b.bp)
	case udpMaxMessage:
		udpReplyLargePool.Put(b.bp)
	}
}

// udpRawReader reads datagrams from a UnixConn without holding a 64 KiB buffer while idle.
type udpRawReader struct {
	rc    syscall.RawConn
	fn    func(fd uintptr) bool
	bp    *[]byte
	n     int
	flags int
	rerr  error
}

func newUDPRawReader(rc syscall.RawConn) *udpRawReader {
	r := &udpRawReader{rc: rc}
	r.fn = func(fd uintptr) bool {
		if r.bp == nil {
			r.bp = udpReadBufPool.Get().(*[]byte)
		}
		for {
			r.n, _, r.flags, _, r.rerr = syscall.Recvmsg(int(fd), *r.bp, nil, 0)
			if r.rerr != syscall.EINTR {
				break
			}
		}
		if r.rerr == syscall.EAGAIN {
			r.release()
			return false
		}
		return true
	}
	return r
}

func (r *udpRawReader) read() ([]byte, int, error) {
	r.n, r.flags, r.rerr = 0, 0, nil
	if err := r.rc.Read(r.fn); err != nil {
		r.release()
		return nil, 0, err
	}
	if r.rerr != nil {
		r.release()
		return nil, 0, r.rerr
	}
	return (*r.bp)[:r.n], r.flags, nil
}

func (r *udpRawReader) release() {
	if r.bp != nil {
		udpReadBufPool.Put(r.bp)
		r.bp = nil
	}
}

// readLoop receives the app's datagrams until the flow ends.
func (f *udpFlow) readLoop() {
	var rr *udpRawReader
	var fallbackBuf []byte
	if uc, ok := f.conn.(*net.UnixConn); ok {
		if rc, err := uc.SyscallConn(); err == nil {
			rr = newUDPRawReader(rc)
			defer rr.release()
		}
	}
	if rr == nil {
		fallbackBuf = make([]byte, udpMaxMessage+1)
	}
	var lastDeadline time.Time
	draining := false
	for {
		idle := udpFlowIdle
		refresh := min(idle/4, 5*time.Second)
		if refresh <= 0 {
			refresh = idle
		}
		now := time.Now()
		if lastDeadline.IsZero() || now.Sub(lastDeadline) >= refresh {
			deadline := time.Unix(0, f.lastActive.Load()).Add(idle)
			_ = f.conn.SetReadDeadline(deadline)
			lastDeadline = now
		}
		var msg []byte
		var flags int
		var err error
		if rr != nil {
			msg, flags, err = rr.read()
		} else {
			var n int
			n, err = f.conn.Read(fallbackBuf)
			msg = fallbackBuf[:n]
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if time.Now().Before(time.Unix(0, f.lastActive.Load()).Add(udpFlowIdle)) {
					lastDeadline = time.Time{} // push deadline forward before retrying
					continue                   // the replies kept the flow alive
				}
				f.close(udpCloseNormal, "")
				return
			}
			f.close(udpCloseAborted, "")
			return
		}
		n := len(msg)
		if n == 0 {
			udpDrops.malformed.Add(1)
			continue
		}
		if msg[0] == udpControl {
			if n == 1 && !draining {
				if pending := f.sess.PendingWrites(); pending != nil {
					draining = true
					go f.finishWrites(pending)
					continue // still listen for a policy abort
				}
			} else if n == 1 {
				continue
			}
			f.close(udpCloseNormal, "")
			return
		}
		if draining {
			continue
		}
		if n > udpMaxMessage || flags&syscall.MSG_TRUNC != 0 {
			udpDrops.oversize.Add(1)
			f.diagnostics.udpDrop(V2D.DropOversize, 1)
			continue
		}
		dst, payload, ok := parseUDPMessage(msg)
		if !ok {
			udpDrops.malformed.Add(1)
			continue
		}
		if len(payload) > udpMaxPayload {
			udpDrops.oversize.Add(1)
			f.diagnostics.udpDrop(V2D.DropOversize, 1)
			continue
		}
		f.touch()
		f.send(dst, payload)
	}
}

// Normal EOF gives already-admitted datagrams one dial budget to leave the socket.
// Stop, policy termination and other errors still close the flow immediately.
func (f *udpFlow) finishWrites(pending <-chan struct{}) {
	timer := time.NewTimer(udpDialTimeout)
	defer timer.Stop()
	select {
	case <-f.ctx.Done():
		return
	case <-pending:
	case <-timer.C:
	}
	f.close(udpCloseNormal, "")
}

// writeLoop delivers replies to the app one datagram at a time.
func (f *udpFlow) writeLoop() {
	defer f.drainToApp()
	for {
		select {
		case <-f.ctx.Done():
			return
		case msg := <-f.toApp:
			_, err := f.conn.Write(msg.data)
			msg.release()
			if err != nil {
				f.diagnostics.udpDeliveryError()
				if errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.EAGAIN) {
					udpDrops.queueFull.Add(1) // the app is not reading fast enough
					f.diagnostics.udpDrop(V2D.DropQueueFull, 1)
					continue
				}
				f.close(udpCloseAborted, "")
				return
			}
		}
	}
}

func (f *udpFlow) drainToApp() {
	for {
		select {
		case msg := <-f.toApp:
			msg.release()
		default:
			return
		}
	}
}

// deliverReply encodes a reply into a pooled buffer and queues it for the app; a full queue drops it.
func (f *udpFlow) deliverReply(src netip.AddrPort, payload []byte) {
	need := 1 + 16 + 2 + len(payload)
	if src.Addr().Zone() != "" {
		need = 1 + 1 + 255 + 2 + len(payload)
	}
	buf := getUDPReplyBuf(need)
	buf.data = appendUDPSource(buf.data, src, payload)
	if buf.bp != nil && cap(buf.data) != cap(*buf.bp) {
		buf.bp = nil
	}
	select {
	case f.toApp <- buf:
	default:
		buf.release()
		udpDrops.queueFull.Add(1)
		f.diagnostics.udpDrop(V2D.DropQueueFull, 1)
	}
}

// send hands one datagram of the app to the session. It never blocks on rule matching, DNS or dialling: a destination seen
// for the first time is resolved on its own goroutine while its datagrams wait in a short queue.
func (f *udpFlow) send(dst udpAddr, payload []byte) {
	if !running.Load() {
		f.close(udpCloseNormal, "")
		return
	}
	f.sess.Send(V2D.UDPAddr{Host: dst.host, IP: dst.ip, Zone: dst.zone, Port: dst.port}, payload)
}

// udpSniffed: a fake IP the core turned back into its domain is reported like a sniffed name (see flowState.sniffed).
func udpSniffed(md *flowMetadata, dst udpAddr) (host, ip string) {
	if md.Via == V2D.NameFake && md.Host != "" && dst.ip.IsValid() {
		return md.Host, dst.ip.String()
	}
	return "", ""
}

// close ends the flow once: the close message tells the app why, associations are closed and the final event is reported.
func (f *udpFlow) close(kind byte, reason string) {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	f.closed = true
	f.closeWhy = reason
	f.mu.Unlock()

	_, _ = f.conn.Write([]byte{udpControl, kind})
	f.cancel()
	up, down := f.sess.Close()
	f.mu.Lock()
	f.upDone, f.downDone = up, down
	f.mu.Unlock()
	_ = f.conn.Close()
	udpFlows.Delete(f)

	f.mu.Lock()
	ev := f.finalEvent()
	f.mu.Unlock()
	livePorts.Delete(f.port)
	emit(ev)
}

// finalEvent: what the 连接 page shows for the flow. A flow that ended on a QUIC block reports it; a flow with an
// association reports the latest one's decision; a flow whose every route failed reports the last failure. Bytes are the
// sum over all associations. f.mu is held.
func (f *udpFlow) finalEvent() Event {
	var ev Event
	switch {
	case f.quic && f.bad != nil:
		ev = *f.bad
	case f.good != nil:
		ev = *f.good
		ev.Failure, ev.Reason = "", ""
	case f.bad != nil:
		ev = *f.bad
	default:
		ev = Event{Token: f.token, Port: f.port}
	}
	ev.Token, ev.Port = f.token, f.port
	up, down := f.upDone, f.downDone
	ev.HasBytes, ev.Upload, ev.Download = true, up, down
	if ev.DNS != "" {
		f.dns.finalize(&ev) // the counters, the bytes of the queries, and the failure of a flow nothing was answered on
	}
	if n := len(ev.Chain); ev.Failure == "" && n > 0 && (ev.Chain[n-1] == "REJECT" || ev.Chain[n-1] == "REJECT-DROP") {
		ev.Failure = string("rejected")
	}
	ev.At = time.Now()
	ev.Closed = true
	ev.reserved = f.reserved
	return ev
}

// isDirectExit: the exit called name dials DIRECT.
func isDirectExit(name string) bool {
	x, ok := exitNamed(name)
	return ok && x.Kind() == V2X.KindDirect
}
