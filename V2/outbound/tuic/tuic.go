package tuic

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"time"

	quic "github.com/apernet/quic-go"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
)

// Config is one TUIC v5 node. Zero values mean the defaults noted.
type Config struct {
	Server string // host name or IP literal
	Port   uint16
	// IP, when set, is the address connected to; Server stays the TLS name.
	IP string

	UUID     [16]byte
	Password string

	ServerName string // TLS server name; default Server
	DisableSNI bool   // send no server name (and, as there is none to check, skip verification)
	SkipVerify bool
	// PinSHA256 is the hex SHA-256 of a certificate in the server's chain; it replaces the system trust check.
	PinSHA256 string
	ALPN      []string // default h3

	// ReduceRTT lets a reconnection send its first data in the 0-RTT flight when the server allows it.
	ReduceRTT bool
	// UDPMode is "native" (QUIC datagrams, the default) or "quic" (one unidirectional stream per packet).
	UDPMode string
	// Congestion is "" or "cubic" (the library's controller) or "bbr" (Hysteria 2's BBR). BBRProfile is
	// "", "conservative", "standard" or "aggressive" and only matters for "bbr".
	Congestion string
	BBRProfile string
	// Heartbeat is the keep-alive period of the QUIC connection; default 10 s.
	Heartbeat time.Duration
	// MaxOpenStreams is how many TCP streams one QUIC connection carries before the next dial opens another
	// connection; default 90 (the server's limit is usually 100).
	MaxOpenStreams int
	// MaxUDPPacket, when set, caps the payload of one datagram; larger ones are fragmented.
	MaxUDPPacket int
	// MaxDatagramFrame, when set, is the largest QUIC datagram frame the node accepts (sent to the server as the
	// transport parameter) and caps what it sends: the payload of one datagram is at most this less the TUIC header.
	MaxDatagramFrame int

	// QUIC windows (bytes) and path MTU discovery; 0 for the defaults (stream 15 MiB, connection 64 MiB).
	RecvWindowConn, RecvWindow int
	DisableMTUDiscovery        bool

	HandshakeTimeout time.Duration // default 10 s
	Dialer           outbound.Dialer
}

const (
	defaultHandshakeTimeout = 10 * time.Second
	defaultHeartbeat        = 10 * time.Second
	defaultMaxStreams       = 90
	defaultStreamWindow     = 15 << 20
	defaultConnWindow       = 64 << 20
	// extraSessionIdle is how long a session beyond the first that carries nothing is kept.
	extraSessionIdle = 10 * time.Minute
)

var errReset = errors.New("session reset")

type node struct {
	idleTimeout time.Duration
	cfg         Config
	tls         *tls.Config
	qcfg        *quic.Config
	pin         []byte
	maxSt       int
	// maxPayload caps the payload of one UDP datagram sent (0: only what the connection can carry).
	maxPayload int

	mu       sync.Mutex
	sessions []*session
	dialing  *call
	gen      uint64
	closed   bool
}

// call is one handshake in progress; every dial that needs a session waits for it.
type call struct {
	done   chan struct{}
	cancel context.CancelFunc
	gen    uint64
	s      *session
	err    error
}

// New checks the configuration; it opens nothing, the first dial connects.
func New(cfg Config) (outbound.Outbound, error) {
	if cfg.Server == "" {
		return nil, errors.New("missing server")
	}
	if cfg.Port == 0 {
		return nil, errors.New("invalid port")
	}
	if cfg.IP != "" {
		if _, err := netip.ParseAddr(cfg.IP); err != nil {
			return nil, errors.New("invalid ip")
		}
	}
	switch cfg.UDPMode {
	case "", "native", "quic":
	default:
		return nil, errors.New("unknown udp relay mode")
	}
	switch cfg.Congestion {
	case "", "cubic", "bbr":
	default:
		return nil, errors.New("unsupported congestion controller")
	}
	if _, err := bbr.ParseProfile(cfg.BBRProfile); err != nil {
		return nil, errors.New("unknown bbr profile")
	}
	n := &node{cfg: cfg, maxSt: cfg.MaxOpenStreams, idleTimeout: outbound.MobileQUICIdleTimeout()}
	if n.maxSt <= 0 {
		n.maxSt = defaultMaxStreams
	}
	if n.cfg.Heartbeat <= 0 {
		n.cfg.Heartbeat = defaultHeartbeat
	}
	if n.cfg.HandshakeTimeout <= 0 {
		n.cfg.HandshakeTimeout = defaultHandshakeTimeout
	}
	name := cfg.ServerName
	if name == "" {
		name = cfg.Server
	}
	t := &tls.Config{ServerName: name, InsecureSkipVerify: cfg.SkipVerify, MinVersion: tls.VersionTLS13, NextProtos: cfg.ALPN}
	if len(t.NextProtos) == 0 {
		t.NextProtos = []string{"h3"}
	}
	if cfg.PinSHA256 != "" {
		pin, err := outbound.ParsePin(cfg.PinSHA256)
		if err != nil {
			return nil, err
		}
		n.pin = pin
		t.InsecureSkipVerify = true
		t.VerifyPeerCertificate = outbound.PinVerifier(pin, name)
	}
	if cfg.DisableSNI {
		// No name to verify against; a pin, if there is one, still decides.
		t.ServerName = ""
		t.InsecureSkipVerify = true
	}
	if cfg.ReduceRTT {
		t.ClientSessionCache = tls.NewLRUClientSessionCache(8)
	}
	n.tls = t

	q := &quic.Config{
		HandshakeIdleTimeout:           n.cfg.HandshakeTimeout,
		KeepAlivePeriod:                n.cfg.Heartbeat,
		EnableDatagrams:                true,
		DisablePathMTUDiscovery:        cfg.DisableMTUDiscovery,
		MaxIncomingStreams:             -1, // the server never opens a bidirectional stream to a client
		MaxIncomingUniStreams:          1000,
		InitialStreamReceiveWindow:     defaultStreamWindow / 10,
		MaxStreamReceiveWindow:         defaultStreamWindow,
		InitialConnectionReceiveWindow: defaultConnWindow / 10,
		MaxConnectionReceiveWindow:     defaultConnWindow,
	}
	if cfg.RecvWindowConn > 0 {
		q.InitialStreamReceiveWindow, q.MaxStreamReceiveWindow = uint64(cfg.RecvWindowConn), uint64(cfg.RecvWindowConn)
	}
	if cfg.RecvWindow > 0 {
		q.InitialConnectionReceiveWindow, q.MaxConnectionReceiveWindow = uint64(cfg.RecvWindow), uint64(cfg.RecvWindow)
	}
	if runtime.GOOS == "ios" {
		// iOS PacketTunnel has a 50 MiB Jetsam limit and strict cellular standby battery budget:
		// cap TUIC's 15 MiB / 64 MiB default QUIC windows and disable idle heartbeats so radio sleeps.
		const (
			iosInitStream = 512 * 1024
			iosMaxStream  = 2 * 1024 * 1024
			iosInitConn   = 1024 * 1024
			iosMaxConn    = 4 * 1024 * 1024
		)
		if q.InitialStreamReceiveWindow == 0 || q.InitialStreamReceiveWindow > iosInitStream {
			q.InitialStreamReceiveWindow = iosInitStream
		}
		if q.MaxStreamReceiveWindow == 0 || q.MaxStreamReceiveWindow > iosMaxStream {
			q.MaxStreamReceiveWindow = iosMaxStream
		}
		if q.InitialConnectionReceiveWindow == 0 || q.InitialConnectionReceiveWindow > iosInitConn {
			q.InitialConnectionReceiveWindow = iosInitConn
		}
		if q.MaxConnectionReceiveWindow == 0 || q.MaxConnectionReceiveWindow > iosMaxConn {
			q.MaxConnectionReceiveWindow = iosMaxConn
		}
		// Keep active streams (SSH/WebSocket/AI SSE) alive with 30s QUIC keepalive pings while streams or
		// UDP associations are open; the iOS idle timer closes the session 60s after active count hits 0
		// so standby radio wakeups drop to zero.
		q.KeepAlivePeriod = 30 * time.Second
		q.MaxIdleTimeout = 60 * time.Second
	}
	if cfg.MaxDatagramFrame > 0 {
		q.MaxDatagramFrameSize = int64(cfg.MaxDatagramFrame)
	}
	n.maxPayload = cfg.MaxUDPPacket
	if cfg.MaxDatagramFrame > 0 {
		room := cfg.MaxDatagramFrame - packetHeader - 19 // the header with the longest address (IPv6)
		if room < 1 {
			return nil, errors.New("max datagram frame size too small")
		}
		if n.maxPayload <= 0 || room < n.maxPayload {
			n.maxPayload = room
		}
	}
	n.qcfg = q
	return n, nil
}

func (n *node) SupportsUDP() bool { return true }

func (n *node) ResetSession() { n.shutdown(false) }

// ResetIdleSession closes only sessions carrying zero active streams and UDP associations
// (used on iOS device sleep so active lock-screen streams survive while idle QUIC sockets close).
func (n *node) ResetIdleSession() {
	n.mu.Lock()
	var idle []*session
	keep := n.sessions[:0:0]
	for _, s := range n.sessions {
		if s.streams == 0 && s.assocs == 0 {
			n.stopIdleTimerLocked(s)
			idle = append(idle, s)
		} else {
			keep = append(keep, s)
		}
	}
	n.sessions = keep
	n.mu.Unlock()
	for _, s := range idle {
		s.close(errors.New("idle sleep reset"))
	}
}

func (n *node) stopIdleTimerLocked(s *session) {
	if s.idleTimer != nil {
		s.idleTimer.Stop()
		s.idleTimer = nil
	}
}

func (n *node) armIdleTimerLocked(s *session) {
	if n.idleTimeout <= 0 || s.streams > 0 || s.assocs > 0 || s.idleTimer != nil {
		return
	}
	select {
	case <-s.done:
		return
	default:
	}
	var timer *time.Timer
	timer = time.AfterFunc(n.idleTimeout, func() {
		n.mu.Lock()
		// A reuse may have stopped this callback and armed a new timer.
		if s.idleTimer != timer {
			n.mu.Unlock()
			return
		}
		s.idleTimer = nil
		if s.streams > 0 || s.assocs > 0 {
			n.mu.Unlock()
			return
		}
		removed := false
		for i, x := range n.sessions {
			if x == s {
				n.sessions = append(n.sessions[:i:i], n.sessions[i+1:]...)
				removed = true
				break
			}
		}
		n.mu.Unlock()
		if removed {
			s.close(errors.New("idle"))
		}
	})
	s.idleTimer = timer
}

func (n *node) Close() error { n.shutdown(true); return nil }

func (n *node) shutdown(final bool) {
	n.mu.Lock()
	n.gen++
	if final {
		n.closed = true
	}
	list := n.sessions
	n.sessions = nil
	for _, s := range list {
		n.stopIdleTimerLocked(s)
	}
	if c := n.dialing; c != nil {
		c.cancel() // its result is stale; waiters start a new handshake
		n.dialing = nil
	}
	n.mu.Unlock()
	for _, s := range list {
		s.close(errors.New("session reset"))
	}
}

// acquire returns a session to open a TCP stream on, with the stream counted against it (release gives it back), or,
// for udp, the first live session. It connects when there is none with room, waiting for ctx at most.
func (n *node) acquire(ctx context.Context, udp bool) (*session, error) {
	for {
		n.mu.Lock()
		if n.closed {
			n.mu.Unlock()
			return nil, outbound.ErrClosed
		}
		var idle []*session
		now := time.Now()
		keep := n.sessions[:0:0]
		for i, s := range n.sessions {
			if i > 0 && s.streams == 0 && s.assocs == 0 && now.Sub(s.lastUse) > extraSessionIdle {
				idle = append(idle, s)
				continue
			}
			keep = append(keep, s)
		}
		n.sessions = keep
		var pick *session
		for _, s := range n.sessions {
			if udp || s.streams < n.maxSt {
				pick = s
				break
			}
		}
		if pick != nil {
			if udp {
				pick.assocs++
			} else {
				pick.streams++
			}
			pick.lastUse = now
			n.stopIdleTimerLocked(pick)
			n.mu.Unlock()
			for _, s := range idle {
				s.close(errors.New("idle"))
			}
			return pick, nil
		}
		c := n.dialing
		if c == nil {
			cctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
			c = &call{done: make(chan struct{}), cancel: cancel, gen: n.gen}
			n.dialing = c
			go n.run(cctx, c)
		}
		n.mu.Unlock()
		for _, s := range idle {
			s.close(errors.New("idle"))
		}
		select {
		case <-c.done:
			if c.err != nil && !errors.Is(c.err, errReset) {
				return nil, c.err
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (n *node) release(s *session) {
	n.mu.Lock()
	if s.streams > 0 {
		s.streams--
	}
	s.lastUse = time.Now()
	n.armIdleTimerLocked(s)
	n.mu.Unlock()
}

func (n *node) releaseAssoc(s *session) {
	n.mu.Lock()
	if s.assocs > 0 {
		s.assocs--
	}
	s.lastUse = time.Now()
	n.armIdleTimerLocked(s)
	n.mu.Unlock()
}

func (n *node) run(ctx context.Context, c *call) {
	s, err := n.connect(ctx)
	c.cancel()
	n.mu.Lock()
	if n.dialing == c {
		n.dialing = nil
	}
	switch {
	case n.closed:
		err = outbound.ErrClosed
	case c.gen != n.gen:
		err = errReset
	case err == nil:
		s.lastUse = time.Now()
		n.sessions = append(n.sessions, s)
		n.armIdleTimerLocked(s)
	}
	n.mu.Unlock()
	if err != nil && s != nil {
		s.close(err)
		s = nil
	}
	c.s, c.err = s, err
	close(c.done)
}

// forget takes a session that ended out of the list.
func (n *node) forget(s *session) {
	n.mu.Lock()
	n.stopIdleTimerLocked(s)
	for i, x := range n.sessions {
		if x == s {
			n.sessions = append(n.sessions[:i:i], n.sessions[i+1:]...)
			break
		}
	}
	n.mu.Unlock()
}

// connect resolves the server and tries its addresses in order, each for its share of the handshake time.
func (n *node) connect(ctx context.Context) (*session, error) {
	ctx, cancel := context.WithTimeout(ctx, n.cfg.HandshakeTimeout)
	defer cancel()
	host := n.cfg.Server
	if n.cfg.IP != "" {
		host = n.cfg.IP
	}
	ips, err := n.cfg.Dialer.Lookup(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve server: %w", err)
	}
	if len(ips) == 0 {
		return nil, errors.New("resolve server: no address")
	}
	var lastErr error
	for i, ip := range ips {
		dl, _ := ctx.Deadline()
		s, err := n.attempt(ctx, ip, time.Until(dl)/time.Duration(len(ips)-i))
		if err == nil {
			return s, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func (n *node) attempt(ctx context.Context, ip netip.Addr, budget time.Duration) (*session, error) {
	actx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	server := netip.AddrPortFrom(ip, n.cfg.Port)
	// The socket outlives the handshake's context (a chain entry may tie its life to the context it is given).
	pc, err := n.cfg.Dialer.Listen(context.WithoutCancel(ctx), server)
	if err != nil {
		return nil, err
	}
	tuneUDPBuffers(pc)
	dial := quic.Dial
	if n.cfg.ReduceRTT {
		dial = quic.DialEarly
	}
	conn, err := dial(actx, pc, net.UDPAddrFromAddrPort(server), n.tls.Clone(), n.qcfg.Clone())
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	if n.cfg.Congestion == "bbr" {
		useBBR(conn, n.cfg.BBRProfile)
	}
	s := newSession(n, conn, pc)
	if n.cfg.ReduceRTT {
		// The token is derived from the finished handshake; until then streams may already go out in 0-RTT.
		go func() {
			select {
			case <-conn.HandshakeComplete():
				if err := s.authenticate(); err != nil {
					s.close(err)
				}
			case <-conn.Context().Done():
			}
		}()
	} else if err := s.authenticate(); err != nil {
		s.close(err)
		return nil, err
	}
	s.start()
	return s, nil
}

// tuneUDPBuffers asks the underlying UDP socket for larger read/write buffers (4 MiB -> 2 MiB -> 1 MiB); failures are
// ignored.
func tuneUDPBuffers(pc net.PacketConn) {
	sizes := []int{4 << 20, 2 << 20, 1 << 20}
	if runtime.GOOS == "ios" {
		sizes = []int{512 << 10, 256 << 10}
	}
	if r, ok := pc.(interface{ SetReadBuffer(int) error }); ok {
		for _, sz := range sizes {
			if r.SetReadBuffer(sz) == nil {
				break
			}
		}
	}
	if w, ok := pc.(interface{ SetWriteBuffer(int) error }); ok {
		for _, sz := range sizes {
			if w.SetWriteBuffer(sz) == nil {
				break
			}
		}
	}
}
