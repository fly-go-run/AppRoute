package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"time"

	hyclient "github.com/apernet/hysteria/core/v2/client"
	coreErrs "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/extras/v2/obfs"
	"github.com/apernet/hysteria/extras/v2/transport/udphop"
)

// Hysteria 2 on the upstream client (github.com/apernet/hysteria core/client, MIT) and its QUIC (apernet/quic-go, MIT).
// What is ours is the session handling around it: one QUIC session shared by every stream and association, one
// handshake at a time however many dials wait for it, waiting that honours the caller's context, and a reset that also
// ends a handshake already under way (a session started on the old network must not be installed after the change).

// Hysteria2Config is one Hysteria 2 node. Zero values mean the protocol's defaults.
type Hysteria2Config struct {
	Server string // host name or IP literal
	Port   uint16 // used when Ports is empty
	// Ports is the port-hopping set; the client changes socket and server port every hop interval.
	Ports          []uint16
	HopMin, HopMax time.Duration // default 30 s, at least 5 s
	Password       string

	ServerName string // TLS server name; default Server
	SkipVerify bool
	// PinSHA256 is the hex SHA-256 of a certificate in the server's chain (colons allowed). When set it replaces the
	// system trust check: a match on the leaf accepts, a match on an issuer accepts when the chain verifies to it.
	PinSHA256 string

	Obfs         string // "" or "salamander"
	ObfsPassword string

	// UpBps and DownBps are the line speeds in bytes per second; both known and the server not overriding, the node
	// sends at UpBps (Brutal), otherwise it uses BBR.
	UpBps, DownBps uint64

	// QUIC windows, 0 for the upstream defaults.
	InitialStreamWindow, MaxStreamWindow, InitialConnWindow, MaxConnWindow uint64

	HandshakeTimeout time.Duration // default 10 s
	Dialer           Dialer
}

const (
	defaultHandshakeTimeout = 10 * time.Second
	defaultHop              = 30 * time.Second
	minHop                  = 5 * time.Second
)

var (
	errReset = errors.New("session reset")
	// ErrUDPDisabled is wrapped by ListenUDP's error when the server turned UDP off.
	ErrUDPDisabled = fmt.Errorf("%w: UDP disabled by server", ErrUDPUnsupported)
)

type hy2 struct {
	idleTimeout time.Duration
	cfg         Hysteria2Config
	pin         []byte
	hopAddrs    bool

	mu      sync.Mutex
	cur     *h2session
	dialing *h2call
	gen     uint64
	closed  bool
}

// h2session is one connected QUIC session.
type h2session struct {
	c   hyclient.Client
	udp bool

	// A live stream or UDP association keeps its QUIC transport alive.
	idleMu    sync.Mutex
	active    int
	closing   bool
	idleTimer *time.Timer
}

// MobileQUICIdleTimeout bounds keepalive traffic after the last application
// closes its stream or association. Active transports keep their own tuning.
func MobileQUICIdleTimeout() time.Duration {
	if runtime.GOOS == "ios" || runtime.GOOS == "android" {
		return time.Minute
	}
	return 0
}

// acquire reserves a slot on s before opening a stream/UDP association.
// Returns false if s is already closing for idle reclamation (caller should dial a fresh session).
func (s *h2session) acquire() bool {
	s.idleMu.Lock()
	if s.closing {
		s.idleMu.Unlock()
		return false
	}
	s.active++
	if s.idleTimer != nil {
		s.idleTimer.Stop()
		s.idleTimer = nil
	}
	s.idleMu.Unlock()
	return true
}

func (s *h2session) armIdleTimer(h *hy2) {
	s.idleMu.Lock()
	defer s.idleMu.Unlock()
	s.armIdleTimerLocked(h)
}

func (s *h2session) armIdleTimerLocked(h *hy2) {
	if h.idleTimeout <= 0 || s.active != 0 || s.closing || s.idleTimer != nil {
		return
	}
	// Stop cannot recall a callback already waiting on idleMu. Only the
	// timer for the current idle period may retire the session.
	var timer *time.Timer
	timer = time.AfterFunc(h.idleTimeout, func() {
		s.idleMu.Lock()
		retire := s.idleTimer == timer && s.markIdleClosingLocked()
		s.idleMu.Unlock()
		if retire {
			h.drop(s)
		}
	})
	s.idleTimer = timer
}

func (s *h2session) release(h *hy2) {
	s.idleMu.Lock()
	defer s.idleMu.Unlock()
	if s.active > 0 {
		s.active--
	}
	s.armIdleTimerLocked(h)
}

func (s *h2session) tryMarkIdleClosing() bool {
	s.idleMu.Lock()
	defer s.idleMu.Unlock()
	return s.markIdleClosingLocked()
}

func (s *h2session) markIdleClosingLocked() bool {
	if s.closing || s.active > 0 {
		return false
	}
	s.closing = true
	if s.idleTimer != nil {
		s.idleTimer.Stop()
		s.idleTimer = nil
	}
	return true
}

func (s *h2session) stopIdleTimer() {
	s.idleMu.Lock()
	s.closing = true
	if s.idleTimer != nil {
		s.idleTimer.Stop()
		s.idleTimer = nil
	}
	s.idleMu.Unlock()
}

// h2call is one handshake in progress; every dial that finds it waits for it.
type h2call struct {
	done   chan struct{}
	cancel context.CancelFunc
	gen    uint64
	s      *h2session
	err    error
}

// NewHysteria2 checks the configuration; it opens nothing, the first dial connects.
func NewHysteria2(cfg Hysteria2Config) (Outbound, error) {
	h := &hy2{cfg: cfg, idleTimeout: MobileQUICIdleTimeout()}
	if cfg.Server == "" {
		return nil, errors.New("missing server")
	}
	if cfg.Port == 0 && len(cfg.Ports) == 0 {
		return nil, errors.New("invalid port")
	}
	if cfg.PinSHA256 != "" {
		pin, err := parsePin(cfg.PinSHA256)
		if err != nil {
			return nil, err
		}
		h.pin = pin
	}
	for _, w := range []uint64{cfg.InitialStreamWindow, cfg.MaxStreamWindow, cfg.InitialConnWindow, cfg.MaxConnWindow} {
		if w != 0 && w < 16384 { // the upstream client refuses to connect with less
			return nil, errors.New("QUIC window too small")
		}
	}
	switch cfg.Obfs {
	case "":
	case "salamander":
		if len(cfg.ObfsPassword) < 4 {
			return nil, errors.New("obfs password too short")
		}
	default:
		return nil, fmt.Errorf("unknown obfs type: %s", cfg.Obfs)
	}
	if len(h.cfg.Ports) > 0 {
		h.hopAddrs = true
		if h.cfg.HopMin == 0 {
			h.cfg.HopMin = defaultHop
		} else if h.cfg.HopMin < minHop {
			h.cfg.HopMin = minHop
		}
		if h.cfg.HopMax < h.cfg.HopMin {
			h.cfg.HopMax = h.cfg.HopMin
		}
	}
	if h.cfg.ServerName == "" {
		h.cfg.ServerName = cfg.Server
	}
	if h.cfg.HandshakeTimeout <= 0 {
		h.cfg.HandshakeTimeout = defaultHandshakeTimeout
	}
	return h, nil
}

func (h *hy2) SupportsUDP() bool { return true }

func (h *hy2) DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
	for try := 0; ; try++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s, err := h.session(ctx)
		if err != nil {
			return nil, err
		}
		if !s.acquire() {
			h.drop(s)
			if try == 0 && ctx.Err() == nil {
				continue
			}
			return nil, errReset
		}
		c, err := s.c.TCP(addr)
		if err == nil {
			return &h2stream{Conn: c, h: h, s: s}, nil
		}
		s.release(h)
		var closed coreErrs.ClosedError
		if errors.As(err, &closed) {
			// The session died under us (idle timeout, server gone). Nothing was sent for this stream yet, so one
			// fresh session is a safe retry.
			h.drop(s)
			if try == 0 && ctx.Err() == nil {
				continue
			}
		}
		return nil, err
	}
}

func (h *hy2) ListenUDP(ctx context.Context) (net.PacketConn, error) {
	for try := 0; ; try++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s, err := h.session(ctx)
		if err != nil {
			return nil, err
		}
		if !s.acquire() {
			h.drop(s)
			if try == 0 && ctx.Err() == nil {
				continue
			}
			return nil, errReset
		}
		c, err := s.c.UDP()
		if err == nil {
			return newH2Packets(h, s, c), nil
		}
		s.release(h)
		var closed coreErrs.ClosedError
		var dial coreErrs.DialError
		switch {
		case errors.As(err, &closed):
			h.drop(s)
			if try == 0 && ctx.Err() == nil {
				continue
			}
		case errors.As(err, &dial):
			return nil, ErrUDPDisabled
		}
		return nil, err
	}
}

// ResetIdleSession closes the current QUIC session only when zero TCP streams and UDP associations are active.
// Used on iOS device sleep so active lock-screen transfers survive while idle sessions stop pinging.
func (h *hy2) ResetIdleSession() {
	h.mu.Lock()
	s := h.cur
	if s == nil || !s.tryMarkIdleClosing() {
		h.mu.Unlock()
		return
	}
	h.cur = nil
	h.mu.Unlock()
	_ = s.c.Close()
}

func (h *hy2) ResetSession() {
	h.mu.Lock()
	h.gen++
	s := h.cur
	h.cur = nil
	if c := h.dialing; c != nil {
		c.cancel() // its result is stale; waiters start a new handshake
		h.dialing = nil
	}
	h.mu.Unlock()
	if s != nil {
		s.stopIdleTimer()
		_ = s.c.Close()
	}
}

func (h *hy2) Close() error {
	h.mu.Lock()
	h.closed = true
	s := h.cur
	h.cur = nil
	if c := h.dialing; c != nil {
		c.cancel()
		h.dialing = nil
	}
	h.mu.Unlock()
	if s != nil {
		s.stopIdleTimer()
		_ = s.c.Close()
	}
	return nil
}

// drop forgets a session that is dead (or about to be); only the current one is forgotten.
func (h *hy2) drop(s *h2session) {
	h.mu.Lock()
	if h.cur == s {
		h.cur = nil
	}
	h.mu.Unlock()
	s.stopIdleTimer()
	_ = s.c.Close()
}

// session returns the live session, connecting when there is none. The handshake runs on its own goroutine so that
// the dial that started it can give up without cancelling it for the others; ctx's values (a chain entry's slot, the
// strict mark) are kept for the sockets it opens.
func (h *hy2) session(ctx context.Context) (*h2session, error) {
	for {
		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			return nil, ErrClosed
		}
		if s := h.cur; s != nil {
			h.mu.Unlock()
			return s, nil
		}
		c := h.dialing
		if c == nil {
			cctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
			c = &h2call{done: make(chan struct{}), cancel: cancel, gen: h.gen}
			h.dialing = c
			go h.run(cctx, c)
		}
		h.mu.Unlock()
		select {
		case <-c.done:
			if c.err == nil {
				return c.s, nil
			}
			if errors.Is(c.err, errReset) {
				continue
			}
			return nil, c.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (h *hy2) run(ctx context.Context, c *h2call) {
	s, err := h.connect(ctx)
	c.cancel()
	h.mu.Lock()
	if h.dialing == c {
		h.dialing = nil
	}
	switch {
	case h.closed:
		err = ErrClosed
	case c.gen != h.gen:
		err = errReset
	case err == nil:
		h.cur = s
		// Arm the mobile idle timer immediately so a session whose initial dialer timed out
		// before acquire() still closes after 60s instead of pinging indefinitely.
		s.armIdleTimer(h)
	}
	h.mu.Unlock()
	if err != nil && s != nil {
		_ = s.c.Close()
		s = nil
	}
	c.s, c.err = s, err
	close(c.done)
}

// connect resolves the server and tries its addresses in order, each for its share of the handshake time.
func (h *hy2) connect(ctx context.Context) (*h2session, error) {
	ctx, cancel := context.WithTimeout(ctx, h.cfg.HandshakeTimeout)
	defer cancel()
	ips, err := h.cfg.Dialer.resolve(ctx, h.cfg.Server)
	if err != nil {
		return nil, fmt.Errorf("resolve server: %w", err)
	}
	if len(ips) == 0 {
		return nil, errors.New("resolve server: no address")
	}
	var lastErr error
	for i, ip := range ips {
		budget := time.Until(deadlineOf(ctx)) / time.Duration(len(ips)-i)
		s, err := h.attempt(ctx, ip, budget)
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

func deadlineOf(ctx context.Context) time.Time {
	d, _ := ctx.Deadline()
	return d
}

func (h *hy2) attempt(ctx context.Context, ip netip.Addr, budget time.Duration) (*h2session, error) {
	actx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	fac := &h2factory{h: h, ctx: ctx, ip: ip}
	var addr net.Addr
	if h.hopAddrs {
		addr = &udphop.UDPHopAddr{IP: ip.AsSlice(), Ports: h.cfg.Ports, PortStr: "hop"}
	} else {
		addr = &net.UDPAddr{IP: ip.AsSlice(), Port: int(h.cfg.Port)}
	}
	tlsCfg := hyclient.TLSConfig{ServerName: h.cfg.ServerName, InsecureSkipVerify: h.cfg.SkipVerify}
	if h.pin != nil {
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = pinVerifier(h.pin, h.cfg.ServerName)
	}
	quicCfg := hyclient.QUICConfig{
		InitialStreamReceiveWindow:     h.cfg.InitialStreamWindow,
		MaxStreamReceiveWindow:         h.cfg.MaxStreamWindow,
		InitialConnectionReceiveWindow: h.cfg.InitialConnWindow,
		MaxConnectionReceiveWindow:     h.cfg.MaxConnWindow,
	}
	if runtime.GOOS == "ios" {
		// iOS PacketTunnel has a ~50 MiB Jetsam limit; cap upstream's 8 MiB / 20 MiB defaults.
		const (
			iosInitStream = 512 * 1024
			iosMaxStream  = 2 * 1024 * 1024
			iosInitConn   = 1024 * 1024
			iosMaxConn    = 4 * 1024 * 1024
		)
		if quicCfg.InitialStreamReceiveWindow == 0 || quicCfg.InitialStreamReceiveWindow > iosInitStream {
			quicCfg.InitialStreamReceiveWindow = iosInitStream
		}
		if quicCfg.MaxStreamReceiveWindow == 0 || quicCfg.MaxStreamReceiveWindow > iosMaxStream {
			quicCfg.MaxStreamReceiveWindow = iosMaxStream
		}
		if quicCfg.InitialConnectionReceiveWindow == 0 || quicCfg.InitialConnectionReceiveWindow > iosInitConn {
			quicCfg.InitialConnectionReceiveWindow = iosInitConn
		}
		if quicCfg.MaxConnectionReceiveWindow == 0 || quicCfg.MaxConnectionReceiveWindow > iosMaxConn {
			quicCfg.MaxConnectionReceiveWindow = iosMaxConn
		}
		// Upstream hyclient.Config treats KeepAlivePeriod == 0 as unset (defaulting back to 10s) and caps at 60s.
		// Set 60s while streams are active; h2session's iOS idle timer closes the QUIC session 60s after the last
		// active stream/UDP association finishes so standby radio wakeups drop to zero (FastOpen reconnects in ~1 RTT).
		quicCfg.KeepAlivePeriod = 60 * time.Second
		quicCfg.MaxIdleTimeout = 60 * time.Second
	}
	cfg := &hyclient.Config{
		ConnFactory:     fac,
		ServerAddr:      addr,
		Auth:            h.cfg.Password,
		TLSConfig:       tlsCfg,
		QUICConfig:      quicCfg,
		BandwidthConfig: hyclient.BandwidthConfig{MaxTx: h.cfg.UpBps, MaxRx: h.cfg.DownBps},
		// The request goes out with the stream and the answer is read with the first read, as the node it replaces
		// did: a dial costs no round trip.
		FastOpen: true,
	}
	// The upstream client takes no context; closing its socket is what ends a handshake.
	stop := context.AfterFunc(actx, fac.abort)
	c, info, err := hyclient.NewClient(cfg)
	if !stop() {
		if c != nil {
			_ = c.Close()
		}
		return nil, fmt.Errorf("handshake: %w", actx.Err())
	}
	if err != nil {
		return nil, err
	}
	return &h2session{c: c, udp: info.UDPEnabled}, nil
}

// h2factory makes the socket of one handshake attempt.
type h2factory struct {
	h   *hy2
	ctx context.Context
	ip  netip.Addr

	mu      sync.Mutex
	pc      net.PacketConn
	aborted bool
}

func (f *h2factory) New(net.Addr) (net.PacketConn, error) {
	cfg := &f.h.cfg
	port := cfg.Port
	if len(cfg.Ports) > 0 {
		port = cfg.Ports[0]
	}
	server := netip.AddrPortFrom(f.ip, port)
	listen := func() (net.PacketConn, error) {
		// A hop happens long after the handshake's context is done, and a chain entry may tie the socket's life to
		// the context it is given.
		pc, err := cfg.Dialer.listenPacket(context.WithoutCancel(f.ctx), server)
		if err != nil {
			return nil, err
		}
		tuneUDPBuffers(pc)
		return pc, nil
	}
	var pc net.PacketConn
	var err error
	if f.h.hopAddrs {
		hop := &udphop.UDPHopAddr{IP: f.ip.AsSlice(), Ports: cfg.Ports, PortStr: "hop"}
		pc, err = udphop.NewUDPHopPacketConn(hop, udphop.HopIntervalConfig{Min: cfg.HopMin, Max: cfg.HopMax}, listen)
	} else {
		pc, err = listen()
	}
	if err != nil {
		return nil, err
	}
	if cfg.Obfs == "salamander" {
		if pc, err = obfs.WrapPacketConnSalamander(pc, []byte(cfg.ObfsPassword)); err != nil {
			return nil, err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.aborted {
		_ = pc.Close()
		return nil, context.Canceled
	}
	f.pc = pc
	return pc, nil
}

func (f *h2factory) abort() {
	f.mu.Lock()
	f.aborted = true
	pc := f.pc
	f.mu.Unlock()
	if pc != nil {
		_ = pc.Close()
	}
}

// h2stream is a TCP stream whose Close also ends a Write blocked on flow control: the upstream Close cancels the read
// side and closes the stream, which leaves such a writer (and its buffer) alive for as long as the shared session lives.
type h2stream struct {
	net.Conn
	h    *hy2
	s    *h2session
	once sync.Once
}

func (s *h2stream) Close() error {
	_ = s.Conn.SetWriteDeadline(time.Now())
	err := s.Conn.Close()
	s.once.Do(func() {
		if s.s != nil && s.h != nil {
			s.s.release(s.h)
		}
	})
	return err
}

// tuneUDPBuffers asks the underlying UDP socket for larger read/write buffers before any
// wrapper hides SetReadBuffer/SetWriteBuffer; failures are ignored.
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
