package router

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	udpSessionIdle       = 2 * time.Minute
	udpSessionQueueCap   = 64
	udpSessionMaxTotal   = 2048
	udpSessionMaxLocal   = 256
	udpRejectLogInterval = 10 * time.Second
	udpLocalAddrCacheTTL = 10 * time.Second
)

// TProxyUDPStatsSnapshot reports live and cumulative TPROXY UDP session pool telemetry.
type TProxyUDPStatsSnapshot struct {
	Active          int   `json:"active"`
	LocalActive     int   `json:"localActive"`
	MaxTotal        int   `json:"maxTotal"`
	MaxLocal        int   `json:"maxLocal"`
	Peak            int   `json:"peak"`
	LocalPeak       int   `json:"localPeak"`
	Rejected        int64 `json:"rejected"`
	RejectedLocal   int64 `json:"rejectedLocal"`
	RejectedGlobal  int64 `json:"rejectedGlobal"`
	LoopbackDropped int64 `json:"loopbackDropped"`
}

type udpPacketSession interface {
	Send(dst netip.AddrPort, payload []byte)
	Close()
}

type udpQueuedPacket struct {
	dst     netip.AddrPort
	payload []byte
}

type udpClientSession struct {
	sess       udpPacketSession
	isLocal    bool
	lastActive atomic.Int64
	tx         chan udpQueuedPacket
	done       chan struct{}
	closeOnce  sync.Once
}

func newUDPClientSession(isLocal bool, nowNano int64) *udpClientSession {
	cs := &udpClientSession{
		isLocal: isLocal,
		tx:      make(chan udpQueuedPacket, udpSessionQueueCap),
		done:    make(chan struct{}),
	}
	cs.lastActive.Store(nowNano)
	return cs
}

func (cs *udpClientSession) start() {
	go cs.writeLoop()
}

func (cs *udpClientSession) writeLoop() {
	for {
		select {
		case <-cs.done:
			return
		default:
		}
		select {
		case <-cs.done:
			return
		case pkt := <-cs.tx:
			if cs.sess != nil {
				cs.sess.Send(pkt.dst, pkt.payload)
			}
		}
	}
}

func (cs *udpClientSession) enqueue(dst netip.AddrPort, payload []byte) {
	select {
	case <-cs.done:
		return
	default:
	}
	select {
	case cs.tx <- udpQueuedPacket{dst: dst, payload: payload}:
	case <-cs.done:
	default:
		// Outbound queue full (e.g. slow or stalled proxy node): drop rather
		// than stalling the shared TPROXY UDP read loop for other LAN clients.
	}
}

func (cs *udpClientSession) close() {
	cs.closeOnce.Do(func() {
		close(cs.done)
		if cs.sess != nil {
			cs.sess.Close()
		}
	})
}

// localHostIPCache caches the router's own interface IP addresses for a short TTL
// so new TPROXY UDP sessions can be classified as router-local vs LAN without
// invoking net.InterfaceAddrs on every packet.
type localHostIPCache struct {
	mu      sync.Mutex
	addrs   map[netip.Addr]struct{}
	expires int64 // unix nanos
	now     func() time.Time
	list    func() ([]net.Addr, error)
}

func newLocalHostIPCache(now func() time.Time) *localHostIPCache {
	if now == nil {
		now = time.Now
	}
	return &localHostIPCache{
		now:  now,
		list: net.InterfaceAddrs,
	}
}

func (c *localHostIPCache) contains(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() {
		return true
	}
	nowNano := c.now().UnixNano()
	c.mu.Lock()
	if c.addrs != nil && nowNano < c.expires {
		_, ok := c.addrs[ip]
		c.mu.Unlock()
		return ok
	}
	c.mu.Unlock()

	ifAddrs, err := c.list()
	if err != nil {
		c.mu.Lock()
		_, ok := c.addrs[ip]
		c.mu.Unlock()
		return ok
	}
	fresh := make(map[netip.Addr]struct{}, len(ifAddrs))
	for _, a := range ifAddrs {
		switch v := a.(type) {
		case *net.IPNet:
			if addr, ok := netip.AddrFromSlice(v.IP); ok {
				fresh[addr.Unmap()] = struct{}{}
			}
		case *net.IPAddr:
			if addr, ok := netip.AddrFromSlice(v.IP); ok {
				fresh[addr.Unmap()] = struct{}{}
			}
		}
	}
	c.mu.Lock()
	c.addrs = fresh
	c.expires = nowNano + int64(udpLocalAddrCacheTTL)
	_, ok := c.addrs[ip]
	c.mu.Unlock()
	return ok
}

// udpSessionPool manages bounded TPROXY UDP client sessions with separate global
// and router-local caps, throttled idle eviction on cap pressure, and rate-limited
// warning logs.
type udpSessionPool struct {
	maxTotal          int
	maxLocal          int
	idleTimeout       time.Duration
	logInterval       time.Duration
	logger            *log.Logger
	now               func() time.Time
	isLocalIP         func(netip.Addr) bool
	isOwnOutboundPort func(uint16) bool

	mu                 sync.Mutex
	sessions           map[netip.AddrPort]*udpClientSession
	lastPressureSweep  time.Time
	emergencyLocalCap  int
	localCount         int
	peakTotal          int
	peakLocal          int
	rejectedTotal      int64
	rejectedLocal      int64
	rejectedGlobal     int64
	loopbackDropped    int64
	lastLogNano        int64
	suppressedLogs     int64
	lastLoopLogNano    int64
	suppressedLoopLogs int64
}

type udpSessionPoolOptions struct {
	maxTotal          int
	maxLocal          int
	idleTimeout       time.Duration
	logInterval       time.Duration
	logger            *log.Logger
	now               func() time.Time
	isLocalIP         func(netip.Addr) bool
	isOwnOutboundPort func(uint16) bool
}

func newUDPSessionPool(opts udpSessionPoolOptions) *udpSessionPool {
	if opts.maxTotal <= 0 {
		opts.maxTotal = udpSessionMaxTotal
	}
	if opts.maxLocal <= 0 {
		opts.maxLocal = udpSessionMaxLocal
	}
	if opts.maxLocal > opts.maxTotal {
		opts.maxLocal = opts.maxTotal
	}
	if opts.idleTimeout <= 0 {
		opts.idleTimeout = udpSessionIdle
	}
	if opts.logInterval <= 0 {
		opts.logInterval = udpRejectLogInterval
	}
	if opts.now == nil {
		opts.now = time.Now
	}
	if opts.isLocalIP == nil {
		cache := newLocalHostIPCache(opts.now)
		opts.isLocalIP = cache.contains
	}
	return &udpSessionPool{
		maxTotal:          opts.maxTotal,
		maxLocal:          opts.maxLocal,
		idleTimeout:       opts.idleTimeout,
		logInterval:       opts.logInterval,
		logger:            opts.logger,
		now:               opts.now,
		isLocalIP:         opts.isLocalIP,
		isOwnOutboundPort: opts.isOwnOutboundPort,
		sessions:          make(map[netip.AddrPort]*udpClientSession),
	}
}

func (p *udpSessionPool) effectiveMaxLocalLocked() int {
	if p.emergencyLocalCap > 0 && p.emergencyLocalCap < p.maxLocal {
		return p.emergencyLocalCap
	}
	return p.maxLocal
}

// setEmergencyLocalCap temporarily tightens the router-local UDP session cap (e.g. during
// a detected transparent-proxy conflict surge). Passing <= 0 restores the normal cap.
func (p *udpSessionPool) setEmergencyLocalCap(limit int) {
	p.mu.Lock()
	if limit <= 0 || limit >= p.maxLocal {
		p.emergencyLocalCap = 0
	} else {
		p.emergencyLocalCap = limit
	}
	p.mu.Unlock()
}

// checkLoopback reports whether a packet from a router-local source IP matches one of
// approuted's own active DIRECT upstream UDP sockets (wildcard-bound 0.0.0.0:port returning
// via TPROXY as <wan-ip>:port). When true, the packet is counted and logged with rate limiting.
func (p *udpSessionPool) checkLoopback(src, origDst netip.AddrPort, isLocal bool, now time.Time) bool {
	if !isLocal || p.isOwnOutboundPort == nil || !p.isOwnOutboundPort(src.Port()) {
		return false
	}
	var logMsg string
	p.mu.Lock()
	p.loopbackDropped++
	nowNano := now.UnixNano()
	if p.lastLoopLogNano != 0 && nowNano-p.lastLoopLogNano < int64(p.logInterval) {
		p.suppressedLoopLogs++
	} else {
		suppressed := p.suppressedLoopLogs
		p.suppressedLoopLogs = 0
		p.lastLoopLogNano = nowNano
		logMsg = fmt.Sprintf("[tproxy] dropped loopback udp packet: src=%s dst=%s (matches approuted direct outbound port, dropped=%d, suppressed=%d)",
			src, origDst, p.loopbackDropped, suppressed)
	}
	p.mu.Unlock()
	p.emitLog(logMsg)
	return true
}

func (p *udpSessionPool) isLocalSrc(ip netip.Addr) bool {
	if p.isLocalIP == nil {
		return false
	}
	return p.isLocalIP(ip)
}

func (p *udpSessionPool) get(src netip.AddrPort, nowNano int64) *udpClientSession {
	p.mu.Lock()
	cs := p.sessions[src]
	if cs != nil {
		cs.lastActive.Store(nowNano)
	}
	p.mu.Unlock()
	return cs
}

// canAdmit checks whether a new session for src may be created without exceeding
// the global or router-local caps. If full, it periodically reaps idle-expired
// sessions first before rejecting. Callers must close any returned expired sessions.
func (p *udpSessionPool) canAdmit(src netip.AddrPort, isLocal bool, now time.Time) (bool, []*udpClientSession) {
	var expired []*udpClientSession
	var logMsg string

	p.mu.Lock()
	if p.sessions[src] != nil {
		p.mu.Unlock()
		return true, nil
	}
	maxLocal := p.effectiveMaxLocalLocked()
	if len(p.sessions) >= p.maxTotal || (isLocal && p.localCount >= maxLocal) {
		expired = p.reapUnderPressureLocked(now)
	}
	if isLocal && p.localCount >= maxLocal {
		logMsg = p.recordRejectLocked(true, src, now)
		p.mu.Unlock()
		p.emitLog(logMsg)
		return false, expired
	}
	if len(p.sessions) >= p.maxTotal {
		logMsg = p.recordRejectLocked(false, src, now)
		p.mu.Unlock()
		p.emitLog(logMsg)
		return false, expired
	}
	p.mu.Unlock()
	return true, expired
}

// commit inserts created into the pool (or returns an existing session if raced),
// enforcing caps atomically. If accepted is false, created was not inserted and
// the caller must close it. Callers must also close any returned expired sessions.
func (p *udpSessionPool) commit(src netip.AddrPort, created *udpClientSession, now time.Time) (active *udpClientSession, accepted bool, expired []*udpClientSession) {
	var logMsg string
	nowNano := now.UnixNano()

	p.mu.Lock()
	if existing := p.sessions[src]; existing != nil {
		existing.lastActive.Store(nowNano)
		p.mu.Unlock()
		return existing, true, nil
	}
	maxLocal := p.effectiveMaxLocalLocked()
	if len(p.sessions) >= p.maxTotal || (created.isLocal && p.localCount >= maxLocal) {
		expired = p.reapUnderPressureLocked(now)
	}
	if created.isLocal && p.localCount >= maxLocal {
		logMsg = p.recordRejectLocked(true, src, now)
		p.mu.Unlock()
		p.emitLog(logMsg)
		return nil, false, expired
	}
	if len(p.sessions) >= p.maxTotal {
		logMsg = p.recordRejectLocked(false, src, now)
		p.mu.Unlock()
		p.emitLog(logMsg)
		return nil, false, expired
	}
	p.sessions[src] = created
	if created.isLocal {
		p.localCount++
		if p.localCount > p.peakLocal {
			p.peakLocal = p.localCount
		}
	}
	if n := len(p.sessions); n > p.peakTotal {
		p.peakTotal = n
	}
	created.start()
	p.mu.Unlock()
	return created, true, expired
}

// Both admission phases run on the shared UDP reader. Keep sustained over-cap
// traffic O(1) between sweeps, even if no session is old enough to evict.
func (p *udpSessionPool) reapUnderPressureLocked(now time.Time) []*udpClientSession {
	if !p.lastPressureSweep.IsZero() && now.Sub(p.lastPressureSweep) < time.Second {
		return nil
	}
	p.lastPressureSweep = now
	return p.reapExpiredLocked(now)
}

func (p *udpSessionPool) reap(now time.Time) []*udpClientSession {
	p.mu.Lock()
	expired := p.reapExpiredLocked(now)
	p.mu.Unlock()
	return expired
}

func (p *udpSessionPool) reapExpiredLocked(now time.Time) []*udpClientSession {
	cutoff := now.Add(-p.idleTimeout).UnixNano()
	var expired []*udpClientSession
	for k, v := range p.sessions {
		if v.lastActive.Load() < cutoff {
			expired = append(expired, v)
			delete(p.sessions, k)
			if v.isLocal && p.localCount > 0 {
				p.localCount--
			}
		}
	}
	return expired
}

func (p *udpSessionPool) closeAll() []*udpClientSession {
	p.mu.Lock()
	out := make([]*udpClientSession, 0, len(p.sessions))
	for k, v := range p.sessions {
		out = append(out, v)
		delete(p.sessions, k)
	}
	p.localCount = 0
	p.mu.Unlock()
	return out
}

func (p *udpSessionPool) stats() TProxyUDPStatsSnapshot {
	p.mu.Lock()
	snap := TProxyUDPStatsSnapshot{
		Active:          len(p.sessions),
		LocalActive:     p.localCount,
		MaxTotal:        p.maxTotal,
		MaxLocal:        p.effectiveMaxLocalLocked(),
		Peak:            p.peakTotal,
		LocalPeak:       p.peakLocal,
		Rejected:        p.rejectedTotal,
		RejectedLocal:   p.rejectedLocal,
		RejectedGlobal:  p.rejectedGlobal,
		LoopbackDropped: p.loopbackDropped,
	}
	p.mu.Unlock()
	return snap
}

func (p *udpSessionPool) recordRejectLocked(localCap bool, src netip.AddrPort, now time.Time) string {
	p.rejectedTotal++
	scope := "global"
	if localCap {
		p.rejectedLocal++
		scope = "local"
	} else {
		p.rejectedGlobal++
	}
	nowNano := now.UnixNano()
	if p.lastLogNano != 0 && nowNano-p.lastLogNano < int64(p.logInterval) {
		p.suppressedLogs++
		return ""
	}
	suppressed := p.suppressedLogs
	p.suppressedLogs = 0
	p.lastLogNano = nowNano
	return fmt.Sprintf("[tproxy] udp session cap reached (%s): src=%s active=%d/%d local=%d/%d peak=%d rejected=%d (suppressed=%d)",
		scope, src, len(p.sessions), p.maxTotal, p.localCount, p.effectiveMaxLocalLocked(), p.peakTotal, p.rejectedTotal, suppressed)
}

func (p *udpSessionPool) emitLog(msg string) {
	if msg != "" && p.logger != nil {
		p.logger.Println(msg)
	}
}
