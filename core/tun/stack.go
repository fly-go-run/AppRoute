// Package tun bridges raw L3 IPv4/IPv6 tunnel packets (such as iOS NEPacketTunnelProvider packetFlow)
// into AppRoute's V2 engine via gVisor's user-space tcpip netstack.
package tun

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	D "github.com/miekg/dns"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/fly-go-run/AppRoute/core/engine"
)

const (
	defaultNICID             = tcpip.NICID(1)
	defaultMTU               = 4096
	defaultChannelQueue      = 128
	defaultTCPRecvWindow     = 64 * 1024 // 64 KiB mobile-tuned window
	defaultTCPMaxInFlight    = 96
	defaultTCPSockBufMin     = 4 * 1024
	defaultTCPSockBufDefault = 16 * 1024
	defaultTCPSockBufMax     = 64 * 1024 // bounds 100+ stream speedtest peak RAM safely below 50 MiB Jetsam
	defaultWriteBatchMax      = 64
	defaultPackedSlabInit     = 64 * 1024
	defaultPackedSlabCapMax   = 512 * 1024 // >= 64 * (4096 + 5) so full MTU batches never reallocate every loop
	defaultUDPFlowIdle        = 45 * time.Second
	defaultUDPSessionIdle     = 120 * time.Second
	defaultDNSReadTimeout     = 5 * time.Second
	defaultDNSFollowupTimeout = 500 * time.Millisecond
	defaultCloseWaitTimeout   = 2 * time.Second
	maxUDPPacketBytes         = 65535
	tunUDPReadBufSize         = 8192 // pooled; avoids 64 KiB heap allocs while covering jumbo UDP/STUN payloads
)

// closeWaitTimeout bounds how long Stack.Close waits for active flow goroutines to exit after tearing
// down gVisor, preventing a stalled remote socket or in-flight lookup from deadlocking iOS stopTunnel.
// Package var so unit tests can shorten it.
var closeWaitTimeout = defaultCloseWaitTimeout

var udpReadBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, tunUDPReadBufSize)
		return &b
	},
}

// OutPacket is one L3 packet emitted by gVisor back to the tunnel interface.
type OutPacket struct {
	Proto uint8 // 4 for IPv4, 6 for IPv6
	Data  []byte
}

// Config configures the gVisor TUN stack.
type Config struct {
	Identity engine.Identity // Platform identity when no per-flow attribution is available.
	Identify func(network string, src, dst netip.AddrPort) engine.Identity // Optional per-flow owner lookup; a zero result falls back to Identity.
	MTU           int
	DNSAddrs      []netip.Addr            // Tunnel DNS IPs intercepted on TCP/UDP port 53 (e.g. 198.18.0.2)
	DNSOptions    engine.RouterDNSOptions // Options passed to engine.AnswerRouterDNS (FakeIP, FilterAAAA, etc.)
	TCPRecvWindow  int // Optional override (default 64 KiB)
	TCPMaxInFlight int // Optional override (default 96)
	// WriteBatch receives batches of outbound L3 packets to write to the TUN device (used by tests / Go callers).
	WriteBatch func(packets []OutPacket)
	// WritePackedBatch, when set, receives outbound batches already serialized into a single reusable buffer
	// ([uint8 proto (4|6)][uint32 little-endian len][bytes...]), avoiding per-packet heap allocations on iOS.
	WritePackedBatch func(packed []byte)
}

// Stats reports lightweight counters for iOS memory/throughput monitoring.
type Stats struct {
	PacketsIn  uint64 `json:"packetsIn"`
	PacketsOut uint64 `json:"packetsOut"`
	BytesIn    uint64 `json:"bytesIn"`
	BytesOut   uint64 `json:"bytesOut"`
	ActiveTCP  int64  `json:"activeTCP"`
	ActiveUDP  int64  `json:"activeUDP"`
	DNSQueries uint64 `json:"dnsQueries"`
	Dropped    uint64 `json:"dropped"`
}

// Stack wraps a gVisor netstack connected to AppRoute's engine.
type Stack struct {
	cfg     Config
	dnsSet  map[netip.Addr]struct{}
	s       *stack.Stack
	ep      *channel.Endpoint
	ctx      context.Context
	cancel   context.CancelFunc
	injectMu sync.RWMutex
	wg       sync.WaitGroup
	closed   atomic.Bool

	udpMu         sync.Mutex
	udpSessions   map[netip.AddrPort]*udpSourceGroup
	reaperRunning bool

	packetsIn  atomic.Uint64
	packetsOut atomic.Uint64
	bytesIn    atomic.Uint64
	bytesOut   atomic.Uint64
	activeTCP  atomic.Int64
	activeUDP  atomic.Int64
	dnsQueries atomic.Uint64
	dropped    atomic.Uint64
}

// New creates and starts a gVisor TUN stack wired directly to engine.ServeTCPConn,
// engine.NewRouterUDPSession, and engine.AnswerRouterDNS.
func New(cfg Config) (*Stack, error) {
	if cfg.WriteBatch == nil && cfg.WritePackedBatch == nil {
		return nil, errors.New("tun: WriteBatch or WritePackedBatch callback is required")
	}
	if cfg.Identity.Process == "" {
		cfg.Identity.Process = "iOS"
	}
	if cfg.MTU <= 0 {
		cfg.MTU = defaultMTU
	}
	if cfg.TCPRecvWindow <= 0 {
		cfg.TCPRecvWindow = defaultTCPRecvWindow
	}
	if cfg.TCPMaxInFlight <= 0 {
		cfg.TCPMaxInFlight = defaultTCPMaxInFlight
	}
	engine.SetRouterDNSFilterAAAA(cfg.DNSOptions.FilterAAAA)

	dnsSet := make(map[netip.Addr]struct{}, len(cfg.DNSAddrs))
	for _, ip := range cfg.DNSAddrs {
		if ip.IsValid() {
			dnsSet[ip.Unmap()] = struct{}{}
		}
	}

	ep := channel.New(defaultChannelQueue, uint32(cfg.MTU), "")
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
	})

	if err := configureTCPDefaults(s); err != nil {
		s.Close()
		ep.Close()
		return nil, err
	}
	if err := s.CreateNIC(defaultNICID, ep); err != nil {
		s.Close()
		ep.Close()
		return nil, fmt.Errorf("tun: CreateNIC: %s", err)
	}
	if err := s.SetPromiscuousMode(defaultNICID, true); err != nil {
		s.Close()
		ep.Close()
		return nil, fmt.Errorf("tun: SetPromiscuousMode: %s", err)
	}
	if err := s.SetSpoofing(defaultNICID, true); err != nil {
		s.Close()
		ep.Close()
		return nil, fmt.Errorf("tun: SetSpoofing: %s", err)
	}

	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: defaultNICID},
		{Destination: header.IPv6EmptySubnet, NIC: defaultNICID},
	})

	ctx, cancel := context.WithCancel(context.Background())
	t := &Stack{
		cfg:         cfg,
		dnsSet:      dnsSet,
		s:           s,
		ep:          ep,
		ctx:         ctx,
		cancel:      cancel,
		udpSessions: make(map[netip.AddrPort]*udpSourceGroup),
	}

	tcpFwd := tcp.NewForwarder(s, cfg.TCPRecvWindow, cfg.TCPMaxInFlight, t.handleTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, t.handleUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	t.wg.Add(1)
	go t.egressLoop()

	return t, nil
}

func configureTCPDefaults(s *stack.Stack) error {
	sack := tcpip.TCPSACKEnabled(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		return fmt.Errorf("tun: enable SACK: %s", err)
	}
	mod := tcpip.TCPModerateReceiveBufferOption(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &mod); err != nil {
		return fmt.Errorf("tun: enable moderate recv buffer: %s", err)
	}
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{
		Min:     defaultTCPSockBufMin,
		Default: defaultTCPSockBufDefault,
		Max:     defaultTCPSockBufMax,
	}
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcv); err != nil {
		return fmt.Errorf("tun: set tcp recv buf range: %s", err)
	}
	snd := tcpip.TCPSendBufferSizeRangeOption{
		Min:     defaultTCPSockBufMin,
		Default: defaultTCPSockBufDefault,
		Max:     defaultTCPSockBufMax,
	}
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &snd); err != nil {
		return fmt.Errorf("tun: set tcp send buf range: %s", err)
	}
	return nil
}

// InjectPacket feeds one raw IPv4/IPv6 packet from the TUN interface into gVisor.
func (t *Stack) InjectPacket(raw []byte) {
	if len(raw) < 1 {
		return
	}
	var proto tcpip.NetworkProtocolNumber
	switch raw[0] >> 4 {
	case 4:
		if len(raw) < header.IPv4MinimumSize {
			t.dropped.Add(1)
			return
		}
		proto = ipv4.ProtocolNumber
	case 6:
		if len(raw) < header.IPv6MinimumSize {
			t.dropped.Add(1)
			return
		}
		proto = ipv6.ProtocolNumber
	default:
		t.dropped.Add(1)
		return
	}
	t.injectMu.RLock()
	if t.closed.Load() {
		t.injectMu.RUnlock()
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(raw),
	})
	t.packetsIn.Add(1)
	t.bytesIn.Add(uint64(len(raw)))
	t.ep.InjectInbound(proto, pkt)
	pkt.DecRef()
	t.injectMu.RUnlock()
}

// Stats returns a snapshot of TUN packet and flow counters.
func (t *Stack) Stats() Stats {
	return Stats{
		PacketsIn:  t.packetsIn.Load(),
		PacketsOut: t.packetsOut.Load(),
		BytesIn:    t.bytesIn.Load(),
		BytesOut:   t.bytesOut.Load(),
		ActiveTCP:  t.activeTCP.Load(),
		ActiveUDP:  t.activeUDP.Load(),
		DNSQueries: t.dnsQueries.Load(),
		Dropped:    t.dropped.Load(),
	}
}

// Close shuts down the netstack, all UDP sessions, and the egress loop.
func (t *Stack) Close() {
	// Exclusive lock prevents any concurrent InjectPacket (which may synchronously call handleTCP/handleUDP -> wg.Add)
	// from overlapping wg.Wait().
	t.injectMu.Lock()
	if !t.closed.CompareAndSwap(false, true) {
		t.injectMu.Unlock()
		return
	}
	t.cancel()
	t.injectMu.Unlock()

	t.udpMu.Lock()
	groups := make([]*udpSourceGroup, 0, len(t.udpSessions))
	for k, g := range t.udpSessions {
		groups = append(groups, g)
		delete(t.udpSessions, k)
	}
	t.udpMu.Unlock()
	for _, g := range groups {
		g.close()
	}
	t.ep.Close()
	t.s.Destroy()
	t.waitDrain(closeWaitTimeout)
}

func (t *Stack) waitDrain(timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		t.wg.Wait()
		close(done)
	}()
	if timeout <= 0 {
		<-done
		return
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

func (t *Stack) egressLoop() {
	defer t.wg.Done()
	if t.cfg.WritePackedBatch != nil {
		t.egressLoopPacked()
		return
	}
	batch := make([]OutPacket, 0, defaultWriteBatchMax)
	for {
		pkt := t.ep.ReadContext(t.ctx)
		if pkt == nil {
			return
		}
		batch = batch[:0]
		batch = t.appendOutPacket(batch, pkt)
		// Drain immediately available packets into the same batch to amortize cgo / packetFlow calls.
		for len(batch) < defaultWriteBatchMax {
			more := t.ep.Read()
			if more == nil {
				break
			}
			batch = t.appendOutPacket(batch, more)
		}
		if len(batch) > 0 && !t.closed.Load() {
			t.cfg.WriteBatch(batch)
		}
	}
}

// egressLoopPacked serializes gVisor PacketBuffer slices directly into a single reusable slab buffer
// with zero per-packet heap allocations (critical for iOS 50 MiB Jetsam & low GC overhead).
func (t *Stack) egressLoopPacked() {
	slab := make([]byte, 0, defaultPackedSlabInit)
	for {
		pkt := t.ep.ReadContext(t.ctx)
		if pkt == nil {
			return
		}
		if cap(slab) > defaultPackedSlabCapMax {
			slab = make([]byte, 0, defaultPackedSlabInit)
		} else {
			slab = slab[:0]
		}
		count := 0
		if slab = t.appendPackedPacket(slab, pkt); len(slab) > 0 {
			count = 1
		}
		for count < defaultWriteBatchMax {
			more := t.ep.Read()
			if more == nil {
				break
			}
			prevLen := len(slab)
			slab = t.appendPackedPacket(slab, more)
			if len(slab) > prevLen {
				count++
			}
		}
		if len(slab) > 0 && !t.closed.Load() {
			t.cfg.WritePackedBatch(slab)
		}
	}
}

func (t *Stack) appendPackedPacket(slab []byte, pkt *stack.PacketBuffer) []byte {
	defer pkt.DecRef()
	totalLen := pkt.Size()
	if totalLen <= 0 {
		return slab
	}
	// AsSlices allocates a slice of slices per packet. Walk the backing views
	// directly, skipping any reserved but unused link/network header space.
	views, skip := pkt.AsViewList()
	start := len(slab)
	slab = append(slab, 0, 0, 0, 0, 0)
	for v := views.Front(); v != nil; v = v.Next() {
		part := v.AsSlice()
		if skip >= len(part) {
			skip -= len(part)
			continue
		}
		slab = append(slab, part[skip:]...)
		skip = 0
	}
	if len(slab)-start-5 != totalLen {
		t.dropped.Add(1)
		return slab[:start]
	}
	proto := slab[start+5] >> 4
	if proto != 4 && proto != 6 {
		return slab[:start]
	}
	slab[start] = proto
	binary.LittleEndian.PutUint32(slab[start+1:start+5], uint32(totalLen))
	t.packetsOut.Add(1)
	t.bytesOut.Add(uint64(totalLen))
	return slab
}

func (t *Stack) appendOutPacket(batch []OutPacket, pkt *stack.PacketBuffer) []OutPacket {
	defer pkt.DecRef()
	view := pkt.ToView()
	defer view.Release()
	raw := view.AsSlice()
	if len(raw) == 0 {
		return batch
	}
	var proto uint8
	switch raw[0] >> 4 {
	case 4:
		proto = 4
	case 6:
		proto = 6
	default:
		return batch
	}
	cp := make([]byte, len(raw))
	copy(cp, raw)
	t.packetsOut.Add(1)
	t.bytesOut.Add(uint64(len(cp)))
	return append(batch, OutPacket{Proto: proto, Data: cp})
}

func (t *Stack) isTunnelDNS(dst netip.AddrPort) bool {
	if dst.Port() != 53 {
		return false
	}
	if len(t.dnsSet) == 0 {
		return false
	}
	_, ok := t.dnsSet[dst.Addr().Unmap()]
	return ok
}

func (t *Stack) identity(network string, src, dst netip.AddrPort) engine.Identity {
	if t.cfg.Identify != nil {
		if id := t.cfg.Identify(network, src, dst); id != (engine.Identity{}) {
			return id
		}
	}
	return t.cfg.Identity
}

func (t *Stack) handleTCP(r *tcp.ForwarderRequest) {
	if t.closed.Load() {
		r.Complete(true)
		return
	}
	id := r.ID()
	src, dst, ok := endpointsFromID(id)
	if !ok {
		r.Complete(true)
		return
	}

	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		r.Complete(true)
		t.dropped.Add(1)
		return
	}
	r.Complete(false)

	// Do not enable TCP keepalive on local virtual gVisor sockets: parked background iOS app sockets must not
	// wake up the PacketTunnel CPU while the phone is locked.
	ep.SocketOptions().SetKeepAlive(false)

	conn := gonet.NewTCPConn(&wq, ep)
	t.activeTCP.Add(1)
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		defer t.activeTCP.Add(-1)
		if t.isTunnelDNS(dst) {
			t.serveTCPDNS(conn, src.Addr())
			return
		}
		wait, ready := waiter.NewChannelEntry(relayReadEvents)
		wq.EventRegister(&wait)
		defer wq.EventUnregister(&wait)
		relay := &relayTCPConn{TCPConn: conn, ep: ep, ready: ready}
		_ = engine.ServeTCPConnContext(t.ctx, relay, src, "", dst, t.identity("tcp", src, dst), 0)
	}()
}

func (t *Stack) serveTCPDNS(conn *gonet.TCPConn, srcIP netip.Addr) {
	defer conn.Close()
	for !t.closed.Load() {
		_ = conn.SetReadDeadline(time.Now().Add(defaultDNSReadTimeout))
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen == 0 || msgLen > maxUDPPacketBytes {
			return
		}
		raw := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, raw); err != nil {
			return
		}
		var req D.Msg
		if err := req.Unpack(raw); err != nil {
			return
		}
		t.dnsQueries.Add(1)
		qctx, cancel := context.WithTimeout(t.ctx, defaultDNSReadTimeout)
		resp, _ := engine.AnswerRouterDNS(qctx, &req, srcIP, t.cfg.DNSOptions)
		cancel()
		if resp == nil {
			return
		}
		out, err := resp.Pack()
		if err != nil || len(out) > maxUDPPacketBytes {
			return
		}
		var outLen [2]byte
		binary.BigEndian.PutUint16(outLen[:], uint16(len(out)))
		_ = conn.SetWriteDeadline(time.Now().Add(defaultDNSReadTimeout))
		if _, err := conn.Write(outLen[:]); err != nil {
			return
		}
		if _, err := conn.Write(out); err != nil {
			return
		}
	}
}

func (t *Stack) handleUDP(r *udp.ForwarderRequest) bool {
	if t.closed.Load() {
		return false
	}
	id := r.ID()
	src, dst, ok := endpointsFromID(id)
	if !ok {
		return false
	}

	// Fast-path QUIC refusal: for UDP/443 targeting a proxied/rejected/strict-direct destination (or an undecided
	// Fake-IP domain that hits a resolving IP rule like geoip-cn before MATCH), returning false makes gVisor emit
	// ICMP Port Unreachable so iOS apps fall back to TCP in 1 RTT without leaking DNS or stalling for 5s.
	if dst.Port() == 443 && !t.isTunnelDNS(dst) {
		prev, err := engine.PreviewRouteFromNoLookup(src.Addr(), dst.Addr().String(), 443, "udp", 0)
		if err == nil {
			switch prev.Outcome {
			case "quic-blocked", "proxy", "udp-unsupported", "reject", "strict-direct":
				return false
			}
		} else if errors.Is(err, engine.ErrRouteUndecidable) {
			return false
		}
	}

	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		t.dropped.Add(1)
		return false
	}
	conn := gonet.NewUDPConn(&wq, ep)

	if t.isTunnelDNS(dst) {
		t.activeUDP.Add(1)
		t.wg.Add(1)
		go func() {
			defer t.wg.Done()
			defer t.activeUDP.Add(-1)
			t.serveUDPDNS(conn, src.Addr())
		}()
		return true
	}

	group, gerr := t.getOrCreateUDPGroup(src, dst)
	if gerr != nil {
		_ = conn.Close()
		t.dropped.Add(1)
		return false
	}
	group.attachFlow(dst, conn, ep, &wq)
	return true
}

func (t *Stack) serveUDPDNS(conn *gonet.UDPConn, srcIP netip.Addr) {
	defer conn.Close()
	bufPtr := udpReadBufPool.Get().(*[]byte)
	defer udpReadBufPool.Put(bufPtr)
	buf := *bufPtr
	answered := false
	for !t.closed.Load() {
		timeout := defaultDNSReadTimeout
		if answered {
			timeout = defaultDNSFollowupTimeout
		}
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		var req D.Msg
		if err := req.Unpack(buf[:n]); err != nil {
			continue
		}
		t.dnsQueries.Add(1)
		qctx, cancel := context.WithTimeout(t.ctx, defaultDNSReadTimeout)
		resp, _ := engine.AnswerRouterDNS(qctx, &req, srcIP, t.cfg.DNSOptions)
		cancel()
		if resp == nil {
			continue
		}
		resp.Truncate(1232)
		out, err := resp.Pack()
		if err != nil {
			continue
		}
		_ = conn.SetWriteDeadline(time.Now().Add(defaultDNSReadTimeout))
		_, _ = conn.Write(out)
		answered = true
	}
}

type udpFlowEntry struct {
	conn    *gonet.UDPConn
	lastUse atomic.Int64
}

// udpSourceGroup multiplexes all gVisor 4-tuple UDP endpoints sharing one client srcIP:srcPort
// onto a single engine.RouterUDPSession so STUN/ICE multi-destination sockets preserve NAT mapping.
type udpSourceGroup struct {
	owner   *Stack
	src     netip.AddrPort
	session *engine.RouterUDPSession

	mu      sync.Mutex
	conns   map[netip.AddrPort]*udpFlowEntry
	closed  bool
	lastUse atomic.Int64
}

func (t *Stack) getOrCreateUDPGroup(src, initialDst netip.AddrPort) (*udpSourceGroup, error) {
	t.udpMu.Lock()
	if g, ok := t.udpSessions[src]; ok {
		g.lastUse.Store(time.Now().UnixNano())
		t.udpMu.Unlock()
		return g, nil
	}
	t.udpMu.Unlock()

	g := &udpSourceGroup{
		owner: t,
		src:   src,
		conns: make(map[netip.AddrPort]*udpFlowEntry),
	}
	g.lastUse.Store(time.Now().UnixNano())

	sess, err := engine.NewRouterUDPSession(
		t.ctx,
		src,
		initialDst,
		t.identity("udp", src, initialDst),
		0,
		g.deliverReply,
		func() { g.lastUse.Store(time.Now().UnixNano()) },
	)
	if err != nil {
		return nil, err
	}
	g.session = sess

	t.udpMu.Lock()
	if t.closed.Load() {
		t.udpMu.Unlock()
		sess.Close()
		return nil, errors.New("tun: stack closed")
	}
	if existing, ok := t.udpSessions[src]; ok {
		t.udpMu.Unlock()
		sess.Close()
		existing.lastUse.Store(time.Now().UnixNano())
		return existing, nil
	}
	t.udpSessions[src] = g
	t.ensureUDPReaperLocked()
	t.udpMu.Unlock()
	return g, nil
}

// ensureUDPReaperLocked starts a single lazy background reaper for all UDP groups, exiting automatically
// once udpSessions drains to 0 so idle standby has zero periodic tickers.
func (t *Stack) ensureUDPReaperLocked() {
	if t.reaperRunning {
		return
	}
	t.reaperRunning = true
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-t.ctx.Done():
				t.udpMu.Lock()
				t.reaperRunning = false
				t.udpMu.Unlock()
				return
			case <-ticker.C:
				var expired []*udpSourceGroup
				now := time.Now()
				t.udpMu.Lock()
				for k, g := range t.udpSessions {
					g.mu.Lock()
					empty := len(g.conns) == 0
					closed := g.closed
					g.mu.Unlock()
					if closed {
						delete(t.udpSessions, k)
						continue
					}
					idle := now.Sub(time.Unix(0, g.lastUse.Load()))
					if (empty && idle >= defaultUDPFlowIdle) || idle >= defaultUDPSessionIdle {
						delete(t.udpSessions, k)
						expired = append(expired, g)
					}
				}
				done := len(t.udpSessions) == 0
				if done {
					t.reaperRunning = false
				}
				t.udpMu.Unlock()
				for _, g := range expired {
					g.close()
				}
				if done {
					return
				}
			}
		}
	}()
}

// udpPayload borrows storage only when gVisor writes a packet. A packet can
// span several views. Larger reassembled datagrams grow outside the pool.
type udpPayload struct {
	base *[]byte
	data []byte
}

func (p *udpPayload) Write(b []byte) (int, error) {
	if p.base == nil {
		p.base = udpReadBufPool.Get().(*[]byte)
		p.data = (*p.base)[:0]
	}
	p.data = append(p.data, b...)
	return len(b), nil
}

func (p *udpPayload) release() {
	if p.base != nil {
		udpReadBufPool.Put(p.base)
		*p = udpPayload{}
	}
}

func (g *udpSourceGroup) attachFlow(dst netip.AddrPort, conn *gonet.UDPConn, ep tcpip.Endpoint, wq *waiter.Queue) {
	entry := &udpFlowEntry{conn: conn}
	entry.lastUse.Store(time.Now().UnixNano())

	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		_ = conn.Close()
		return
	}
	if prev, ok := g.conns[dst]; ok {
		_ = prev.conn.Close()
	}
	g.conns[dst] = entry
	g.mu.Unlock()

	g.owner.activeUDP.Add(1)
	g.owner.wg.Add(1)
	go func() {
		defer g.owner.wg.Done()
		defer g.owner.activeUDP.Add(-1)
		defer func() {
			g.mu.Lock()
			if cur, ok := g.conns[dst]; ok && cur == entry {
				delete(g.conns, dst)
			}
			g.mu.Unlock()
			_ = conn.Close()
		}()
		// One waiter per flow. Register before the first nonblocking read so
		// an arrival or Close between the read and the select cannot be lost.
		wait, ready := waiter.NewChannelEntry(waiter.ReadableEvents | waiter.EventErr | waiter.EventHUp)
		wq.EventRegister(&wait)
		defer wq.EventUnregister(&wait)
		idle := time.NewTimer(defaultUDPFlowIdle)
		defer idle.Stop()
		var payload udpPayload
		for !g.owner.closed.Load() {
			_, err := ep.Read(&payload, tcpip.ReadOptions{})
			if err == nil {
				now := time.Now().UnixNano()
				entry.lastUse.Store(now)
				g.lastUse.Store(now)
				g.session.Send(dst, payload.data)
				payload.release()
				continue
			}
			payload.release()
			if _, blocked := err.(*tcpip.ErrWouldBlock); !blocked {
				return
			}
			select {
			case <-g.owner.ctx.Done():
				return
			case <-ready:
			case <-idle.C:
				// Replies also extend this destination's lifetime.
				remaining := defaultUDPFlowIdle - time.Since(time.Unix(0, entry.lastUse.Load()))
				if remaining <= 0 {
					return
				}
				idle.Reset(remaining)
			}
		}
	}()
}

func (g *udpSourceGroup) deliverReply(origDst netip.AddrPort, payload []byte) {
	g.mu.Lock()
	entry := g.conns[origDst]
	g.mu.Unlock()
	if entry == nil {
		return
	}
	now := time.Now().UnixNano()
	entry.lastUse.Store(now)
	g.lastUse.Store(now)
	_, _ = entry.conn.Write(payload)
}

func (g *udpSourceGroup) close() {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return
	}
	g.closed = true
	entries := make([]*udpFlowEntry, 0, len(g.conns))
	for k, e := range g.conns {
		entries = append(entries, e)
		delete(g.conns, k)
	}
	g.mu.Unlock()
	for _, e := range entries {
		_ = e.conn.Close()
	}
	if g.session != nil {
		g.session.Close()
	}
}

func endpointsFromID(id stack.TransportEndpointID) (src, dst netip.AddrPort, ok bool) {
	srcIP, ok1 := addrFromTCPIP(id.RemoteAddress)
	dstIP, ok2 := addrFromTCPIP(id.LocalAddress)
	if !ok1 || !ok2 {
		return netip.AddrPort{}, netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(srcIP, id.RemotePort), netip.AddrPortFrom(dstIP, id.LocalPort), true
}

func addrFromTCPIP(a tcpip.Address) (netip.Addr, bool) {
	b := a.AsSlice()
	ip, ok := netip.AddrFromSlice(b)
	if !ok {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}
