//go:build linux

package router

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/fly-go-run/AppRoute/core/engine"
)

const (
	udpSessionIdle     = 2 * time.Minute
	udpReplyIdle       = 60 * time.Second
	udpReplyPoolLimit  = 256
	udpSessionQueueCap = 64
)

// TProxyServer handles transparent TCP and UDP connections intercepted by Linux nftables TPROXY.
type TProxyServer struct {
	port    int
	ipv6    bool
	fwmark  int
	devices *DeviceTable
	logger  *log.Logger

	mu      sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
	tcpLn   net.Listener
	udpConn *net.UDPConn

	sessMu   sync.Mutex
	sessions map[netip.AddrPort]*udpClientSession

	replyMu sync.Mutex
	replies map[netip.AddrPort]*udpReplySocket
}

type udpQueuedPacket struct {
	dst     netip.AddrPort
	payload []byte
}

type udpClientSession struct {
	sess       *engine.RouterUDPSession
	lastActive atomic.Int64
	tx         chan udpQueuedPacket
	done       chan struct{}
	closeOnce  sync.Once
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
			cs.sess.Send(pkt.dst, pkt.payload)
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

type udpReplySocket struct {
	mu         sync.RWMutex
	fd         int
	closed     bool
	lastActive atomic.Int64
}

func (rs *udpReplySocket) send(data []byte, to unix.Sockaddr) (sent bool, err error) {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	if rs.closed || rs.fd < 0 {
		return false, nil
	}
	rs.lastActive.Store(time.Now().UnixNano())
	return true, unix.Sendto(rs.fd, data, 0, to)
}

func (rs *udpReplySocket) close() {
	rs.mu.Lock()
	if !rs.closed && rs.fd >= 0 {
		_ = unix.Close(rs.fd)
		rs.fd = -1
		rs.closed = true
	}
	rs.mu.Unlock()
}

// NewTProxyServer creates a Linux TPROXY TCP+UDP server on port.
func NewTProxyServer(port int, ipv6 bool, fwmark int, devices *DeviceTable, logger *log.Logger) *TProxyServer {
	if logger == nil {
		logger = log.Default()
	}
	return &TProxyServer{
		port:     port,
		ipv6:     ipv6,
		fwmark:   fwmark,
		devices:  devices,
		logger:   logger,
		sessions: make(map[netip.AddrPort]*udpClientSession),
		replies:  make(map[netip.AddrPort]*udpReplySocket),
	}
}

// SetDevices atomically updates the device policy table for new connections.
func (s *TProxyServer) SetDevices(devices *DeviceTable) {
	s.mu.Lock()
	s.devices = devices
	s.mu.Unlock()
}

// Start binds TCP and UDP TPROXY sockets synchronously.
func (s *TProxyServer) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.port <= 0 {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.ctx, s.cancel = ctx, cancel

	networkTCP := "tcp4"
	networkUDP := "udp4"
	listenAddr := fmt.Sprintf("0.0.0.0:%d", s.port)
	if s.ipv6 {
		networkTCP = "tcp"
		networkUDP = "udp"
		listenAddr = fmt.Sprintf(":%d", s.port)
	}

	lcTCP := net.ListenConfig{
		Control: func(network, _ string, c syscall.RawConn) error {
			var inner error
			err := c.Control(func(fd uintptr) {
				if e := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); e != nil {
					inner = e
					return
				}
				if e := unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1); e != nil {
					inner = e
					return
				}
				if s.ipv6 {
					_ = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1)
				}
			})
			if err != nil {
				return err
			}
			return inner
		},
	}
	tcpLn, err := lcTCP.Listen(ctx, networkTCP, listenAddr)
	if err != nil {
		cancel()
		return fmt.Errorf("tproxy tcp listen %s: %w", listenAddr, err)
	}

	lcUDP := net.ListenConfig{
		Control: func(network, _ string, c syscall.RawConn) error {
			var inner error
			err := c.Control(func(fd uintptr) {
				if e := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); e != nil {
					inner = e
					return
				}
				if e := unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1); e != nil {
					inner = e
					return
				}
				if e := unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1); e != nil {
					inner = e
					return
				}
				if s.ipv6 {
					_ = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1)
					_ = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_RECVORIGDSTADDR, 1)
				}
			})
			if err != nil {
				return err
			}
			return inner
		},
	}
	pc, err := lcUDP.ListenPacket(ctx, networkUDP, listenAddr)
	if err != nil {
		_ = tcpLn.Close()
		cancel()
		return fmt.Errorf("tproxy udp listen %s: %w", listenAddr, err)
	}
	udpConn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		_ = tcpLn.Close()
		cancel()
		return errors.New("tproxy udp listener is not *net.UDPConn")
	}

	s.tcpLn = tcpLn
	s.udpConn = udpConn

	go s.acceptTCPLoop(tcpLn)
	go s.readUDPLoop(udpConn)
	go s.reapLoop(ctx)
	return nil
}

// Close shuts down the TPROXY listeners, active UDP sessions, and reply sockets.
func (s *TProxyServer) Close() error {
	s.mu.Lock()
	cancel := s.cancel
	tcpLn := s.tcpLn
	udpConn := s.udpConn
	s.cancel, s.tcpLn, s.udpConn = nil, nil, nil
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var firstErr error
	if tcpLn != nil {
		if err := tcpLn.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if udpConn != nil {
		if err := udpConn.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	var closeSessions []*udpClientSession
	s.sessMu.Lock()
	for k, v := range s.sessions {
		closeSessions = append(closeSessions, v)
		delete(s.sessions, k)
	}
	s.sessMu.Unlock()
	for _, cs := range closeSessions {
		cs.close()
	}

	var closeReplies []*udpReplySocket
	s.replyMu.Lock()
	for k, v := range s.replies {
		closeReplies = append(closeReplies, v)
		delete(s.replies, k)
	}
	s.replyMu.Unlock()
	for _, rs := range closeReplies {
		rs.close()
	}
	return firstErr
}

func (s *TProxyServer) acceptTCPLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go s.handleTCP(conn)
	}
}

func (s *TProxyServer) handleTCP(conn net.Conn) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		_ = conn.Close()
		return
	}
	src := tc.RemoteAddr().(*net.TCPAddr).AddrPort()
	dst := tc.LocalAddr().(*net.TCPAddr).AddrPort()
	if !dst.IsValid() || dst.Port() == 0 {
		_ = conn.Close()
		return
	}
	// Guard against accidental self-connection to our own TPROXY port.
	if int(dst.Port()) == s.port && dst.Addr().Unmap().IsLoopback() {
		_ = conn.Close()
		return
	}
	s.mu.Lock()
	dev := s.devices
	s.mu.Unlock()
	id, flags := dev.LookupFlow(src.Addr(), "", dst.Addr())
	_ = engine.ServeTCPConn(conn, src, "", dst, id, flags)
}

func (s *TProxyServer) readUDPLoop(conn *net.UDPConn) {
	buf := make([]byte, 65535)
	oob := make([]byte, 1024)
	for {
		n, oobn, _, raddr, err := conn.ReadMsgUDPAddrPort(buf, oob)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n <= 0 {
			continue
		}
		origDst, err := parseOrigDst(oob[:oobn])
		if err != nil || !origDst.IsValid() || origDst.Port() == 0 {
			continue
		}
		src := netip.AddrPortFrom(raddr.Addr().Unmap(), raddr.Port())
		payload := make([]byte, n)
		copy(payload, buf[:n])
		s.dispatchUDP(src, origDst, payload)
	}
}

func (s *TProxyServer) dispatchUDP(src, origDst netip.AddrPort, payload []byte) {
	now := time.Now().UnixNano()
	s.sessMu.Lock()
	cs := s.sessions[src]
	if cs != nil {
		cs.lastActive.Store(now)
		s.sessMu.Unlock()
		cs.enqueue(origDst, payload)
		return
	}
	s.sessMu.Unlock()

	s.mu.Lock()
	dev := s.devices
	ctx := s.ctx
	s.mu.Unlock()
	if ctx == nil {
		return
	}
	// Pass device-level identity and flags only; per-destination strictness (CIDRs & mapped domains)
	// and node-bypass are evaluated for each destination independently inside V2's UDP dispatcher.
	id, flags := dev.Lookup(src.Addr())

	created := &udpClientSession{
		tx:   make(chan udpQueuedPacket, udpSessionQueueCap),
		done: make(chan struct{}),
	}
	created.lastActive.Store(now)

	sess, err := engine.NewRouterUDPSession(ctx, src, origDst, id, flags, func(remoteSrc netip.AddrPort, data []byte) {
		_ = s.sendTransparentUDP(remoteSrc, src, data)
	}, func() {
		created.lastActive.Store(time.Now().UnixNano())
	})
	if err != nil {
		return
	}
	created.sess = sess

	s.sessMu.Lock()
	if existing := s.sessions[src]; existing != nil {
		existing.lastActive.Store(now)
		s.sessMu.Unlock()
		created.close()
		existing.enqueue(origDst, payload)
		return
	}
	s.sessions[src] = created
	created.start()
	s.sessMu.Unlock()

	created.enqueue(origDst, payload)
}

func (s *TProxyServer) sendTransparentUDP(origDst, clientAddr netip.AddrPort, data []byte) error {
	origDst = netip.AddrPortFrom(origDst.Addr().Unmap(), origDst.Port())
	clientAddr = netip.AddrPortFrom(clientAddr.Addr().Unmap(), clientAddr.Port())

	var to unix.Sockaddr
	if clientAddr.Addr().Is4() {
		to = &unix.SockaddrInet4{Port: int(clientAddr.Port()), Addr: clientAddr.Addr().As4()}
	} else {
		to = &unix.SockaddrInet6{Port: int(clientAddr.Port()), Addr: clientAddr.Addr().As16()}
	}
	for attempt := 0; attempt < 2; attempt++ {
		rs, err := s.getReplySocket(origDst)
		if err != nil {
			return err
		}
		if sent, err := rs.send(data, to); sent {
			return err
		}
	}
	return unix.EBADF
}

func (s *TProxyServer) getReplySocket(origDst netip.AddrPort) (*udpReplySocket, error) {
	now := time.Now().UnixNano()
	s.replyMu.Lock()
	if rs := s.replies[origDst]; rs != nil {
		rs.lastActive.Store(now)
		s.replyMu.Unlock()
		return rs, nil
	}
	s.replyMu.Unlock()

	domain := unix.AF_INET
	if origDst.Addr().Is6() {
		domain = unix.AF_INET6
	}
	fd, err := unix.Socket(domain, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if s.fwmark != 0 {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, s.fwmark); err != nil {
			_ = unix.Close(fd)
			return nil, err
		}
	}
	var bindSA unix.Sockaddr
	if domain == unix.AF_INET {
		if err := unix.SetsockoptInt(fd, unix.SOL_IP, unix.IP_TRANSPARENT, 1); err != nil {
			_ = unix.Close(fd)
			return nil, err
		}
		bindSA = &unix.SockaddrInet4{Port: int(origDst.Port()), Addr: origDst.Addr().As4()}
	} else {
		if err := unix.SetsockoptInt(fd, unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1); err != nil {
			_ = unix.Close(fd)
			return nil, err
		}
		bindSA = &unix.SockaddrInet6{Port: int(origDst.Port()), Addr: origDst.Addr().As16()}
	}
	if err := unix.Bind(fd, bindSA); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}

	var evicted *udpReplySocket
	s.replyMu.Lock()
	if existing := s.replies[origDst]; existing != nil {
		existing.lastActive.Store(now)
		s.replyMu.Unlock()
		_ = unix.Close(fd)
		return existing, nil
	}
	if len(s.replies) >= udpReplyPoolLimit {
		var oldestKey netip.AddrPort
		var oldestTime int64 = 1<<63 - 1
		for k, v := range s.replies {
			if t := v.lastActive.Load(); t < oldestTime {
				oldestTime = t
				oldestKey = k
			}
		}
		if old := s.replies[oldestKey]; old != nil {
			evicted = old
			delete(s.replies, oldestKey)
		}
	}
	rs := &udpReplySocket{fd: fd}
	rs.lastActive.Store(now)
	s.replies[origDst] = rs
	s.replyMu.Unlock()
	if evicted != nil {
		evicted.close()
	}
	return rs, nil
}

func (s *TProxyServer) reapLoop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := time.Now()
			sessCutoff := now.Add(-udpSessionIdle).UnixNano()
			var expiredSessions []*udpClientSession
			s.sessMu.Lock()
			for k, v := range s.sessions {
				if v.lastActive.Load() < sessCutoff {
					expiredSessions = append(expiredSessions, v)
					delete(s.sessions, k)
				}
			}
			s.sessMu.Unlock()
			for _, cs := range expiredSessions {
				cs.close()
			}

			replyCutoff := now.Add(-udpReplyIdle).UnixNano()
			var expiredReplies []*udpReplySocket
			s.replyMu.Lock()
			for k, v := range s.replies {
				if v.lastActive.Load() < replyCutoff {
					expiredReplies = append(expiredReplies, v)
					delete(s.replies, k)
				}
			}
			s.replyMu.Unlock()
			for _, rs := range expiredReplies {
				rs.close()
			}
		}
	}
}

// parseOrigDst extracts the original UDP destination address from IP_ORIGDSTADDR / IPV6_ORIGDSTADDR cmsg.
func parseOrigDst(oob []byte) (netip.AddrPort, error) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return netip.AddrPort{}, err
	}
	for _, msg := range msgs {
		if msg.Header.Level == unix.SOL_IP && msg.Header.Type == unix.IP_ORIGDSTADDR && len(msg.Data) >= int(unsafe.Sizeof(unix.RawSockaddrInet4{})) {
			sa := (*unix.RawSockaddrInet4)(unsafe.Pointer(&msg.Data[0]))
			port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa.Port))[:])
			ip := netip.AddrFrom4(sa.Addr)
			return netip.AddrPortFrom(ip, port), nil
		}
		if msg.Header.Level == unix.SOL_IPV6 && msg.Header.Type == unix.IPV6_ORIGDSTADDR && len(msg.Data) >= int(unsafe.Sizeof(unix.RawSockaddrInet6{})) {
			sa := (*unix.RawSockaddrInet6)(unsafe.Pointer(&msg.Data[0]))
			port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa.Port))[:])
			ip := netip.AddrFrom16(sa.Addr).Unmap()
			return netip.AddrPortFrom(ip, port), nil
		}
	}
	return netip.AddrPort{}, errors.New("origdst cmsg not found")
}
