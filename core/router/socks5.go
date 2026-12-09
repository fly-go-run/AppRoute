package router

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/fly-go-run/AppRoute/core/engine"
)

// SOCKS5Server is a lightweight RFC 1928 TCP CONNECT inbound backed by engine.ServeTCPConn.
type SOCKS5Server struct {
	addr    string
	devices *DeviceTable
	logger  *log.Logger

	mu sync.Mutex
	ln net.Listener
}

// NewSOCKS5Server creates a SOCKS5 TCP proxy inbound on addr (e.g. "127.0.0.1:7890").
func NewSOCKS5Server(addr string, devices *DeviceTable, logger *log.Logger) *SOCKS5Server {
	if logger == nil {
		logger = log.Default()
	}
	return &SOCKS5Server{addr: addr, devices: devices, logger: logger}
}

// SetDevices atomically updates the device policy table.
func (s *SOCKS5Server) SetDevices(devices *DeviceTable) {
	s.mu.Lock()
	s.devices = devices
	s.mu.Unlock()
}

// Start begins accepting SOCKS5 connections synchronously.
func (s *SOCKS5Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.addr == "" {
		return nil
	}
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("socks5 listen %s: %w", s.addr, err)
	}
	s.ln = ln
	go s.acceptLoop(ln)
	return nil
}

// Close stops accepting new SOCKS5 connections.
func (s *SOCKS5Server) Close() error {
	s.mu.Lock()
	ln := s.ln
	s.ln = nil
	s.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *SOCKS5Server) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go s.handleConn(conn)
	}
}

func (s *SOCKS5Server) handleConn(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	host, dst, err := socks5Handshake(conn)
	if err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})

	var src netip.AddrPort
	if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		src = ta.AddrPort()
	}
	s.mu.Lock()
	dev := s.devices
	s.mu.Unlock()
	id, flags := dev.LookupFlow(src.Addr(), host, dst.Addr())
	_ = engine.ServeTCPConn(conn, src, host, dst, id, flags)
}

func socks5Handshake(conn net.Conn) (host string, dst netip.AddrPort, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(conn, hdr[:]); err != nil {
		return "", netip.AddrPort{}, err
	}
	if hdr[0] != 0x05 {
		return "", netip.AddrPort{}, errors.New("unsupported socks version")
	}
	methods := make([]byte, hdr[1])
	if _, err = io.ReadFull(conn, methods); err != nil {
		return "", netip.AddrPort{}, err
	}
	noAuth := false
	for _, m := range methods {
		if m == 0x00 {
			noAuth = true
			break
		}
	}
	if !noAuth {
		_, _ = conn.Write([]byte{0x05, 0xff})
		return "", netip.AddrPort{}, errors.New("no acceptable auth method")
	}
	if _, err = conn.Write([]byte{0x05, 0x00}); err != nil {
		return "", netip.AddrPort{}, err
	}

	var req [4]byte
	if _, err = io.ReadFull(conn, req[:]); err != nil {
		return "", netip.AddrPort{}, err
	}
	if req[0] != 0x05 || req[1] != 0x01 { // CONNECT only
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return "", netip.AddrPort{}, errors.New("unsupported socks5 command")
	}
	var port uint16
	switch req[3] {
	case 0x01: // IPv4
		var buf [6]byte
		if _, err = io.ReadFull(conn, buf[:]); err != nil {
			return "", netip.AddrPort{}, err
		}
		ip := netip.AddrFrom4([4]byte{buf[0], buf[1], buf[2], buf[3]})
		port = binary.BigEndian.Uint16(buf[4:6])
		dst = netip.AddrPortFrom(ip, port)
	case 0x03: // Domain
		var l [1]byte
		if _, err = io.ReadFull(conn, l[:]); err != nil {
			return "", netip.AddrPort{}, err
		}
		buf := make([]byte, int(l[0])+2)
		if _, err = io.ReadFull(conn, buf); err != nil {
			return "", netip.AddrPort{}, err
		}
		host = string(buf[:l[0]])
		port = binary.BigEndian.Uint16(buf[l[0]:])
		dst = netip.AddrPortFrom(netip.Addr{}, port)
	case 0x04: // IPv6
		var buf [18]byte
		if _, err = io.ReadFull(conn, buf[:]); err != nil {
			return "", netip.AddrPort{}, err
		}
		var b16 [16]byte
		copy(b16[:], buf[:16])
		ip := netip.AddrFrom16(b16)
		port = binary.BigEndian.Uint16(buf[16:18])
		dst = netip.AddrPortFrom(ip, port)
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return "", netip.AddrPort{}, errors.New("unsupported socks5 address type")
	}
	if _, err = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return "", netip.AddrPort{}, err
	}
	return host, dst, nil
}
