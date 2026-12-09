//go:build linux

package router

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/fly-go-run/AppRoute/core/engine"
)

const soOriginalDst = 80 // Linux SO_ORIGINAL_DST (SOL_IP)

// RedirectServer handles transparent TCP connections redirected via Linux nftables NAT `redirect to :<port>`.
// Unlike TCP TPROXY, REDIRECT needs no policy routing or socket-transparent hooks and coexists cleanly with
// OpenWrt fw4 and FullCone NAT.
type RedirectServer struct {
	port    int
	devices *DeviceTable
	logger  *log.Logger

	mu sync.Mutex
	ln net.Listener
}

// NewRedirectServer creates a Linux TCP REDIRECT (SO_ORIGINAL_DST) inbound on port.
func NewRedirectServer(port int, devices *DeviceTable, logger *log.Logger) *RedirectServer {
	if logger == nil {
		logger = log.Default()
	}
	return &RedirectServer{port: port, devices: devices, logger: logger}
}

// SetDevices atomically updates the device policy table.
func (s *RedirectServer) SetDevices(devices *DeviceTable) {
	s.mu.Lock()
	s.devices = devices
	s.mu.Unlock()
}

// Start binds the TCP REDIRECT listener synchronously.
func (s *RedirectServer) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.port <= 0 {
		return nil
	}
	addr := fmt.Sprintf("0.0.0.0:%d", s.port)
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return fmt.Errorf("redirect tcp listen %s: %w", addr, err)
	}
	s.ln = ln
	go s.acceptLoop(ln)
	return nil
}

// Close stops accepting new redirected TCP connections.
func (s *RedirectServer) Close() error {
	s.mu.Lock()
	ln := s.ln
	s.ln = nil
	s.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *RedirectServer) acceptLoop(ln net.Listener) {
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

func (s *RedirectServer) handleConn(conn net.Conn) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		_ = conn.Close()
		return
	}
	dst, err := originalDstTCP4(tc)
	if err != nil || !dst.IsValid() || dst.Port() == 0 {
		_ = conn.Close()
		return
	}
	// Guard against self-connection to our own redirect port.
	if int(dst.Port()) == s.port && dst.Addr().IsLoopback() {
		_ = conn.Close()
		return
	}
	src := tc.RemoteAddr().(*net.TCPAddr).AddrPort()
	s.mu.Lock()
	dev := s.devices
	s.mu.Unlock()
	id, flags := dev.LookupFlow(src.Addr(), "", dst.Addr())
	_ = engine.ServeTCPConn(conn, src, "", dst, id, flags)
}

func originalDstTCP4(tc *net.TCPConn) (netip.AddrPort, error) {
	rc, err := tc.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	var sa unix.RawSockaddrInet4
	var sockErr error
	err = rc.Control(func(fd uintptr) {
		size := uint32(unsafe.Sizeof(sa))
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(unix.SOL_IP),
			uintptr(soOriginalDst),
			uintptr(unsafe.Pointer(&sa)),
			uintptr(unsafe.Pointer(&size)),
			0,
		)
		if errno != 0 {
			sockErr = errno
		}
	})
	if err != nil {
		return netip.AddrPort{}, err
	}
	if sockErr != nil {
		return netip.AddrPort{}, sockErr
	}
	port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa.Port))[:])
	return netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), port), nil
}
