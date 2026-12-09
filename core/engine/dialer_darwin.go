//go:build darwin

package engine

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// bindSocket pins a socket to an interface with the option of its family.
func bindSocket(_ string, idx int, network string, c syscall.RawConn) error {
	var inner error
	err := c.Control(func(fd uintptr) {
		switch network {
		case "tcp6", "udp6":
			inner = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, idx)
		default:
			inner = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, idx)
		}
	})
	if err != nil {
		return err
	}
	return inner
}

// applyOutboundMark is a no-op on Darwin (Linux TPROXY uses SO_MARK).
func applyOutboundMark(_ syscall.RawConn, _ int) error { return nil }
