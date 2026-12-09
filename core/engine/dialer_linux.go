//go:build linux

package engine

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// bindSocket pins a socket to an interface by name on Linux (SO_BINDTODEVICE).
func bindSocket(iface string, _ int, _ string, c syscall.RawConn) error {
	var inner error
	err := c.Control(func(fd uintptr) {
		inner = unix.BindToDevice(int(fd), iface)
	})
	if err != nil {
		return err
	}
	return inner
}

// applyOutboundMark sets SO_MARK on an outbound socket so Linux nftables/policy routing skips re-intercepting it.
func applyOutboundMark(c syscall.RawConn, mark int) error {
	if mark == 0 {
		return nil
	}
	var inner error
	err := c.Control(func(fd uintptr) {
		inner = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
	})
	if err != nil {
		return err
	}
	return inner
}
