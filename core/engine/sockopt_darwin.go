//go:build darwin

package engine

import "syscall"

// setNoSigPipe suppresses SIGPIPE on writes to a closed Unix socket pair peer.
func setNoSigPipe(fd int) {
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_NOSIGPIPE, 1)
}
