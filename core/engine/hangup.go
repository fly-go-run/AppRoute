package engine

import (
	"net"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// A dial nobody waits for ends (A1 §3b). The app side of a TCP flow is the core's end of the socket pair the extension's
// pump holds (TCPFlowPump.swift): when the app finished sending, the pump half-closes it (shutdown(SHUT_WR)) and waits for
// the answer; when the flow is over, it closes it. Only the second ends a pending dial.
//
// Telling the two apart on macOS (TestHangupSemanticsOfTheSocketPair proves it): a read-side poll reports POLLHUP for
// both, since XNU maps the read filter's EOF to POLLHUP, so it cannot be the signal. The write side differs: after the
// peer's shutdown(SHUT_WR) this end can still send (POLLOUT); after the peer's close it cannot (POLLHUP, the write
// filter's EOF). The watch waits on the write side through the runtime's poller, which wakes it when the socket's send
// state changes (the peer closing is such a change; the peer's half-close and the app's bytes are not), and asks poll
// which of the two it is.

// watchHangup is the dispatcher's Hangup hook. A connection without a descriptor (a test's pipe) is not watched.
func watchHangup(c net.Conn, gone func()) (stop func()) {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return func() {}
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return func() {}
	}
	quit := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = rc.Write(func(fd uintptr) bool {
			select {
			case <-quit:
				return true
			default:
			}
			if peerClosed(int(fd)) {
				gone()
				return true
			}
			return false // wait for the next change of the send state
		})
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(quit)
			// Wakes the wait if it still waits; the deadline goes before the relay writes to the app.
			_ = c.SetWriteDeadline(time.Unix(1, 0))
			<-done
			_ = c.SetWriteDeadline(time.Time{})
		})
	}
}

// peerClosed says the other end of the stream socket fd has closed for good: nothing can be sent to it any more.
func peerClosed(fd int) bool {
	p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
	n, err := unix.Poll(p, 0)
	return err == nil && n > 0 && p[0].Revents&(unix.POLLHUP|unix.POLLERR) != 0
}
