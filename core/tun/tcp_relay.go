package tun

import (
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/waiter"
)

// relayTCPConn gives the dispatcher's single uplink reader a readiness
// notification. gonet still owns all reads, flow control and deadlines.
// Register before checking readiness so arrivals between checks are not lost.
type relayTCPConn struct {
	*gonet.TCPConn
	ep         tcpip.Endpoint
	ready      chan struct{}
	deadlineMu sync.Mutex
	timed      atomic.Bool
	closed     atomic.Bool
}

const relayReadEvents = waiter.ReadableEvents | waiter.EventErr | waiter.EventHUp

func (c *relayTCPConn) WaitForRelayRead() {
	for !c.timed.Load() && !c.closed.Load() && c.ep.Readiness(relayReadEvents) == 0 {
		<-c.ready
	}
}

func (c *relayTCPConn) wakeReader() {
	select {
	case c.ready <- struct{}{}:
	default:
	}
}

// A half-close can install a deadline while waiting. In that case hand
// control back to gonet immediately so its own deadline timer wakes Read.
func (c *relayTCPConn) setDeadline(t time.Time, both bool) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	var err error
	if both {
		err = c.TCPConn.SetDeadline(t)
	} else {
		err = c.TCPConn.SetReadDeadline(t)
	}
	if err == nil {
		c.timed.Store(!t.IsZero())
		if !t.IsZero() {
			c.wakeReader()
		}
	}
	return err
}

func (c *relayTCPConn) SetDeadline(t time.Time) error     { return c.setDeadline(t, true) }
func (c *relayTCPConn) SetReadDeadline(t time.Time) error { return c.setDeadline(t, false) }

func (c *relayTCPConn) Close() error {
	c.closed.Store(true)
	c.wakeReader()
	return c.TCPConn.Close()
}
