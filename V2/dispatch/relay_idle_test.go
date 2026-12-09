package dispatch

import (
	"bytes"
	"context"
	"net"
	"runtime"
	"syscall"
	"testing"
)

// opaque hides the socket under a connection, as a protocol's stream does.
type opaque struct{ net.Conn }

func (c opaque) SyscallConn() (syscall.RawConn, error) { return nil, syscall.ENOTSUP }

func heapNow() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc + m.StackInuse
}

// A flow that moved a burst and is idle again holds no copy buffer when its sides are sockets (a direction waits for
// readability and borrows a buffer only to read), and at most one frame-sized buffer (the destination's direction; the app side is a socket) when the destination
// is a stream that cannot be waited on. Measured as the growth of the heap per flow between "one byte exchanged" and "a
// megabyte exchanged, idle again".
func TestIdleFlowsHoldNoRelayBuffers(t *testing.T) {
	for _, tc := range []struct {
		name    string
		wrap    func(net.Conn) net.Conn
		perFlow uint64 // bytes the burst may leave behind per flow
	}{
		{"sockets", func(c net.Conn) net.Conn { return c }, 4 << 10},
		{"streams", func(c net.Conn) net.Conn { return opaque{c} }, relayFrame + 4<<10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const flows = 60
			exit := &fakeExit{name: "A", dial: func(ctx context.Context, d *Dial) (DialResult, error) {
				return DialResult{Conn: tc.wrap(echoConn(t))}, nil
			}}
			var rigs []*rig
			for i := 0; i < flows; i++ {
				r := newRig(t, rigOptions{exit: exit, meta: defaultMeta("example.com", 443)})
				_, _ = r.app.Write([]byte{1})
				readN(t, r.app, 1)
				rigs = append(rigs, r)
			}
			before := heapNow()
			burst := bytes.Repeat([]byte("0123456789abcdef"), 1<<16) // 1 MiB
			for _, r := range rigs {
				go func(r *rig) { _, _ = r.app.Write(burst) }(r)
				readN(t, r.app, len(burst))
			}
			after := heapNow()
			var grown uint64
			if after > before {
				grown = (after - before) / flows
			}
			if grown > tc.perFlow {
				t.Errorf("an idle flow after a burst holds %d bytes more than before it, want at most %d", grown, tc.perFlow)
			}
			t.Logf("%s: %d bytes per flow", tc.name, grown)
			for _, r := range rigs {
				r.app.Close()
				r.wait()
			}
		})
	}
}
