package dns

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// udpRetry is how long a UDP query waits before it is sent once more on the same socket: a lost datagram would otherwise
// cost the whole timeout.
const udpRetry = 1500 * time.Millisecond

var udpBufs = sync.Pool{New: func() any {
	sz := 65535
	if runtime.GOOS == "ios" {
		// Bound per-query DNS UDP read buffers on iOS (50 MiB Jetsam); replies > 4 KiB set TC=1 and retry via TCP.
		sz = 4096
	}
	b := make([]byte, sz)
	return &b
}}

type udpUpstream struct {
	r    *Resolver
	addr string
}

func (u *udpUpstream) reset() {}

func (u *udpUpstream) exchange(ctx context.Context, q *query) (*dns.Msg, error) {
	if q.wire == nil {
		return nil, errBadQuery
	}
	m, err := u.overUDP(ctx, q)
	if err != nil || !m.Truncated {
		return m, err
	}
	// RFC 1035 4.2.1 / RFC 7766: a truncated reply is asked again over TCP.
	tcp, err := u.r.upstream(Server{Kind: TCP, Addr: u.addr})
	if err != nil {
		return nil, err
	}
	return tcp.exchange(ctx, q)
}

func (u *udpUpstream) overUDP(ctx context.Context, q *query) (*dns.Msg, error) {
	conn, err := u.r.dial(ctx, "udp", u.addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	limit, ok := ctx.Deadline()
	if !ok {
		limit = time.Now().Add(u.r.o.Timeout)
	}
	// Unblock a read when the context ends before the deadline.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	bp := udpBufs.Get().(*[]byte)
	defer udpBufs.Put(bp)
	buf := *bp
	for attempt := 0; ; attempt++ {
		if _, err := conn.Write(q.wire); err != nil {
			return nil, ctxOr(ctx, err)
		}
		wait := limit
		if attempt == 0 {
			if retry := time.Now().Add(udpRetry); retry.Before(limit) {
				wait = retry
			}
		}
		_ = conn.SetReadDeadline(wait)
		if err := ctx.Err(); err != nil {
			return nil, err // the context ended after the stop hook ran and before the deadline above replaced it
		}
		for {
			n, err := conn.Read(buf)
			if err != nil {
				var ne net.Error
				if attempt == 0 && errors.As(err, &ne) && ne.Timeout() && ctx.Err() == nil && time.Now().Before(limit) {
					break // nothing yet: send again
				}
				return nil, ctxOr(ctx, err)
			}
			if m, err := q.accept(buf[:n], q.id); err == nil {
				return m, nil
			}
			// Not our answer (another ID, another question, garbage): keep listening until the deadline.
		}
	}
}

// ctxOr prefers the context's error when the context is what ended the operation.
func ctxOr(ctx context.Context, err error) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	return err
}
