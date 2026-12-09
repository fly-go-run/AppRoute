package dns

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Connections idle longer than this are not reused: most servers close an idle stream after 10 to 30 seconds, and a write
// into a closed one costs a round trip to find out.
const streamIdle = 10 * time.Second

// maxIdleStreams bounds the connections kept per server.
const maxIdleStreams = 4

// streamUpstream speaks DNS over TCP or TLS: a two-byte length before each message, one query at a time per connection,
// connections kept for reuse.
type streamUpstream struct {
	r    *Resolver
	addr string
	tls  *tls.Config // nil for plain TCP

	mu   sync.Mutex
	idle []*streamConn
}

type streamConn struct {
	net.Conn
	used time.Time
}

func newStreamUpstream(r *Resolver, s Server, useTLS bool) *streamUpstream {
	u := &streamUpstream{r: r, addr: s.Addr}
	if useTLS {
		host, _, _ := net.SplitHostPort(s.Addr)
		name := s.ServerName
		if name == "" {
			name = host
		}
		u.tls = &tls.Config{
			ServerName:         name,
			InsecureSkipVerify: s.SkipVerify,
			MinVersion:         tls.VersionTLS12,
			ClientSessionCache: tls.NewLRUClientSessionCache(32),
		}
	}
	return u
}

func (u *streamUpstream) reset() {
	u.mu.Lock()
	idle := u.idle
	u.idle = nil
	u.mu.Unlock()
	for _, c := range idle {
		_ = c.Close()
	}
}

func (u *streamUpstream) take() *streamConn {
	u.mu.Lock()
	defer u.mu.Unlock()
	for len(u.idle) > 0 {
		c := u.idle[len(u.idle)-1]
		u.idle = u.idle[:len(u.idle)-1]
		if time.Since(c.used) < streamIdle {
			return c
		}
		_ = c.Close()
	}
	return nil
}

func (u *streamUpstream) put(c *streamConn) {
	c.used = time.Now()
	u.mu.Lock()
	if len(u.idle) >= maxIdleStreams {
		u.mu.Unlock()
		_ = c.Close()
		return
	}
	u.idle = append(u.idle, c)
	u.mu.Unlock()
}

func (u *streamUpstream) open(ctx context.Context) (*streamConn, error) {
	c, err := u.r.dial(ctx, "tcp", u.addr)
	if err != nil {
		return nil, err
	}
	if u.tls != nil {
		tc := tls.Client(c, u.tls)
		stop := context.AfterFunc(ctx, func() { _ = c.Close() })
		err := tc.HandshakeContext(ctx)
		stop()
		if err != nil {
			_ = c.Close()
			return nil, ctxOr(ctx, err)
		}
		return &streamConn{Conn: tc}, nil
	}
	return &streamConn{Conn: c}, nil
}

func (u *streamUpstream) exchange(ctx context.Context, q *query) (*dns.Msg, error) {
	if q.wire == nil {
		return nil, errBadQuery
	}
	for {
		c := u.take()
		reused := c != nil
		if c == nil {
			var err error
			if c, err = u.open(ctx); err != nil {
				return nil, err
			}
		}
		m, err := roundTrip(ctx, c, q)
		if err == nil {
			u.put(c)
			return m, nil
		}
		_ = c.Close()
		if !reused || ctx.Err() != nil {
			return nil, ctxOr(ctx, err)
		}
		// A connection the server closed while it sat idle: once more on a new one.
	}
}

// roundTrip sends q on c and reads until the reply that answers it.
func roundTrip(ctx context.Context, c net.Conn, q *query) (*dns.Msg, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	} else {
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	framed := make([]byte, 2, 2+len(q.wire))
	binary.BigEndian.PutUint16(framed, uint16(len(q.wire)))
	if _, err := c.Write(append(framed, q.wire...)); err != nil {
		return nil, err
	}
	for {
		var head [2]byte
		if _, err := io.ReadFull(c, head[:]); err != nil {
			return nil, err
		}
		msg := make([]byte, binary.BigEndian.Uint16(head[:]))
		if _, err := io.ReadFull(c, msg); err != nil {
			return nil, err
		}
		if m, err := q.accept(msg, q.id); err == nil {
			return m, nil
		} else if !errors.Is(err, errBadReply) {
			return nil, err
		}
		// A reply to some other question: this connection carries one query at a time, so it is stale; keep reading.
	}
}
