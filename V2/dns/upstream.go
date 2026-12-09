package dns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"

	"github.com/miekg/dns"
)

// upstream is one server as the Resolver talks to it.
type upstream interface {
	// exchange sends the query and returns the reply that answers it (same question, and ID for the transports that carry
	// one); anything else on the wire is ignored. The reply may be truncated only for UDP, which has handled it by then.
	exchange(ctx context.Context, q *query) (*dns.Msg, error)
	// reset drops the connections kept for reuse.
	reset()
}

// query is a packed question and what a reply to it must match.
type query struct {
	wire []byte
	id   uint16
	q    dns.Question
}

// ednsSize is the UDP payload size this hop advertises: the value DNS flag day 2020 settled on to avoid fragmentation.
const ednsSize = 1232

// newQuery packs the question with a fresh random ID, RD set, and (unless edns is false) an OPT of ours.
func newQuery(q dns.Question, cd, do, edns bool) *query {
	m := new(dns.Msg)
	m.Id = randomID()
	m.Question = []dns.Question{q}
	m.RecursionDesired = true
	m.CheckingDisabled = cd
	if edns {
		m.SetEdns0(ednsSize, do)
	}
	wire, err := m.Pack()
	if err != nil {
		wire = nil // a name that cannot be packed: the transports return the error when they find no bytes to send
	}
	return &query{wire: wire, id: m.Id, q: q}
}

func randomID() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

var errBadReply = errors.New("dns: reply does not answer the question")

// accept unpacks a reply and checks that it answers q: a response with q's ID (wantID) and question.
func (q *query) accept(raw []byte, wantID uint16) (*dns.Msg, error) {
	var m dns.Msg
	if err := m.Unpack(raw); err != nil {
		return nil, err
	}
	if !m.Response || m.Id != wantID || len(m.Question) != 1 || m.Opcode != dns.OpcodeQuery {
		return nil, errBadReply
	}
	got := m.Question[0]
	if got.Qtype != q.q.Qtype || got.Qclass != q.q.Qclass || !strings.EqualFold(got.Name, q.q.Name) {
		return nil, errBadReply
	}
	return &m, nil
}

// ---- sockets ----

// connSet remembers the live stream connections a Resolver opened so Reset can close them, in-flight queries included:
// they ride the network that just changed.
type connSet struct {
	mu  sync.Mutex
	gen uint64
	m   map[net.Conn]struct{}
}

func (s *connSet) generation() uint64 {
	s.mu.Lock()
	g := s.gen
	s.mu.Unlock()
	return g
}

type trackedConn struct {
	net.Conn
	set *connSet
}

func (c *trackedConn) Close() error {
	c.set.mu.Lock()
	delete(c.set.m, c.Conn)
	c.set.mu.Unlock()
	return c.Conn.Close()
}

func (s *connSet) add(c net.Conn, gen uint64) (net.Conn, bool) {
	s.mu.Lock()
	if s.gen != gen {
		s.mu.Unlock()
		_ = c.Close()
		return nil, false
	}
	if s.m == nil {
		s.m = map[net.Conn]struct{}{}
	}
	s.m[c] = struct{}{}
	s.mu.Unlock()
	return &trackedConn{Conn: c, set: s}, true
}

func (s *connSet) closeAll() {
	s.mu.Lock()
	s.gen++
	m := s.m
	s.m = nil
	s.mu.Unlock()
	for c := range m {
		_ = c.Close()
	}
}

// dial opens a connection to address ("host:port"). A name is resolved by the Bootstrap servers; with none, a name is an
// error rather than a lookup by something the caller never named.
func (r *Resolver) dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	targets := []string{address}
	if _, err := netip.ParseAddr(host); err != nil {
		if r.boot == nil {
			return nil, fmt.Errorf("dns: server %q is not an IP address and there is no bootstrap resolver", host)
		}
		ips, err := r.boot.LookupIP(ctx, host, Any)
		if err != nil {
			return nil, fmt.Errorf("dns: resolving the server name: %w", err)
		}
		targets = targets[:0]
		for _, ip := range ips {
			targets = append(targets, net.JoinHostPort(ip.String(), port))
		}
	}
	var firstErr error
	for _, t := range targets {
		c, err := r.dialOne(ctx, network, t)
		if err == nil {
			return c, nil
		}
		if firstErr == nil {
			firstErr = err
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, firstErr
}

func (r *Resolver) dialOne(ctx context.Context, network, address string) (net.Conn, error) {
	var gen uint64
	if network == "tcp" {
		gen = r.conns.generation()
	}
	var c net.Conn
	var err error
	if r.o.Dial != nil {
		c, err = r.o.Dial(ctx, network, address)
	} else {
		var d net.Dialer
		c, err = d.DialContext(ctx, network, address)
	}
	if err != nil {
		return nil, err
	}
	if network != "tcp" {
		// A datagram socket lives for one query (a retransmit or two) and a Reset must not fail the query that happens to be
		// in flight: it ends by its own deadline. Only the connections kept for reuse are the Reset's to close.
		return c, nil
	}
	tc, ok := r.conns.add(c, gen)
	if !ok {
		return nil, net.ErrClosed
	}
	return tc, nil
}

// upstream returns the (cached) upstream for a server.
func (r *Resolver) upstream(s Server) (upstream, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed.Load() {
		return nil, ErrClosed
	}
	if u := r.ups[s]; u != nil {
		return u, nil
	}
	var u upstream
	switch s.Kind {
	case UDP:
		u = &udpUpstream{r: r, addr: s.Addr}
	case TCP:
		u = newStreamUpstream(r, s, false)
	case TLS:
		u = newStreamUpstream(r, s, true)
	case HTTPS:
		pu, err := url.Parse(s.Addr)
		if err != nil || pu.Scheme != "https" && pu.Scheme != "http" || pu.Host == "" {
			return nil, errors.New("dns: bad DoH address")
		}
		u = newDoHUpstream(r, s, pu)
	case System:
		u = &systemUpstream{r: r}
	default:
		return nil, errors.New("dns: unknown server kind")
	}
	r.ups[s] = u
	return u, nil
}
