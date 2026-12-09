package dns

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// systemTTL is how long the system's resolver list is trusted. A network change calls Reset, which forgets it at once.
const systemTTL = 5 * time.Minute

// systemNegativeGrace is how long a negative answer (NXDOMAIN, or NOERROR without an answer of the asked type) from one
// system resolver waits for the others. A DHCP list can mix the company's resolver with the router's, and the router's
// public resolver answers NXDOMAIN for a company-only name faster than the company's answers it; a positive answer
// inside the grace wins, otherwise the first negative answer is the result.
const systemNegativeGrace = 300 * time.Millisecond

// contestedNegativeTTL bounds how long a negative answer that not every system resolver agreed to may be kept. It won by
// the clock (a server was still silent when the grace ended) or because another server failed, so it may be the public
// resolver's NXDOMAIN for a company name whose resolver was only slow for a moment: keeping it for the zone's negative
// TTL would make that moment last minutes. DNS8.
const contestedNegativeTTL = 30 * time.Second

type systemList struct {
	servers []string
	port    string
	at      time.Time
}

// systemUpstream asks every resolver the system lists, in parallel, over UDP.
type systemUpstream struct{ r *Resolver }

func (s *systemUpstream) reset() {}

func (s *systemUpstream) exchange(ctx context.Context, q *query) (*dns.Msg, error) {
	if s.r.o.SystemExchange != nil {
		m, err := s.r.o.SystemExchange(ctx, q.q.Name, q.q.Qtype)
		if err == nil {
			if m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError {
				return nil, rcodeError(m.Rcode)
			}
			return m, nil
		}
		if !errors.Is(err, ErrSystemExchangeFallback) {
			return nil, err
		}
	}
	servers, port, err := s.r.systemServers()
	if err != nil {
		return nil, err
	}
	if len(servers) == 0 {
		return nil, ErrNoServers
	}
	m, err := raceHoldingNegative(ctx, len(servers), q, func(ctx context.Context, i int) (*dns.Msg, error) {
		addr := servers[i]
		if _, _, splitErr := net.SplitHostPort(addr); splitErr != nil {
			p := port
			if p == "" {
				p = "53"
			}
			addr = net.JoinHostPort(addr, p)
		}
		u, err := s.r.upstream(Server{Kind: UDP, Addr: addr})
		if err != nil {
			return nil, err
		}
		m, err := u.exchange(ctx, q)
		if err == nil && m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError {
			// A resolver that answers SERVFAIL or REFUSED has failed: a slower healthy one may still win the race.
			return nil, rcodeError(m.Rcode)
		}
		return m, err
	})
	return m, err
}

// isNegative reports whether m answers NXDOMAIN, or NOERROR with no record of the asked type.
func isNegative(m *dns.Msg, qtype uint16) bool {
	if m.Rcode == dns.RcodeNameError {
		return true
	}
	for _, rr := range m.Answer {
		if rr.Header().Rrtype == qtype {
			return false
		}
	}
	return true
}

// raceHoldingNegative is Resolver.race for the system's resolvers, except that a negative answer does not win at once:
// it is kept for systemNegativeGrace while the others may still answer, and the first negative answer is returned when
// the grace ends or every server has replied. A positive answer wins as soon as it arrives. A single server is asked
// directly. A negative answer every server gave is returned as it came; one that a silent or failed server did not
// confirm has its negative TTL capped to contestedNegativeTTL.
func raceHoldingNegative(ctx context.Context, n int, q *query, call func(ctx context.Context, i int) (*dns.Msg, error)) (*dns.Msg, error) {
	if n == 1 {
		return call(ctx, 0)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		m   *dns.Msg
		err error
	}
	ch := make(chan result, n)
	for i := 0; i < n; i++ {
		go func() {
			m, err := call(ctx, i)
			ch <- result{m, err}
		}()
	}
	var (
		first     error
		negative  *dns.Msg
		negatives int
		grace     <-chan time.Time
	)
	for i := 0; i < n; i++ {
		select {
		case res := <-ch:
			switch {
			case res.err != nil:
				if first == nil {
					first = res.err
				}
			case !isNegative(res.m, q.q.Qtype):
				return res.m, nil
			default:
				negatives++
				if negative == nil {
					negative = res.m
					t := time.NewTimer(systemNegativeGrace)
					defer t.Stop()
					grace = t.C
				}
			}
		case <-grace:
			// A server is still silent: what it would have said is unknown.
			capNegativeTTL(negative, contestedNegativeTTL)
			return negative, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if negative != nil {
		if negatives < n {
			// Every server replied, but a failed one never agreed.
			capNegativeTTL(negative, contestedNegativeTTL)
		}
		return negative, nil
	}
	return nil, fmt.Errorf("dns: every server failed: %w", first)
}

// capNegativeTTL lowers the record TTL and MINIMUM of every SOA in m's authority section, and the TTL of every record in
// its answer section, to at most d: cacheTTL reads the SOA (RFC 2308), but a NODATA that carries a CNAME chain is cached
// by its answer TTLs. So neither our cache nor one downstream keeps the answer longer. m must be the caller's own.
func capNegativeTTL(m *dns.Msg, d time.Duration) {
	secs := uint32(d / time.Second)
	for _, rr := range m.Answer {
		h := rr.Header()
		h.Ttl = min(h.Ttl, secs)
	}
	for _, rr := range m.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			soa.Hdr.Ttl = min(soa.Hdr.Ttl, secs)
			soa.Minttl = min(soa.Minttl, secs)
		}
	}
}

func (r *Resolver) systemServers() ([]string, string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sys.servers != nil && time.Since(r.sys.at) < systemTTL {
		return r.sys.servers, r.sys.port, nil
	}
	if r.o.System == nil {
		return nil, "", ErrNoServers
	}
	servers, port, err := r.o.System()
	if err == nil && len(servers) > 0 {
		r.sys = systemList{servers: servers, port: port, at: time.Now()}
		return servers, port, nil
	}
	if r.sys.servers != nil {
		// The file is unreadable or lists nothing for the moment (a network coming back): keep asking the last list until a
		// Reset (a real network change) or a good read replaces it.
		return r.sys.servers, r.sys.port, nil
	}
	return nil, port, err
}

// ResolvConf reads the nameserver lines of a resolv.conf file, with port as the port to ask them on.
func ResolvConf(path, port string) SystemSource {
	return func() ([]string, string, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, "", err
		}
		defer f.Close()
		var servers []string
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := sc.Text()
			if line == "" || line[0] == ';' || line[0] == '#' {
				continue
			}
			if fields := strings.Fields(line); len(fields) > 1 && fields[0] == "nameserver" {
				if _, err := netip.ParseAddr(fields[1]); err == nil {
					servers = append(servers, fields[1])
				}
			}
		}
		return servers, port, sc.Err()
	}
}
