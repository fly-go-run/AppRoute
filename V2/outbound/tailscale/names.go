package tailscale

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

// ResolveName turns a name of this tailnet into its addresses. Only the tailnet's own MagicDNS suffix is accepted
// (never all of ts.net, never a single label); the node's resolver answers, through the local API, and not the system.
// Every answer is checked against the tailnet's address ranges again, because the answer comes from the control
// server's DNS configuration and nothing else guarantees it. IPv4 first.
func (n *Node) ResolveName(ctx context.Context, host string) ([]netip.Addr, error) {
	if n.closed.Load() {
		return nil, outbound.ErrClosed
	}
	name := strings.TrimSuffix(strings.ToLower(host), ".")
	if !plainName(name) {
		return nil, ErrNotTailnet
	}
	if err := n.requireRunning(ctx); err != nil {
		return nil, err
	}
	suffix := n.magicDNSSuffix()
	if suffix == "" || !strings.HasSuffix(name, "."+suffix) {
		return nil, ErrNotTailnet
	}
	lc := n.lc.Load()
	if lc == nil {
		return nil, outbound.ErrClosed
	}
	var v4, v6 []netip.Addr
	var lastErr error
	for _, qt := range []string{"A", "AAAA"} {
		raw, _, err := lc.QueryDNS(ctx, name+".", qt)
		if err != nil {
			lastErr = err
			continue
		}
		for _, a := range answers(raw, name) {
			switch {
			case !inTailnet(a):
				// A record that points out of the tailnet is dropped, not dialled.
			case a.Is4():
				v4 = append(v4, a)
			default:
				v6 = append(v6, a)
			}
		}
	}
	out := append(v4, v6...)
	if len(out) == 0 {
		if lastErr != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: no address for the name", ErrNotTailnet)
	}
	return out, nil
}

// plainName accepts what a DNS name is made of; anything else is not a name of this tailnet.
func plainName(s string) bool {
	if s == "" || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return !strings.Contains(s, "..") && s[0] != '.'
}

// answers reads the A and AAAA records of a DNS reply that are about name.
func answers(raw []byte, name string) []netip.Addr {
	var m dnsmessage.Message
	if m.Unpack(raw) != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range m.Answers {
		owner := strings.TrimSuffix(strings.ToLower(a.Header.Name.String()), ".")
		if owner != name {
			continue
		}
		switch r := a.Body.(type) {
		case *dnsmessage.AResource:
			out = append(out, netip.AddrFrom4(r.A))
		case *dnsmessage.AAAAResource:
			out = append(out, netip.AddrFrom16(r.AAAA))
		}
	}
	return out
}
