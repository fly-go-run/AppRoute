package tailscale

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

// target picks the tailnet address a stream or datagram for host goes to, or fails before any socket exists. An address
// has to be in the tailnet's ranges and belong to a device of it; a name has to be in the tailnet's MagicDNS suffix and
// answer with such addresses. Nothing else is ever dialled by this node.
func (n *Node) target(ctx context.Context, host string) (netip.Addr, error) {
	if n.closed.Load() {
		return netip.Addr{}, outbound.ErrClosed
	}
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		ip = ip.Unmap()
		if !inTailnet(ip) {
			return netip.Addr{}, ErrNotTailnet
		}
		if err := n.requireRunning(ctx); err != nil {
			return netip.Addr{}, err
		}
		if err := n.knownPeer(ip); err != nil {
			return netip.Addr{}, err
		}
		return ip, nil
	}
	ips, err := n.ResolveName(ctx, host)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, ip := range ips {
		if n.knownPeer(ip) == nil {
			return ip, nil
		}
	}
	return netip.Addr{}, ErrNoPeer
}

// DialTCP opens a stream to host:port on the tailnet through the node's user-space stack. Anything outside the tailnet
// fails without a socket; a node that is not logged in fails at once.
func (n *Node) DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	if port == 0 {
		return nil, errors.New("tailscale: port 0")
	}
	ip, err := n.target(ctx, host)
	if err != nil {
		return nil, err
	}
	srv := n.srv.Load()
	if srv == nil {
		return nil, outbound.ErrClosed
	}
	n.opens.add()
	return netstackDialTCP(ctx, srv, netip.AddrPortFrom(ip, port))
}
