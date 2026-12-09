package outbound

import (
	"context"
	"net"
	"net/netip"
)

func (d Dialer) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	if d.Resolve != nil {
		return d.Resolve(ctx, host)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	for i := range ips {
		ips[i] = ips[i].Unmap()
	}
	return ips, nil
}

func (d Dialer) listenPacket(ctx context.Context, server netip.AddrPort) (net.PacketConn, error) {
	if d.ListenPacket != nil {
		return d.ListenPacket(ctx, server)
	}
	network := "udp4"
	if server.Addr().Is6() {
		network = "udp6"
	}
	var lc net.ListenConfig
	return lc.ListenPacket(ctx, network, "")
}

// DialServer opens the TCP stream to address ("host:port") that a stream-based outbound rides on.
func (d Dialer) DialServer(ctx context.Context, address string) (net.Conn, error) {
	if d.DialTCP != nil {
		return d.DialTCP(ctx, address)
	}
	var nd net.Dialer
	return nd.DialContext(ctx, "tcp", address)
}

// ResolveServer returns the addresses of a node's server (the one to try first first); an IP literal is itself.
func (d Dialer) ResolveServer(ctx context.Context, host string) ([]netip.Addr, error) {
	return d.resolve(ctx, host)
}

// ListenServer opens an unconnected UDP socket for talking to server, with the caller's means (interface binding, a
// chain entry) when it gave any.
func (d Dialer) ListenServer(ctx context.Context, server netip.AddrPort) (net.PacketConn, error) {
	return d.listenPacket(ctx, server)
}
