package outbound

import (
	"context"
	"net"
	"net/netip"
)

// Lookup resolves a server name (an IP literal is returned as it is), the address to try first first.
func (d Dialer) Lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return d.resolve(ctx, host)
}

// Listen opens the UDP socket for talking to server.
func (d Dialer) Listen(ctx context.Context, server netip.AddrPort) (net.PacketConn, error) {
	return d.listenPacket(ctx, server)
}
