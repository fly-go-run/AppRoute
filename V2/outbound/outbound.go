// Package outbound holds AppRoute's own outbound protocols: the interface every protocol implements and the
// protocols themselves. Connections use standard library types and socket creation is injected by the caller.
package outbound

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
)

// Outbound is one proxy node.
type Outbound interface {
	// DialTCP opens a stream to host:port through the node. host is a domain name or an IP literal; the node's server
	// resolves a name, so the caller does not. It honours ctx for the whole call: a session that has to be set up first
	// is waited for, never past ctx. The stream may report a refusal by the far side on its first read.
	DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error)

	// ListenUDP opens a datagram association through the node. WriteTo takes the destination (a *net.UDPAddr, or
	// a *HostAddr for a name the node's server resolves); ReadFrom returns where a datagram came from. It returns
	// ErrUDPUnsupported when the node or its server carries no UDP.
	ListenUDP(ctx context.Context) (net.PacketConn, error)

	// SupportsUDP says whether the node is configured to carry UDP. The server may still refuse it (ListenUDP fails).
	SupportsUDP() bool

	// ResetSession drops the transport session the node reuses, so the next dial connects to the server again. Streams
	// and associations on it end. It is for a network change, when the session is bound to the old network.
	ResetSession()

	// Close ends the node for good: its session, its streams and its associations.
	Close() error
}

// LazyPacketReader is optional for associations that wait for a datagram internally.
// ReadFromLazy has the semantics of ReadFrom. It calls buffer once when ready to
// copy a datagram (possibly empty), and never retains the function or its result.
type LazyPacketReader interface {
	ReadFromLazy(buffer func() []byte) (int, net.Addr, error)
}

// Dialer is how an outbound reaches its server; the caller (an adapter with its own resolver, interface binding and
// chain entry) supplies it, a nil field means the system's.
type Dialer struct {
	// Resolve returns the addresses of a host name, the one to try first first.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// DialTCP opens a stream to address ("host:port", the host not resolved) with the caller's own means: interface
	// binding, resolver, a chain entry. The stream outlives ctx once this returns; ctx ends the dial itself. It is how
	// outbounds that ride on a TCP connection (VLESS) reach their server; the QUIC ones use ListenPacket.
	DialTCP func(ctx context.Context, address string) (net.Conn, error)
	// ListenPacket opens an unconnected UDP socket for talking to server. It is called once per session, and once per
	// port hop, with a context that is no longer cancelled by the dial that started the session.
	ListenPacket func(ctx context.Context, server netip.AddrPort) (net.PacketConn, error)
}

var (
	// ErrUDPUnsupported is returned by ListenUDP when UDP is not available through the node.
	ErrUDPUnsupported = errors.New("UDP is not supported by this node")
	// ErrClosed is returned after Close.
	ErrClosed = errors.New("outbound closed")
)

// HostAddr is the destination of a datagram given by name.
type HostAddr struct {
	Host string
	Port uint16
}

func (a *HostAddr) Network() string { return "udp" }
func (a *HostAddr) String() string  { return net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port))) }
