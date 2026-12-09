package engine

import (
	"context"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	"net"
)

// fixtureNodeClient adapts a native node to the existing interoperability fixtures.
// It deliberately exposes no legacy proxy or adapter types.
type fixtureNodeClient struct{ *nodeExit }

func nativeNodeFixture(fields map[string]any) (*fixtureNodeClient, error) {
	n, e := nativeNodeOf(fields)
	if e != nil {
		return nil, e
	}
	if n.ob == nil {
		n.Close()
		return nil, errUnsupportedNode
	}
	return &fixtureNodeClient{n}, nil
}
func nativeAnyTLSFixture(fields map[string]any) (*fixtureNodeClient, error) {
	return nativeNodeFixture(fields)
}
func fixtureNode(p *fixtureNodeClient) *nodeExit { return p.nodeExit }
func (p *fixtureNodeClient) SupportUDP() bool    { return p.SupportsUDP() }
func (p *fixtureNodeClient) DialContext(ctx context.Context, m *flowMetadata) (*fixtureConn, error) {
	r, e := p.DialTCP(ctx, &V2X.Dial{Dest: V2X.Dest{Host: m.Host, IP: m.IP, Port: m.Port, Zone: m.Zone, Strict: m.Strict}})
	if e != nil {
		return nil, e
	}
	return &fixtureConn{Conn: r.Conn, chain: r.Chain}, nil
}

type fixtureConn struct {
	net.Conn
	chain []string
}

func (c *fixtureConn) Chains() []string    { return c.chain }
func (c *fixtureConn) NeedHandshake() bool { return needsHandshake(c.Conn) }
func (c *fixtureConn) CloseWrite() error {
	return c.Conn.(interface{ CloseWrite() error }).CloseWrite()
}
func (p *fixtureNodeClient) ListenPacketContext(ctx context.Context, m *flowMetadata) (net.PacketConn, error) {
	d := V2X.Dest{Host: m.Host, IP: m.IP, Port: m.Port, Zone: m.Zone, Strict: m.Strict}
	r, e := p.ListenUDP(ctx, &V2X.Dial{Dest: d})
	if e != nil {
		return nil, e
	}
	a, e := r.Conn.Resolve(ctx, &d)
	if e != nil {
		r.Conn.Close()
		return nil, e
	}
	m.IP = a.Addr()
	return &nodeEntryPacket{pc: r.Conn}, nil
}
func (p *fixtureNodeClient) URLTest(ctx context.Context, url, expected string) (uint16, error) {
	return p.Probe(ctx, url, expected, currentCheckGeneration())
}

type testFirst []byte

func (f testFirst) Bytes() []byte { return append([]byte(nil), f...) }
func (f testFirst) View() []byte  { return f }
func testFlow() *v2Flow           { return &v2Flow{md: &flowMetadata{Network: "tcp"}, st: &flowState{}} }
