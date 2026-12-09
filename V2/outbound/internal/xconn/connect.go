package xconn

import (
	"context"
	"net"

	"github.com/fly-go-run/AppRoute/V2/outbound/transport"
)

// Connect opens the connection a protocol speaks over: dial gives the secured connection (TCP and TLS, or just TCP),
// and ws, when the node has one, upgrades it to a WebSocket. With early data the dial waits for the first write, which
// then travels in the upgrade request (a dial error shows on that write); the connection is registered with the node
// by Open, like any other.
func (n *Node) Connect(ctx context.Context, dial func(context.Context) (net.Conn, error), ws *transport.WSClient) (net.Conn, error) {
	if ws != nil && ws.MaxEarlyData() > 0 {
		// The dial happens after this call returns, so it cannot follow the caller's context; the stream's Close ends it.
		return transport.NewLazy(context.WithoutCancel(ctx), ws.MaxEarlyData(), func(lctx context.Context, early []byte) (net.Conn, error) {
			return n.connectOnce(lctx, dial, ws, early)
		}), nil
	}
	return n.connectOnce(ctx, dial, ws, nil)
}

func (n *Node) connectOnce(ctx context.Context, dial func(context.Context) (net.Conn, error), ws *transport.WSClient, early []byte) (net.Conn, error) {
	dctx, done, err := n.BeginDial(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	c, err := dial(dctx)
	if err != nil {
		return nil, DialError(dctx, err)
	}
	if ws == nil {
		return c, nil
	}
	if c, err = ws.Upgrade(dctx, c, early); err != nil {
		return nil, DialError(dctx, err)
	}
	return c, nil
}
