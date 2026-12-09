package vless

import (
	"context"
	"testing"
)

func TestEchoThroughEveryTransport(t *testing.T) {
	e := fixture(t)
	for _, k := range allKinds {
		t.Run(k.String(), func(t *testing.T) {
			o := newNode(t, nodeConfig(e, k))
			c := dial(t, o, e.Echo)
			roundTrip(t, c, "hello")
			roundTrip(t, c, "again")
			// A second stream on the same node.
			roundTrip(t, dial(t, o, e.Echo), "second")
			// And through the target that sits behind TLS 1.3 (Vision's direct-copy path).
			roundTrip(t, innerTLS(t, dial(t, o, e.EchoTLS)), "x")
		})
	}
}

var _ = context.Background
