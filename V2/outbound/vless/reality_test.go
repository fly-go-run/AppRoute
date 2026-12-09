package vless

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

const mlkem = uint16(utls.X25519MLKEM768)

// The key shares of a Reality hello follow the node's setting: kept for KeyExchangeKeep, absent for KeyExchangeRemove,
// and the X25519 share the Reality key is derived from is there either way.
func TestRealityHelloKeyShares(t *testing.T) {
	e := fixture(t)
	addr, hellos := helloCatcher(t)
	for _, tc := range []struct {
		name string
		ke   KeyExchange
		want bool
	}{{"keep", KeyExchangeKeep, true}, {"remove", KeyExchangeRemove, false}, {"auto starts without", KeyExchangeAuto, false}} {
		t.Run(tc.name, func(t *testing.T) {
			resetForms()
			cfg := nodeConfig(e, kindRealityVision)
			cfg.Server, cfg.Port = hostPort(addr)
			cfg.KeyExchange = tc.ke
			o := newNode(t, cfg)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := o.DialTCP(ctx, "127.0.0.1", 80)
			if err == nil {
				t.Fatal("handshake with a catcher succeeded")
			}
			groups := <-hellos
			if got := slices.Contains(groups, mlkem); got != tc.want {
				t.Fatalf("key share groups %x: X25519MLKEM768 present = %v, want %v", groups, got, tc.want)
			}
			if !slices.Contains(groups, uint16(utls.X25519)) {
				t.Fatalf("key share groups %x have no X25519 share, the Reality key cannot be derived", groups)
			}
		})
	}
}

// countingDialer counts the connections a node opens.
type countingDialer struct{ n atomic.Int32 }

func (d *countingDialer) dial(ctx context.Context, addr string) (net.Conn, error) {
	d.n.Add(1)
	var nd net.Dialer
	return nd.DialContext(ctx, "tcp", addr)
}

// Against the real Xray server (v26.9.30 requires X25519MLKEM768) an automatic node first fails, then switches, and
// remembers; explicit settings never switch.
func TestRealityAutoKeyExchangeAgainstXray(t *testing.T) {
	e := fixture(t)
	t.Run("automatic switches once and remembers", func(t *testing.T) {
		resetForms()
		var d countingDialer
		cfg := nodeConfig(e, kindRealityVision)
		cfg.KeyExchange = KeyExchangeAuto
		cfg.Dialer = outbound.Dialer{DialTCP: d.dial}
		var logged []string
		cfg.Logf = func(s string) { logged = append(logged, s) }
		o := newNode(t, cfg)
		roundTrip(t, dial(t, o, e.Echo), "first")
		if got := d.n.Load(); got != 2 {
			t.Fatalf("first dial used %d connections, want 2 (refused form, then the other)", got)
		}
		roundTrip(t, dial(t, o, e.Echo), "second")
		if got := d.n.Load(); got != 3 {
			t.Fatalf("after the second dial %d connections in total, want 3 (the remembered form needs one)", got)
		}
		if len(logged) != 1 || logged[0] != "REALITY node now uses X25519MLKEM768" {
			t.Fatalf("log lines = %q", logged)
		}
		// A new node object for the same server keeps the memory (a reload).
		var d2 countingDialer
		cfg.Dialer = outbound.Dialer{DialTCP: d2.dial}
		roundTrip(t, dial(t, newNode(t, cfg), e.Echo), "reload")
		if got := d2.n.Load(); got != 1 {
			t.Fatalf("a rebuilt node used %d connections, want 1", got)
		}
	})
	t.Run("explicit remove fails and never switches", func(t *testing.T) {
		resetForms()
		var d countingDialer
		cfg := nodeConfig(e, kindRealityVision)
		cfg.KeyExchange = KeyExchangeRemove
		cfg.Dialer = outbound.Dialer{DialTCP: d.dial}
		o := newNode(t, cfg)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := o.DialTCP(ctx, "127.0.0.1", uint16(e.Echo))
		var ae *authError
		if !errors.As(err, &ae) {
			t.Fatalf("error %v is not a Reality authentication failure", err)
		}
		if got := d.n.Load(); got != 1 {
			t.Fatalf("%d connections, want 1", got)
		}
	})
	t.Run("explicit keep works at once", func(t *testing.T) {
		resetForms()
		var d countingDialer
		cfg := nodeConfig(e, kindRealityVision)
		cfg.Dialer = outbound.Dialer{DialTCP: d.dial}
		roundTrip(t, dial(t, newNode(t, cfg), e.Echo), "ok")
		if got := d.n.Load(); got != 1 {
			t.Fatalf("%d connections, want 1", got)
		}
	})
	t.Run("a wrong public key is not retried over and over", func(t *testing.T) {
		resetForms()
		var d countingDialer
		cfg := nodeConfig(e, kindRealityVision)
		cfg.KeyExchange = KeyExchangeAuto
		other, _ := ecdh.X25519().GenerateKey(rand.Reader)
		cfg.RealityPublicKey = base64.RawURLEncoding.EncodeToString(other.PublicKey().Bytes()) // not the server's
		cfg.Dialer = outbound.Dialer{DialTCP: d.dial}
		o := newNode(t, cfg)
		for i := 0; i < 3; i++ {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, err := o.DialTCP(ctx, "127.0.0.1", uint16(e.Echo))
			cancel()
			if err == nil {
				t.Fatal("a wrong key connected")
			}
		}
		// First dial: refused + one probe. The next two within the probe interval: one connection each.
		if got := d.n.Load(); got != 4 {
			t.Fatalf("%d connections for three failing dials, want 4", got)
		}
	})
}
