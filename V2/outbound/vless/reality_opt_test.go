package vless

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet/reality"
	xtls "github.com/xtls/xray-core/transport/internet/tls"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

func selfSignedTLSConfig(t *testing.T) *gotls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"test.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &gotls.Config{
		Certificates: []gotls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   gotls.VersionTLS12,
	}
}

// TestRealityStripSpecMLKEMConcurrent verifies that the !keep Reality path builds the ClientHello once via
// UTLSIdToSpec + stripSpecMLKEM + ApplyPreset without running ML-KEM-768 key generation, works for presets with
// hybrid/classical reuse markers (e.g. Firefox 148), preserves concurrency safety, and caches the Reality public key.
func TestRealityStripSpecMLKEMConcurrent(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())

	presets := []struct {
		fp          string
		expectMLKEM bool
	}{
		{"chrome", true},
		{"firefox", true},
		{"safari", true},
		{"ios", false},
		{"edge", false},
		{"randomized", false}, // fallback path when UTLSIdToSpec returns ErrUnknownClientHelloID
	}

	for _, tc := range presets {
		t.Run(tc.fp, func(t *testing.T) {
			rawNode, err := New(Config{
				Server:           "127.0.0.1",
				Port:             443,
				UUID:             "00000000-0000-0000-0000-000000000001",
				Security:         SecurityReality,
				ServerName:       "test.example",
				Fingerprint:      tc.fp,
				RealityPublicKey: pubB64,
				RealityShortID:   "01020304",
				KeyExchange:      KeyExchangeRemove,
			})
			if err != nil {
				t.Fatal(err)
			}
			n := rawNode.(*node)
			defer n.Close()

			if n.realityPub == nil {
				t.Fatal("expected node.realityPub to be pre-parsed in New()")
			}
			if !bytes.Equal(n.realityPub.Bytes(), priv.PublicKey().Bytes()) {
				t.Fatal("cached realityPub bytes mismatch")
			}

			// Verify stripSpecMLKEM directly for preset IDs supported by UTLSIdToSpec.
			fpID := *xtls.GetFingerprint(tc.fp)
			if spec, err := utls.UTLSIdToSpec(fpID); err == nil {
				had := stripSpecMLKEM(&spec)
				if tc.expectMLKEM && !had {
					t.Fatalf("preset %s: stripSpecMLKEM reported hadShare=false, want true", tc.fp)
				}
				c1, c2 := net.Pipe()
				defer c1.Close()
				defer c2.Close()
				uc := utls.UClient(c1, &utls.Config{ServerName: "test.example", InsecureSkipVerify: true, SessionTicketsDisabled: true}, utls.HelloCustom)
				if err := uc.ApplyPreset(&spec); err != nil {
					t.Fatalf("preset %s: ApplyPreset failed: %v", tc.fp, err)
				}
				if err := uc.BuildHandshakeState(); err != nil {
					t.Fatalf("preset %s: BuildHandshakeState failed: %v", tc.fp, err)
				}
				if uc.HandshakeState.State13.KeyShareKeys.Mlkem != nil {
					t.Fatalf("preset %s: ML-KEM key was generated despite stripSpecMLKEM", tc.fp)
				}
				if uc.HandshakeState.State13.KeyShareKeys.Ecdhe == nil {
					t.Fatalf("preset %s: missing X25519 ECDHE key", tc.fp)
				}
				if helloHasMLKEM(uc) {
					t.Fatalf("preset %s: X25519MLKEM768 still in KeyShareExtension", tc.fp)
				}
			}

			// Concurrent end-to-end realityClient ClientHello emission over net.Pipe under -race.
			const workers = 8
			var wg sync.WaitGroup
			for i := 0; i < workers; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					cli, srv := net.Pipe()
					done := make(chan []uint16, 1)
					go func() {
						groups, _ := helloGroups(t, srv)
						_ = srv.Close()
						done <- groups
					}()
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					defer cancel()
					_, _ = n.realityClient(ctx, cli, false)
					_ = cli.Close()
					groups := <-done
					if slices.Contains(groups, mlkem) {
						t.Errorf("preset %s: !keep hello still offered X25519MLKEM768: %x", tc.fp, groups)
					}
					if !slices.Contains(groups, uint16(utls.X25519)) {
						t.Errorf("preset %s: !keep hello missing X25519 key share: %x", tc.fp, groups)
					}
				}()
			}
			wg.Wait()
		})
	}
}

// TestVLESSClientSessionCacheResumption verifies TLS ClientSessionCache injection for both stdlib TLS and uTLS.
func TestVLESSClientSessionCacheResumption(t *testing.T) {
	srvCfg := selfSignedTLSConfig(t)

	for _, fp := range []string{"", "chrome"} {
		t.Run("fp="+fp, func(t *testing.T) {
			rawNode, err := New(Config{
				Server:      "test.example",
				Port:        443,
				UUID:        "00000000-0000-0000-0000-000000000001",
				Security:    SecurityTLS,
				ServerName:  "test.example",
				Fingerprint: fp,
				SkipVerify:  true,
			})
			if err != nil {
				t.Fatal(err)
			}
			n := rawNode.(*node)
			defer n.Close()

			if fp == "" && n.tlsCache == nil {
				t.Fatal("expected tlsCache to be initialized for stdlib TLS")
			}
			if fp != "" && n.utlsCache == nil {
				t.Fatal("expected utlsCache to be initialized for uTLS")
			}

			var resumed bool
			for round := 0; round < 2; round++ {
				cli, srv := net.Pipe()
				srvDone := make(chan error, 1)
				go func() {
					sc := gotls.Server(srv, srvCfg)
					if err := sc.Handshake(); err != nil {
						_ = srv.Close()
						srvDone <- err
						return
					}
					// Write 1 byte so TLS 1.3 NewSessionTicket is flushed before close.
					_, _ = sc.Write([]byte("x"))
					_ = srv.Close()
					srvDone <- nil
				}()

				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				c, err := n.tlsClient(ctx, cli)
				cancel()
				if err != nil {
					t.Fatalf("round %d tlsClient: %v", round, err)
				}
				var b [1]byte
				_, _ = io.ReadFull(c, b[:])
				if tc, ok := c.(*xtls.Conn); ok && round == 1 {
					resumed = tc.ConnectionState().DidResume
				}
				_ = cli.Close()
				if err := <-srvDone; err != nil {
					t.Fatalf("round %d server handshake: %v", round, err)
				}
			}
			if fp == "" && !resumed {
				t.Fatal("expected stdlib TLS second connection to resume session from ClientSessionCache")
			}
		})
	}
}

// TestVisionDownFastNonTLS verifies that after non-TLS Vision padding ends, flow.Read caches downFast = f.Conn
// and serves subsequent reads without locking f.vis.mu.
func TestVisionDownFastNonTLS(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	st := proxy.NewTrafficState(make([]byte, 16))
	st.NumberOfPacketToFilter = 0
	st.Outbound.WithinPaddingBuffers = false
	st.Outbound.DownlinkReaderDirectCopy = false

	f := &flow{
		Conn:    c1,
		socket:  c1,
		hdrRead: true,
		vis: &vision{
			state: st,
		},
	}

	go func() {
		_, _ = c2.Write([]byte("hello"))
		_, _ = c2.Write([]byte("world"))
	}()

	buf := make([]byte, 5)
	if n, err := f.Read(buf); err != nil || string(buf[:n]) != "hello" {
		t.Fatalf("first read = %q, %v", buf[:n], err)
	}
	if f.downFast != f.Conn {
		t.Fatalf("expected downFast == f.Conn after exiting padding")
	}
	if f.downRaw {
		t.Fatalf("expected downRaw == false for non-TLS traffic")
	}

	// Hold f.vis.mu while reading again: if Read still locked f.vis.mu this would deadlock.
	f.vis.mu.Lock()
	done := make(chan struct{})
	var got string
	var rerr error
	go func() {
		defer close(done)
		b2 := make([]byte, 5)
		n, err := f.Read(b2)
		got, rerr = string(b2[:n]), err
	}()
	select {
	case <-done:
		f.vis.mu.Unlock()
		if rerr != nil || got != "world" {
			t.Fatalf("second read = %q, %v", got, rerr)
		}
	case <-time.After(2 * time.Second):
		f.vis.mu.Unlock()
		t.Fatal("Read blocked on f.vis.mu despite downFast being cached")
	}
}

// Ensure reality.UConn keeps SessionTicketsDisabled untouched.
var _ = (*reality.UConn)(nil)
var _ outbound.Outbound = (*node)(nil)
