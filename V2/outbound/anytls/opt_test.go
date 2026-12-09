package anytls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

func TestAnyTLSBufPoolZeroAlloc(t *testing.T) {
	// Warm the 2 KiB pool class.
	putBuf(getBuf(1500))
	allocs := testing.AllocsPerRun(1000, func() {
		bp := getBuf(1500)
		putBuf(bp)
	})
	if allocs != 0 {
		t.Fatalf("getBuf/putBuf allocated %.2f times per op, want 0", allocs)
	}
}

func TestAnyTLSDiscardWaste(t *testing.T) {
	cli, srv := net.Pipe()
	defer cli.Close()
	defer srv.Close()

	n := &node{}
	n.padding.Store(defaultPadScheme)
	s := newSession(n, cli)
	st := newStream(s, 1)
	s.cur.Store(st)
	go s.readLoop()

	go func() {
		// Send a large cmdWaste frame followed by a cmdPSH frame and cmdFIN.
		waste := putHeader(nil, cmdWaste, 0, 4096)
		waste = append(waste, make([]byte, 4096)...)
		_, _ = srv.Write(waste)
		_, _ = srv.Write(appendFrame(nil, cmdPSH, 1, []byte("after-waste")))
		_, _ = srv.Write(putHeader(nil, cmdFIN, 1, 0))
	}()

	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(got) != "after-waste" {
		t.Fatalf("got %q, want %q", got, "after-waste")
	}
	s.closeWith(nil)
}

func TestAnyTLSUoTExactBufferAndDirectIP(t *testing.T) {
	cli, srv := net.Pipe()
	defer cli.Close()
	defer srv.Close()

	n := &node{}
	n.padding.Store(defaultPadScheme)
	s := newSession(n, cli)
	s.padOn = false
	st := newStream(s, 1)
	s.cur.Store(st)

	uot := newUoT(st)
	payload := bytes.Repeat([]byte("U"), 1400) // > 512 B class: must request 2 KiB class directly
	dst := &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}

	errCh := make(chan error, 1)
	go func() {
		_, err := uot.WriteTo(payload, dst)
		errCh <- err
	}()

	// Read the cmdPSH frame header + payload from srv.
	var hdr [hdrLen]byte
	if _, err := io.ReadFull(srv, hdr[:]); err != nil {
		t.Fatalf("read hdr: %v", err)
	}
	if hdr[0] != cmdPSH {
		t.Fatalf("cmd = %d, want cmdPSH", hdr[0])
	}
	frameLen := int(binary.BigEndian.Uint16(hdr[5:]))
	body := make([]byte, frameLen)
	if _, err := io.ReadFull(srv, body); err != nil {
		t.Fatalf("read body: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("WriteTo: %v", err)
	}

	// Expected wire format: 0x00 | socksAddr(1, 8.8.8.8, 53) | uotAddr(0, 8.8.8.8, 53) | len(1400) | payload
	var want []byte
	want = append(want, 0)
	want, _ = appendSocksAddr(want, "8.8.8.8", 53)
	want, _ = appendUoTAddr(want, "8.8.8.8", 53)
	want = binary.BigEndian.AppendUint16(want, uint16(len(payload)))
	want = append(want, payload...)
	if !bytes.Equal(body, want) {
		t.Fatalf("wire mismatch: got %d bytes, want %d bytes", len(body), len(want))
	}
}

func TestAnyTLSSessionCacheResumption(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "anytls.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"anytls.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg := &gotls.Config{
		Certificates: []gotls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   gotls.VersionTLS12,
	}

	for _, fp := range []string{"", "chrome"} {
		t.Run("fp="+fp, func(t *testing.T) {
			s, err := (Config{
				Server:      "anytls.example",
				Port:        443,
				Password:    "secret",
				ServerName:  "anytls.example",
				Fingerprint: fp,
				SkipVerify:  true,
			}).check()
			if err != nil {
				t.Fatal(err)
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
					_, _ = sc.Write([]byte("x"))
					_ = srv.Close()
					srvDone <- nil
				}()
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				c, err := s.secure(ctx, cli)
				cancel()
				if err != nil {
					t.Fatalf("round %d secure: %v", round, err)
				}
				var b [1]byte
				_, _ = io.ReadFull(c, b[:])
				if tc, ok := c.(*gotls.Conn); ok && round == 1 {
					resumed = tc.ConnectionState().DidResume
				}
				_ = cli.Close()
				if err := <-srvDone; err != nil {
					t.Fatalf("round %d server: %v", round, err)
				}
			}
			if fp == "" && !resumed {
				t.Fatal("expected stdlib TLS second connection to resume session")
			}
		})
	}
}

var _ outbound.Outbound = (*node)(nil)
