// Package tuictest starts a real TUIC v5 server for tests: sing-box (the server software the owner's nodes run), as a
// separate process built by the vlesstest fixture; sing-box is GPL and never links into anything that ships. A test
// that cannot get the binary fails with the command that builds it; it never skips.
package tuictest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

const (
	ServerName = "tuic.test"
	Password   = "tuic-test-password"
)

// UUID is the one user's identifier.
var UUID = [16]byte{0x9c, 0x3a, 0x17, 0xd4, 0x5b, 0x2e, 0x4f, 0x80, 0xa1, 0x66, 0x0d, 0x73, 0xe2, 0x4b, 0x91, 0xcf}

func UUIDString() string {
	u := UUID
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// Options shape the server's inbound.
type Options struct {
	Congestion string // sing-box's congestion_control (the server's sending side), default "cubic"
	ZeroRTT    bool
}

// Server is a running TUIC inbound on 127.0.0.1 with targets behind it.
type Server struct {
	Port int
	Pin  string // SHA-256 of the certificate (hex); its name is ServerName
	Log  *syncBuffer

	// Targets on 127.0.0.1: a TCP echo, a TCP bulk server (see Bulk), UDP echoes (two ports), and a UDP service that
	// answers with the source address it saw.
	Echo, Bulk, UDPEcho, UDPEcho2, UDPWho int
}

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// Start launches the server; everything stops with the test.
func Start(t testing.TB, o Options) *Server {
	t.Helper()
	bin := vlesstest.SingBoxBinary(t)
	if o.Congestion == "" {
		o.Congestion = "cubic"
	}
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: ServerName}, DNSNames: []string{ServerName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	keyDER, _ := x509.MarshalECPrivateKey(key)
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	must(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644))
	must(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600))

	s := &Server{Pin: hex.EncodeToString(sum[:]), Log: &syncBuffer{}}
	s.Echo = tcpServer(t, func(c net.Conn) { _, _ = io.Copy(c, c) })
	s.Bulk = tcpServer(t, bulk)
	s.UDPEcho, s.UDPEcho2 = udpServer(t, false), udpServer(t, false)
	s.UDPWho = udpServer(t, true)
	// A child process cannot inherit this UDP socket. Retry if another process
	// takes the checked port before sing-box binds it; every failed child is reaped.
	deadline := time.Now().Add(30 * time.Second)
	for attempt := 0; attempt < 10; attempt++ {
		s.Port = freeUDPPort(t)
		s.Log = &syncBuffer{}
		cfg := map[string]any{
			"log": map[string]any{"level": logLevel(), "timestamp": true},
			"inbounds": []any{map[string]any{
				"type": "tuic", "tag": "tuic-in", "listen": "127.0.0.1", "listen_port": s.Port,
				"users":              []any{map[string]any{"name": "u", "uuid": UUIDString(), "password": Password}},
				"congestion_control": o.Congestion, "auth_timeout": "5s", "zero_rtt_handshake": o.ZeroRTT, "heartbeat": "10s",
				"tls": map[string]any{"enabled": true, "server_name": ServerName, "alpn": []string{"h3"}, "certificate_path": certPath, "key_path": keyPath},
			}},
			"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
			"route":     map[string]any{"final": "direct"},
		}
		raw, _ := json.Marshal(cfg)
		cfgPath := filepath.Join(dir, "server.json")
		must(t, os.WriteFile(cfgPath, raw, 0o600))
		cmd := exec.Command(bin, "run", "-c", cfgPath)
		log := s.Log
		cmd.Stdout, cmd.Stderr = log, log
		if err := cmd.Start(); err != nil {
			t.Fatalf("start the sing-box server: %v", err)
		}
		exited := make(chan struct{})
		go func() { _ = cmd.Wait(); close(exited) }()
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			<-exited
			if t.Failed() {
				t.Logf("sing-box server output:\n%s", log.String())
			}
		})
		portTaken := false
		for !strings.Contains(log.String(), "sing-box started") {
			select {
			case <-exited:
				if strings.Contains(log.String(), "address already in use") {
					portTaken = true
				} else {
					t.Fatalf("the sing-box server exited at start:\n%s", log.String())
				}
			default:
			}
			if time.Now().After(deadline) {
				t.Fatalf("the sing-box server did not start:\n%s", log.String())
			}
			if portTaken {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !portTaken {
			time.Sleep(200 * time.Millisecond)
			return s
		}
	}
	t.Fatal("the sing-box server could not acquire a low UDP port after 10 attempts")
	return s
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func freeUDPPort(t testing.TB) int {
	t.Helper()
	pc, err := vlesstest.ListenPacketLow("udp4", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func tcpServer(t testing.TB, handle func(net.Conn)) int {
	t.Helper()
	ln, err := vlesstest.ListenLow("tcp4", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handle(c) }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// bulk serves the speed tests: the first byte is 'D' (the server sends N bytes) or 'U' (the server reads N bytes and
// answers one byte), N in the next eight bytes, big endian.
func bulk(c net.Conn) {
	var h [9]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return
	}
	var n int64
	for _, b := range h[1:] {
		n = n<<8 | int64(b)
	}
	switch h[0] {
	case 'D':
		chunk := make([]byte, 64<<10)
		for n > 0 {
			k := int64(len(chunk))
			if k > n {
				k = n
			}
			if _, err := c.Write(chunk[:k]); err != nil {
				return
			}
			n -= k
		}
	case 'U':
		if _, err := io.CopyN(io.Discard, c, n); err == nil {
			_, _ = c.Write([]byte{1})
		}
	}
}

// udpServer answers every datagram with the same bytes, or with the sender's address when who is set.
func udpServer(t testing.TB, who bool) int {
	t.Helper()
	pc, err := vlesstest.ListenPacketLow("udp4", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go echoLoop(pc, who)
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func echoLoop(pc net.PacketConn, who bool) {
	buf := make([]byte, 64<<10)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if who {
			_, _ = pc.WriteTo([]byte(from.String()), from)
		} else {
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}
}

func logLevel() string {
	if v := os.Getenv("APPROUTE_SINGBOX_LOG"); v != "" {
		return v
	}
	return "info"
}
