package httpproxy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

// proxy is a small CONNECT proxy for the tests; it records each request's headers.
type proxy struct {
	ln      net.Listener
	status  string // the answer's status line after "HTTP/1.1 ", "200 OK" by default
	auth    string // required Proxy-Authorization, "" for none
	early   string // sent right behind the 200, before the client says anything
	mu      sync.Mutex
	targets []string
	headers []textproto.MIMEHeader
}

func startProxy(t *testing.T, tlsCfg *tls.Config) *proxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	p := &proxy{ln: ln, status: "200 Connection established"}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.serve(c)
		}
	}()
	return p
}

func (p *proxy) port() uint16 { return uint16(p.ln.Addr().(*net.TCPAddr).Port) }

func (p *proxy) serve(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	tp := textproto.NewReader(br)
	line, err := tp.ReadLine()
	if err != nil {
		return
	}
	hdr, err := tp.ReadMIMEHeader()
	if err != nil {
		return
	}
	parts := strings.Fields(line)
	p.mu.Lock()
	p.targets = append(p.targets, parts[1])
	p.headers = append(p.headers, hdr)
	p.mu.Unlock()
	if p.auth != "" && hdr.Get("Proxy-Authorization") != p.auth {
		_, _ = c.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n"))
		return
	}
	if !strings.HasPrefix(p.status, "200") {
		_, _ = c.Write([]byte("HTTP/1.1 " + p.status + "\r\n\r\n"))
		return
	}
	up, err := net.Dial("tcp", strings.Replace(parts[1], "echo.invalid", "127.0.0.1", 1))
	if err != nil {
		_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer up.Close()
	_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\nVia: test\r\n\r\n" + p.early))
	go func() { _, _ = io.Copy(up, br); _ = up.Close() }()
	_, _ = io.Copy(c, up)
}

func (p *proxy) last() (string, textproto.MIMEHeader) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.targets[len(p.targets)-1], p.headers[len(p.headers)-1]
}

func echo(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

func newNode(t *testing.T, cfg Config) outbound.Outbound {
	t.Helper()
	cfg.Server = "127.0.0.1"
	o, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = o.Close() })
	return o
}

func roundTrip(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != msg {
		t.Fatalf("echo: %q %v", got, err)
	}
}

func TestConnectAuthAndHeaders(t *testing.T) {
	echoPort := echo(t)
	p := startProxy(t, nil)
	p.auth = "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:secret"))
	o := newNode(t, Config{Port: p.port(), Username: "alice", Password: "secret", Headers: map[string]string{"X-Carrier": "free", "user-agent": "custom/1"}})
	c, err := o.DialTCP(context.Background(), "echo.invalid", echoPort)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c, "hello")
	target, h := p.last()
	if !strings.HasPrefix(target, "echo.invalid:") || h.Get("Host") != target || h.Get("X-Carrier") != "free" || h.Get("User-Agent") != "custom/1" || h.Get("Proxy-Connection") != "Keep-Alive" {
		t.Fatalf("request: target %q headers %v", target, h)
	}
	// An IPv6 literal keeps its brackets in the target.
	if _, err := o.DialTCP(context.Background(), "::1", 9); err == nil {
		t.Fatal("dial to a closed port succeeded")
	}
	if target, _ := p.last(); target != "[::1]:9" {
		t.Fatalf("IPv6 target %q", target)
	}
}

func TestConfiguredHostHeaderReplacesTheTargets(t *testing.T) {
	echoPort := echo(t)
	p := startProxy(t, nil)
	o := newNode(t, Config{Port: p.port(), Headers: map[string]string{"Host": "wap.example"}})
	c, err := o.DialTCP(context.Background(), "127.0.0.1", echoPort)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, h := p.last(); h.Get("Host") != "wap.example" {
		t.Fatalf("Host %q", h.Get("Host"))
	}
}

func TestRefusals(t *testing.T) {
	p := startProxy(t, nil)
	p.auth = "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:secret"))
	o := newNode(t, Config{Port: p.port(), Username: "alice", Password: "wrong"})
	if _, err := o.DialTCP(context.Background(), "127.0.0.1", 80); err == nil || err.Error() != "HTTP need auth" {
		t.Fatalf("407: %v", err)
	}
	for status, want := range map[string]string{"405 Method Not Allowed": "not allowed", "503 Service Unavailable": "503", "403 Forbidden": "403"} {
		p := startProxy(t, nil)
		p.status = status
		o := newNode(t, Config{Port: p.port()})
		if _, err := o.DialTCP(context.Background(), "127.0.0.1", 80); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", status, err)
		}
	}
}

func TestServerSpeaksFirstIsNotLost(t *testing.T) {
	// The banner of the target can arrive in the packet that carries the 200.
	p := startProxy(t, nil)
	p.early = "220 hello\r\n"
	echoPort := echo(t)
	o := newNode(t, Config{Port: p.port()})
	c, err := o.DialTCP(context.Background(), "127.0.0.1", echoPort)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, len("220 hello\r\n"))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "220 hello\r\n" {
		t.Fatalf("banner: %q %v", got, err)
	}
	roundTrip(t, c, "after")
}

func TestContextEndsHandshake(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	o := newNode(t, Config{Port: uint16(ln.Addr().(*net.TCPAddr).Port)})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := o.DialTCP(ctx, "127.0.0.1", 80); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("err %v after %v", err, time.Since(start))
	}
	_ = o.Close()
	if _, err := o.DialTCP(context.Background(), "127.0.0.1", 80); err != outbound.ErrClosed {
		t.Fatalf("after Close: %v", err)
	}
	if o.SupportsUDP() {
		t.Fatal("an HTTP proxy carries no UDP")
	}
	if _, err := o.ListenUDP(context.Background()); err != outbound.ErrUDPUnsupported {
		t.Fatal(err)
	}
}

func TestOverTLS(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "proxy.test"}, DNSNames: []string{"proxy.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	sum := sha256.Sum256(der)
	p := startProxy(t, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	echoPort := echo(t)

	if _, err := newNode(t, Config{Port: p.port(), TLS: true}).DialTCP(context.Background(), "127.0.0.1", echoPort); err == nil {
		t.Fatal("an untrusted certificate was accepted")
	}
	for name, cfg := range map[string]Config{
		"skip": {TLS: true, SkipVerify: true},
		"pin":  {TLS: true, ServerName: "proxy.test", PinSHA256: hex.EncodeToString(sum[:])},
	} {
		cfg.Port = p.port()
		c, err := newNode(t, cfg).DialTCP(context.Background(), "127.0.0.1", echoPort)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		roundTrip(t, c, "tls")
		_ = c.Close()
	}
}

func TestConfigErrors(t *testing.T) {
	for name, cfg := range map[string]Config{
		"no server": {Port: 1}, "no port": {Server: "x"}, "bad pin": {Server: "x", Port: 1, TLS: true, PinSHA256: "zz"},
		"header injection": {Server: "x", Port: 1, Headers: map[string]string{"X": "a\r\nEvil: 1"}},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
