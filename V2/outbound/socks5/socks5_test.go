package socks5

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

// server is a small SOCKS5 server for the tests: it connects for real (CONNECT) and relays datagrams (UDP ASSOCIATE).
type server struct {
	t        *testing.T
	ln       net.Listener
	user     string
	pass     string
	bindIP   net.IP // what UDP ASSOCIATE answers; nil is 0.0.0.0
	replyErr byte   // CONNECT answers this code when set
	udpRelay *net.UDPConn
	mu       sync.Mutex
	seen     []string // destinations asked for
}

func startServer(t *testing.T, user, pass string, tlsCfg *tls.Config) *server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	s := &server{t: t, ln: ln, user: user, pass: pass}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *server) port() uint16 { return uint16(s.ln.Addr().(*net.TCPAddr).Port) }

func (s *server) destinations() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.seen...)
}

func (s *server) serve(c net.Conn) {
	defer c.Close()
	var h [2]byte
	if _, err := io.ReadFull(c, h[:]); err != nil || h[0] != 5 {
		return
	}
	methods := make([]byte, h[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if s.user != "" {
		if !bytes.Contains(methods, []byte{2}) {
			_, _ = c.Write([]byte{5, 0xff})
			return
		}
		_, _ = c.Write([]byte{5, 2})
		var v [2]byte
		if _, err := io.ReadFull(c, v[:1]); err != nil {
			return
		}
		u := make([]byte, 1)
		_, _ = io.ReadFull(c, u)
		user := make([]byte, u[0])
		_, _ = io.ReadFull(c, user)
		p := make([]byte, 1)
		_, _ = io.ReadFull(c, p)
		pass := make([]byte, p[0])
		_, _ = io.ReadFull(c, pass)
		if string(user) != s.user || string(pass) != s.pass {
			_, _ = c.Write([]byte{1, 1})
			return
		}
		_, _ = c.Write([]byte{1, 0})
	} else {
		_, _ = c.Write([]byte{5, 0})
	}
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return
	}
	a, err := readAddr(c, req[3])
	if err != nil {
		return
	}
	dst := a.host
	if a.ip.IsValid() {
		dst = a.ip.String()
	}
	s.mu.Lock()
	s.seen = append(s.seen, net.JoinHostPort(dst, itoa(int(a.port))))
	s.mu.Unlock()
	switch req[1] {
	case cmdConnect:
		if s.replyErr != 0 {
			_, _ = c.Write([]byte{5, s.replyErr, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		up, err := net.Dial("tcp", net.JoinHostPort(strings.Replace(dst, "echo.invalid", "127.0.0.1", 1), itoa(int(a.port))))
		if err != nil {
			_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		defer up.Close()
		_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
		_, _ = io.Copy(c, up)
	case cmdUDP:
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return
		}
		defer pc.Close()
		bind := s.bindIP
		if bind == nil {
			bind = net.IPv4zero
		}
		port := pc.LocalAddr().(*net.UDPAddr).Port
		_, _ = c.Write(append([]byte{5, 0, 0, 1}, append(bind.To4(), byte(port>>8), byte(port))...))
		go s.relay(pc)
		_, _ = io.Copy(io.Discard, c) // the association lives as long as this connection
	}
}

// relay forwards the client's datagrams to their destination and wraps the answers.
func (s *server) relay(pc *net.UDPConn) {
	out, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return
	}
	defer out.Close()
	var client *net.UDPAddr
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := out.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pkt := append([]byte{0, 0, 0, 1}, from.IP.To4()...)
			pkt = append(pkt, byte(from.Port>>8), byte(from.Port))
			pkt = append(pkt, buf[:n]...)
			if client != nil {
				_, _ = pc.WriteToUDP(pkt, client)
			}
		}
	}()
	buf := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		client = from
		r := bytes.NewReader(buf[3:n])
		var at [1]byte
		_, _ = r.Read(at[:])
		a, err := readAddr(r, at[0])
		if err != nil {
			continue
		}
		rest := buf[n-r.Len() : n]
		dst := &net.UDPAddr{IP: net.IP(a.ip.AsSlice()), Port: int(a.port)}
		_, _ = out.WriteToUDP(rest, dst)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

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

func udpEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], from)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr)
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

func TestConnectWithoutAndWithCredentials(t *testing.T) {
	echoPort := echo(t)
	for _, tc := range []struct{ name, user, pass string }{{"anonymous", "", ""}, {"credentials", "alice", "secret"}} {
		t.Run(tc.name, func(t *testing.T) {
			s := startServer(t, tc.user, tc.pass, nil)
			o := newNode(t, Config{Port: s.port(), Username: tc.user, Password: tc.pass})
			c, err := o.DialTCP(context.Background(), "127.0.0.1", echoPort)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			roundTrip(t, c, "hello")
			// A name goes to the server as a name, for the server to resolve.
			c2, err := o.DialTCP(context.Background(), "echo.invalid", echoPort)
			if err != nil {
				t.Fatal(err)
			}
			defer c2.Close()
			roundTrip(t, c2, "named")
			if d := s.destinations(); len(d) != 2 || !strings.HasPrefix(d[1], "echo.invalid:") {
				t.Fatalf("destinations %v", d)
			}
		})
	}
}

func TestWrongCredentialsAndRefusals(t *testing.T) {
	s := startServer(t, "alice", "secret", nil)
	o := newNode(t, Config{Port: s.port(), Username: "alice", Password: "wrong"})
	if _, err := o.DialTCP(context.Background(), "127.0.0.1", 80); err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("wrong password: %v", err)
	}
	if strings.Contains(errString(o), "wrong") {
		t.Fatal("the password is in an error")
	}
	// A server that requires credentials the node does not have.
	o = newNode(t, Config{Port: s.port()})
	if _, err := o.DialTCP(context.Background(), "127.0.0.1", 80); err == nil || !strings.Contains(err.Error(), "no acceptable") {
		t.Fatalf("no credentials: %v", err)
	}
	// The server refuses the request.
	s2 := startServer(t, "", "", nil)
	s2.replyErr = 2
	o = newNode(t, Config{Port: s2.port()})
	if _, err := o.DialTCP(context.Background(), "127.0.0.1", 80); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("refused: %v", err)
	}
}

func errString(o outbound.Outbound) string {
	_, err := o.DialTCP(context.Background(), "127.0.0.1", 80)
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestContextEndsHandshakeAndCloseStopsDials(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { // accepts and never answers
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
	if _, err := o.DialTCP(ctx, "127.0.0.1", 80); err == nil {
		t.Fatal("dial through a server that never answers succeeded")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
	_ = o.Close()
	if _, err := o.DialTCP(context.Background(), "127.0.0.1", 80); err != outbound.ErrClosed {
		t.Fatalf("after Close: %v", err)
	}
	if _, err := o.ListenUDP(context.Background()); err != outbound.ErrUDPUnsupported {
		t.Fatalf("UDP not configured: %v", err)
	}
}

func TestUDPAssociate(t *testing.T) {
	echoAddr := udpEcho(t)
	s := startServer(t, "alice", "secret", nil)
	o := newNode(t, Config{Port: s.port(), Username: "alice", Password: "secret", UDP: true})
	if !o.SupportsUDP() {
		t.Fatal("SupportsUDP")
	}
	pc, err := o.ListenUDP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	for i, msg := range []string{"one", "two", strings.Repeat("x", 1200)} {
		if _, err := pc.WriteTo([]byte(msg), echoAddr); err != nil {
			t.Fatal(err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 2000)
		n, from, err := pc.ReadFrom(buf)
		if err != nil || string(buf[:n]) != msg || from.String() != echoAddr.String() {
			t.Fatalf("%d: %q from %v: %v", i, buf[:n], from, err)
		}
	}
	// A read deadline ends a read.
	_ = pc.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, _, err := pc.ReadFrom(make([]byte, 10)); err == nil {
		t.Fatal("read without a datagram returned")
	}
	// Closing the association ends a blocked read.
	_ = pc.SetReadDeadline(time.Time{})
	done := make(chan error, 1)
	go func() { _, _, err := pc.ReadFrom(make([]byte, 10)); done <- err }()
	time.Sleep(50 * time.Millisecond)
	_ = pc.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("read returned no error after Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not wake the read")
	}
}

func TestUDPAssociationEndsWithControlConnection(t *testing.T) {
	s := startServer(t, "", "", nil)
	o := newNode(t, Config{Port: s.port(), UDP: true})
	pc, err := o.ListenUDP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	u := pc.(*udpConn)
	_ = u.ctrl.Close() // the control connection goes away
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := pc.ReadFrom(make([]byte, 10)); err == nil || strings.Contains(err.Error(), "i/o timeout") {
		t.Fatalf("the association stayed open: %v", err)
	}
}

func TestBoundAddressFromTheServer(t *testing.T) {
	echoAddr := udpEcho(t)
	s := startServer(t, "", "", nil)
	s.bindIP = net.IPv4(127, 0, 0, 1)
	o := newNode(t, Config{Port: s.port(), UDP: true})
	pc, err := o.ListenUDP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_, _ = pc.WriteTo([]byte("x"), echoAddr)
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := pc.ReadFrom(make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
}

func selfSigned(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "socks.test"}, DNSNames: []string{"socks.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, hex.EncodeToString(sum[:])
}

func TestOverTLS(t *testing.T) {
	cert, pin := selfSigned(t)
	echoPort := echo(t)
	s := startServer(t, "", "", &tls.Config{Certificates: []tls.Certificate{cert}})

	// An untrusted certificate fails; skipping the check, or pinning it, works.
	o := newNode(t, Config{Port: s.port(), TLS: true})
	if _, err := o.DialTCP(context.Background(), "127.0.0.1", echoPort); err == nil {
		t.Fatal("an untrusted certificate was accepted")
	}
	for name, cfg := range map[string]Config{
		"skip": {TLS: true, SkipVerify: true},
		"pin":  {TLS: true, ServerName: "socks.test", PinSHA256: pin},
	} {
		cfg.Port = s.port()
		o := newNode(t, cfg)
		c, err := o.DialTCP(context.Background(), "127.0.0.1", echoPort)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		roundTrip(t, c, "tls")
		_ = c.Close()
	}
	o = newNode(t, Config{Port: s.port(), TLS: true, PinSHA256: strings.Repeat("00", 32)})
	if _, err := o.DialTCP(context.Background(), "127.0.0.1", echoPort); err == nil {
		t.Fatal("a wrong pin was accepted")
	}
}

func TestConfigErrors(t *testing.T) {
	for name, cfg := range map[string]Config{
		"no server": {Port: 1}, "no port": {Server: "x"}, "bad pin": {Server: "x", Port: 1, TLS: true, PinSHA256: "zz"},
		"long user": {Server: "x", Port: 1, Username: strings.Repeat("u", 256)},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A server name with two addresses: the relay is at the address the control connection reached, not the first one a
// fresh lookup returns.
func TestUnspecifiedBindUsesTheControlConnectionsAddress(t *testing.T) {
	echoAddr := udpEcho(t)
	s := startServer(t, "", "", nil) // answers 0.0.0.0, relays on 127.0.0.1
	o, err := New(Config{
		Server: "two.example", Port: s.port(), UDP: true,
		Dialer: outbound.Dialer{
			Resolve: func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.1")}, nil
			},
			// The second address is the one that answers.
			DialTCP: func(ctx context.Context, address string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(s.port()))))
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	pc, err := o.ListenUDP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if relay := pc.(*udpConn).relay.IP.String(); relay != "127.0.0.1" {
		t.Fatalf("relay at %s, want the control connection's 127.0.0.1", relay)
	}
	_, _ = pc.WriteTo([]byte("x"), echoAddr)
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := pc.ReadFrom(make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
}

// Behind a chain entry the control connection's address is the entry's, not one of the server's: the server's own first
// address is used, as before.
func TestUnspecifiedBindBehindAChainEntryUsesTheServersAddress(t *testing.T) {
	s := startServer(t, "", "", nil) // answers 0.0.0.0
	o, err := New(Config{
		Server: "two.example", Port: s.port(), UDP: true,
		Dialer: outbound.Dialer{
			Resolve: func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.3")}, nil
			},
			// Whatever answers (the entry, here 127.0.0.1) is not an address of the server.
			DialTCP: func(ctx context.Context, address string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(s.port()))))
			},
			ListenPacket: func(ctx context.Context, server netip.AddrPort) (net.PacketConn, error) {
				return net.ListenPacket("udp4", "127.0.0.1:0")
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	pc, err := o.ListenUDP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if relay := pc.(*udpConn).relay.IP.String(); relay != "127.0.0.2" {
		t.Fatalf("relay at %s, want the server's first address 127.0.0.2", relay)
	}
}
