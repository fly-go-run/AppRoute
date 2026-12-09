// Package hy2test runs a Hysteria 2 server (the upstream server package, MIT) on loopback for tests and benchmarks of
// the Hysteria 2 outbounds. Nothing outside tests imports it.
package hy2test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"

	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/obfs"
)

// Options configure a server; the zero value is a server with password "pw" that carries TCP and UDP.
type Options struct {
	OnTCP, OnUDP func()
	Password     string
	Obfs         string // "" or "salamander"
	ObfsPassword string
	DisableUDP   bool
	// IgnoreClientBandwidth makes the server ask clients for BBR; otherwise a client that knows its speed sends at
	// that speed (Brutal).
	IgnoreClientBandwidth bool
	// Addr is the address to listen on, default a free low loopback port.
	Addr *net.UDPAddr
}

// Server is a running server.
type Server struct {
	onTCP, onUDP func()
	Addr         *net.UDPAddr
	Password     string
	PinSHA256    string // hex SHA-256 of the server certificate
	Handshakes   atomic.Int32
	Conn         net.PacketConn
	srv          server.Server
	done         chan struct{}
	closeOnce    sync.Once
	ObfsPassword string
	kick         atomic.Bool
}

// Kick makes the server drop the client's session at the next traffic it sees (the server closes the QUIC connection,
// as a restarting server or an expired credential would).
func (s *Server) Kick() { s.kick.Store(true) }

// Unkick lets new traffic through again.
func (s *Server) Unkick() { s.kick.Store(false) }

// Start listens on 127.0.0.1 and serves until the test ends.
func Start(t testing.TB, o Options) *Server {
	t.Helper()
	if o.Password == "" {
		o.Password = "pw"
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	var udp *net.UDPConn
	if o.Addr == nil || o.Addr.Port == 0 {
		host := "127.0.0.1"
		if o.Addr != nil {
			host = o.Addr.IP.String()
			if len(o.Addr.IP) == 0 {
				host = ""
			}
		}
		var pc net.PacketConn
		pc, err = vlesstest.ListenPacketLow("udp4", host)
		if err == nil {
			udp = pc.(*net.UDPConn)
		}
	} else {
		udp, err = net.ListenUDP("udp4", o.Addr)
	}
	if err != nil {
		t.Fatal(err)
	}
	_ = udp.SetReadBuffer(4 << 20)
	_ = udp.SetWriteBuffer(4 << 20)
	var conn net.PacketConn = udp
	if o.Obfs == "salamander" {
		if conn, err = obfs.WrapPacketConnSalamander(udp, []byte(o.ObfsPassword)); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{onTCP: o.OnTCP, onUDP: o.OnUDP, Addr: udp.LocalAddr().(*net.UDPAddr), Password: o.Password, PinSHA256: hex.EncodeToString(sum[:]), Conn: conn, ObfsPassword: o.ObfsPassword, done: make(chan struct{})}
	srv, err := server.NewServer(&server.Config{
		TLSConfig:             server.TLSConfig{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}},
		Conn:                  conn,
		Authenticator:         auth{pw: o.Password},
		EventLogger:           events{s},
		TrafficLogger:         traffic{s},
		DisableUDP:            o.DisableUDP,
		IgnoreClientBandwidth: o.IgnoreClientBandwidth,
	})
	if err != nil {
		t.Fatal(err)
	}
	s.srv = srv
	go func() { _ = srv.Serve(); close(s.done) }()
	t.Cleanup(s.Close)
	return s
}

// Close stops the server.
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		_ = s.srv.Close()
		_ = s.Conn.Close()
	})
}

type auth struct{ pw string }

func (a auth) Authenticate(_ net.Addr, pw string, _ uint64) (bool, string) { return pw == a.pw, "u" }

type events struct{ s *Server }

func (e events) Connect(net.Addr, string, uint64) { e.s.Handshakes.Add(1) }
func (events) Disconnect(net.Addr, string, error) {}
func (e events) TCPRequest(net.Addr, string, string) {
	if e.s.onTCP != nil {
		e.s.onTCP()
	}
}
func (events) TCPError(net.Addr, string, string, error) {}
func (e events) UDPRequest(net.Addr, string, uint32, string) {
	if e.s.onUDP != nil {
		e.s.onUDP()
	}
}
func (events) UDPError(net.Addr, string, uint32, error) {}

// Forward listens on n UDP ports on loopback and forwards what arrives on any of them to the server's port (and the
// answers back), so a client that hops between ports reaches one server. It returns the ports; the server sees a
// different source port per client socket and ingress port.
func Forward(t testing.TB, to *net.UDPAddr, n int) []uint16 {
	t.Helper()
	ports := make([]uint16, 0, n)
	for i := 0; i < n; i++ {
		pc, err := vlesstest.ListenPacketLow("udp4", "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		in := pc.(*net.UDPConn)
		t.Cleanup(func() { _ = in.Close() })
		ports = append(ports, uint16(in.LocalAddr().(*net.UDPAddr).Port))
		go forward(in, to)
	}
	return ports
}

func forward(in *net.UDPConn, to *net.UDPAddr) {
	var mu sync.Mutex
	up := map[string]*net.UDPConn{}
	buf := make([]byte, 2048)
	for {
		n, from, err := in.ReadFromUDP(buf)
		if err != nil {
			mu.Lock()
			for _, c := range up {
				_ = c.Close()
			}
			mu.Unlock()
			return
		}
		mu.Lock()
		c := up[from.String()]
		if c == nil {
			if c, err = net.DialUDP("udp4", nil, to); err != nil {
				mu.Unlock()
				continue
			}
			up[from.String()] = c
			go func(c *net.UDPConn, from *net.UDPAddr) {
				b := make([]byte, 2048)
				for {
					n, err := c.Read(b)
					if err != nil {
						return
					}
					_, _ = in.WriteToUDP(b[:n], from)
				}
			}(c, from)
		}
		mu.Unlock()
		_, _ = c.Write(buf[:n])
	}
}

// Echo serves a TCP echo and a UDP echo on the same loopback port and returns it.
func Echo(t testing.TB) (port int) {
	t.Helper()
	l, u, err := vlesstest.ListenEchoLow()
	if err != nil {
		t.Fatal(err)
	}
	port = l.Addr().(*net.TCPAddr).Port
	t.Cleanup(func() { _ = l.Close(); _ = u.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 64<<10)
				for {
					n, err := c.Read(b)
					if n > 0 {
						if _, werr := c.Write(b[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	go func() {
		b := make([]byte, 4096)
		for {
			n, from, err := u.ReadFromUDP(b)
			if err != nil {
				return
			}
			_, _ = u.WriteToUDP(b[:n], from)
		}
	}()
	return port
}

type traffic struct{ s *Server }

func (t traffic) LogTraffic(string, uint64, uint64) bool         { return !t.s.kick.Load() }
func (traffic) LogOnlineState(string, bool)                      {}
func (traffic) TraceStream(server.HyStream, *server.StreamStats) {}
func (traffic) UntraceStream(server.HyStream)                    {}

// Bulk serves a TCP target for throughput runs on loopback. A client sends a mode byte and a big-endian byte count:
// 'D' makes it send that many bytes and close, 'U' makes it read that many and answer with one byte.
func Bulk(t testing.TB) (port int) {
	t.Helper()
	l, err := vlesstest.ListenLow("tcp4", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var hdr [9]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					return
				}
				n := int64(binary.BigEndian.Uint64(hdr[1:]))
				switch hdr[0] {
				case 'D':
					_, _ = io.CopyN(c, zeros{}, n)
				case 'U':
					if _, err := io.CopyN(io.Discard, c, n); err == nil {
						_, _ = c.Write([]byte{1})
					}
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }
