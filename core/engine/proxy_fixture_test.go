package engine

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

// External interoperability servers are separate processes; their code never links into the core or test binary.
type fixtureLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *fixtureLog) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(b)
}
func (l *fixtureLog) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }
func startExternalServer(t *testing.T, inbound map[string]any, port int) {
	t.Helper()
	cfg := map[string]any{"log": map[string]any{"level": "error"}, "inbounds": []any{inbound}, "outbounds": []any{map[string]any{"type": "direct"}}}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "server.json")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(vlesstest.SingBoxBinary(t), "run", "-c", path)
	out := &fixtureLog{}
	cmd.Stdout = out
	cmd.Stderr = out
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill(); <-done })
	deadline := time.Now().Add(10 * time.Second)
	for {
		c, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond)
		if e == nil {
			c.Close()
			return
		}
		select {
		case e := <-done:
			done <- e
			t.Fatalf("server exited: %v %s", e, out.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("server not ready: %s", out.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

type countingTunnel struct{ n *atomic.Int32 }

func localProxyServer(t *testing.T, typ string, secure bool) int {
	return localProxyServerWith(t, typ, secure, countingTunnel{})
}
func localProxyServerWith(t *testing.T, typ string, secure bool, counter countingTunnel) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if secure {
		// Use the same local self-signed certificate fixture as Reality's destination.
		cert := proxyFixtureCertificate(t)
		l = tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	}
	t.Cleanup(func() { l.Close() })
	var udp *net.UDPConn
	if typ == "socks5" {
		udp, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { udp.Close() })
		go func() {
			buf := make([]byte, 65535)
			for {
				n, src, e := udp.ReadFromUDP(buf)
				if e != nil {
					return
				}
				packet := append([]byte(nil), buf[:n]...)
				go func() {
					if len(packet) < 4 || packet[2] != 0 {
						return
					}
					r := bufio.NewReader(strings.NewReader(string(packet[3:])))
					dst, e := fixtureSOCKSAddress(r)
					if e != nil {
						return
					}
					data, _ := io.ReadAll(r)
					up, e := net.Dial("udp", dst)
					if e != nil {
						return
					}
					defer up.Close()
					up.SetDeadline(time.Now().Add(3 * time.Second))
					up.Write(data)
					reply := make([]byte, 65535)
					n, e := up.Read(reply)
					if e == nil {
						header := packet[:len(packet)-len(data)]
						udp.WriteToUDP(append(header, reply[:n]...), src)
					}
				}()
			}
		}()
	}
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(30 * time.Second))
				r := bufio.NewReader(c)
				var target string
				if typ == "http" {
					req, e := http.ReadRequest(r)
					if e != nil {
						return
					}
					if req.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("alice:secret")) {
						io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
						return
					}
					if req.Method != "CONNECT" {
						return
					}
					target = req.Host
				} else {
					h := make([]byte, 2)
					if _, e := io.ReadFull(r, h); e != nil || h[0] != 5 {
						return
					}
					methods := make([]byte, int(h[1]))
					if _, e := io.ReadFull(r, methods); e != nil {
						return
					}
					c.Write([]byte{5, 2})
					if _, e := io.ReadFull(r, h); e != nil || h[0] != 1 {
						return
					}
					user := make([]byte, int(h[1]))
					io.ReadFull(r, user)
					n, e := r.ReadByte()
					if e != nil {
						return
					}
					pass := make([]byte, int(n))
					io.ReadFull(r, pass)
					if string(user) != "alice" || string(pass) != "secret" {
						c.Write([]byte{1, 1})
						return
					}
					c.Write([]byte{1, 0})
					head := make([]byte, 3)
					if _, e := io.ReadFull(r, head); e != nil || head[0] != 5 {
						return
					}
					target, e = fixtureSOCKSAddress(r)
					if e != nil {
						return
					}
					if head[1] == 3 {
						c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)})
						io.Copy(io.Discard, r)
						return
					}
					if head[1] != 1 {
						return
					}
				}
				up, e := net.Dial("tcp", target)
				if e != nil {
					return
				}
				defer up.Close()
				if counter.n != nil {
					counter.n.Add(1)
				}
				if typ == "http" {
					io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				} else {
					c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
				}
				go func() {
					io.Copy(up, r)
					if cw, ok := up.(interface{ CloseWrite() error }); ok {
						cw.CloseWrite()
					}
				}()
				io.Copy(c, up)
			}()
		}
	}()
	return port
}
func fixtureSOCKSAddress(r *bufio.Reader) (string, error) {
	atyp, e := r.ReadByte()
	if e != nil {
		return "", e
	}
	var host string
	switch atyp {
	case 1, 4:
		n := 4
		if atyp == 4 {
			n = 16
		}
		b := make([]byte, n)
		if _, e = io.ReadFull(r, b); e != nil {
			return "", e
		}
		host = net.IP(b).String()
	case 3:
		n, e := r.ReadByte()
		if e != nil {
			return "", e
		}
		b := make([]byte, n)
		if _, e = io.ReadFull(r, b); e != nil {
			return "", e
		}
		host = string(b)
	default:
		return "", fmt.Errorf("bad address")
	}
	var p [2]byte
	if _, e = io.ReadFull(r, p[:]); e != nil {
		return "", e
	}
	return net.JoinHostPort(host, fmt.Sprint(binary.BigEndian.Uint16(p[:]))), nil
}

func proxyFixtureCertificate(t *testing.T) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: rl1SNI}, DNSNames: []string{rl1SNI},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
