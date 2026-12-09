// Package vlesstest is the fixture of the VLESS tests: an Xray server (the real peer of our client) with the
// inbounds a node can use, and the targets behind it, all on 127.0.0.1. It is a package of the V2 module so that the
// core's tests can use it too; it imports the standard library only (the Xray server is built from its own module
// under xrayserver/ and run as a separate process, because it links an LGPL library the V2 module must not).
//
// A test that cannot get its environment fails, with the command that prepares it; it never skips.
package vlesstest

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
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
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// serverWarmUp is the time the Xray server is given after it says it started.
const serverWarmUp = 250 * time.Millisecond

const (
	// UUID is the user every inbound accepts.
	UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
	// ShortID is the Reality short id.
	ShortID = "abcd1234"
	// TrojanPassword is the Trojan inbound's password.
	TrojanPassword = "trojan-test-password"
	// ServerName is the name the Reality dest site and the TLS inbound's certificate carry.
	ServerName = "dest.local"
	// ServerEnv names the variable that points at a prebuilt Xray server binary instead of building one.
	ServerEnv = "APPROUTE_XRAY_SERVER"
	// SingBoxEnv is the same for the sing-box server (singbox.go).
	SingBoxEnv = "APPROUTE_SINGBOX_SERVER"
)

// Env is a running fixture.
type Env struct {
	// Addresses ("127.0.0.1:port") of the Xray server's inbounds. Vision inbounds require the flow, the others refuse it.
	RealityVision, RealityPlain, TLSVision, TLSPlain, TCPPlain string

	PublicKey string // Reality public key (base64url)
	Pin       string // SHA-256 of the TLS inbound's certificate (hex)

	// Targets behind the server, plain TCP and the same behind TLS 1.3 (what Vision switches to direct copy for).
	// Echo answers what it is sent. Banner says "banner\n" first, then echoes (a server that speaks first).
	// Delayed reads 5 bytes, waits 300 ms and answers "reply" (what a client that half-closes right after its request
	// gets: Xray does not pass a half-close on to the target, it ends the stream one second after the uplink ends).
	// Bulk takes a 9-byte request:
	// 'D' and a big-endian size sends that many bytes then closes; 'U' and a size reads that many and answers one byte.
	Echo, Banner, Delayed, Bulk, EchoTLS, BulkTLS int
	UDPEcho, UDPEcho2                             int // UDP echoes on two ports (127.0.0.1)
	// UDPEcho6 echoes on [::1]. UDPEchoDual echoes on 127.0.0.1 and [::1] at the same port, so that a name that
	// resolves to either (localhost) reaches it. UDPWho and UDPWho2 answer every datagram with the address it came from
	// ("ip:port" text), which is how a test sees the server-side socket of an association.
	UDPEcho6, UDPEchoDual, UDPWho, UDPWho2 int

	// SS maps a Shadowsocks method to the address of its inbound (TCP and UDP, V2-R8a); the password is SSPassword(method).
	// TrojanTLS is a Trojan inbound under TLS (password TrojanPassword), VMessTCP and VMessTLS are VMess inbounds (user
	// UUID).
	SS                 map[string]string
	TrojanTLS          string
	VMessTCP, VMessTLS string
	// DestPort is the TLS 1.3 site Reality borrows its handshake from (the certificate a stranger sees).
	DestPort int

	// Log is what the Xray server printed.
	Log *syncBuffer
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// Start builds (once per machine and server version) and starts the fixture; everything stops with the test.
func Start(t testing.TB) *Env {
	t.Helper()
	bin := serverBinary(t)
	e := &Env{Log: &syncBuffer{}}
	dir := t.TempDir()
	reserved := &portReservations{}
	defer reserved.release()

	certDER, key := selfSigned(ServerName)
	pin := sha256.Sum256(certDER)
	e.Pin = hex.EncodeToString(pin[:])
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writePEM(t, certPath, "CERTIFICATE", certDER, 0o644)
	keyDER, _ := x509.MarshalECPrivateKey(key)
	writePEM(t, keyPath, "EC PRIVATE KEY", keyDER, 0o600)

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	e.PublicKey = base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	privateKey := base64.RawURLEncoding.EncodeToString(priv.Bytes())

	inner := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{certDER}, PrivateKey: key}}, MinVersion: tls.VersionTLS13}
	e.DestPort = serve(t, tlsListener(t, inner), func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	e.Echo = serve(t, tcpListener(t), func(c net.Conn) { _, _ = io.Copy(c, c) })
	e.Banner = serve(t, tcpListener(t), func(c net.Conn) { _, _ = c.Write([]byte("banner\n")); _, _ = io.Copy(c, c) })
	e.Delayed = serve(t, tcpListener(t), func(c net.Conn) {
		var req [5]byte
		if _, err := io.ReadFull(c, req[:]); err != nil {
			return
		}
		time.Sleep(300 * time.Millisecond)
		_, _ = c.Write([]byte("reply"))
	})
	e.Bulk = serve(t, tcpListener(t), bulk)
	e.EchoTLS = serve(t, tlsListener(t, inner), func(c net.Conn) { _, _ = io.Copy(c, c) })
	e.BulkTLS = serve(t, tlsListener(t, inner), bulk)
	e.UDPEcho, e.UDPEcho2 = udpEcho(t, "udp4", "127.0.0.1"), udpEcho(t, "udp4", "127.0.0.1")
	e.UDPEcho6 = udpEcho(t, "udp6", "::1")
	e.UDPEchoDual = udpEchoDual(t)
	e.UDPWho, e.UDPWho2 = udpWho(t), udpWho(t)

	ports := make([]int, 5)
	ssMethods := SSMethods()
	ssPorts := make([]int, len(ssMethods))
	for i := range ssPorts {
		ssPorts[i] = reserved.udp(t, true) // the inbound listens on both
	}
	extra := []int{reserved.tcp(t), reserved.tcp(t), reserved.tcp(t)} // trojan+tls, vmess, vmess+tls
	for i := range ports {
		ports[i] = reserved.tcp(t)
	}
	user := func(flow string) map[string]any {
		u := map[string]any{"id": UUID}
		if flow != "" {
			u["flow"] = flow
		}
		return u
	}
	inbound := func(port int, flow string, stream map[string]any) map[string]any {
		return map[string]any{
			"listen": "127.0.0.1", "port": port, "protocol": "vless",
			"settings":       map[string]any{"clients": []any{user(flow)}, "decryption": "none"},
			"streamSettings": stream,
		}
	}
	reality := map[string]any{"network": "tcp", "security": "reality", "realitySettings": map[string]any{
		"dest": fmt.Sprintf("127.0.0.1:%d", e.DestPort), "serverNames": []string{ServerName},
		"privateKey": privateKey, "shortIds": []string{ShortID},
	}}
	tlsStream := map[string]any{"network": "tcp", "security": "tls", "tlsSettings": map[string]any{
		"serverName":   ServerName,
		"certificates": []any{map[string]any{"certificateFile": certPath, "keyFile": keyPath}},
	}}
	inbounds := []any{
		inbound(ports[0], "xtls-rprx-vision", reality),
		inbound(ports[1], "", reality),
		inbound(ports[2], "xtls-rprx-vision", tlsStream),
		inbound(ports[3], "", tlsStream),
		inbound(ports[4], "", map[string]any{"network": "tcp", "security": "none"}),
	}
	for i, m := range ssMethods {
		inbounds = append(inbounds, map[string]any{
			"listen": "127.0.0.1", "port": ssPorts[i], "protocol": "shadowsocks",
			"settings": map[string]any{"method": m, "password": SSPassword(m), "network": "tcp,udp"},
		})
	}
	inbounds = append(inbounds,
		map[string]any{"listen": "127.0.0.1", "port": extra[0], "protocol": "trojan",
			"settings": map[string]any{"clients": []any{map[string]any{"password": TrojanPassword}}}, "streamSettings": tlsStream},
		map[string]any{"listen": "127.0.0.1", "port": extra[1], "protocol": "vmess",
			"settings": map[string]any{"clients": []any{map[string]any{"id": UUID}}}, "streamSettings": map[string]any{"network": "tcp", "security": "none"}},
		map[string]any{"listen": "127.0.0.1", "port": extra[2], "protocol": "vmess",
			"settings": map[string]any{"clients": []any{map[string]any{"id": UUID}}}, "streamSettings": tlsStream},
	)
	cfg := map[string]any{
		"log":      map[string]any{"loglevel": logLevel()},
		"inbounds": inbounds,
		// Since Xray 26.9 freedom blackholes loopback and private targets unless allowed.
		"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow"}}}}},
	}
	raw, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(dir, "server.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "-c", cfgPath)
	cmd.Stdout, cmd.Stderr = e.Log, e.Log
	reserved.release()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the Xray server: %v", err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-exited
		if t.Failed() && e.Log.String() != "" {
			t.Logf("Xray server output:\n%s", e.Log.String())
		}
	})
	addr := func(p int) string { return fmt.Sprintf("127.0.0.1:%d", p) }
	e.RealityVision, e.RealityPlain, e.TLSVision, e.TLSPlain, e.TCPPlain = addr(ports[0]), addr(ports[1]), addr(ports[2]), addr(ports[3]), addr(ports[4])
	e.SS = map[string]string{}
	for i, m := range ssMethods {
		e.SS[m] = addr(ssPorts[i])
	}
	e.TrojanTLS, e.VMessTCP, e.VMessTLS = addr(extra[0]), addr(extra[1]), addr(extra[2])
	// Ready is when the server says it started, which it does after it listens, plus a moment: a Reality inbound that
	// is connected to in the first fraction of a second after the start does not answer for seconds (Xray 26.9.30 and
	// 26.3.27 alike; found when every first test of a run hung). Not by probing the inbounds with a connection that
	// hangs up either, which does not help.
	deadline := time.Now().Add(15 * time.Second)
	for !strings.Contains(e.Log.String(), "started") {
		select {
		case <-exited:
			t.Fatalf("the Xray server exited at start:\n%s", e.Log.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("the Xray server did not start:\n%s", e.Log.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(serverWarmUp)
	return e
}

// server describes a test-only server program: where its module is (a directory next to this file, a module of its own
// because the server's licence or dependencies must stay out of the V2 module), what to build, and how to point the
// tests at a prebuilt one.
type server struct {
	name string // cache directory prefix
	dir  string // module directory under vlesstest/
	pkg  string // package to build
	tags string // build tags
	env  string // variable naming a prebuilt binary
}

var (
	xrayServer    = server{name: "xray", dir: "xrayserver", pkg: "github.com/xtls/xray-core/main", env: ServerEnv}
	singboxServer = server{name: "singbox", dir: "singboxserver", pkg: "github.com/sagernet/sing-box/cmd/sing-box", tags: "with_quic,with_utls", env: SingBoxEnv}

	buildMu    sync.Mutex
	builtPaths = map[string]string{}
)

// serverBinary is the Xray server executable: $APPROUTE_XRAY_SERVER when set, otherwise built from xrayserver/ into
// the user cache directory (keyed by the module's go.mod and go.sum, so a version change rebuilds).
func serverBinary(t testing.TB) string { t.Helper(); return xrayServer.binary(t) }

func (s server) binary(t testing.TB) string {
	t.Helper()
	if p := os.Getenv(s.env); p != "" {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%s=%s: %v", s.env, p, err)
		}
		return p
	}
	buildMu.Lock()
	defer buildMu.Unlock()
	if p, ok := builtPaths[s.name]; ok {
		return p
	}
	path, err := s.build()
	if err != nil {
		t.Fatalf("cannot get the %s server for the tests: %v\n"+
			"Build it with:  (cd %s && go build -tags %q -o /path/to/%s %s)  and set %s=/path/to/%s",
			s.name, err, "V2/outbound/vless/vlesstest/"+s.dir, s.tags, s.name, s.pkg, s.env, s.name)
	}
	builtPaths[s.name] = path
	return path
}

func (s server) build() (string, error) {
	_, file, _, _ := runtime.Caller(0)
	src := filepath.Join(filepath.Dir(file), s.dir)
	h := sha256.New()
	for _, f := range []string{"go.mod", "go.sum"} {
		b, err := os.ReadFile(filepath.Join(src, f))
		if err != nil {
			return "", err
		}
		h.Write(b)
	}
	h.Write([]byte(s.tags))
	cache, err := os.UserCacheDir()
	if err != nil {
		cache = os.TempDir()
	}
	dir := filepath.Join(cache, "approute-test", s.name+"-"+hex.EncodeToString(h.Sum(nil))[:16])
	bin := filepath.Join(dir, s.name)
	if _, err := os.Stat(bin); err == nil {
		return bin, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	tmp := bin + fmt.Sprintf(".%d", os.Getpid())
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	args := []string{"build", "-o", tmp}
	if s.tags != "" {
		args = append(args, "-tags", s.tags)
	}
	cmd := exec.CommandContext(ctx, "go", append(args, s.pkg)...)
	cmd.Dir = src
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("go build failed: %v\n%s", err, out)
	}
	if err := os.Rename(tmp, bin); err != nil {
		return "", err
	}
	return bin, nil
}

func writePEM(t testing.TB, path, typ string, der []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), mode); err != nil {
		t.Fatal(err)
	}
}

func selfSigned(name string) ([]byte, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	return der, key
}

func tcpListener(t testing.TB) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func tlsListener(t testing.TB, cfg *tls.Config) net.Listener {
	t.Helper()
	return tls.NewListener(tcpListener(t), cfg)
}

// serve runs handle for every connection of l until the test ends and returns l's port.
func serve(t testing.TB, l net.Listener, handle func(net.Conn)) int {
	t.Helper()
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handle(c) }()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func bulk(c net.Conn) {
	var hdr [9]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	size := int64(binary.BigEndian.Uint64(hdr[1:]))
	switch hdr[0] {
	case 'D':
		chunk := make([]byte, 64<<10)
		for sent := int64(0); sent < size; {
			n := int64(len(chunk))
			if size-sent < n {
				n = size - sent
			}
			if _, err := c.Write(chunk[:n]); err != nil {
				return
			}
			sent += n
		}
	case 'U':
		if _, err := io.CopyN(io.Discard, c, size); err != nil {
			return
		}
		_, _ = c.Write([]byte{1})
	}
}

// udpEcho listens on host (127.0.0.1 or ::1) below the ephemeral range.
func udpEcho(t testing.TB, network, host string) int {
	t.Helper()
	pc, err := ListenPacketLow(network, host)
	if err != nil {
		t.Fatal(err)
	}
	serveUDP(t, pc, func(b []byte, from net.Addr) []byte { return b })
	return pc.LocalAddr().(*net.UDPAddr).Port
}

// udpEchoDual echoes on 127.0.0.1 and [::1] at one port.
func udpEchoDual(t testing.TB) int {
	t.Helper()
	for try := 0; try < 50; try++ {
		p4, err := ListenPacketLow("udp4", "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		port := p4.LocalAddr().(*net.UDPAddr).Port
		p6, err := net.ListenPacket("udp6", fmt.Sprintf("[::1]:%d", port))
		if err != nil {
			_ = p4.Close()
			continue
		}
		echo := func(b []byte, from net.Addr) []byte { return b }
		serveUDP(t, p4, echo)
		serveUDP(t, p6, echo)
		return port
	}
	t.Fatal("no UDP port free on both 127.0.0.1 and [::1]")
	return 0
}

// udpWho answers every datagram with the address it came from.
func udpWho(t testing.TB) int {
	t.Helper()
	pc, err := ListenPacketLow("udp4", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	serveUDP(t, pc, func(b []byte, from net.Addr) []byte { return []byte(from.String()) })
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func serveUDP(t testing.TB, pc net.PacketConn, answer func([]byte, net.Addr) []byte) {
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		b := make([]byte, 65535)
		for {
			n, a, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(answer(b[:n], a), a)
		}
	}()
}

// ServeTLS runs handle for every connection to a TLS 1.3 listener with a throwaway certificate and returns the port. For
// tests that need a target of their own behind the server.
func ServeTLS(t testing.TB, handle func(net.Conn)) int {
	t.Helper()
	der, key := selfSigned(ServerName)
	return serve(t, tlsListener(t, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13}), handle)
}

// ServeTCP is ServeTLS without the TLS.
func ServeTCP(t testing.TB, handle func(net.Conn)) int {
	t.Helper()
	return serve(t, tcpListener(t), handle)
}

// logLevel is the Xray server's log level: warning, or what $APPROUTE_XRAY_LOG says (debug when chasing a problem).
func logLevel() string {
	if v := os.Getenv("APPROUTE_XRAY_LOG"); v != "" {
		return v
	}
	return "warning"
}

// SSMethods are the Shadowsocks methods the fixture serves.
func SSMethods() []string {
	return []string{"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
		"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"}
}

// SSPassword is the password of a method's inbound: a text for the original ciphers, a base64 key of the right length for
// the 2022 ones.
func SSPassword(method string) string {
	switch method {
	case "2022-blake3-aes-128-gcm":
		return base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	case "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		return base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	}
	return "ss-test-password"
}
