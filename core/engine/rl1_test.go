package engine

import (
	"bytes"
	"context"
	"crypto/ecdh"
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
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/vless"
)

// RL1: a Reality node without an explicit support-x25519mlkem768 follows the server's key exchange. The servers here are
// mihomo's own Reality inbound behind a front that models what Xray does with a hello it does not accept (the dest site
// answers instead): "new" needs an X25519MLKEM768 key share (Xray v26.9+), "old" turns away a hello that has one
// (Xray before 26.9, as mihomo's comment on support-x25519mlkem768 says). TestRL1RealXray repeats the main cases against
// the real Xray binaries when core/testdata/xray/build.sh has built them.

const (
	rl1UUID    = "b831381d-6324-4d53-ad4f-8cda48b30811"
	rl1ShortID = "abcd1234"
	rl1SNI     = "dest.local"
)

type rl1Keys struct{ private, public string }

func rl1NewKeys(t *testing.T) rl1Keys {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return rl1Keys{
		private: base64.RawURLEncoding.EncodeToString(key.Bytes()),
		public:  base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()),
	}
}

// rl1DestSite is the TLS 1.3 site a Reality server borrows its handshake from, with its own certificate.
func rl1DestSite(t *testing.T) int {
	t.Helper()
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
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"},
	})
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
			go func() { defer c.Close(); _, _ = io.Copy(io.Discard, c) }()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func rl1Server(t *testing.T, keys rl1Keys, destPort int) int {
	port := rl1FreePort(t)
	startExternalServer(t, map[string]any{"type": "vless", "listen": "127.0.0.1", "listen_port": port,
		"users": []any{map[string]any{"uuid": rl1UUID}},
		"tls": map[string]any{"enabled": true, "server_name": rl1SNI, "reality": map[string]any{
			"enabled": true, "handshake": map[string]any{"server": "127.0.0.1", "server_port": destPort}, "private_key": keys.private, "short_id": []string{rl1ShortID}}}}, port)
	return port
}

type rl1Mode int32

const (
	rl1New         rl1Mode = iota // forwards a hello with an X25519MLKEM768 share to the Reality server, the rest to the dest site
	rl1Old                        // the other way round
	rl1Reset                      // closes every connection at once
	rl1Silent                     // accepts and never answers
	rl1Passthrough                // forwards everything to the server (a real Xray decides)
)

// rl1Front is the port a node dials. It looks at the first TLS record and sends the connection to the Reality server or to the dest site.
type rl1Front struct {
	port     int
	mode     atomic.Int32
	accepted atomic.Int32
	toServer atomic.Int32
}

func rl1StartFront(t *testing.T, mode rl1Mode, serverPort, destPort int) *rl1Front {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &rl1Front{port: l.Addr().(*net.TCPAddr).Port}
	f.mode.Store(int32(mode))
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			f.accepted.Add(1)
			go f.serve(c, serverPort, destPort)
		}
	}()
	return f
}

func (f *rl1Front) serve(c net.Conn, serverPort, destPort int) {
	defer c.Close()
	mode := rl1Mode(f.mode.Load())
	switch mode {
	case rl1Reset:
		return
	case rl1Silent:
		_, _ = io.Copy(io.Discard, c)
		return
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	header := make([]byte, 5)
	if _, err := io.ReadFull(c, header); err != nil {
		return
	}
	body := make([]byte, binary.BigEndian.Uint16(header[3:5]))
	if _, err := io.ReadFull(c, body); err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	target := serverPort
	switch mode {
	case rl1New:
		if !rl1HelloHasMLKEM(body) {
			target = destPort
		}
	case rl1Old:
		if rl1HelloHasMLKEM(body) {
			target = destPort
		}
	}
	if target == serverPort {
		f.toServer.Add(1)
	}
	up, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", target))
	if err != nil {
		return
	}
	defer up.Close()
	if _, err := up.Write(append(header, body...)); err != nil {
		return
	}
	go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
	_, _ = io.Copy(c, up)
}

// rl1HelloHasMLKEM reads the key share extension of a ClientHello handshake message for the X25519MLKEM768 group (0x11ec).
func rl1HelloHasMLKEM(hs []byte) bool {
	if len(hs) < 4 || hs[0] != 1 {
		return false
	}
	p := hs[4:]
	skip := func(n int) bool {
		if len(p) < n {
			return false
		}
		p = p[n:]
		return true
	}
	u8 := func() int {
		if len(p) < 1 {
			return -1
		}
		v := int(p[0])
		p = p[1:]
		return v
	}
	u16 := func() int {
		if len(p) < 2 {
			return -1
		}
		v := int(binary.BigEndian.Uint16(p))
		p = p[2:]
		return v
	}
	if !skip(34) {
		return false
	}
	n := u8()
	if n < 0 || !skip(n) {
		return false
	}
	n = u16()
	if n < 0 || !skip(n) {
		return false
	}
	n = u8()
	if n < 0 || !skip(n) {
		return false
	}
	total := u16()
	if total < 0 || total > len(p) {
		return false
	}
	exts := p[:total]
	for len(exts) >= 4 {
		typ, size := int(binary.BigEndian.Uint16(exts)), int(binary.BigEndian.Uint16(exts[2:]))
		exts = exts[4:]
		if size > len(exts) {
			return false
		}
		data := exts[:size]
		exts = exts[size:]
		if typ != 0x0033 || len(data) < 2 {
			continue
		}
		shares := data[2:]
		for len(shares) >= 4 {
			group, klen := int(binary.BigEndian.Uint16(shares)), int(binary.BigEndian.Uint16(shares[2:]))
			if group == 0x11ec {
				return true
			}
			if 4+klen > len(shares) {
				return false
			}
			shares = shares[4+klen:]
		}
	}
	return false
}

func rl1Node(port int, publicKey string, mlkem *bool) map[string]any {
	opts := map[string]any{"public-key": publicKey, "short-id": rl1ShortID}
	if mlkem != nil {
		opts["support-x25519mlkem768"] = *mlkem
	}
	return map[string]any{
		"name": "rl1-node", "type": "vless", "server": "127.0.0.1", "port": port, "uuid": rl1UUID,
		"tls": true, "servername": rl1SNI, "client-fingerprint": "chrome", "reality-opts": opts,
	}
}

func rl1Bool(v bool) *bool { return &v }

// rl1Dial dials the echo server through the node and checks a round trip.
func rl1Dial(t *testing.T, node map[string]any, echoPort int) error {
	t.Helper()
	proxy, err := rl1ParseNode(node)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := proxy.DialContext(ctx, flowTo("tcp", netip.MustParseAddr("127.0.0.1"), uint16(echoPort)))
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		return err
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil {
		return err
	}
	if !bytes.Equal(got, []byte("ping")) {
		t.Fatalf("echo = %q", got)
	}
	return nil
}

func rl1Setup(t *testing.T, mode rl1Mode) (front *rl1Front, keys rl1Keys, echoPort int) {
	t.Helper()
	rl1ResetMemory()
	t.Cleanup(rl1ResetMemory)
	keys = rl1NewKeys(t)
	dest := rl1DestSite(t)
	server := rl1Server(t, keys, dest)
	echoPort, _ = echoServer(t)
	return rl1StartFront(t, mode, server, dest), keys, echoPort
}

func rl1AssertAuthError(t *testing.T, err error) {
	t.Helper()
	if !rl1IsAuthError(err) {
		t.Fatalf("error %v is not a Reality authentication failure", err)
	}
	prefix := "REALITY authentication failed"
	if !strings.Contains(err.Error(), prefix) {
		t.Fatalf("error text lost its prefix: %v", err)
	}
}

func TestRL1NewServerSwitchesOnceAndIsRemembered(t *testing.T) {
	front, keys, echo := rl1Setup(t, rl1New)
	node := rl1Node(front.port, keys.public, nil)
	if err := rl1Dial(t, node, echo); err != nil {
		t.Fatalf("first dial: %v", err)
	}
	if got := front.accepted.Load(); got != 2 {
		t.Fatalf("first dial used %d handshakes, want 2 (refused form, then the other)", got)
	}
	if err := rl1Dial(t, node, echo); err != nil {
		t.Fatalf("second dial: %v", err)
	}
	if got := front.accepted.Load(); got != 3 {
		t.Fatalf("after the second dial %d handshakes in total, want 3 (the remembered form needs one)", got)
	}
	// A new adapter of the same node (a reload) keeps the memory: it is per process, keyed by server, port and key.
	if err := rl1Dial(t, rl1Node(front.port, keys.public, nil), echo); err != nil || front.accepted.Load() != 4 {
		t.Fatalf("rebuilt node: err %v, handshakes %d", err, front.accepted.Load())
	}
}

func TestRL1OldServerDoesNotSwitch(t *testing.T) {
	front, keys, echo := rl1Setup(t, rl1Old)
	node := rl1Node(front.port, keys.public, nil)
	for i := 1; i <= 3; i++ {
		if err := rl1Dial(t, node, echo); err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		if got := front.accepted.Load(); got != int32(i) {
			t.Fatalf("after dial %d: %d handshakes, want %d", i, got, i)
		}
	}
}

func TestRL1ExplicitSettingsNeverSwitch(t *testing.T) {
	cases := []struct {
		name     string
		mode     rl1Mode
		mlkem    bool
		wantFail bool
	}{
		{"true on a new server", rl1New, true, false},
		{"true on an old server", rl1Old, true, true},
		{"false on a new server", rl1New, false, true},
		{"false on an old server", rl1Old, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			front, keys, echo := rl1Setup(t, tc.mode)
			node := rl1Node(front.port, keys.public, rl1Bool(tc.mlkem))
			for i := 1; i <= 2; i++ {
				err := rl1Dial(t, node, echo)
				if tc.wantFail {
					rl1AssertAuthError(t, err)
				} else if err != nil {
					t.Fatalf("dial %d: %v", i, err)
				}
				if got := front.accepted.Load(); got != int32(i) {
					t.Fatalf("after dial %d: %d handshakes, want %d (no second attempt)", i, got, i)
				}
			}
		})
	}
}

func TestRL1NetworkErrorsDoNotSwitch(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode rl1Mode
	}{{"reset", rl1Reset}, {"silent", rl1Silent}} {
		t.Run(tc.name, func(t *testing.T) {
			front, keys, echo := rl1Setup(t, tc.mode)
			proxy, err := rl1ParseNode(rl1Node(front.port, keys.public, nil))
			if err != nil {
				t.Fatal(err)
			}
			defer proxy.Close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_, err = proxy.DialContext(ctx, flowTo("tcp", netip.MustParseAddr("127.0.0.1"), uint16(echo)))
			if err == nil {
				t.Fatal("dial succeeded")
			}
			if rl1IsAuthError(err) {
				t.Fatalf("a network error was classified as a Reality failure: %v", err)
			}
			time.Sleep(100 * time.Millisecond)
			if got := front.accepted.Load(); got != 1 {
				t.Fatalf("%d connections, want 1: no second attempt after a network error", got)
			}
		})
	}
}

func TestRL1RefusedConnectionDoesNotSwitch(t *testing.T) {
	vless.ResetKeyExchangeMemory()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	echo, _ := echoServer(t)
	err = rl1Dial(t, rl1Node(port, rl1NewKeys(t).public, nil), echo)
	if err == nil || rl1IsAuthError(err) {
		t.Fatalf("err = %v", err)
	}
}

func TestRL1SwitchLimit(t *testing.T) {
	t.Cleanup(rl1Intervals(time.Hour, time.Hour))

	front, keys, echo := rl1Setup(t, rl1New)
	node := rl1Node(front.port, keys.public, nil)
	if err := rl1Dial(t, node, echo); err != nil {
		t.Fatalf("switch to the new form: %v", err)
	}
	// The server now behaves like an old one: the remembered form fails and the node must not flip back at once.
	front.mode.Store(int32(rl1Old))
	before := front.accepted.Load()
	rl1AssertAuthError(t, rl1Dial(t, node, echo))
	if got := front.accepted.Load() - before; got != 1 {
		t.Fatalf("%d handshakes after the first switch, want 1: a second switch inside the interval", got)
	}

	// With the limit lifted the node follows the server back.
	rl1Intervals(0, 0)
	if err := rl1Dial(t, node, echo); err != nil {
		t.Fatalf("switch back: %v", err)
	}
}

func TestRL1FailingNodeIsProbedRarely(t *testing.T) {
	t.Cleanup(rl1Intervals(-1, 300*time.Millisecond))

	front, _, echo := rl1Setup(t, rl1New)
	wrong := rl1NewKeys(t) // a public key the server does not know: both forms fail
	node := rl1Node(front.port, wrong.public, nil)

	rl1AssertAuthError(t, rl1Dial(t, node, echo))
	if got := front.accepted.Load(); got != 2 {
		t.Fatalf("first failing dial: %d handshakes, want 2 (one second attempt)", got)
	}
	rl1AssertAuthError(t, rl1Dial(t, node, echo))
	if got := front.accepted.Load(); got != 3 {
		t.Fatalf("second failing dial inside the interval: %d handshakes in total, want 3", got)
	}
	time.Sleep(350 * time.Millisecond)
	rl1AssertAuthError(t, rl1Dial(t, node, echo))
	if got := front.accepted.Load(); got != 5 {
		t.Fatalf("failing dial after the interval: %d handshakes in total, want 5", got)
	}
}

func TestRL1ConcurrentFirstDialsAllSucceed(t *testing.T) {
	front, keys, echo := rl1Setup(t, rl1New)
	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- rl1Dial(t, rl1Node(front.port, keys.public, nil), echo)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent dial: %v", err)
		}
	}
}

func TestRL1NodesAreRememberedApart(t *testing.T) {
	rl1ResetMemory()
	t.Cleanup(rl1ResetMemory)
	keys := rl1NewKeys(t)
	dest := rl1DestSite(t)
	server := rl1Server(t, keys, dest)
	echo, _ := echoServer(t)
	one := rl1StartFront(t, rl1New, server, dest)
	two := rl1StartFront(t, rl1New, server, dest)
	if err := rl1Dial(t, rl1Node(one.port, keys.public, nil), echo); err != nil || one.accepted.Load() != 2 {
		t.Fatalf("first node: err %v, handshakes %d", err, one.accepted.Load())
	}
	// Another port is another node: it starts from the default form again.
	if err := rl1Dial(t, rl1Node(two.port, keys.public, nil), echo); err != nil || two.accepted.Load() != 2 {
		t.Fatalf("second node: err %v, handshakes %d, want 2", err, two.accepted.Load())
	}
}

// TestRL1RealXray runs the cases against the real Xray servers: new = v26.9.30, old = v26.3.27 (see core/testdata/xray/build.sh).
func TestRL1RealXray(t *testing.T) {
	newBin, oldBin := os.Getenv("APPROUTE_XRAY_NEW"), os.Getenv("APPROUTE_XRAY_OLD")
	if newBin == "" || oldBin == "" {
		t.Skip("APPROUTE_XRAY_NEW and APPROUTE_XRAY_OLD are not set (core/testdata/xray/build.sh)")
	}
	run := func(t *testing.T, bin string) (*rl1Front, rl1Keys, int) {
		vless.ResetKeyExchangeMemory()
		t.Cleanup(vless.ResetKeyExchangeMemory)
		keys := rl1NewKeys(t)
		dest := rl1DestSite(t)
		echo, _ := echoServer(t)
		port := rl1FreePort(t)
		dir := t.TempDir()
		cfg := map[string]any{
			"log": map[string]any{"loglevel": "warning"},
			"inbounds": []any{map[string]any{
				"listen": "127.0.0.1", "port": port, "protocol": "vless",
				"settings": map[string]any{"clients": []any{map[string]any{"id": rl1UUID}}, "decryption": "none"},
				"streamSettings": map[string]any{"network": "tcp", "security": "reality", "realitySettings": map[string]any{
					"dest": fmt.Sprintf("127.0.0.1:%d", dest), "serverNames": []string{rl1SNI}, "privateKey": keys.private, "shortIds": []string{rl1ShortID},
				}},
			}},
			// Since Xray 26.9 freedom blackholes loopback targets unless allowed.
			"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow"}}}}},
		}
		raw, _ := json.Marshal(cfg)
		path := filepath.Join(dir, "server.json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, "run", "-c", path)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		deadline := time.Now().Add(10 * time.Second)
		for {
			c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
			if err == nil {
				_ = c.Close()
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("xray did not start: %s", out.String())
			}
			time.Sleep(50 * time.Millisecond)
		}
		return rl1StartFront(t, rl1Passthrough, port, port), keys, echo
	}

	t.Run("new server, automatic", func(t *testing.T) {
		front, keys, echo := run(t, newBin)
		node := rl1Node(front.port, keys.public, nil)
		if err := rl1Dial(t, node, echo); err != nil {
			t.Fatalf("first dial: %v", err)
		}
		if got := front.accepted.Load(); got != 2 {
			t.Fatalf("first dial: %d handshakes, want 2", got)
		}
		if err := rl1Dial(t, node, echo); err != nil || front.accepted.Load() != 3 {
			t.Fatalf("second dial: %v, handshakes %d, want 3", err, front.accepted.Load())
		}
	})
	t.Run("new server, explicit false", func(t *testing.T) {
		front, keys, echo := run(t, newBin)
		rl1AssertAuthError(t, rl1Dial(t, rl1Node(front.port, keys.public, rl1Bool(false)), echo))
		if got := front.accepted.Load(); got != 1 {
			t.Fatalf("%d handshakes, want 1", got)
		}
	})
	t.Run("new server, explicit true", func(t *testing.T) {
		front, keys, echo := run(t, newBin)
		if err := rl1Dial(t, rl1Node(front.port, keys.public, rl1Bool(true)), echo); err != nil || front.accepted.Load() != 1 {
			t.Fatalf("err %v, handshakes %d", err, front.accepted.Load())
		}
	})
	t.Run("old server, automatic", func(t *testing.T) {
		front, keys, echo := run(t, oldBin)
		node := rl1Node(front.port, keys.public, nil)
		for i := 1; i <= 2; i++ {
			if err := rl1Dial(t, node, echo); err != nil || front.accepted.Load() != int32(i) {
				t.Fatalf("dial %d: err %v, handshakes %d", i, err, front.accepted.Load())
			}
		}
	})
	t.Run("old server, explicit true", func(t *testing.T) {
		// The reason for the old default: record what keeping X25519MLKEM768 does against this version.
		front, keys, echo := run(t, oldBin)
		err := rl1Dial(t, rl1Node(front.port, keys.public, rl1Bool(true)), echo)
		t.Logf("old server with X25519MLKEM768 kept: err = %v, handshakes %d", err, front.accepted.Load())
	})
}

func rl1FreePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func rl1ParseNode(fields map[string]any) (*fixtureNodeClient, error) {
	return nativeNodeFixture(fields)
}
func rl1ResetMemory() { vless.ResetKeyExchangeMemory() }
func rl1Intervals(switchEvery, probeEvery time.Duration) func() {
	if switchEvery < 0 {
		switchEvery = 10 * time.Minute
	}
	return vless.SetKeyExchangeIntervals(switchEvery, probeEvery)
}
func rl1IsAuthError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "REALITY authentication failed")
}
