package vlesstest

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// SingBox is a running sing-box server (the owner's real server software, v1.13.18) with the two inbounds his node has:
// VLESS over TCP with Reality and the Vision flow, and Hysteria 2 with Salamander obfuscation and bandwidth set. It is a
// separate process (singboxserver/ is a module of its own: sing-box is GPL-3.0 and never links into AppRoute), built
// once per machine and server version, or taken from $APPROUTE_SINGBOX_SERVER. A test that cannot get it fails with the
// command that prepares it; it never skips.
type SingBox struct {
	// Reality is the VLESS inbound's address ("127.0.0.1:port"), PublicKey its Reality key, ShortID, ServerName and
	// UUID what a node needs.
	Reality, PublicKey, ShortID, ServerName, UUID string
	// Hy2 is the Hysteria 2 inbound's address (UDP), with its password, Salamander password and the bandwidth the
	// server declares (Mbps).
	Hy2, Hy2Password, Hy2Obfs string
	UpMbps, DownMbps          int
	// Pin is the SHA-256 of the Hysteria 2 inbound's certificate (hex); its name is ServerName.
	Pin string
	// SS maps a Shadowsocks method to its inbound ("127.0.0.1:port", TCP and UDP; password SSPassword(method)), Trojan
	// is a Trojan inbound under TLS (password TrojanPassword), VMess and VMessTLS are VMess inbounds (user UUID), all
	// with the same certificate as Pin (V2-R8a).
	SS                      map[string]string
	Trojan, VMess, VMessTLS string

	// Targets behind the server, on 127.0.0.1: TCP echo, the same and a bulk server behind TLS 1.3 (what Vision switches
	// to direct copy for), and UDP echoes.
	Echo, EchoTLS, BulkTLS, Bulk, UDPEcho, UDPEcho2, UDPWho, UDPWho2 int

	Log *syncBuffer
}

// StartSingBox starts the server; everything stops with the test.
func StartSingBox(t testing.TB) *SingBox {
	t.Helper()
	bin := singboxServer.binary(t)
	e := &SingBox{ServerName: ServerName, ShortID: ShortID, UUID: UUID, Hy2Password: "hy2-test-pw", Hy2Obfs: "salamander-test-pw",
		UpMbps: 200, DownMbps: 200, Log: &syncBuffer{}}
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

	tg := startTargets(t, ServerName)
	e.Echo, e.EchoTLS, e.BulkTLS, e.Bulk = tg.echo, tg.echoTLS, tg.bulkTLS, tg.bulk
	e.UDPEcho, e.UDPEcho2 = udpEcho(t, "udp4", "127.0.0.1"), udpEcho(t, "udp4", "127.0.0.1")
	e.UDPWho, e.UDPWho2 = udpWho(t), udpWho(t)

	vlessPort, hy2Port := reserved.tcp(t), reserved.udp(t, false)
	tlsOpts := map[string]any{"enabled": true, "server_name": ServerName, "certificate_path": certPath, "key_path": keyPath}
	extraIn := []any{}
	e.SS = map[string]string{}
	for _, m := range []string{"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"} {
		port := reserved.udp(t, true)
		extraIn = append(extraIn, map[string]any{"type": "shadowsocks", "listen": "127.0.0.1", "listen_port": port, "method": m, "password": SSPassword(m)})
		e.SS[m] = fmt.Sprintf("127.0.0.1:%d", port)
	}
	trojanPort, vmessPort, vmessTLSPort := reserved.tcp(t), reserved.tcp(t), reserved.tcp(t)
	extraIn = append(extraIn,
		map[string]any{"type": "trojan", "listen": "127.0.0.1", "listen_port": trojanPort, "users": []any{map[string]any{"password": TrojanPassword}}, "tls": tlsOpts},
		map[string]any{"type": "vmess", "listen": "127.0.0.1", "listen_port": vmessPort, "users": []any{map[string]any{"uuid": UUID, "alterId": 0}}},
		map[string]any{"type": "vmess", "listen": "127.0.0.1", "listen_port": vmessTLSPort, "users": []any{map[string]any{"uuid": UUID, "alterId": 0}}, "tls": tlsOpts},
	)
	e.Trojan, e.VMess, e.VMessTLS = fmt.Sprintf("127.0.0.1:%d", trojanPort), fmt.Sprintf("127.0.0.1:%d", vmessPort), fmt.Sprintf("127.0.0.1:%d", vmessTLSPort)
	cfg := map[string]any{
		"log": map[string]any{"level": singboxLogLevel(), "timestamp": true},
		"inbounds": []any{
			map[string]any{
				"type": "vless", "tag": "vless-in", "listen": "127.0.0.1", "listen_port": vlessPort,
				"users": []any{map[string]any{"uuid": UUID, "flow": "xtls-rprx-vision"}},
				"tls": map[string]any{"enabled": true, "server_name": ServerName, "reality": map[string]any{
					"enabled":             true,
					"handshake":           map[string]any{"server": "127.0.0.1", "server_port": tg.destPort},
					"private_key":         base64.RawURLEncoding.EncodeToString(priv.Bytes()),
					"short_id":            []string{ShortID},
					"max_time_difference": "1m",
				}},
			},
			map[string]any{
				"type": "hysteria2", "tag": "hy2-in", "listen": "127.0.0.1", "listen_port": hy2Port,
				"up_mbps": e.UpMbps, "down_mbps": e.DownMbps,
				"obfs":       map[string]any{"type": "salamander", "password": e.Hy2Obfs},
				"users":      []any{map[string]any{"password": e.Hy2Password}},
				"tls":        map[string]any{"enabled": true, "server_name": ServerName, "alpn": []string{"h3"}, "certificate_path": certPath, "key_path": keyPath},
				"masquerade": map[string]any{"type": "string", "status_code": 404, "content": "not found"},
			},
		},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route":     map[string]any{"final": "direct"},
	}
	cfg["inbounds"] = append(cfg["inbounds"].([]any), extraIn...)
	raw, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(dir, "server.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "-c", cfgPath)
	cmd.Stdout, cmd.Stderr = e.Log, e.Log
	reserved.release()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the sing-box server: %v", err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-exited
		if t.Failed() && e.Log.String() != "" {
			t.Logf("sing-box server output:\n%s", e.Log.String())
		}
	})
	e.Reality, e.Hy2 = fmt.Sprintf("127.0.0.1:%d", vlessPort), fmt.Sprintf("127.0.0.1:%d", hy2Port)
	deadline := time.Now().Add(30 * time.Second)
	for !strings.Contains(e.Log.String(), "sing-box started") {
		select {
		case <-exited:
			t.Fatalf("the sing-box server exited at start:\n%s", e.Log.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("the sing-box server did not start:\n%s", e.Log.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(serverWarmUp)
	return e
}

func singboxLogLevel() string {
	if v := os.Getenv("APPROUTE_SINGBOX_LOG"); v != "" {
		return v
	}
	return "info"
}

type targets struct{ destPort, echo, echoTLS, bulkTLS, bulk int }

// startTargets starts the TCP targets behind a server and the TLS 1.3 site a Reality inbound borrows its handshake from.
func startTargets(t testing.TB, name string) targets {
	t.Helper()
	der, key := selfSigned(name)
	inner := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13}
	return targets{
		destPort: serve(t, tlsListener(t, inner), func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }),
		echo:     serve(t, tcpListener(t), func(c net.Conn) { _, _ = io.Copy(c, c) }),
		echoTLS:  serve(t, tlsListener(t, inner), func(c net.Conn) { _, _ = io.Copy(c, c) }),
		bulkTLS:  serve(t, tlsListener(t, inner), bulk),
		bulk:     serve(t, tcpListener(t), bulk),
	}
}
