package vlesstest

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// XHTTPCustomOptions are the settings of the Transports.XHTTPCustom inbound (Xray's names).
var XHTTPCustomOptions = map[string]any{
	"path": "/xh", "mode": "auto",
	"xPaddingObfsMode": true, "xPaddingKey": "pk", "xPaddingHeader": "X-Pad", "xPaddingPlacement": "header", "xPaddingMethod": "tokenish",
	"xPaddingBytes":      "200-300",
	"sessionIDPlacement": "query", "sessionIDKey": "sid", "seqPlacement": "header", "seqKey": "X-Sq",
}

// Transports is a second Xray server (a process of its own, next to Start's) with the WebSocket and XHTTP inbounds of
// V2-R8b; its targets are the ones of the Env it was started with. All on 127.0.0.1.
type Transports struct {
	// WSPath is the path the WebSocket inbounds serve, XHTTPPath the XHTTP ones.
	WSPath, XHTTPPath string
	// Pin is the certificate of the TLS inbounds (hex SHA-256), PublicKey the Reality key of the XHTTP Reality one.
	Pin, PublicKey string

	// VLESS over WebSocket without security and under TLS, VMess likewise, Trojan under TLS (password TrojanPassword).
	VLESSWS, VLESSWSTLS, VMessWS, VMessWSTLS, TrojanWSTLS string
	// XHTTP inbounds (VLESS): plain (HTTP/1.1), TLS (HTTP/2 or 1.1 by ALPN) and Reality.
	XHTTPPlain, XHTTPTLS, XHTTPReality string
	// XHTTPCustom is a TLS XHTTP inbound with the non-default wire options of XHTTPCustomOptions: a client must send them
	// the same way to be understood.
	XHTTPCustom string

	Log *syncBuffer
}

// StartTransports starts the server; everything stops with the test.
func StartTransports(t testing.TB, e *Env) *Transports {
	t.Helper()
	bin := serverBinary(t)
	x := &Transports{WSPath: "/ws", XHTTPPath: "/xh", Log: &syncBuffer{}}
	dir := t.TempDir()
	reserved := &portReservations{}
	defer reserved.release()

	certDER, key := selfSigned(ServerName)
	pin := sha256.Sum256(certDER)
	x.Pin = hex.EncodeToString(pin[:])
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writePEM(t, certPath, "CERTIFICATE", certDER, 0o644)
	keyDER, _ := x509.MarshalECPrivateKey(key)
	writePEM(t, keyPath, "EC PRIVATE KEY", keyDER, 0o600)
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x.PublicKey = base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())

	tlsStream := func(network string, extra map[string]any) map[string]any {
		m := map[string]any{"network": network, "security": "tls", "tlsSettings": map[string]any{
			"serverName":   ServerName,
			"certificates": []any{map[string]any{"certificateFile": certPath, "keyFile": keyPath}},
		}}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	plainStream := func(network string, extra map[string]any) map[string]any {
		m := map[string]any{"network": network, "security": "none"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	ws := map[string]any{"wsSettings": map[string]any{"path": x.WSPath}}
	xh := map[string]any{"xhttpSettings": map[string]any{"path": x.XHTTPPath, "mode": "auto"}}
	vless := func(port int, stream map[string]any) map[string]any {
		return map[string]any{"listen": "127.0.0.1", "port": port, "protocol": "vless",
			"settings":       map[string]any{"clients": []any{map[string]any{"id": UUID}}, "decryption": "none"},
			"streamSettings": stream}
	}
	vmess := func(port int, stream map[string]any) map[string]any {
		return map[string]any{"listen": "127.0.0.1", "port": port, "protocol": "vmess",
			"settings": map[string]any{"clients": []any{map[string]any{"id": UUID}}}, "streamSettings": stream}
	}
	trojan := func(port int, stream map[string]any) map[string]any {
		return map[string]any{"listen": "127.0.0.1", "port": port, "protocol": "trojan",
			"settings": map[string]any{"clients": []any{map[string]any{"password": TrojanPassword}}}, "streamSettings": stream}
	}
	ports := make([]int, 9)
	for i := range ports {
		ports[i] = reserved.tcp(t)
	}
	reality := plainStream("xhttp", xh)
	reality["security"] = "reality"
	reality["realitySettings"] = map[string]any{
		"dest": fmt.Sprintf("127.0.0.1:%d", e.DestPort), "serverNames": []string{ServerName},
		"privateKey": base64.RawURLEncoding.EncodeToString(priv.Bytes()), "shortIds": []string{ShortID},
	}
	cfg := map[string]any{
		"log": map[string]any{"loglevel": logLevel()},
		"inbounds": []any{
			vless(ports[0], plainStream("ws", ws)),
			vless(ports[1], tlsStream("ws", ws)),
			vmess(ports[2], plainStream("ws", ws)),
			vmess(ports[3], tlsStream("ws", ws)),
			trojan(ports[4], tlsStream("ws", ws)),
			vless(ports[5], plainStream("xhttp", xh)),
			vless(ports[6], tlsStream("xhttp", xh)),
			vless(ports[7], reality),
			vless(ports[8], tlsStream("xhttp", map[string]any{"xhttpSettings": XHTTPCustomOptions})),
		},
		"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow"}}}}},
	}
	raw, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(dir, "server.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "-c", cfgPath)
	cmd.Stdout, cmd.Stderr = x.Log, x.Log
	reserved.release()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the Xray server: %v", err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-exited
		if t.Failed() && x.Log.String() != "" {
			t.Logf("Xray (transports) output:\n%s", x.Log.String())
		}
	})
	addr := func(p int) string { return fmt.Sprintf("127.0.0.1:%d", p) }
	x.VLESSWS, x.VLESSWSTLS, x.VMessWS, x.VMessWSTLS, x.TrojanWSTLS = addr(ports[0]), addr(ports[1]), addr(ports[2]), addr(ports[3]), addr(ports[4])
	x.XHTTPPlain, x.XHTTPTLS, x.XHTTPReality, x.XHTTPCustom = addr(ports[5]), addr(ports[6]), addr(ports[7]), addr(ports[8])
	deadline := time.Now().Add(15 * time.Second)
	for !strings.Contains(x.Log.String(), "started") {
		select {
		case <-exited:
			t.Fatalf("the Xray server exited at start:\n%s", x.Log.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("the Xray server did not start:\n%s", x.Log.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(serverWarmUp)
	return x
}

// WSSingBox is a sing-box server with the same WebSocket inbounds (the owner's server software), early data enabled on
// all of them (2048 bytes, Sec-WebSocket-Protocol); its targets are the Env's.
type WSSingBox struct {
	Path, Pin                                   string
	VLESS, VLESSTLS, VMess, VMessTLS, TrojanTLS string
	Log                                         *syncBuffer
}

// StartSingBoxWS starts the sing-box server; everything stops with the test.
func StartSingBoxWS(t testing.TB) *WSSingBox {
	t.Helper()
	bin := singboxServer.binary(t)
	s := &WSSingBox{Path: "/ws", Log: &syncBuffer{}}
	dir := t.TempDir()
	reserved := &portReservations{}
	defer reserved.release()
	certDER, key := selfSigned(ServerName)
	pin := sha256.Sum256(certDER)
	s.Pin = hex.EncodeToString(pin[:])
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writePEM(t, certPath, "CERTIFICATE", certDER, 0o644)
	keyDER, _ := x509.MarshalECPrivateKey(key)
	writePEM(t, keyPath, "EC PRIVATE KEY", keyDER, 0o600)
	tlsOpts := map[string]any{"enabled": true, "server_name": ServerName, "certificate_path": certPath, "key_path": keyPath}
	transport := map[string]any{"type": "ws", "path": s.Path, "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol"}
	ports := make([]int, 5)
	for i := range ports {
		ports[i] = reserved.tcp(t)
	}
	in := func(typ string, port int, users []any, withTLS bool) map[string]any {
		m := map[string]any{"type": typ, "listen": "127.0.0.1", "listen_port": port, "users": users, "transport": transport}
		if withTLS {
			m["tls"] = tlsOpts
		}
		return m
	}
	cfg := map[string]any{
		"log": map[string]any{"level": singboxLogLevel(), "timestamp": true},
		"inbounds": []any{
			in("vless", ports[0], []any{map[string]any{"uuid": UUID}}, false),
			in("vless", ports[1], []any{map[string]any{"uuid": UUID}}, true),
			in("vmess", ports[2], []any{map[string]any{"uuid": UUID, "alterId": 0}}, false),
			in("vmess", ports[3], []any{map[string]any{"uuid": UUID, "alterId": 0}}, true),
			in("trojan", ports[4], []any{map[string]any{"password": TrojanPassword}}, true),
		},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route":     map[string]any{"final": "direct"},
	}
	raw, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(dir, "server.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "-c", cfgPath)
	cmd.Stdout, cmd.Stderr = s.Log, s.Log
	reserved.release()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the sing-box server: %v", err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-exited
		if t.Failed() && s.Log.String() != "" {
			t.Logf("sing-box (ws) output:\n%s", s.Log.String())
		}
	})
	addr := func(p int) string { return fmt.Sprintf("127.0.0.1:%d", p) }
	s.VLESS, s.VLESSTLS, s.VMess, s.VMessTLS, s.TrojanTLS = addr(ports[0]), addr(ports[1]), addr(ports[2]), addr(ports[3]), addr(ports[4])
	deadline := time.Now().Add(30 * time.Second)
	for !strings.Contains(s.Log.String(), "sing-box started") {
		select {
		case <-exited:
			t.Fatalf("the sing-box server exited at start:\n%s", s.Log.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("the sing-box server did not start:\n%s", s.Log.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(serverWarmUp)
	return s
}
