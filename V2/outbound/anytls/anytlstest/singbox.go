package anytlstest

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The sing-box fixture: the AnyTLS server the owner's provider runs (sing-box 1.13.18), started as a separate process
// from a binary built from source. It is a test-only fixture: sing-box is GPL and is never linked into anything
// that ships; the tests talk to it over a socket.
const (
	SingBoxVersion = "v1.13.18"
	singBoxEnv     = "APPROUTE_SINGBOX_1_13_18"
)

func singBoxPath() string {
	if p := os.Getenv(singBoxEnv); p != "" {
		return p
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "Caches", "AppRoute-fixtures", "sing-box-1.13.18", "sing-box")
}

// SingBoxOptions shape the fixture's anytls inbound.
type SingBoxOptions struct {
	Password string
	// PaddingScheme is the server's scheme, one line per element; empty is sing-box's default.
	PaddingScheme []string
}

// SingBoxServer is a running sing-box anytls inbound on 127.0.0.1.
type SingBoxServer struct {
	Addr    *net.TCPAddr
	LogPath string
}

// SingBox starts the fixture. A missing or wrong binary fails the test with the way to build it: the interop tests
// are the check against the server in use, so they are never skipped.
func SingBox(t testing.TB, o SingBoxOptions) *SingBoxServer {
	t.Helper()
	bin := singBoxPath()
	build := fmt.Sprintf("GOBIN=%s go install github.com/sagernet/sing-box/cmd/sing-box@%s", filepath.Dir(bin), SingBoxVersion)
	if _, err := os.Stat(bin); err != nil {
		msg := fmt.Sprintf("the sing-box %s fixture is missing (%s).\nBuild it once with:\n  %s\nor point %s at a sing-box %s binary.", SingBoxVersion, bin, build, singBoxEnv, SingBoxVersion)
		if os.Getenv("APPROUTE_REQUIRE_FIXTURES") == "1" {
			t.Fatal(msg)
		}
		t.Skip(msg)
	}
	if out, err := exec.Command("go", "version", "-m", bin).CombinedOutput(); err != nil || !strings.Contains(string(out), "github.com/sagernet/sing-box\t"+SingBoxVersion) {
		t.Fatalf("%s is not a sing-box %s build (go version -m: %v).\nRebuild it with:\n  %s", bin, SingBoxVersion, err, build)
	}
	if o.Password == "" {
		o.Password = "pw"
	}
	dir := t.TempDir()
	cert, _ := selfSigned(t)
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	keyDER, err := x509.MarshalECPrivateKey(cert.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	must(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0o600))
	must(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600))

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	inbound := map[string]any{
		"type": "anytls", "tag": "in", "listen": "127.0.0.1", "listen_port": port,
		"users": []any{map[string]any{"name": "u", "password": o.Password}},
		"tls":   map[string]any{"enabled": true, "certificate_path": certPath, "key_path": keyPath},
	}
	if len(o.PaddingScheme) > 0 {
		inbound["padding_scheme"] = o.PaddingScheme
	}
	logPath := filepath.Join(dir, "sing-box.log")
	conf, _ := json.Marshal(map[string]any{
		"log":       map[string]any{"level": "debug", "output": logPath},
		"inbounds":  []any{inbound},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
	})
	confPath := filepath.Join(dir, "config.json")
	must(t, os.WriteFile(confPath, conf, 0o600))

	cmd := exec.Command(bin, "run", "-c", confPath)
	cmd.Dir = dir
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill() // by pid: the process this test started
		<-exited
		if t.Failed() {
			if b, err := os.ReadFile(logPath); err == nil {
				t.Logf("sing-box log:\n%s", tail(string(b), 3000))
			}
		}
	})
	addr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: port}
	deadline := time.Now().Add(15 * time.Second)
	for {
		select {
		case err := <-exited:
			b, _ := os.ReadFile(logPath)
			t.Fatalf("sing-box exited: %v\n%s", err, tail(string(b), 3000))
		default:
		}
		c, err := tls.Dial("tcp", addr.String(), &tls.Config{InsecureSkipVerify: true})
		if err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sing-box did not listen on %s: %v", addr, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return &SingBoxServer{Addr: addr, LogPath: logPath}
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}
