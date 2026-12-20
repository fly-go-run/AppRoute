//go:build darwin && !ios

package tailnetlab

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"approute.test/peer/lab"
)

// TestMacHost runs the Rust extension test binary (rust-core/tests/macos.swift
// linked with rust-tailnet's lab build) against a local control server, DERP
// and reference peer.
func TestMacHost(t *testing.T) {
	executable := os.Getenv("APPROUTE_LAB_BINARY")
	if executable == "" {
		t.Skip("run scripts/test-rust-macos.sh")
	}
	t.Setenv("HOME", t.TempDir())
	key := "tskey-auth-kTESTSECRET1234567890-abcdefghijklmnopqrstuvwxyz0123"
	c := lab.StartControl(t, false, key)
	peer := lab.StartPeer(t, c, "peer", key)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var calls atomic.Int32
	var offlineCalls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != "mihomo/1.19.32" {
			http.Error(w, "unsupported subscription format", http.StatusNotAcceptable)
			return
		}
		if r.URL.Path == "/offline" {
			switch offlineCalls.Add(1) {
			case 1:
				w.WriteHeader(http.StatusServiceUnavailable)
			case 2:
				io.WriteString(w, "<html>Login required</html>")
			default:
				io.WriteString(w, "socks5://127.0.0.1:1#recovered")
			}
			return
		}
		switch calls.Add(1) {
		case 1:
			io.WriteString(w, "socks5://127.0.0.1:1#first")
		case 2:
			io.WriteString(w, "socks5://127.0.0.1:1#updated\nnot-a-node://bad")
		default:
			io.WriteString(w, "invalid://body")
		}
	}))
	// Plain HTTP: the core accepts it for subscriptions (verified HTTPS needs a trusted certificate).
	server.Start()
	defer server.Close()
	// Start with two AFIP v1 mappings and check the resulting journal
	// independently of the Rust reader.
	home := t.TempDir()
	path := filepath.Join(home, "fakeip.v2")
	record := func(b []byte) []byte {
		return binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
	}
	header := record([]byte{'A', 'F', 'I', 'P', 0, 1, 16, 198, 18, 0, 0})
	entry := func(last byte, host string) []byte {
		return record(append([]byte{1, 198, 18, 0, last, 0, byte(len(host))}, host...))
	}
	seed := append(header, entry(4, "a.test")...)
	seed = append(seed, entry(5, "before.test")...)
	if err := os.WriteFile(path, seed, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, executable)
	cmd.Env = append(os.Environ(), "APPROUTE_LAB_STATE="+home, "APPROUTE_LAB_URL="+server.URL, "APPROUTE_LAB_KEY="+key, "APPROUTE_LAB_CONTROL="+c.URL, "APPROUTE_LAB_IP="+peer.IP.String(), "APPROUTE_LAB_HOME="+t.TempDir())
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, append(seed, entry(6, "d0.test")...)) {
		t.Fatal("unexpected AFIP mappings after restart")
	}
	mappings := make(map[uint32]bool)
	for rest := data[len(header):]; len(rest) > 0; {
		if len(rest) < 9 {
			t.Fatal("truncated AFIP record")
		}
		size := 5
		switch rest[0] {
		case 1:
			size = 7 + int(binary.BigEndian.Uint16(rest[5:]))
			mappings[binary.BigEndian.Uint32(rest[1:])] = true
		case 3: // cursor
		default:
			t.Fatal("unexpected AFIP record")
		}
		if size+4 > len(rest) || crc32.ChecksumIEEE(rest[:size]) != binary.BigEndian.Uint32(rest[size:]) {
			t.Fatal("invalid AFIP checksum")
		}
		rest = rest[size+4:]
	}
	if len(mappings) != 258 {
		t.Fatalf("restored %d mappings", len(mappings))
	}
}
