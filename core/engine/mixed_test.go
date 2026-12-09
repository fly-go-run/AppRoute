package engine

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func reserveFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestParseProfileMixedPortValidation(t *testing.T) {
	for _, bad := range []int{-1, 80, 1023, 65536} {
		raw, _ := json.Marshal(Profile{Version: 1, MixedPort: bad})
		if _, err := ParseProfile(string(raw)); err == nil {
			t.Errorf("mixedPort %d: want validation error", bad)
		}
	}
	for _, ok := range []int{0, 1024, 7890, 65535} {
		raw, _ := json.Marshal(Profile{Version: 1, MixedPort: ok})
		p, err := ParseProfile(string(raw))
		if err != nil || p.MixedPort != ok {
			t.Errorf("mixedPort %d: got %v, err=%v", ok, p, err)
		}
	}
}

func TestMixedProxySOCKS5HTTPAndHotReload(t *testing.T) {
	// Echo TCP server for SOCKS5 and HTTP CONNECT tests.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port

	// Plain HTTP server for HTTP proxy forwarding test.
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLn.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Proxy-Connection") != "" {
			http.Error(w, "proxy headers leaked", http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, "ok-from-origin")
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(httpLn)
	defer srv.Close()
	httpPort := httpLn.Addr().(*net.TCPAddr).Port

	port1 := reserveFreePort(t)
	ctrlPort := reserveFreePort(t)
	profileJSON := func(mp int) string {
		b, _ := json.Marshal(Profile{Version: 1, MixedPort: mp})
		return string(b)
	}
	shareLinks := "socks5://127.0.0.1:1080#dummy\n"
	rules := "MATCH,DIRECT\n"

	_, err = Start(Options{
		HomeDir:          t.TempDir(),
		ShareLinks:       shareLinks,
		Rules:            rules,
		Profile:          profileJSON(port1),
		ControllerPort:   ctrlPort,
		ControllerSecret: "test-secret",
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer Stop()

	addr1 := fmt.Sprintf("127.0.0.1:%d", port1)
	if got := MixedProxyAddr(); got != addr1 {
		t.Fatalf("MixedProxyAddr = %q, want %q", got, addr1)
	}

	// 1. SOCKS5 CONNECT (IPv4)
	t.Run("socks5", func(t *testing.T) {
		c, err := net.DialTimeout("tcp", addr1, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			t.Fatal(err)
		}
		var sel [2]byte
		if _, err := io.ReadFull(c, sel[:]); err != nil || sel != [2]byte{0x05, 0x00} {
			t.Fatalf("socks5 method reply = %v, err=%v", sel, err)
		}
		req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
		binary.BigEndian.PutUint16(req[8:10], uint16(echoPort))
		if _, err := c.Write(req); err != nil {
			t.Fatal(err)
		}
		var rep [10]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0x00 {
			t.Fatalf("socks5 connect reply = %v, err=%v", rep, err)
		}
		if _, err := c.Write([]byte("ping-socks5")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len("ping-socks5"))
		if _, err := io.ReadFull(c, buf); err != nil {
			t.Fatal(err)
		}
		if string(buf) != "ping-socks5" {
			t.Fatalf("echo = %q", string(buf))
		}
	})

	// 2. HTTP CONNECT tunnel
	t.Run("http-connect", func(t *testing.T) {
		c, err := net.DialTimeout("tcp", addr1, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := fmt.Fprintf(c, "CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", echoPort, echoPort); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(c)
		statusLine, err := br.ReadString('\n')
		if err != nil || !strings.Contains(statusLine, "200") {
			t.Fatalf("CONNECT status = %q, err=%v", statusLine, err)
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if line == "\r\n" {
				break
			}
		}
		if _, err := c.Write([]byte("ping-connect")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len("ping-connect"))
		if _, err := io.ReadFull(br, buf); err != nil {
			t.Fatal(err)
		}
		if string(buf) != "ping-connect" {
			t.Fatalf("echo = %q", string(buf))
		}
	})

	// 3. Plain HTTP GET forwarding
	t.Run("http-plain", func(t *testing.T) {
		c, err := net.DialTimeout("tcp", addr1, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = fmt.Fprintf(c, "GET http://127.0.0.1:%d/hello HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: Basic dGVzdA==\r\nConnection: close\r\n\r\n", httpPort, httpPort)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || string(body) != "ok-from-origin" {
			t.Fatalf("status=%d body=%q", resp.StatusCode, string(body))
		}
	})

	// 4. Busy port rejected atomically without disturbing active listener
	busyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busyLn.Close()
	busyPort := busyLn.Addr().(*net.TCPAddr).Port
	if _, err := Apply(shareLinks, rules, profileJSON(busyPort)); err == nil {
		t.Fatal("expected busy port Apply to fail")
	}
	if got := MixedProxyAddr(); got != addr1 {
		t.Fatalf("failed Apply disturbed listener: got %q, want %q", got, addr1)
	}

	// 5. Hot-switch port and then disable
	port2 := reserveFreePort(t)
	if _, err := Apply(shareLinks, rules, profileJSON(port2)); err != nil {
		t.Fatalf("Apply port2: %v", err)
	}
	addr2 := fmt.Sprintf("127.0.0.1:%d", port2)
	if got := MixedProxyAddr(); got != addr2 {
		t.Fatalf("MixedProxyAddr = %q, want %q", got, addr2)
	}
	if _, err := Apply(shareLinks, rules, profileJSON(0)); err != nil {
		t.Fatalf("Apply disable: %v", err)
	}
	if got := MixedProxyAddr(); got != "" {
		t.Fatalf("expected disabled mixed proxy, got %q", got)
	}
}
