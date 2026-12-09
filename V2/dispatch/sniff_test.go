package dispatch

import (
	"crypto/tls"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// clientHello returns the bytes a real TLS client sends first when it connects to name (crypto/tls writes the
// ClientHello and then waits for the server, which here never answers).
func clientHello(t testing.TB, name string, version uint16) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() {
		c := tls.Client(a, &tls.Config{ServerName: name, MinVersion: tls.VersionTLS10, MaxVersion: version, InsecureSkipVerify: true})
		_ = c.Handshake()
	}()
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(b, hdr); err != nil {
		t.Fatal(err)
	}
	n := int(hdr[3])<<8 | int(hdr[4])
	body := make([]byte, n)
	if _, err := io.ReadFull(b, body); err != nil {
		t.Fatal(err)
	}
	return append(hdr, body...)
}

func TestSniffTLSRealClientHellos(t *testing.T) {
	for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		for _, name := range []string{"example.com", "a.b.c.example.org", "xn--fiq228c.cn", "x"} {
			hello := clientHello(t, name, v)
			host, _, res := sniffTLS(hello)
			if res != sniffFound || host != name {
				t.Errorf("v%x %s: got %q res=%d", v, name, host, res)
			}
		}
	}
}

// Every proper prefix of a ClientHello asks for more bytes, never finds a wrong name and never needs fewer than it
// has; the full hello finds the name. This is the contract the read-ahead loop relies on.
func TestSniffTLSPrefixes(t *testing.T) {
	hello := clientHello(t, "prefix.example.com", tls.VersionTLS13)
	for n := 1; n < len(hello); n++ {
		host, need, res := sniffTLS(hello[:n])
		switch res {
		case sniffMore:
			if need <= n {
				t.Fatalf("prefix %d: asks for %d, which it has", n, need)
			}
			if need > len(hello) {
				t.Fatalf("prefix %d: asks for %d of %d", n, need, len(hello))
			}
		case sniffFound:
			// The name field is complete before the hello is; the name must still be right.
			if host != "prefix.example.com" {
				t.Fatalf("prefix %d: found %q", n, host)
			}
		default:
			t.Fatalf("prefix %d of a valid hello: no", n)
		}
	}
	if host, _, res := sniffTLS(hello); res != sniffFound || host != "prefix.example.com" {
		t.Fatalf("full hello: %q %d", host, res)
	}
}

// A ClientHello may be split over several records; a name in the second is still found.
func TestSniffTLSFragmentedHello(t *testing.T) {
	hello := clientHello(t, "split.example.com", tls.VersionTLS13)
	payload := hello[5:]
	for _, cut := range []int{10, 50, len(payload) / 2, len(payload) - 3} {
		var b []byte
		for _, part := range [][]byte{payload[:cut], payload[cut:]} {
			b = append(b, 0x16, 3, 1, byte(len(part)>>8), byte(len(part)))
			b = append(b, part...)
		}
		host, _, res := sniffTLS(b)
		if res != sniffFound || host != "split.example.com" {
			t.Errorf("cut %d: %q %d", cut, host, res)
		}
		// And every prefix of it still asks for more or finds the name; none may panic or lie.
		for n := 1; n < len(b); n++ {
			if h, need, r := sniffTLS(b[:n]); r == sniffNo || (r == sniffMore && need <= n) || (r == sniffFound && h != "split.example.com") {
				t.Fatalf("cut %d prefix %d: %q need=%d res=%d", cut, n, h, need, r)
			}
		}
	}
}

func TestSniffTLSRejectsOtherStreams(t *testing.T) {
	for name, b := range map[string][]byte{
		"http":          []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
		"ssh":           []byte("SSH-2.0-OpenSSH_9.0\r\n"),
		"not handshake": {0x17, 3, 3, 0, 5, 1, 2, 3, 4, 5},
		"ssl2":          {0x80, 0x2e, 1, 0, 2},
		"record 0":      {0x16, 3, 1, 0, 0},
		"huge record":   {0x16, 3, 1, 0xff, 0xff, 1},
		"not hello":     {0x16, 3, 1, 0, 8, 2, 0, 0, 4, 0, 0, 0, 0},
	} {
		if _, _, res := sniffTLS(b); res != sniffNo {
			t.Errorf("%s: res %d, want no", name, res)
		}
	}
}

// A hello that declares lengths past its own size is not a hello and must neither read out of range nor wait for bytes
// the declared size rules out.
func TestSniffTLSHostileLengths(t *testing.T) {
	good := clientHello(t, "x.example.com", tls.VersionTLS13)
	for i := 5; i < len(good); i++ {
		for _, v := range []byte{0, 1, 0x7f, 0xff} {
			b := append([]byte(nil), good...)
			b[i] = v
			for n := 1; n <= len(b); n++ {
				host, need, res := sniffTLS(b[:n])
				if res == sniffMore && (need <= n || need > 1<<17) {
					t.Fatalf("byte %d=%d prefix %d: need %d", i, v, n, need)
				}
				if res == sniffFound && host == "" {
					t.Fatalf("byte %d=%d prefix %d: empty name", i, v, n)
				}
			}
		}
	}
}

func TestSniffHTTP(t *testing.T) {
	cases := []struct {
		name, req, want string
	}{
		{"host header", "GET /a?b=c HTTP/1.1\r\nUser-Agent: x\r\nHost: Example.COM\r\nAccept: */*\r\n\r\n", "example.com"},
		{"host with port", "GET / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n", "example.com"},
		{"lower case header", "POST /x HTTP/1.1\r\nhost: a.example.org\r\nContent-Length: 0\r\n\r\n", "a.example.org"},
		{"absolute form wins", "GET http://proxy.example.com/path HTTP/1.1\r\nHost: other.example.com\r\n\r\n", "proxy.example.com"},
		{"absolute form userinfo", "GET http://u:p@a.example.com:81/ HTTP/1.1\r\n\r\n", "a.example.com"},
		{"connect", "CONNECT secure.example.com:443 HTTP/1.1\r\nHost: secure.example.com:443\r\n\r\n", "secure.example.com"},
		{"options star", "OPTIONS * HTTP/1.1\r\nHost: star.example.com\r\n\r\n", "star.example.com"},
	}
	for _, c := range cases {
		host, _, res := sniffHTTP([]byte(c.req))
		if res != sniffFound || host != c.want {
			t.Errorf("%s: %q res=%d, want %q", c.name, host, res, c.want)
		}
	}
	for name, req := range map[string]string{
		"ip host":       "GET / HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n",
		"v6 host":       "GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n",
		"no host":       "GET / HTTP/1.0\r\nAccept: */*\r\n\r\n",
		"not http":      "SSH-2.0-x\r\n",
		"unknown verb":  "FOO / HTTP/1.1\r\nHost: x.example.com\r\n\r\n",
		"tls":           "\x16\x03\x01\x00\x05hello",
		"bad host char": "GET / HTTP/1.1\r\nHost: a b.example.com\r\n\r\n",
	} {
		if host, _, res := sniffHTTP([]byte(req)); res == sniffFound {
			t.Errorf("%s: found %q", name, host)
		}
	}
}

// A request arriving in pieces: every prefix asks for more (never a wrong name) until the Host header is whole.
func TestSniffHTTPPrefixes(t *testing.T) {
	req := "GET /index.html HTTP/1.1\r\nUser-Agent: curl/8\r\nHost: slow.example.com\r\nAccept: */*\r\n\r\n"
	hostEnd := strings.Index(req, "slow.example.com") + len("slow.example.com") + 2
	for n := 1; n < len(req); n++ {
		host, need, res := sniffHTTP([]byte(req[:n]))
		switch {
		case n < hostEnd && res == sniffFound:
			t.Fatalf("prefix %d found %q before the header is whole", n, host)
		case res == sniffMore && need <= n:
			t.Fatalf("prefix %d asks for %d", n, need)
		case res == sniffNo:
			t.Fatalf("prefix %d of a valid request: no", n)
		case n >= hostEnd && res != sniffFound:
			t.Fatalf("prefix %d: header whole but res %d", n, res)
		case res == sniffFound && host != "slow.example.com":
			t.Fatalf("prefix %d: %q", n, host)
		}
	}
}

func TestValidName(t *testing.T) {
	ok := map[string]string{"Example.COM": "example.com", "a-b_c.d1": "a-b_c.d1", "localhost": "localhost", "xn--fiq228c.cn": "xn--fiq228c.cn"}
	for in, want := range ok {
		if got, good := validName(in); !good || got != want {
			t.Errorf("%q -> %q %v", in, got, good)
		}
	}
	for _, in := range []string{"", ".", "a..b", ".a", "a.", "1.2.3.4", "::1", "a b", "a/b", strings.Repeat("a", 64) + ".com", strings.Repeat("a.", 130)} {
		if got, good := validName(in); good {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func TestSniffSkips(t *testing.T) {
	var s sniffSkips
	dst := mustAddrPort("203.0.113.9:443")
	now := time.Now()
	for i := 0; i <= skipAfter; i++ {
		if s.skipped(dst, now) {
			t.Fatalf("skipped after %d failures", i)
		}
		s.failed(dst, now)
	}
	if !s.skipped(dst, now) {
		t.Fatalf("not skipped after %d failures", skipAfter+1)
	}
	if s.skipped(dst, now.Add(skipFor+time.Second)) {
		t.Fatal("still skipped after the skip period")
	}
	s.failed(dst, now)
	s.succeeded(dst)
	for i := 0; i < 3*skipEntries; i++ {
		s.failed(mustAddrPortN(i), now)
	}
	if len(s.m) > skipEntries {
		t.Fatalf("%d entries kept, want at most %d", len(s.m), skipEntries)
	}
}

// The parsers read bytes an app (or anything on the Mac) chose: whatever they are given they must neither panic nor ask
// for a number of bytes that cannot be right, and a name they find must be one a rule could judge.
func FuzzSniffTLS(f *testing.F) {
	for _, name := range []string{"example.com", "a.b.example.org"} {
		f.Add(clientHello(f, name, tls.VersionTLS13))
	}
	f.Add([]byte{0x16, 3, 1, 0, 4, 1, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		host, need, res := sniffTLS(b)
		if res == sniffMore && (need <= len(b) || need > 1<<17) {
			t.Fatalf("asks for %d after %d bytes", need, len(b))
		}
		if res == sniffFound && host == "" {
			t.Fatal("found an empty name")
		}
	})
}

func FuzzSniffHTTP(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	f.Add([]byte("CONNECT a.example.com:443 HTTP/1.1\r\n"))
	f.Add([]byte("GET http://[::1]/ HTTP/1.1\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		host, need, res := sniffHTTP(b)
		if res == sniffMore && need <= len(b) {
			t.Fatalf("asks for %d after %d bytes", need, len(b))
		}
		if res == sniffFound {
			if _, ok := validName(host); !ok {
				t.Fatalf("found %q", host)
			}
		}
	})
}
