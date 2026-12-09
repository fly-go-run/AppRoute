package vless

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	xtls "github.com/xtls/xray-core/transport/internet/tls"

	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

// Canaries. Vision points into the TLS connection's private input and rawInput buffers, and Xray's Reality client reads
// peerCertificates the same way; both are matched by field name. A new Go or uTLS version that moves them must stop
// the build of a release, not show up as a Vision stream that quietly corrupts data. The first group checks the layout
// and what the fields mean on a plain TLS pair; the second runs the whole switch to direct copy against a real server.

func TestCanaryFieldLayout(t *testing.T) {
	for _, c := range []struct {
		name  string
		typ   reflect.Type
		field string
		want  reflect.Type
	}{
		{"crypto/tls", reflect.TypeFor[tls.Conn](), "input", reflect.TypeFor[bytes.Reader]()},
		{"crypto/tls", reflect.TypeFor[tls.Conn](), "rawInput", reflect.TypeFor[bytes.Buffer]()},
		{"utls", reflect.TypeFor[utls.Conn](), "input", reflect.TypeFor[bytes.Reader]()},
		{"utls", reflect.TypeFor[utls.Conn](), "rawInput", reflect.TypeFor[bytes.Buffer]()},
		{"utls", reflect.TypeFor[utls.Conn](), "peerCertificates", reflect.TypeFor[[]*x509.Certificate]()},
	} {
		f, ok := c.typ.FieldByName(c.field)
		if !ok || f.Type != c.want {
			t.Errorf("%s.Conn.%s is %v (found %v), want %v", c.name, c.field, f.Type, ok, c.want)
		}
	}
}

// tlsPair connects a TLS 1.3 client of the given kind to a standard-library server that writes two records back to
// back as soon as the handshake is done.
func tlsPair(t *testing.T, kind string, serverWrites ...[]byte) (client net.Conn, raw net.Conn) {
	t.Helper()
	port := vlesstest.ServeTLS(t, func(c net.Conn) {
		_ = c.(*tls.Conn).Handshake()
		for _, w := range serverWrites {
			_, _ = c.Write(w)
		}
		_, _ = io.Copy(io.Discard, c)
	})
	raw, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}
	switch kind {
	case "crypto/tls":
		client = xtls.Client(raw, cfg)
	case "utls":
		client = xtls.UClient(raw, cfg, xtls.GetFingerprint("chrome"))
	}
	if err := client.(xtls.Interface).HandshakeContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	return client, raw
}

func itoa(n int) string { return strconv.Itoa(n) }

// tlsBuffers must find the same buffers Vision needs, and they must hold what the TLS layer has read ahead: this is
// what makes a switch to direct copy lose no bytes.
func TestCanaryBuffersHoldReadAheadBytes(t *testing.T) {
	for _, kind := range []string{"crypto/tls", "utls"} {
		t.Run(kind, func(t *testing.T) {
			first, second := bytes.Repeat([]byte("a"), 100), bytes.Repeat([]byte("b"), 100)
			c, _ := tlsPair(t, kind, first, second)
			time.Sleep(100 * time.Millisecond) // both records are in the socket
			input, rawInput, socket, err := tlsBuffers(c)
			if err != nil {
				t.Fatal(err)
			}
			if socket == nil {
				t.Fatal("no socket under the TLS connection")
			}
			one := make([]byte, 10)
			if _, err := io.ReadFull(c, one); err != nil {
				t.Fatal(err)
			}
			// 90 bytes of the first record are decrypted and unread; the second record was read from the socket with it.
			if input.Len() != 90 {
				t.Errorf("input holds %d bytes, want 90", input.Len())
			}
			if rawInput.Len() == 0 {
				t.Errorf("rawInput is empty, the second record should be in it")
			}
		})
	}
}

func TestCanaryRefusals(t *testing.T) {
	c, _ := tlsPair(t, "crypto/tls")
	if _, _, _, err := tlsBuffers(c); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := tlsBuffers(&net.TCPConn{}); err == nil {
		t.Error("a plain TCP connection was accepted for Vision")
	}
}

// A TLS 1.3 target behind the server: the downlink and the uplink switch to direct copy, nothing is lost or repeated
// (the inner TLS would fail on a missing or repeated byte), and the situation the residual buffers exist for happens.
func TestVisionDirectCopyBothDirections(t *testing.T) {
	e := fixture(t)
	for _, k := range []nodeKind{kindRealityVision, kindTLSVision} {
		t.Run(k.String(), func(t *testing.T) {
			o := newNode(t, nodeConfig(e, k))
			const size = 4 << 20
			held, switched := 0, 0
			const runs = 30
			for i := 0; i < runs; i++ {
				c := dial(t, o, e.BulkTLS)
				f := c.(*flow)
				tc := innerTLS(t, c)
				// Download: the target streams as soon as it has the request.
				var hdr [9]byte
				hdr[0] = 'D'
				binary.BigEndian.PutUint64(hdr[1:], size)
				if _, err := tc.Write(hdr[:]); err != nil {
					t.Fatal(err)
				}
				if n, err := io.Copy(io.Discard, tc); err != nil || n != size {
					t.Fatalf("download: %d of %d bytes, %v", n, size, err)
				}
				if f.downRaw {
					switched++
					held += f.vis.switchHeld
				}
				_ = c.Close()
			}
			// Whether the downlink switches is the Xray server's decision: it sends the switch command only when one read
			// from the target holds complete records that start with application data, and on loopback its reads
			// coalesce or split them (3 to 25 percent of the connections miss on an idle machine, a third on a loaded
			// one; sing-box, whose rule is different, switched every time: TestSingBoxVisionSwitches). The data is right
			// either way. The check only needs the switch to happen often enough to exercise the path.
			if switched < runs/3 {
				t.Errorf("the downlink switched to the socket in %d of %d downloads", switched, runs)
			}
			if held == 0 {
				t.Errorf("in %d downloads the TLS layer never held bytes at the switch: the residual path is not exercised", switched)
			}
			t.Logf("downlink switched in %d of %d downloads; bytes held by the TLS layer at the switch, summed: %d", switched, runs, held)

			// Upload: the uplink switches once the padding is over.
			c := dial(t, o, e.BulkTLS)
			f := c.(*flow)
			tc := innerTLS(t, c)
			var hdr [9]byte
			hdr[0] = 'U'
			binary.BigEndian.PutUint64(hdr[1:], size)
			if _, err := tc.Write(hdr[:]); err != nil {
				t.Fatal(err)
			}
			chunk := bytes.Repeat([]byte{7}, 100_000)
			for sent := 0; sent < size; {
				n := min(len(chunk), size-sent)
				if _, err := tc.Write(chunk[:n]); err != nil {
					t.Fatalf("upload after %d bytes: %v", sent, err)
				}
				sent += n
			}
			var ack [1]byte
			if _, err := io.ReadFull(tc, ack[:]); err != nil {
				t.Fatalf("no ack: %v", err)
			}
			if f.upFast != f.socket {
				t.Fatalf("the uplink did not switch to the socket")
			}
		})
	}
}

// After the switch a Close must not send the outer TLS connection's close_notify down the socket: the server copies the
// socket's bytes to the target, which would read them as a corrupt record of the inner connection
// (SuppressOuterCloseNotify, Xray's fix since v26.9).
func TestVisionCloseSendsNoOuterCloseNotify(t *testing.T) {
	e := fixture(t)
	for _, k := range []nodeKind{kindRealityVision, kindTLSVision} {
		for _, leak := range []bool{false, true} {
			name := k.String()
			if leak {
				name += "/control: a record written by hand is seen"
			}
			t.Run(name, func(t *testing.T) {
				var (
					ended chan error
					c     net.Conn
					f     *flow
				)
				// Vision's detection of the inner TLS misses now and then (see above); try again until it switches.
				for try := 0; ; try++ {
					if try == 25 {
						t.Fatal("the downlink did not switch to the socket in 25 tries")
					}
					ended = make(chan error, 1)
					ch := ended
					port := vlesstest.ServeTLS(t, func(c net.Conn) {
						tc := c.(*tls.Conn)
						if err := tc.Handshake(); err != nil {
							ch <- err
							return
						}
						// Wait for one client byte so TLS 1.3 NewSessionTicket flushes before downlink data;
						// otherwise loaded loopback runners coalesce them and Xray skips the Vision switch.
						var trigger [1]byte
						if _, err := io.ReadFull(tc, trigger[:]); err != nil {
							ch <- err
							return
						}
						_, _ = c.Write(bytes.Repeat([]byte("d"), 200_000)) // downlink traffic
						_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
						_, err := io.Copy(io.Discard, c)
						ch <- err
					})
					o := newNode(t, nodeConfig(e, k))
					c = dial(t, o, port)
					f = c.(*flow)
					tc := innerTLS(t, c)
					if _, err := tc.Write(bytes.Repeat([]byte("u"), 200_000)); err != nil {
						t.Fatal(err)
					}
					if _, err := io.ReadFull(tc, make([]byte, 200_000)); err != nil {
						t.Fatal(err)
					}
					if f.downRaw {
						break
					}
					_ = c.Close()
				}
				if leak {
					// A TLS 1.3 record of the outer connection, as close_notify would be: not an inner record.
					_, _ = f.socket.Write([]byte{0x17, 0x03, 0x03, 0x00, 0x13, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19})
				}
				_ = c.Close() // the inner connection is not closed first: only the outer is
				var err error
				select {
				case err = <-ended:
				case <-time.After(10 * time.Second):
					t.Fatal("the target never saw the connection end")
				}
				var re tls.RecordHeaderError
				bad := strings.Contains(strings.ToLower(errString(err)), "bad record mac") || errors.As(err, &re)
				if leak && !bad {
					t.Fatalf("control failed: the target saw %v for a stray record, so the check cannot see a leak", err)
				}
				if !leak && bad {
					t.Fatalf("the target read corrupt data after the close: %v (close_notify of the outer connection leaked)", err)
				}
			})
		}
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
