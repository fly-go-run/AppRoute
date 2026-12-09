package dns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// answerer is a scripted authoritative server: it answers 192.0.2.1 to A questions unless script says otherwise, and
// records what it was asked.
type answerer struct {
	mu     sync.Mutex
	asked  []*dns.Msg
	script func(req *dns.Msg) *dns.Msg // nil result: the default answer; a nil *dns.Msg with drop set: stay silent
	drop   atomic.Int32                // datagrams still to ignore
	ttl    uint32
}

func (a *answerer) handle(w dns.ResponseWriter, req *dns.Msg) {
	a.mu.Lock()
	a.asked = append(a.asked, req.Copy())
	script := a.script
	a.mu.Unlock()
	if a.drop.Load() > 0 {
		a.drop.Add(-1)
		return
	}
	var resp *dns.Msg
	if script != nil {
		resp = script(req)
	}
	if resp == nil {
		resp = a.defaultAnswer(req)
	}
	_ = w.WriteMsg(resp)
}

func (a *answerer) defaultAnswer(req *dns.Msg) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.RecursionAvailable = true
	ttl := a.ttl
	if ttl == 0 {
		ttl = 60
	}
	q := req.Question[0]
	switch q.Qtype {
	case dns.TypeA:
		resp.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.ParseIP("192.0.2.1").To4()}}
	case dns.TypeAAAA:
		resp.Answer = []dns.RR{&dns.AAAA{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl}, AAAA: net.ParseIP("2001:db8::1")}}
	}
	return resp
}

func (a *answerer) setScript(f func(req *dns.Msg) *dns.Msg) {
	a.mu.Lock()
	a.script = f
	a.mu.Unlock()
}

func (a *answerer) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.asked)
}

func (a *answerer) questions() []*dns.Msg {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]*dns.Msg(nil), a.asked...)
}

func (a *answerer) last() *dns.Msg {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.asked[len(a.asked)-1]
}

// soa is a SOA record for the authority section of a negative answer.
func soa(name string, ttl, minimum uint32) dns.RR {
	return &dns.SOA{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttl},
		Ns: "ns.example.", Mbox: "h.example.", Serial: 1, Refresh: 1, Retry: 1, Expire: 1, Minttl: minimum}
}

type udpServer struct {
	*answerer
	addr string
	srv  *dns.Server
}

func startUDP(t *testing.T) *udpServer {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := &answerer{}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(a.handle)}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return &udpServer{answerer: a, addr: pc.LocalAddr().String(), srv: srv}
}

type countingListener struct {
	net.Listener
	accepted atomic.Int32
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return c, err
}

type tcpServer struct {
	*answerer
	addr string
	l    *countingListener
}

// startTCP serves DNS over TCP on addr ("127.0.0.1:0" for any port); useTLS wraps the listener in a self-signed
// certificate for 127.0.0.1.
func startTCP(t *testing.T, addr string, useTLS bool) *tcpServer {
	t.Helper()
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	cl := &countingListener{Listener: l}
	var nl net.Listener = cl
	if useTLS {
		nl = tls.NewListener(cl, &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}})
	}
	a := &answerer{}
	srv := &dns.Server{Listener: nl, Handler: dns.HandlerFunc(a.handle)}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return &tcpServer{answerer: a, addr: l.Addr().String(), l: cl}
}

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "dns.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"dns.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type dohServer struct {
	*answerer
	url  string
	port int
	conn atomic.Int32 // connections accepted
	reqs atomic.Int32
	code atomic.Int32 // non-zero: answer with this HTTP status
}

func startDoH(t *testing.T) *dohServer {
	t.Helper()
	d := &dohServer{answerer: &answerer{}}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.reqs.Add(1)
		if c := d.code.Load(); c != 0 {
			http.Error(w, "no", int(c))
			return
		}
		raw, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		var req dns.Msg
		if err != nil || req.Unpack(raw) != nil || len(req.Question) != 1 {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		if req.Id != 0 {
			http.Error(w, "DoH queries carry ID 0", http.StatusBadRequest)
			return
		}
		rw := &captureWriter{}
		d.handle(rw, &req)
		if rw.msg == nil {
			return
		}
		out, _ := rw.msg.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	srv.EnableHTTP2 = true
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			d.conn.Add(1)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	d.port = srv.Listener.Addr().(*net.TCPAddr).Port
	d.url = fmt.Sprintf("https://127.0.0.1:%d/dns-query", d.port)
	return d
}

type captureWriter struct{ msg *dns.Msg }

func (c *captureWriter) LocalAddr() net.Addr         { return nil }
func (c *captureWriter) RemoteAddr() net.Addr        { return nil }
func (c *captureWriter) WriteMsg(m *dns.Msg) error   { c.msg = m; return nil }
func (c *captureWriter) Write(b []byte) (int, error) { return len(b), nil }
func (c *captureWriter) Close() error                { return nil }
func (c *captureWriter) TsigStatus() error           { return nil }
func (c *captureWriter) TsigTimersOnly(bool)         {}
func (c *captureWriter) Hijack()                     {}

func ask(t *testing.T, r *Resolver, name string, qtype uint16) *dns.Msg {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	m, err := r.Exchange(ctx, query1(name, qtype, 0x1234))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return m
}

func query1(name string, qtype uint16, id uint16) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	q.Id = id
	return q
}

func udpOf(s *udpServer) []Server { return []Server{{Kind: UDP, Addr: s.addr}} }

func firstA(t *testing.T, m *dns.Msg) string {
	t.Helper()
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok {
			return a.A.String()
		}
	}
	t.Fatalf("no A record in %v", m)
	return ""
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

// Hermetic: a test Resolver reaches loopback only. The tests serve their own upstreams; one that asks for a public server
// (a typo, a copied production address) would send real queries from the developer's machine, so its dial is refused and
// the run fails (owner, 2026-10-10: test cores sent about 65,000 DNS flows in 40 minutes through the live proxy).
var offLoopback struct {
	mu   sync.Mutex
	dial []string
}

func loopbackOnly(next DialFunc) DialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
			offLoopback.mu.Lock()
			offLoopback.dial = append(offLoopback.dial, network+" "+address)
			offLoopback.mu.Unlock()
			return nil, fmt.Errorf("hermetic test: %s %s is off loopback", network, address)
		}
		if next != nil {
			return next(ctx, network, address)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}
}

// newTestResolver is New with every socket (also those of the bootstrap and system sources) behind loopbackOnly.
func newTestResolver(o Options) *Resolver {
	o.Dial = loopbackOnly(o.Dial)
	return New(o)
}

func TestMain(m *testing.M) {
	code := m.Run()
	offLoopback.mu.Lock()
	defer offLoopback.mu.Unlock()
	if len(offLoopback.dial) > 0 {
		fmt.Fprintf(os.Stderr, "FAIL: tests tried to reach servers off loopback: %v\n", offLoopback.dial)
		code = 1
	}
	os.Exit(code)
}

// The guard refuses an address off loopback, and records it for TestMain.
func TestLoopbackOnlyRefusesPublicServers(t *testing.T) {
	offLoopback.mu.Lock()
	before := len(offLoopback.dial)
	offLoopback.mu.Unlock()
	r := newTestResolver(Options{Servers: []Server{{Kind: UDP, Addr: "223.5.5.5:53"}}, Timeout: 200 * time.Millisecond})
	defer r.Close()
	if _, err := r.LookupIP(context.Background(), "x.test", V4); err == nil {
		t.Fatal("a public server was reached")
	}
	// Only this test's own dials to 223.5.5.5 are taken back out: an earlier test's violation stays and fails the run.
	offLoopback.mu.Lock()
	kept, n := offLoopback.dial[:before:before], 0
	for _, d := range offLoopback.dial[before:] {
		if strings.Contains(d, "223.5.5.5") {
			n++
		} else {
			kept = append(kept, d)
		}
	}
	offLoopback.dial = kept
	offLoopback.mu.Unlock()
	if n == 0 {
		t.Fatal("the dial was not recorded")
	}
}
