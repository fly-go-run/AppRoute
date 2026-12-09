package engine

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	D "github.com/miekg/dns"
)

func startMockDNSUDP(t *testing.T, handler func(qname string) net.IP) (addr string, hits *atomic.Int64) {
	t.Helper()
	var count atomic.Int64
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock udp dns: %v", err)
	}
	srv := &D.Server{
		PacketConn: pc,
		Handler: D.HandlerFunc(func(w D.ResponseWriter, r *D.Msg) {
			count.Add(1)
			m := new(D.Msg)
			m.SetReply(r)
			if len(r.Question) == 1 && r.Question[0].Qtype == D.TypeA {
				if ip := handler(ruleHost(r.Question[0].Name)); ip != nil {
					m.Answer = append(m.Answer, &D.A{
						Hdr: D.RR_Header{Name: r.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 60},
						A:   ip.To4(),
					})
				}
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String(), &count
}

func startLocalSOCKS5(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveTestSOCKS5(c)
		}
	}()
	return ln.Addr().String()
}

func serveTestSOCKS5(c net.Conn) {
	defer c.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	_, _ = c.Write([]byte{0x05, 0x00})
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		var b [4]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return
		}
		host = net.IP(b[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = string(b)
	default:
		return
	}
	var p [2]byte
	if _, err := io.ReadFull(c, p[:]); err != nil {
		return
	}
	port := int(p[0])<<8 | int(p[1])
	remote, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 3*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	go func() {
		_, _ = io.Copy(remote, c)
		_ = remote.Close()
	}()
	_, _ = io.Copy(c, remote)
}

func freeLocalPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestAnswerRouterDNSGeoIPCNFallbackAndStrictFailClosed(t *testing.T) {
	domAddr, domHits := startMockDNSUDP(t, func(qname string) net.IP {
		switch qname {
		case "cn-site.example":
			return net.ParseIP("114.114.114.114")
		case "foreign-site.example", "strict-site.example":
			return net.ParseIP("1.2.3.4") // outside geoip-cn (simulates poisoned/foreign domestic reply)
		default:
			return net.ParseIP("203.0.113.9")
		}
	})
	doh := newTestDoH(t, "93.184.216.34")
	useDoH(t, doh)
	socksAddr := startLocalSOCKS5(t)

	snapDir := t.TempDir()
	cnFile := filepath.Join(snapDir, "geoip-cn.txt")
	if err := os.WriteFile(cnFile, []byte("114.114.114.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Serve ruleset snapshot via local HTTP server only if needed; using manifest.txt loads offline immediately.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("114.114.114.0/24\n"))
	}))
	defer ts.Close()
	rsURL := ts.URL + "/geoip-cn.txt"
	if err := os.WriteFile(filepath.Join(snapDir, "manifest.txt"), []byte("geoip-cn.txt "+rsURL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	prof := Profile{
		Version: 1,
		RuleSets: []ProfileRuleSet{{
			Name:     "geoip-cn",
			URL:      rsURL,
			Behavior: "ipcidr",
			Format:   "text",
			Interval: 86400,
		}},
	}
	profJSON, err := json.Marshal(prof)
	if err != nil {
		t.Fatal(err)
	}

	home := t.TempDir()
	ctrlPort := freeLocalPort(t)
	_, err = Start(Options{
		HomeDir:          home,
		SnapshotDir:      snapDir,
		ShareLinks:       "socks5://" + socksAddr + "#ProxyA",
		Rules:            "DOMAIN,force-direct.example,DIRECT\nRULE-SET,geoip-cn,DIRECT\nMATCH," + SelectGroup,
		Profile:          string(profJSON),
		ControllerPort:   ctrlPort,
		ControllerAddr:   net.JoinHostPort("127.0.0.1", strconv.Itoa(ctrlPort)),
		ControllerSecret: "test-secret",
		DirectDNS:        []string{domAddr},
		DisableSystemDNS: true,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { Stop() })

	query := func(name string, strict bool) (*D.Msg, string) {
		t.Helper()
		req := new(D.Msg)
		req.SetQuestion(D.Fqdn(name), D.TypeA)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return AnswerRouterDNS(ctx, req, netip.MustParseAddr("192.168.100.20"), RouterDNSOptions{
			CNIPSet: "geoip-cn",
			Strict:  strict,
		})
	}

	// 1. Unknown foreign domain hitting geoip-cn (no-resolve absent): domestic returns non-CN IP -> MUST fall back to Proxy DoH.
	resp, path := query("foreign-site.example", false)
	if path != DNSPathDoH {
		t.Fatalf("foreign-site.example path = %q, want %q (rcode=%d)", path, DNSPathDoH, resp.Rcode)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].(*D.A).A.String() != "93.184.216.34" {
		t.Fatalf("foreign-site.example answer = %v, want 93.184.216.34", resp.Answer)
	}

	// 2. Unknown CN domain hitting geoip-cn: domestic returns 114.114.114.114 (inside geoip-cn) -> cn-fallback.
	resp, path = query("cn-site.example", false)
	if path != "cn-fallback" {
		t.Fatalf("cn-site.example path = %q, want cn-fallback", path)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].(*D.A).A.String() != "114.114.114.114" {
		t.Fatalf("cn-site.example answer = %v, want 114.114.114.114", resp.Answer)
	}

	// 3. Strict query hitting geoip-cn: MUST NOT ask domestic DNS at all, goes straight to Proxy DoH.
	domBefore := domHits.Load()
	remoteBefore := doh.hits.Load()
	resp, path = query("strict-site.example", true)
	if path != DNSPathDoH {
		t.Fatalf("strict-site.example path = %q, want %q", path, DNSPathDoH)
	}
	if domHits.Load() != domBefore {
		t.Fatalf("strict query leaked to domestic DNS (%d -> %d)", domBefore, domHits.Load())
	}
	if doh.hits.Load() <= remoteBefore {
		t.Fatalf("strict query did not reach proxy DoH")
	}

	// 4. Strict query matching a DIRECT rule MUST fail closed with SERVFAIL and never ask domestic DNS.
	domBefore = domHits.Load()
	resp, path = query("force-direct.example", true)
	if path != "strict-direct" || resp.Rcode != D.RcodeServerFailure {
		t.Fatalf("strict DIRECT query = (%q, rcode=%d), want (strict-direct, SERVFAIL)", path, resp.Rcode)
	}
	if domHits.Load() != domBefore {
		t.Fatalf("strict DIRECT query leaked to domestic DNS (%d -> %d)", domBefore, domHits.Load())
	}
}

func TestDeferControllerOpensOnlyOnStartController(t *testing.T) {
	port := freeLocalPort(t)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))

	_, err := Start(Options{
		HomeDir:          t.TempDir(),
		ShareLinks:       "socks5://127.0.0.1:1080#NodeA",
		Rules:            "MATCH,DIRECT",
		ControllerPort:   port,
		ControllerAddr:   addr,
		ControllerSecret: "s",
		DeferController:  true,
		DisableSystemDNS: true,
	})
	if err != nil {
		t.Fatalf("Start(DeferController): %v", err)
	}
	t.Cleanup(func() { Stop() })

	// Before StartController, the controller port must NOT accept connections.
	if c, dialErr := net.DialTimeout("tcp", addr, 200*time.Millisecond); dialErr == nil {
		_ = c.Close()
		t.Fatalf("controller %s was already listening before StartController", addr)
	}

	if err := StartController(); err != nil {
		t.Fatalf("StartController: %v", err)
	}

	resp, err := http.Get("http://" + addr + "/version")
	if err != nil {
		t.Fatalf("GET /version after StartController: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET /version status = %d, want 401", resp.StatusCode)
	}
}

func TestRouterUDPSessionCloseUnregistersParentAfterFunc(t *testing.T) {
	port := freeLocalPort(t)
	_, err := Start(Options{
		HomeDir:          t.TempDir(),
		ShareLinks:       "socks5://127.0.0.1:1080#NodeA",
		Rules:            "MATCH,DIRECT",
		ControllerPort:   port,
		ControllerAddr:   net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		ControllerSecret: "s",
		DisableSystemDNS: true,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { Stop() })

	parent, parentCancel := context.WithCancel(context.Background())
	defer parentCancel()

	sess, err := NewRouterUDPSession(
		parent,
		netip.MustParseAddrPort("192.168.100.20:50000"),
		netip.MustParseAddrPort("1.1.1.1:53"),
		Identity{Process: "test"},
		0,
		func(netip.AddrPort, []byte) {},
		nil,
	)
	if err != nil {
		t.Fatalf("NewRouterUDPSession: %v", err)
	}
	stopParent := sess.stopParent
	if stopParent == nil {
		t.Fatal("expected stopParent callback to be retained")
	}
	sess.Close()
	// Calling stopParent a second time must return false because Close already unregistered it.
	if stopParent() {
		t.Fatal("Close did not unregister parent context AfterFunc callback")
	}
}

// A non-HTTP/TLS real-IP TCP flow that resolves a reverse-mapped domain (NameMapping) must still
// fall back to the client's original IP via SystemAddr when DIRECT DNS returns no address.
func TestServeTCPConnDirectFallsBackToOriginalIPOnNameMapping(t *testing.T) {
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
	echoAddr := echoLn.Addr().(*net.TCPAddr).AddrPort()

	// Domestic DNS returns empty answer (no address) for every query.
	domAddr, _ := startMockDNSUDP(t, func(string) net.IP { return nil })

	port := freeLocalPort(t)
	_, err = Start(Options{
		HomeDir:          t.TempDir(),
		ShareLinks:       "socks5://127.0.0.1:1080#NodeA",
		Rules:            "MATCH,DIRECT",
		ControllerPort:   port,
		ControllerAddr:   net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		ControllerSecret: "s",
		DirectDNS:        []string{domAddr},
		DisableSystemDNS: true,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { Stop() })

	// Populate reverse mapping for the real destination IP to an unresolvable domain.
	cur.Load().names.RememberFor(echoAddr.Addr(), "unresolvable.example.invalid", time.Minute)

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	done := make(chan error, 1)
	go func() {
		done <- ServeTCPConn(serverConn, netip.MustParseAddrPort("192.168.100.20:54321"), "", echoAddr, Identity{Process: "test"}, 0)
	}()

	_ = clientConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := clientConn.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(clientConn, buf); err != nil {
		t.Fatalf("read echoed bytes (SystemAddr fallback failed): %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("got %q, want ping", string(buf))
	}
	_ = clientConn.Close()
	if err := <-done; err != nil {
		t.Fatalf("ServeTCPConn: %v", err)
	}
}
