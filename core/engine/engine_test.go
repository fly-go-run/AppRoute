package engine

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Fake credentials for parsing only; nothing connects to these hosts.
var testLinks = strings.Join([]string{
	"vless://11111111-1111-1111-1111-111111111111@hk.example.com:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq&sid=ab12&type=tcp&flow=xtls-rprx-vision#HK-Reality",
	"hysteria2://secretpw@jp.example.org:8443?sni=jp.example.org&insecure=1#JP-Hy2",
	"ss://YWVzLTI1Ni1nY206c2VjcmV0cHc@us.example.net:8388#US-SS",
	"trojan://secretpw@sg.example.com:443?sni=sg.example.com#SG-Trojan",
	"this is not a link",
	"http://example.com/not-a-proxy",
	"",
}, "\n")

var homeDir string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "approute-core-test")
	if err != nil {
		panic(err)
	}
	homeDir = dir
	// mihomo's cache file (selections, ETags) is opened once, at the first use: keep it in the test directory, never in
	// the real ~/.config/mihomo, also for a test that touches the cache before any Start.
	// No test core reaches the internet's DNS (hermetic_test.go); the run fails if one tries.
	finishHermetic := setupHermeticNetwork(dir)
	code := m.Run()
	Stop()
	if v := finishHermetic(); code == 0 {
		code = v
	}
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestNodeSetFromShareLinks(t *testing.T) {
	useProductionProbes(t)
	ns, info, err := buildNodeSet(Options{ShareLinks: testLinks, Rules: "# comment\n\nPROCESS-NAME,curl,REJECT\n", ControllerPort: 19190, ControllerSecret: "s"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if info.Nodes != 4 || info.Skipped != 2 {
		t.Fatalf("nodes=%d skipped=%d, want 4 and 2", info.Nodes, info.Skipped)
	}
	types := map[string]bool{}
	for _, d := range ns.nodes {
		types[d.Type] = true
	}
	for _, want := range []string{"vless", "hysteria2", "ss", "trojan"} {
		if !types[want] {
			t.Errorf("missing proxy type %s in %v", want, types)
		}
	}
	if len(ns.nodes) != 4 {
		t.Fatalf("%d node definitions, want 4", len(ns.nodes))
	}
	if len(ns.groups) != 2 || ns.groups[0].Name != SelectGroup || ns.groups[1].Name != AutoGroup {
		t.Fatalf("unexpected groups %+v", ns.groups)
	}
	sel, auto := ns.groups[0], ns.groups[1]
	if members := sel.Members; sel.Kind != kindSelect || len(members) != 6 || members[0] != AutoGroup || members[5] != "DIRECT" {
		t.Errorf("select group %+v", sel)
	}
	if auto.Kind != kindURLTest || len(auto.Members) != 4 || auto.URL != probeURL || auto.Interval != 300 {
		t.Errorf("auto group %+v", auto)
	}
	// The built-in local-network, intranet, captive and system-services rules come first (no policy block here), then the user's rule and the default MATCH.
	if got := info.ruleTexts; len(got) != len(localNetworkRules)+len(intranetRules(nil))+len(captiveHosts)+len(systemRules)+2 || got[len(got)-2] != "PROCESS-NAME,curl,REJECT" || got[len(got)-1] != "MATCH,"+SelectGroup {
		t.Errorf("rules %v", got)
	}
}

func TestNodeSetKeepsUserMatch(t *testing.T) {
	_, info, err := buildNodeSet(Options{ShareLinks: testLinks, Rules: "MATCH,DIRECT", ControllerPort: 19190, ControllerSecret: "s"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range info.ruleTexts {
		if r == "MATCH,"+SelectGroup {
			t.Errorf("must not append MATCH when the user has one:\n%v", info.ruleTexts)
		}
	}
}

func TestNodeSetZeroNodes(t *testing.T) {
	for _, links := range []string{"", "\n\n", "garbage\nhttp://example.com\n# vless://x@y:1"} {
		if _, _, err := buildNodeSet(Options{ShareLinks: links, ControllerPort: 19190, ControllerSecret: "s"}, nil); err == nil {
			t.Errorf("expected an error for %q", links)
		}
	}
}

func TestNodeSetFixesNames(t *testing.T) {
	links := "trojan://p@a.example.com:443#DIRECT\ntrojan://p@b.example.com:443#\ntrojan://p@c.example.com:443#dup\ntrojan://p@d.example.com:443#dup"
	ns, info, err := buildNodeSet(Options{ShareLinks: links, ControllerPort: 19190, ControllerSecret: "s"}, nil)
	if err != nil || info.Nodes != 4 {
		t.Fatalf("err=%v info=%+v", err, info)
	}
	seen := map[string]bool{}
	for _, p := range ns.nodes {
		n := p.Name
		if n == "" || n == "DIRECT" || seen[n] {
			t.Errorf("bad or duplicate node name %q", n)
		}
		seen[n] = true
	}
}

// echoServer accepts connections, echoes bytes, and counts accepted connections.
func echoServer(t *testing.T) (port int, accepted *atomic.Int32) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	accepted = new(atomic.Int32)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, accepted
}

func startCore(t *testing.T, rules string) (port int, secret string) {
	t.Helper()
	port, secret = freePort(t), "test-secret"
	if _, err := Start(Options{HomeDir: homeDir, ShareLinks: testLinks, Rules: rules, ControllerPort: port, ControllerSecret: secret}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(Stop)
	return port, secret
}

func dial(t *testing.T, host string, port int, id Identity) net.Conn {
	t.Helper()
	fd, err := OpenTCP(host, uint16(port), id)
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fd), "swift-side")
	conn, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// expectEcho sends bytes through the core and expects them back from the echo server.
func expectEcho(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	msg := []byte("hello through the core")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != string(msg) {
		t.Fatalf("echo: got %q err %v", buf, err)
	}
}

// expectRefused expects the core to close the connection without delivering any data.
func expectRefused(t *testing.T, conn net.Conn, accepted *atomic.Int32) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("hello"))
	buf := make([]byte, 16)
	n, err := conn.Read(buf)
	if n != 0 || err == nil {
		t.Fatalf("expected the connection to be closed, read %d bytes err %v", n, err)
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("connection was held open instead of refused")
	}
	if accepted.Load() != 0 {
		t.Fatalf("a refused flow reached the destination")
	}
}

func TestProcessNameRule(t *testing.T) {
	startCore(t, "PROCESS-NAME,curl,REJECT\nMATCH,DIRECT")
	port, accepted := echoServer(t)

	expectRefused(t, dial(t, "127.0.0.1", port, Identity{Process: "curl", ProcessPath: "/usr/bin/curl", User: "curl"}), accepted)
	expectEcho(t, dial(t, "127.0.0.1", port, Identity{Process: "wget", ProcessPath: "/opt/homebrew/bin/wget", User: "wget"}))
	if accepted.Load() != 1 {
		t.Fatalf("destination accepted %d connections, want 1", accepted.Load())
	}
}

func TestHostnameDestination(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	port, _ := echoServer(t)
	// "localhost" travels as Host and is resolved by the core's own resolver (hosts file), not by the extension.
	expectEcho(t, dial(t, "localhost", port, Identity{Process: "wget"}))
}

func TestProcessPathWildcardRule(t *testing.T) {
	startCore(t, "PROCESS-PATH-WILDCARD,/Applications/Foo.app/*,REJECT\nMATCH,DIRECT")
	port, accepted := echoServer(t)

	helper := "/Applications/Foo.app/Contents/Frameworks/Foo Helper.app/Contents/MacOS/Foo Helper"
	expectRefused(t, dial(t, "127.0.0.1", port, Identity{Process: "Foo Helper", ProcessPath: helper}), accepted)
	expectEcho(t, dial(t, "127.0.0.1", port, Identity{Process: "Bar", ProcessPath: "/Applications/Bar.app/Contents/MacOS/Bar"}))
}

func TestInUserRule(t *testing.T) {
	startCore(t, "IN-USER,com.example.foo,REJECT\nMATCH,DIRECT")
	port, accepted := echoServer(t)

	expectRefused(t, dial(t, "127.0.0.1", port, Identity{Process: "Foo", User: "com.example.foo"}), accepted)
	expectEcho(t, dial(t, "127.0.0.1", port, Identity{Process: "Bar", User: "com.example.bar"}))
}

func controllerStatus(t *testing.T, port int, auth string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/proxies", port), nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if err != nil {
		return -1
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func TestControllerAndRestart(t *testing.T) {
	port, secret := startCore(t, "MATCH,DIRECT")
	if got := controllerStatus(t, port, "Bearer "+secret); got != 200 {
		t.Fatalf("with secret: %d", got)
	}
	if got := controllerStatus(t, port, ""); got != 401 {
		t.Fatalf("without secret: %d, want 401", got)
	}
	if got := controllerStatus(t, port, "Bearer wrong"); got != 401 {
		t.Fatalf("wrong secret: %d, want 401", got)
	}

	Stop()
	if got := controllerStatus(t, port, "Bearer "+secret); got != -1 {
		t.Fatalf("controller still answering after Stop: %d", got)
	}
	if _, err := OpenTCP("127.0.0.1", 80, Identity{}); err == nil {
		t.Fatal("OpenTCP must fail while stopped")
	}

	// Same port again, and a second Start without Stop in between.
	for i := 0; i < 2; i++ {
		if _, err := Start(Options{HomeDir: homeDir, ShareLinks: testLinks, Rules: "MATCH,DIRECT", ControllerPort: port, ControllerSecret: secret}); err != nil {
			t.Fatalf("restart %d: %v", i, err)
		}
		if got := controllerStatus(t, port, "Bearer "+secret); got != 200 {
			t.Fatalf("after restart %d: %d", i, got)
		}
	}
	echo, _ := echoServer(t)
	expectEcho(t, dial(t, "127.0.0.1", echo, Identity{Process: "wget"}))
}

func TestStartRejectsBadConfig(t *testing.T) {
	port := freePort(t)
	if _, err := Start(Options{HomeDir: homeDir, ShareLinks: "garbage", ControllerPort: port, ControllerSecret: "x"}); err == nil {
		t.Fatal("expected an error for zero nodes")
	}
	if _, err := Start(Options{HomeDir: homeDir, ShareLinks: testLinks, Rules: "NOT-A-RULE,x,DIRECT", ControllerPort: port, ControllerSecret: "x"}); err == nil {
		t.Fatal("expected an error for an invalid rule")
	}
	if _, err := OpenTCP("127.0.0.1", 80, Identity{}); err == nil {
		t.Fatal("OpenTCP must fail after a failed Start")
	}
}

// Links the share-link converter must not log (no port / no host). Fake credentials.
var leakyLinks = []string{
	"vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@leak-host.example.com#NoPort",
	"vless://aaaaaaaa-bbbb-cccc-dddd-ffffffffffff@:443#NoHost",
	"vmess://aaaaaaaa-bbbb-cccc-dddd-111111111111@leak-vmess.example.com#NoPort",
}

var leakMarkers = []string{"aaaaaaaa", "leak-host", "leak-vmess", "NoPort", "NoHost"}

// captureLog captures the standard logger.
func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var out fixtureLog
	old := stdlog.Writer()
	stdlog.SetOutput(&out)
	defer stdlog.SetOutput(old)
	fn()
	return out.String()
}

func TestShareLinkConversionNeverLogsCredentials(t *testing.T) {
	canary := captureLog(t, func() { stdlog.Print("capture-canary") })
	if !strings.Contains(canary, "capture-canary") {
		t.Fatal("logger capture failed")
	}

	text := strings.Join(append(leakyLinks, testLinks), "\n")
	var info BuildInfo
	var err error
	logged := captureLog(t, func() {
		_, info, err = buildNodeSet(Options{ShareLinks: text, ControllerPort: 19190, ControllerSecret: "s"}, nil)
	})
	if err != nil || info.Nodes != 4 {
		t.Fatalf("err=%v info=%+v", err, info)
	}
	for _, m := range leakMarkers {
		if strings.Contains(logged, m) {
			t.Errorf("share-link content %q was logged:\n%s", m, logged)
		}
	}
	// Invalid lines are reported only as redacted line numbers.
	if info.Skipped != 5 || len(info.InvalidLines) != 5 || info.InvalidLines[0] != 1 {
		t.Errorf("unexpected invalid lines: %+v", info)
	}

	// All lines bad: the error carries counts and line numbers only.
	_, _, err = buildNodeSet(Options{ShareLinks: strings.Join(leakyLinks, "\n"), ControllerPort: 19190, ControllerSecret: "s"}, nil)
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, m := range leakMarkers {
		if strings.Contains(err.Error(), m) {
			t.Errorf("error leaks %q: %v", m, err)
		}
	}
	if !strings.Contains(err.Error(), "3 invalid lines") || !strings.Contains(err.Error(), "line 1") {
		t.Errorf("error should give redacted counts and line numbers: %v", err)
	}
}

func TestBadNodeIsDroppedNotFatal(t *testing.T) {
	// Converts fine, but the node parser rejects the REALITY public key.
	badReality := "vless://22222222-2222-2222-2222-222222222222@bad.example.com:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=bad&sid=ab12&type=tcp#Bad-Reality"
	text := testLinks + "\n" + badReality
	ns, info, err := buildNodeSet(Options{ShareLinks: text, ControllerPort: 19190, ControllerSecret: "s"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if info.Nodes != 4 || info.Skipped != 3 {
		t.Fatalf("info=%+v, want 4 nodes and 3 invalid lines", info)
	}
	for _, p := range ns.nodes {
		if p.Name == "Bad-Reality" || p.Server == "bad.example.com" {
			t.Error("the rejected node must not be in the configuration")
		}
	}

	// And the core really starts with the valid ones.
	port := freePort(t)
	got, err := Start(Options{HomeDir: homeDir, ShareLinks: text, Rules: "MATCH,DIRECT", ControllerPort: port, ControllerSecret: "s"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(Stop)
	if got.Nodes != 4 {
		t.Fatalf("started with %d nodes", got.Nodes)
	}

	// Only invalid nodes: error, no start.
	if _, _, err := buildNodeSet(Options{ShareLinks: badReality, ControllerPort: 19190, ControllerSecret: "s"}, nil); err == nil {
		t.Fatal("expected an error when no node survives validation")
	}
}

func TestIPv6LiteralDestinationDirect(t *testing.T) {
	l, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	startCore(t, "MATCH,DIRECT")
	expectEcho(t, dial(t, "::1", l.Addr().(*net.TCPAddr).Port, Identity{Process: "wget"}))
}

// listenInRange listens on 127.0.0.1 on the first free port of [lo, hi]. The sniffer only looks at the ports in its
// whitelist (HTTP 80, 8080-8880; TLS 443, 8443), so these tests cannot use an ephemeral port.
func listenInRange(t *testing.T, lo, hi int) (net.Listener, int) {
	t.Helper()
	for p := lo; p <= hi; p++ {
		if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p)); err == nil {
			t.Cleanup(func() { l.Close() })
			return l, p
		}
	}
	t.Skipf("no free port in %d-%d", lo, hi)
	return nil, 0
}

// countingEcho accepts on l, echoes bytes and counts connections.
func countingEcho(l net.Listener) *atomic.Int32 {
	accepted := new(atomic.Int32)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return accepted
}

// expectClosedWithoutData expects the core to close the flow after the client's first bytes, delivering nothing.
func expectClosedWithoutData(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 16)
	n, err := conn.Read(buf)
	if n != 0 || err == nil {
		t.Fatalf("expected the connection to be closed, read %d bytes err %v", n, err)
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("connection was held open instead of refused")
	}
}

// An app that resolved DNS itself reaches the core with only an IP. The domain must come from the HTTP Host header,
// so a domain rule matches; the sniffed domain is then what the core dials.
func TestSniffHTTPHostRule(t *testing.T) {
	startCore(t, "DOMAIN,sniffed.test,REJECT\nMATCH,DIRECT")
	l, port := listenInRange(t, 8080, 8880)
	accepted := countingEcho(l)

	req := func(host string) string { return "GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n" }

	conn := dial(t, "127.0.0.1", port, Identity{Process: "curl"})
	if _, err := conn.Write([]byte(req("sniffed.test"))); err != nil {
		t.Fatal(err)
	}
	expectClosedWithoutData(t, conn)
	if accepted.Load() != 0 {
		t.Fatal("a flow whose sniffed Host matched a REJECT rule reached the destination")
	}

	// "localhost" is sniffed, does not match the rule, and is resolved by the core (hosts file) to the listener.
	conn = dial(t, "127.0.0.1", port, Identity{Process: "curl"})
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	msg := req("localhost")
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != msg {
		t.Fatalf("echo: got %q err %v", buf, err)
	}
	if accepted.Load() != 1 {
		t.Fatalf("destination accepted %d connections, want 1", accepted.Load())
	}
}

// Same for TLS: the ClientHello's SNI names the domain. The server side is a plain echo, so the handshake itself
// never completes; only whether the ClientHello reached the listener matters.
func TestSniffTLSServerNameRule(t *testing.T) {
	startCore(t, "DOMAIN,sniffed.test,REJECT\nMATCH,DIRECT")
	l, port := listenInRange(t, 8443, 8443)
	accepted := countingEcho(l)

	hello := func(conn net.Conn, sni string) error {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		return tls.Client(conn, &tls.Config{ServerName: sni, InsecureSkipVerify: true}).Handshake()
	}

	conn := dial(t, "127.0.0.1", port, Identity{Process: "curl"})
	if err := hello(conn, "sniffed.test"); err == nil {
		t.Fatal("handshake unexpectedly succeeded")
	}
	if accepted.Load() != 0 {
		t.Fatal("a flow whose sniffed SNI matched a REJECT rule reached the destination")
	}

	conn = dial(t, "127.0.0.1", port, Identity{Process: "curl"})
	_ = hello(conn, "localhost")
	deadline := time.Now().Add(3 * time.Second)
	for accepted.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if accepted.Load() != 1 {
		t.Fatalf("destination accepted %d connections, want 1", accepted.Load())
	}
}

func TestControllerVersionIsEngineVersion(t *testing.T) {
	port, secret := startCore(t, "MATCH,DIRECT")
	code, body := controllerDo(t, port, secret, http.MethodGet, "/version", "")
	if code != 200 {
		t.Fatalf("GET /version: %d %s", code, body)
	}
	var v struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatal(err)
	}
	if want := Version; v.Version != want {
		t.Fatalf("/version = %q, want %q", v.Version, want)
	}
}
