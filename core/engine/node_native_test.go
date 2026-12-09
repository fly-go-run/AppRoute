package engine

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2N "github.com/fly-go-run/AppRoute/V2/node"
	V2O "github.com/fly-go-run/AppRoute/V2/outbound"
)

func nativeFields(name string) map[string]any {
	return map[string]any{"name": name, "type": "http", "server": "127.0.0.1", "port": 9}
}

func TestNativeUnsupportedPreservesIdentityAndRefuses(t *testing.T) {
	cases := []map[string]any{{"type": "vless", "uuid": "11111111-1111-1111-1111-111111111111", "network": "grpc"}}
	for _, extra := range cases {
		fields := nativeFields("Retained")
		for k, v := range extra {
			fields[k] = v
		}
		n, err := nativeNodeOf(fields)
		if err != nil {
			t.Fatal(err)
		}
		if n.Name() != "Retained" || n.Kind() != V2X.KindProxy || n.Info().Type == "reject" || len(n.Info().Unsupported) == 0 || n.ob != nil {
			t.Fatal("identity or unsupported state lost")
		}
		if n.Health("http://127.0.0.1").Alive || n.SupportsUDP() {
			t.Fatal("unsupported node was usable")
		}
		_, err = n.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{Strict: true}})
		var refusal *V2X.PolicyRefusal
		var classified *V2X.DialError
		if !errors.As(err, &refusal) || !errors.As(err, &classified) || !classified.Final || classified.Reason != "unsupported-node" {
			t.Fatalf("refusal=%v", err)
		}
		if _, err = n.ListenUDP(context.Background(), &V2X.Dial{}); err == nil {
			t.Fatal("unsupported node opened UDP")
		}
		_ = n.Close()
	}
}

// Socket hints that no outbound implements must not take a node out of use.
func TestNativeNodeIgnoresDialHints(t *testing.T) {
	for _, extra := range []map[string]any{{"tfo": true}, {"mptcp": true}, {"routing-mark": 4}, {"tfo": true, "mptcp": true, "routing-mark": 255}} {
		fields := nativeFields("Hinted")
		for k, v := range extra {
			fields[k] = v
		}
		n, err := nativeNodeOf(fields)
		if err != nil {
			t.Fatal(err)
		}
		if n.ob == nil || len(n.Info().Unsupported) != 0 {
			t.Fatalf("%v: node unusable (%v)", extra, n.Info().Unsupported)
		}
		if !n.def.Supported() {
			t.Fatalf("%v: not eligible for automatic groups", extra)
		}
		_ = n.Close()
	}
}

func TestNativeConfigBuildsRealDefinitionsWithoutYAML(t *testing.T) {
	ns, _, err := buildNodeSet(Options{ShareLinks: "http://secret-user:secret-password@127.0.0.1:8080#Node", ControllerPort: 19190, ControllerSecret: "controller"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := prepareNodes(ns.nodes, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.discard()
	n := plan.nodes["Node"]
	if n == nil || n.ob == nil || n.Info().Type != "http" {
		t.Fatal("native node was not built")
	}
}

func TestNativeUnsupportedNeverEntersAutomaticGroups(t *testing.T) {
	body := []byte("proxies:\n - {name: Legacy, type: vless, server: 127.0.0.1, port: 9, uuid: 11111111-1111-1111-1111-111111111111, network: grpc}\n - {name: Good, type: http, server: 127.0.0.1, port: 9}\n")
	content, err := parseSubscription("source", body)
	if err != nil {
		t.Fatal(err)
	}
	prof := &Profile{Subscriptions: []ProfileSubscription{{ID: "source", Name: "source"}}, Groups: []ProfileGroup{{Name: "Region", Type: groupTypeURLTest, Filter: ".*"}}}
	ns, err := importNodes("", prof, t.TempDir(), []subNodes{{id: "source", nodes: content.nodes}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range ns.groups {
		if g.Kind == kindURLTest {
			for _, name := range g.Members {
				if strings.HasPrefix(name, "Legacy") {
					t.Fatal("unsupported automatic member")
				}
			}
		}
	}
	if !ns.targets["Legacy"+subNameSep+"source"] {
		t.Fatal("unsupported node disappeared")
	}
}

type nativeCountSockets struct{ calls atomic.Int32 }

func (s *nativeCountSockets) dial(context.Context, []netip.AddrPort, familyPref) (net.Conn, error) {
	s.calls.Add(1)
	return nil, errors.New("unexpected socket")
}
func (s *nativeCountSockets) listen(context.Context, string) (net.PacketConn, error) {
	s.calls.Add(1)
	return nil, errors.New("unexpected socket")
}

func TestNativeChainReadsCurrentEntryAndCarriesStrict(t *testing.T) {
	old := cur.Load()
	defer cur.Store(old)
	sockets := &nativeCountSockets{}
	direct := newDirect("Entry", directOptions{socks: sockets})
	fields := nativeFields("Landing")
	fields["server"] = "203.0.113.1"
	fields["dialer-proxy"] = "Entry"
	n, err := nativeNodeOf(fields)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	cur.Store(&snapshot{exits: map[string]V2X.Exit{"Entry": direct}})
	_, err = n.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{Host: "target.invalid", Port: 443, Strict: true}})
	if !errors.Is(err, V2X.ErrStrictDirect) || sockets.calls.Load() != 0 {
		t.Fatalf("strict entry=%v, sockets=%d", err, sockets.calls.Load())
	}
	cur.Store(&snapshot{exits: map[string]V2X.Exit{"Entry": &reject{name: "NewEntry"}}})
	_, err = n.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{Host: "target.invalid", Port: 443}})
	if err == nil || sockets.calls.Load() != 0 {
		t.Fatal("landing retained old entry")
	}
}

// A CONNECT server entirely on loopback. The target name is deliberately not resolved.
func nativeConnectServer(t *testing.T, probe bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = rw.WriteString("HTTP/1.1 200 Connection established\r\n\r\n")
		_ = rw.Flush()
		if probe {
			request, err := http.ReadRequest(bufio.NewReader(c))
			if err != nil {
				return
			}
			request.Body.Close()
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		} else {
			_, _ = io.Copy(c, c)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}
func nativeHTTPAt(t *testing.T, srv *httptest.Server) *nodeExit {
	t.Helper()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	p, _ := strconv.Atoi(port)
	fields := nativeFields("HTTP")
	fields["port"] = p
	n, err := nativeNodeOf(fields)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	return n
}
func TestNativeTCPAndHealthRecordUseOneNode(t *testing.T) {
	n := nativeHTTPAt(t, nativeConnectServer(t, false))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r, err := n.DialTCP(ctx, &V2X.Dial{Dest: V2X.Dest{Host: "target.invalid", Port: 443}})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Conn.Close()
	_ = r.Conn.SetDeadline(time.Now().Add(time.Second))
	if !reflect.DeepEqual(r.Chain, []string{"HTTP"}) {
		t.Fatal(r.Chain)
	}
	_, _ = r.Conn.Write([]byte("payload"))
	b := make([]byte, 7)
	if _, err = io.ReadFull(r.Conn, b); err != nil || string(b) != "payload" {
		t.Fatalf("payload=%s err=%v", b, err)
	}
	probe := nativeHTTPAt(t, nativeConnectServer(t, true))
	url := "http://target.invalid/probe"
	delay, err := probe.Probe(ctx, url, "204", currentCheckGeneration())
	if err != nil || delay == 0 {
		t.Fatalf("probe delay=%d err=%v", delay, err)
	}
	if probe.Health(url).Alive || probe.Info().History[0].Delay != 0 {
		t.Fatal("expected-status health and REST response history diverged")
	}
	before := len(probe.Info().History)
	_, _ = probe.Probe(ctx, url, "200", currentCheckGeneration()+1)
	if len(probe.Info().History) != before {
		t.Fatal("stale generation changed record")
	}
	cancelled, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	_, _ = probe.Probe(cancelled, url, "200", currentCheckGeneration())
	if len(probe.Info().History) != before {
		t.Fatal("cancelled probe changed record")
	}
}

type closeCountingOutbound struct {
	V2O.Outbound
	count atomic.Int32
}

func (o *closeCountingOutbound) Close() error { o.count.Add(1); return nil }
func TestNativeCandidateRetainsUnchangedAndClosesRetired(t *testing.T) {
	old := liveNodes
	defer func() { liveNodes = old }()
	a, err := nativeNodeOf(nativeFields("A"))
	if err != nil {
		t.Fatal(err)
	}
	counter := &closeCountingOutbound{Outbound: a.ob}
	a.ob = counter
	liveNodes = map[string]*nodeExit{"A": a}
	plan, err := prepareNodes([]V2N.Def{defOf(t, nativeFields("A")), defOf(t, nativeFields("B"))}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if plan.nodes["A"] != a {
		t.Fatal("unchanged node recreated")
	}
	plan.discard()
	if counter.count.Load() != 0 {
		t.Fatal("rejected candidate closed live node")
	}
	changed := nativeFields("A")
	changed["port"] = 10
	plan, err = prepareNodes([]V2N.Def{defOf(t, changed)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan.commit()
	defer plan.nodes["A"].Close()
	if counter.count.Load() != 1 || plan.nodes["A"] == a {
		t.Fatal("changed node lifecycle")
	}
}

func TestNativeNodeProductionHasNoProtocolFallback(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "adapter.ParseProxy(") || strings.Contains(string(b), "common/convert\"") {
			t.Errorf("protocol fallback in %s", file)
		}
	}
}

// Install only the native exits, as the production snapshot does; restore the prior engine state after the test.
func useNativeFixtureSnapshot(t *testing.T, proxies map[string]*fixtureNodeClient) {
	t.Helper()
	old := cur.Load()
	s := &snapshot{exits: map[string]V2X.Exit{}}
	for name, p := range proxies {
		n := fixtureNode(p)
		if n == nil {
			t.Fatalf("fixture %s has no native node", name)
		}
		s.exits[name] = n
	}
	cur.Store(s)
	t.Cleanup(func() { cur.Store(old) })
}

// Early domain rules and restored fake IPs must resolve at the strict node, never at plain DNS.
func TestNativeStrictUDPDomainsUseExitDoH(t *testing.T) {
	plain, doh := newTestDNS(t, "192.0.2.77"), newTestDoH(t, "127.0.0.1")
	useDoH(t, doh)
	proxy := anytlsServer(t, "pw", "")
	startEnhancedCore(t, "anytls://pw@127.0.0.1:"+strconv.Itoa(proxy)+"/?insecure=1&sni=localhost#Hop", "DOMAIN,native-strict.test,Hop\nDOMAIN,native-fake.test,Hop\nMATCH,DIRECT")
	useCoreResolver(t, plain)
	echo := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, udpApp1, 54810, FlagStrict)
	app.send(udpNameMessage("native-strict.test", uint16(echo.port), []byte("domain")))
	if r := app.read(3 * time.Second); r.err != nil || string(r.payload) != "domain" {
		t.Fatalf("domain %+v", r)
	}
	fake := fakeIPOf(t, "native-fake.test")
	app.expectEcho(netip.AddrPortFrom(fake, uint16(echo.port)), []byte("fake"))
	if plain.total() != 0 || doh.hits.Load() == 0 {
		t.Fatalf("plain=%d doh=%d", plain.total(), doh.hits.Load())
	}
	// Cached strict answers still require a currently published node.
	n, _ := exitNamed("Hop")
	packet := &nodePacket{node: n.(*nodeExit)}
	old := cur.Load()
	cur.Store(&snapshot{exits: map[string]V2X.Exit{}})
	_, err := packet.Resolve(context.Background(), &V2X.Dest{Host: "native-strict.test", Port: uint16(echo.port), Strict: true})
	cur.Store(old)
	if !errors.Is(err, errStrictExit) || plain.total() != 0 {
		t.Fatalf("removed strict node: %v plain=%d", err, plain.total())
	}
}

type nativeDestinationCapture struct {
	V2O.Outbound
	host string
}

func (o *nativeDestinationCapture) DialTCP(_ context.Context, host string, _ uint16) (net.Conn, error) {
	o.host = host
	c, p := net.Pipe()
	p.Close()
	return c, nil
}
func TestNativeTCPHonorsHostsButNeverDialsFakeAddresses(t *testing.T) {
	// IP-literal node: the health checks of the started core never resolve a name, so they do not read the hosts table
	// that setHosts replaces below.
	startEnhancedCore(t, socksLink(freePort(t), "Quiet"), "MATCH,DIRECT")
	fake := fakeIPOf(t, "fake-target.test")
	setHosts(t, map[string]string{"hosts-target.test": "127.0.0.2", "fake-target.test": fake.String()})
	n, err := nativeNodeOf(nativeFields("Capture"))
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	capture := &nativeDestinationCapture{Outbound: n.ob}
	n.ob = capture
	for host, want := range map[string]string{"hosts-target.test": "127.0.0.2", "fake-target.test": "fake-target.test"} {
		r, err := n.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{Host: host, Port: 443}})
		if err != nil {
			t.Fatal(err)
		}
		r.Conn.Close()
		if capture.host != want {
			t.Fatalf("%s dialed %s want %s", host, capture.host, want)
		}
	}
}

// The log bus also receives asynchronous close messages from earlier tests. Native parsing is silent;
// capture and reject every credential marker while allowing unrelated lifecycle messages.
func nativeLogContainsSecret(logged string) bool {
	for _, secret := range []string{"SecretNodeName", "secret-", "b831381d", "fKPnbtIiqM", "gecko-secret"} {
		if strings.Contains(logged, secret) {
			return true
		}
	}
	return false
}

// A native landing whose protocol connects on its first write must retain the entry even when that write fails.
type nativeLateEntryOutbound struct {
	V2O.Outbound
	dial V2O.Dialer
}

func (o *nativeLateEntryOutbound) DialTCP(ctx context.Context, _ string, _ uint16) (net.Conn, error) {
	return &nativeLateEntryConn{dial: o.dial, ctx: ctx}, nil
}

type nativeLateEntryConn struct {
	net.Conn
	dial V2O.Dialer
	ctx  context.Context
}

func (*nativeLateEntryConn) NeedHandshake() bool { return true }
func (c *nativeLateEntryConn) Write([]byte) (int, error) {
	conn, err := c.dial.DialTCP(c.ctx, "127.0.0.1:9")
	if conn != nil {
		conn.Close()
	}
	if err != nil {
		return 0, err
	}
	return 0, errors.New("first write failed")
}
func (*nativeLateEntryConn) Close() error { return nil }

type nativePipeEntry struct{ V2X.Exit }

func (*nativePipeEntry) DialTCP(context.Context, *V2X.Dial) (V2X.TCPResult, error) {
	c, p := net.Pipe()
	p.Close()
	return V2X.TCPResult{Conn: c, Chain: []string{"EntryA"}}, nil
}
func TestNativeFailedFirstWriteKeepsActualEntry(t *testing.T) {
	oldOpen, oldSnap := nativeOpen, cur.Load()
	t.Cleanup(func() { nativeOpen = oldOpen; cur.Store(oldSnap) })
	nativeOpen = func(d V2N.Def, dial V2O.Dialer) (V2O.Outbound, error) {
		ob, err := oldOpen(d, dial)
		if err != nil {
			return nil, err
		}
		return &nativeLateEntryOutbound{Outbound: ob, dial: dial}, nil
	}
	fields := nativeFields("Landing")
	fields["dialer-proxy"] = "EntryA"
	n, err := nativeNodeOf(fields)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	cur.Store(&snapshot{exits: map[string]V2X.Exit{"EntryA": &nativePipeEntry{}}})
	fl := testFlow()
	_, err = n.DialTCP(context.Background(), &V2X.Dial{Ext: fl, Dest: V2X.Dest{Host: "target.test", Port: 443}, First: testFirst("hello")})
	if err == nil {
		t.Fatal("first-write failure accepted")
	}
	fl.st.mu.Lock()
	got := append([]string(nil), fl.st.entry...)
	fl.st.mu.Unlock()
	if !reflect.DeepEqual(got, []string{"EntryA"}) {
		t.Fatalf("entry %v", got)
	}
	// A failed raced candidate must not replace the winner's entry.
	fl.st.mu.Lock()
	fl.st.entry = []string{"WinnerEntry"}
	fl.st.mu.Unlock()
	_, _ = n.DialTCP(context.Background(), &V2X.Dial{Ext: fl, Dest: V2X.Dest{Host: "target.test", Port: 443}, First: testFirst("hello"), Raced: true})
	fl.st.mu.Lock()
	if !reflect.DeepEqual(fl.st.entry, []string{"WinnerEntry"}) {
		fl.st.mu.Unlock()
		t.Fatal("raced candidate overwrote entry")
	}
	fl.st.mu.Unlock()
	cur.Store(&snapshot{exits: map[string]V2X.Exit{}})
	_, err = n.DialTCP(context.Background(), &V2X.Dial{Ext: fl, Dest: V2X.Dest{Host: "target.test", Port: 443}, First: testFirst("hello")})
	fl.st.mu.Lock()
	defer fl.st.mu.Unlock()
	if err == nil || len(fl.st.entry) != 0 {
		t.Fatal("failed attempt retained a stale entry")
	}
}

func TestNativeSocksLandingUDPUsesEntryAndRefusesStrictDirect(t *testing.T) {
	entryPort := anytlsServer(t, "pw", "")
	entry, err := nativeNodeFixture(anytlsMapping(map[string]any{"name": "Entry", "server": "127.0.0.1", "port": entryPort, "password": "pw", "sni": "localhost", "skip-cert-verify": true}))
	if err != nil {
		t.Fatal(err)
	}
	defer entry.Close()
	landPort := localProxyServer(t, "socks5", false)
	landing, err := nativeNodeFixture(proxyNodeMapping("socks5", map[string]any{"name": "Landing", "server": "127.0.0.1", "port": landPort, "username": "alice", "password": "secret", "dialer-proxy": "Entry"}))
	if err != nil {
		t.Fatal(err)
	}
	defer landing.Close()
	useNativeFixtureSnapshot(t, map[string]*fixtureNodeClient{"Entry": entry, "Landing": landing})
	echo := newUDPEcho(t, "127.0.0.1")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	n := fixtureNode(landing)
	r, err := n.ListenUDP(ctx, &V2X.Dial{Dest: V2X.Dest{IP: lo(echo.port).Addr(), Port: uint16(echo.port), Strict: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Conn.Close()
	r.Conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err = r.Conn.WriteTo([]byte("chain UDP"), lo(echo.port)); err != nil {
		t.Fatal(err)
	}
	b, done, from, err := r.Conn.ReadFrom()
	if done != nil {
		defer done()
	}
	if err != nil || string(b) != "chain UDP" || from != lo(echo.port) {
		t.Fatalf("echo %q %v %v", b, from, err)
	}
	// Replace the live entry with DIRECT; the next strict association must refuse before opening any socket.
	socks := &nativeCountSockets{}
	cur.Store(&snapshot{exits: map[string]V2X.Exit{"Entry": newDirect("Entry", directOptions{socks: socks})}})
	// A public landing server is outside the strict local-network exception.
	fields := proxyNodeMapping("socks5", map[string]any{"name": "Blocked", "server": "203.0.113.1", "port": landPort, "dialer-proxy": "Entry"})
	blocked, err := nativeNodeOf(fields)
	if err != nil {
		t.Fatal(err)
	}
	defer blocked.Close()
	_, err = blocked.ListenUDP(ctx, &V2X.Dial{Dest: V2X.Dest{IP: lo(echo.port).Addr(), Port: uint16(echo.port), Strict: true}})
	if !errors.Is(err, V2X.ErrStrictDirect) || socks.calls.Load() != 0 {
		t.Fatalf("strict entry %v sockets=%d", err, socks.calls.Load())
	}
}
