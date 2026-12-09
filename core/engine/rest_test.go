package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

// V2-R9 S2a: the engine's own REST controller (rest.go). The recorded-answer comparison is rest_golden_test.go.

// restStub is a group that the handler can describe and pick from, without a running core.
type restStub struct {
	name    string
	kind    V2X.Kind
	members []string
	picked  string
}

func (s *restStub) Name() string                      { return s.name }
func (s *restStub) Kind() V2X.Kind                    { return s.kind }
func (s *restStub) SupportsUDP() bool                 { return false }
func (s *restStub) Unwrap(V2X.Network, bool) V2X.Exit { return nil }
func (s *restStub) DialTCP(context.Context, *V2X.Dial) (V2X.TCPResult, error) {
	return V2X.TCPResult{}, errors.New("stub")
}
func (s *restStub) ListenUDP(context.Context, *V2X.Dial) (V2X.UDPResult, error) {
	return V2X.UDPResult{}, errors.New("stub")
}
func (s *restStub) ResetSession() {}
func (s *restStub) Close() error  { return nil }
func (s *restStub) Info() V2X.Info {
	in := V2X.Info{Name: s.name, Type: "selector"}
	if s.kind == V2X.KindGroup {
		in.Now, in.All = s.picked, append([]string{}, s.members...)
	} else {
		in.Type = "socks5"
	}
	return in
}
func (s *restStub) Now() string { return s.picked }
func (s *restStub) Members() []V2X.Exit {
	out := make([]V2X.Exit, 0, len(s.members))
	for _, name := range s.members {
		out = append(out, &restStub{name: name, kind: V2X.KindProxy})
	}
	return out
}
func (s *restStub) Set(name string) error {
	for _, m := range s.members {
		if m == name {
			s.picked = name
			return nil
		}
	}
	return errors.New("proxy not exist")
}
func (s *restStub) ForceSet(name string)            { s.picked = name }
func (s *restStub) Choice() (string, bool)          { return s.picked, true }
func (s *restStub) UDPChoice() (string, bool, bool) { return s.picked, true, true }

func restFixtureServer(t *testing.T, exits map[string]V2X.Exit) *httptest.Server {
	t.Helper()
	selectionTxn.Lock()
	oldStore := selections
	selections = loadSelections(t.TempDir())
	selectionTxn.Unlock()
	t.Cleanup(func() { selectionTxn.Lock(); selections = oldStore; selectionTxn.Unlock() })
	publishNative(&snapshot{exits: exits})
	t.Cleanup(unpublish)
	srv := httptest.NewServer(newRESTHandler("s3cret"))
	t.Cleanup(srv.Close)
	return srv
}

func restCall(t *testing.T, srv *httptest.Server, method, path, body string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer s3cret")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

// Every endpoint wants the secret, a wrong or differently-schemed one gets the same 401 with no hint of the paths, and the
// answer to a good one is JSON.
func TestRESTRefusesRequestsWithoutTheSecret(t *testing.T) {
	srv := restFixtureServer(t, map[string]V2X.Exit{"G": &restStub{name: "G", kind: V2X.KindGroup, members: []string{"a"}, picked: "a"}})
	for _, ep := range []struct{ method, path string }{
		{"GET", "/version"}, {"GET", "/proxies"}, {"GET", "/proxies/G"}, {"PUT", "/proxies/G"}, {"GET", "/proxies/G/delay?timeout=1000"},
		{"GET", "/connections"}, {"GET", "/traffic/summary"}, {"GET", "/traffic/minute"}, {"GET", "/providers/rules"}, {"PUT", "/providers/rules/x"}, {"GET", "/nothing-here"},
	} {
		for _, auth := range []string{"", "Bearer wrong", "Bearer s3cret2", "Basic s3cret", "s3cret", "bearer s3cret"} {
			req, _ := http.NewRequest(ep.method, srv.URL+ep.path, strings.NewReader(`{"name":"a"}`))
			if auth != "" {
				req.Header.Set("Authorization", auth)
			}
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("%s %s with %q answered %d, want 401", ep.method, ep.path, auth, resp.StatusCode)
			}
		}
	}
	if code, body := restCall(t, srv, "GET", "/version", ""); code != 200 || !strings.Contains(string(body), `"version":"AppRoute core `) {
		t.Errorf("/version: %d %s", code, body)
	}
}

// Behind a reverse proxy that forwards the full path, the controller answers under its base path as well as at the root,
// keeps escapes in a group name, still wants the secret there, and leaves look-alike prefixes alone.
func TestRESTBasePath(t *testing.T) {
	srv := restFixtureServer(t, map[string]V2X.Exit{"A/B": &restStub{name: "A/B", kind: V2X.KindGroup, members: []string{"a"}, picked: "a"}})
	SetRESTBasePath("/approute/")
	t.Cleanup(func() { SetRESTBasePath("") })
	for _, path := range []string{"/version", "/approute/version", "/approute/proxies/A%2FB"} {
		if code, body := restCall(t, srv, "GET", path, ""); code != 200 {
			t.Errorf("GET %s: %d %s", path, code, body)
		}
	}
	if code, _ := restCall(t, srv, "GET", "/approutex/version", ""); code != 404 {
		t.Errorf("GET /approutex/version: %d, want 404", code)
	}
	resp, err := srv.Client().Get(srv.URL + "/approute/metrics")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("GET /approute/metrics without the secret: %d, want 401", resp.StatusCode)
	}
}

// The listener is on the loopback address only, and Stop gives the port back at once, also with a request still open.
func TestRESTListensOnLoopbackAndStopFreesThePort(t *testing.T) {
	port := freePort(t)
	if err := startREST(port, "s"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stopREST)
	restMu.Lock()
	addr := restRunning.addr.(*net.TCPAddr)
	restMu.Unlock()
	if !addr.IP.Equal(net.IPv4(127, 0, 0, 1)) || addr.Port != port {
		t.Errorf("listening on %v", addr)
	}
	if err := startREST(port, "s"); err == nil {
		t.Error("a second controller was started")
	}
	idle, err := net.Dial("tcp", addr.String()) // a connection that never sends a request
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	stopREST()
	l, err := net.Listen("tcp4", addr.String())
	if err != nil {
		t.Fatalf("the port is not free after stopREST: %v", err)
	}
	_ = l.Close()
	stopREST() // nothing running: fine
}

// A start whose controller port is taken fails, and leaves nothing running.
func TestStartFailsWhenTheControllerPortIsTaken(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port
	_, err = Start(Options{HomeDir: homeDir, ShareLinks: testLinks, Rules: "MATCH,DIRECT", ControllerPort: port, ControllerSecret: "x"})
	if err == nil || !strings.Contains(err.Error(), "controller") {
		t.Fatalf("Start with the port taken: %v", err)
	}
	if running.Load() || cur.Load() != nil {
		t.Error("something keeps running after the failed start")
	}
	restMu.Lock()
	left := restRunning
	restMu.Unlock()
	if left != nil {
		t.Error("a controller is left over")
	}
}

// GET shows groups with now / all (empty or not) and nodes without; PUT picks a member, refuses an unknown one, a node, a bad
// body and an unknown name. Names with characters that mean something in a URL arrive as they were written.
func TestRESTProxiesAndSelect(t *testing.T) {
	odd := `we/ird?name#1 %`
	group := &restStub{name: odd, kind: V2X.KindGroup, members: []string{"a", odd + "-member"}, picked: "a"}
	empty := &restStub{name: "Empty", kind: V2X.KindGroup, picked: ""}
	node := &restStub{name: "N", kind: V2X.KindProxy}
	srv := restFixtureServer(t, map[string]V2X.Exit{odd: group, "Empty": empty, "N": node})

	code, body := restCall(t, srv, "GET", "/proxies", "")
	var all struct {
		Proxies map[string]map[string]any `json:"proxies"`
	}
	if err := json.Unmarshal(body, &all); err != nil || code != 200 {
		t.Fatalf("/proxies: %d %v %s", code, err, body)
	}
	if g := all.Proxies[odd]; g["now"] != "a" || fmt.Sprint(g["all"]) != fmt.Sprint([]any{"a", odd + "-member"}) || g["type"] != "selector" {
		t.Errorf("group entry %v", g)
	}
	if e, ok := all.Proxies["Empty"]["all"]; !ok || fmt.Sprint(e) != "[]" {
		t.Errorf("a group without members shows all=%v (present %v): the app tells groups by it", e, ok)
	}
	if n := all.Proxies["N"]; n["all"] != nil || n["now"] != nil || n["type"] != "socks5" || n["history"] == nil {
		t.Errorf("node entry %v", n)
	}

	path := "/proxies/" + url.PathEscape(odd)
	if code, _ = restCall(t, srv, "GET", path, ""); code != 200 {
		t.Errorf("GET %s: %d", path, code)
	}
	if code, _ = restCall(t, srv, "PUT", path, `{"name":"`+odd+`-member"}`); code != 204 || group.picked != odd+"-member" {
		t.Errorf("PUT a member: %d, picked %q", code, group.picked)
	}
	for _, c := range []struct {
		path, body string
		want       int
	}{
		{path, `{"name":"nope"}`, 400},
		{path, `not json`, 400},
		{"/proxies/N", `{"name":"a"}`, 400},
		{"/proxies/missing", `{"name":"a"}`, 404},
	} {
		if code, body := restCall(t, srv, "PUT", c.path, c.body); code != c.want {
			t.Errorf("PUT %s %s: %d %s, want %d", c.path, c.body, code, body, c.want)
		}
	}
	if group.picked != odd+"-member" {
		t.Errorf("a refused pick moved the group to %q", group.picked)
	}
	if code, _ = restCall(t, srv, "GET", "/proxies/missing", ""); code != 404 {
		t.Errorf("GET an unknown proxy: %d", code)
	}
}

// With nothing published (the core is stopping) the controller says so instead of showing an empty list.
func TestRESTWithoutAConfigurationAnswers503(t *testing.T) {
	srv := restFixtureServer(t, nil)
	unpublish()
	for _, ep := range []string{"GET /proxies", "GET /proxies/G", "PUT /proxies/G", "GET /proxies/G/delay?timeout=10", "GET /providers/rules", "PUT /providers/rules/x"} {
		method, path, _ := strings.Cut(ep, " ")
		if code, _ := restCall(t, srv, method, path, `{"name":"a"}`); code != 503 {
			t.Errorf("%s: %d, want 503", ep, code)
		}
	}
}

// /connections reads only the ConnSource: the chain it gets outermost first goes out innermost first, ports are strings, an
// address that is not known is "", and the totals are the source's.
func TestRESTConnectionsComeFromTheSourceInnermostChainFirst(t *testing.T) {
	old := connectionSource
	connectionSource = func() ConnSource {
		return fakeConns{rows: []ConnInfo{
			{ID: "a", Network: "tcp", Start: time.Date(2026, 10, 10, 8, 0, 0, 0, time.UTC), SrcPort: 41001, Host: "example.com", DstPort: 443,
				Rule: "DomainSuffix", RulePayload: "example.com", Chain: []string{"节点选择", "自动选择", "Node"}, Upload: 7, Download: 9},
			{ID: "b", Network: "udp", SrcPort: 2, DstIP: netip.MustParseAddr("203.0.113.9"), DstPort: 53, Rule: "Match"},
		}, totals: ConnTotals{Upload: 100, Download: 200}}
	}
	t.Cleanup(func() { connectionSource = old })
	srv := restFixtureServer(t, nil)
	code, body := restCall(t, srv, "GET", "/connections", "")
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	var got struct {
		Connections []struct {
			ID       string
			Metadata map[string]any
			Upload   int64
			Download int64
			Start    string
			Chains   []string
			Rule     string
		}
		UploadTotal, DownloadTotal int64
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.UploadTotal != 100 || got.DownloadTotal != 200 || len(got.Connections) != 2 {
		t.Fatalf("totals %d/%d, %d rows", got.UploadTotal, got.DownloadTotal, len(got.Connections))
	}
	a, b := got.Connections[0], got.Connections[1]
	if fmt.Sprint(a.Chains) != "[Node 自动选择 节点选择]" || a.Upload != 7 || a.Download != 9 || a.Start != "2026-10-10T08:00:00Z" {
		t.Errorf("row a %+v", a)
	}
	if a.Metadata["sourcePort"] != "41001" || a.Metadata["destinationPort"] != "443" || a.Metadata["host"] != "example.com" || a.Metadata["destinationIP"] != "" || a.Metadata["network"] != "tcp" {
		t.Errorf("metadata a %v", a.Metadata)
	}
	if b.Metadata["destinationIP"] != "203.0.113.9" || b.Chains == nil || len(b.Chains) != 0 {
		t.Errorf("row b %+v", b)
	}
}

type fakeConns struct {
	rows   []ConnInfo
	totals ConnTotals
}

func (f fakeConns) Connections() ([]ConnInfo, ConnTotals) { return f.rows, f.totals }
func (f fakeConns) Count() int                            { return len(f.rows) }

func TestRESTTrafficSummary(t *testing.T) {
	handler := newRESTHandler("s3cret")
	call := func(auth string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/traffic/summary", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// Auth middleware applies identically to /connections.
	for _, auth := range []string{"", "Bearer wrong", "Basic s3cret"} {
		if rec := call(auth); rec.Code != http.StatusUnauthorized {
			t.Fatalf("auth %q: got %d, want 401", auth, rec.Code)
		}
	}

	// Fast path with *connRegistry: uses ConnSummary without locking shards or calling localAddr.
	reg := newConnRegistry()
	var localAsked atomic.Int32
	tr1 := reg.Join(ConnInfo{Network: "tcp", Upload: 10}, func() net.Addr {
		localAsked.Add(1)
		return &net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 1234}
	}, nil)
	tr2 := reg.Join(ConnInfo{Network: "udp"}, nil, nil)
	tr1.AddUp(100)
	tr1.AddDown(250)
	tr2.AddUp(50)
	tr2.AddDown(75)
	_ = tr2.Close()

	old := connectionSource
	connectionSource = func() ConnSource { return reg }
	t.Cleanup(func() { connectionSource = old })

	rec := call("Bearer s3cret")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var got struct {
		UploadTotal   int64 `json:"uploadTotal"`
		DownloadTotal int64 `json:"downloadTotal"`
		Count         int   `json:"count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.UploadTotal != 160 || got.DownloadTotal != 325 || got.Count != 1 {
		t.Fatalf("summary = %+v, want uploadTotal=160 downloadTotal=325 count=1", got)
	}
	if localAsked.Load() != 0 {
		t.Fatalf("ConnSummary resolved LocalIP %d times, want 0", localAsked.Load())
	}

	// Fallback path with a plain ConnSource implementation (fakeConns).
	connectionSource = func() ConnSource {
		return fakeConns{
			rows:   []ConnInfo{{ID: "a"}, {ID: "b"}},
			totals: ConnTotals{Upload: 42, Download: 84},
		}
	}
	rec = call("Bearer s3cret")
	if rec.Code != http.StatusOK {
		t.Fatalf("fallback status %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.UploadTotal != 42 || got.DownloadTotal != 84 || got.Count != 2 {
		t.Fatalf("fallback summary = %+v, want uploadTotal=42 downloadTotal=84 count=2", got)
	}
}

// The single-node test: 200 with the delay (and the node's history grows), 504 when the time ran out first, 503 for a node that
// does not answer, 400 for bad parameters, 404 for a name that is not there.
func TestRESTDelayAnswers(t *testing.T) {
	var slow atomic.Bool
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if slow.Load() {
			time.Sleep(400 * time.Millisecond)
		} else {
			time.Sleep(20 * time.Millisecond)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(probe.Close)
	live, _ := socksServer(t, 0)
	dead := freePort(t)
	port, secret := startR1Core(t, socksLink(live, "Live")+"\n"+socksLink(dead, "Dead"), "MATCH,DIRECT", Profile{})
	delay := func(node, query string) (int, string) {
		code, body := controllerDo(t, port, secret, http.MethodGet, "/proxies/"+url.PathEscape(node)+"/delay?"+query, "")
		return code, string(body)
	}
	q := "timeout=3000&url=" + url.QueryEscape(probe.URL)
	code, body := delay("Live", q)
	var ok struct{ Delay int }
	if err := json.Unmarshal([]byte(body), &ok); err != nil || code != 200 || ok.Delay < 1 {
		t.Fatalf("a live node: %d %s", code, body)
	}
	slow.Store(true)
	if code, body = delay("Live", "timeout=100&url="+url.QueryEscape(probe.URL)); code != 504 {
		t.Errorf("a test that ran out of time: %d %s, want 504", code, body)
	}
	slow.Store(false)
	if code, body = delay("Dead", q); code != 503 {
		t.Errorf("a node that does not answer: %d %s, want 503", code, body)
	}
	for _, bad := range []string{"url=" + url.QueryEscape(probe.URL), "timeout=0", "timeout=abc&url=x"} {
		if code, body = delay("Live", bad); code != 400 {
			t.Errorf("?%s: %d %s, want 400", bad, code, body)
		}
	}
	if code, _ = delay("Nobody", q); code != 404 {
		t.Errorf("an unknown node: %d", code)
	}
}

// PUT /providers/rules/{name} answers after the download, so the next GET shows the new count; a failing download is a 503 whose
// text holds no address.
func TestRESTRuleSetUpdateAnswersAfterTheDownload(t *testing.T) {
	srv := newSetServer(t)
	srv.set("/l.list", []byte("DOMAIN-SUFFIX,one.example\n"))
	secrets := map[string]string{"rs-abc12345": srv.URL + "/l.list?token=" + ruleSetKey}
	port, secret := startProfile(t, Options{Rules: "MATCH," + SelectGroup, Profile: profileJSON(t, Profile{})})
	if _, err := ApplyWithSecrets(currentLinks(), "RULE-SET,ads,DIRECT\nMATCH,"+SelectGroup, profileJSON(t, listSetProfile("ads")), secrets); err != nil {
		t.Fatal(err)
	}
	count := func() int {
		var got struct {
			Providers map[string]struct{ RuleCount int }
		}
		if err := json.Unmarshal(restGet(t, port, secret, "/providers/rules"), &got); err != nil {
			t.Fatal(err)
		}
		return got.Providers["ads"].RuleCount
	}
	if count() != 1 {
		t.Fatalf("loaded %d entries, want 1", count())
	}
	srv.set("/l.list", []byte("DOMAIN-SUFFIX,one.example\nDOMAIN-SUFFIX,two.example\nDOMAIN-SUFFIX,three.example\n"))
	if code, body := controllerDo(t, port, secret, http.MethodPut, "/providers/rules/ads", ""); code != 204 {
		t.Fatalf("update: %d %s", code, body)
	}
	if count() != 3 {
		t.Errorf("after the update %d entries, want 3", count())
	}
	srv.fail("/l.list", http.StatusInternalServerError)
	code, body := controllerDo(t, port, secret, http.MethodPut, "/providers/rules/ads", "")
	if code != 503 || strings.Contains(string(body), ruleSetKey) || strings.Contains(string(body), srv.URL) {
		t.Errorf("failing update: %d %s", code, body)
	}
	if count() != 3 {
		t.Errorf("a failed update changed the set to %d entries", count())
	}
	if code, _ = controllerDo(t, port, secret, http.MethodPut, "/providers/rules/unknown", ""); code != 404 {
		t.Errorf("an unknown set: %d", code)
	}
}

// An Apply that rebuilds the groups can publish while a request is between loading the snapshot and using it: the request
// still lists every group of the snapshot it loaded and can switch one of them (the pool no longer knows the old groups).
func TestRESTRequestSurvivesAnApplyThatRebuildsTheGroups(t *testing.T) {
	prof := Profile{Groups: []ProfileGroup{{Name: "R5Pick", Type: "select", Members: []string{"A", "B", "DIRECT"}}}}
	links := socksLink(freePort(t), "A") + "\n" + socksLink(freePort(t), "B")
	port, secret := startR1Core(t, links, "MATCH,R5Pick", prof)
	before := cur.Load()
	rebuilt := prof
	rebuilt.Groups = append(append([]ProfileGroup{}, prof.Groups...), ProfileGroup{Name: "R5More", Type: "select", Members: []string{"A", "DIRECT"}})
	apply := func() {
		restAfterLoad = nil // once
		if _, err := Apply(links, "MATCH,R5Pick", profileJSON(t, rebuilt)); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { restAfterLoad = nil })

	restAfterLoad = apply
	code, body := controllerDo(t, port, secret, http.MethodGet, "/proxies", "")
	if code != 200 || cur.Load() == before {
		t.Fatalf("GET /proxies: %d (the apply published: %v)", code, cur.Load() != before)
	}
	var got struct {
		Proxies map[string]struct{ All []string }
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	for name := range before.exits {
		if _, ok := got.Proxies[name]; !ok {
			t.Errorf("%q is missing from the answer of a request that loaded the snapshot before the apply", name)
		}
	}
	if len(got.Proxies["R5Pick"].All) != 3 {
		t.Errorf("R5Pick members %v", got.Proxies["R5Pick"].All)
	}

	rebuilt.Groups = prof.Groups // the next apply rebuilds again
	// Mutations now serialize with publication. Run this apply first; the
	// concurrent ordering is exercised by TestNativeRESTSelectionSerializesWithApply.
	apply()
	if code, body = controllerDo(t, port, secret, http.MethodPut, "/proxies/R5Pick", `{"name":"B"}`); code != 204 {
		t.Errorf("a valid PUT during an apply: %d %s", code, body)
	}
}
