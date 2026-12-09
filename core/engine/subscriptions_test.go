package engine

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// subToken is the credential part of every test subscription URL; it must never show up anywhere.
const subToken = "hunter2-sub-token"

// subServer serves one subscription body, with optional failure, delay (hold / release), and the subscription-userinfo
// header. It counts the requests.
type subServer struct {
	*httptest.Server
	mu       sync.Mutex
	body     []byte
	status   int
	gate     chan struct{}
	userinfo string
	hits     atomic.Int32
}

func newSubServer(t *testing.T, body []byte) *subServer {
	t.Helper()
	s := &subServer{body: body}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		s.mu.Lock()
		gate, body, status, info := s.gate, s.body, s.status, s.userinfo
		s.mu.Unlock()
		if gate != nil {
			select {
			case <-gate:
			case <-r.Context().Done():
				return
			}
		}
		if info != "" {
			w.Header().Set("Subscription-Userinfo", info)
		}
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *subServer) set(body []byte) {
	s.mu.Lock()
	s.body, s.status = body, 0
	s.mu.Unlock()
}

func (s *subServer) fail(code int) {
	s.mu.Lock()
	s.status = code
	s.mu.Unlock()
}

func (s *subServer) hold() {
	s.mu.Lock()
	s.gate = make(chan struct{})
	s.mu.Unlock()
}

func (s *subServer) release() {
	s.mu.Lock()
	if s.gate != nil {
		close(s.gate)
		s.gate = nil
	}
	s.mu.Unlock()
}

// url is the secret subscription URL: a path and a query a leak would show.
func (s *subServer) url() string { return s.URL + "/sub/abc123?token=" + subToken }

func socksYAML(name string, port int) string {
	return fmt.Sprintf("- {name: %q, type: socks5, server: 127.0.0.1, port: %d}", name, port)
}

func ssYAML(name string, port int) string {
	return fmt.Sprintf("- {name: %q, type: ss, server: 127.0.0.1, port: %d, cipher: aes-256-gcm, password: secretpw, udp: true}", name, port)
}

func clashBody(entries ...string) []byte {
	return []byte("proxies:\n  " + strings.Join(entries, "\n  ") + "\n")
}

func oneSub(id string, interval int) Profile {
	return Profile{Subscriptions: []ProfileSubscription{{ID: id, Name: "Main", Interval: interval}}}
}

// startSubCore starts a core whose profile has subscriptions; no node is added for the caller. A fresh home directory
// unless the test gives one (restart tests).
func startSubCore(t *testing.T, o Options) {
	t.Helper()
	localProbes(t)
	autoCheckInterval, fallbackCheckInterval = 3600, 3600
	old := minSubInterval.Swap(1)
	t.Cleanup(func() { minSubInterval.Store(old) })
	if o.HomeDir == "" {
		o.HomeDir = testHome(t)
		_ = os.RemoveAll(o.HomeDir)
	}
	o.ControllerPort, o.ControllerSecret = freePort(t), "test-secret"
	if _, err := Start(o); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(Stop)
}

func subStatusOf(t testing.TB, id string) SubscriptionStatus {
	t.Helper()
	var st struct {
		Subscriptions []SubscriptionStatus `json:"subscriptions"`
	}
	if err := json.Unmarshal([]byte(Status()), &st); err != nil {
		t.Fatal(err)
	}
	for _, s := range st.Subscriptions {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("no status for subscription %q in %s", id, Status())
	return SubscriptionStatus{}
}

func currentRules() string   { mu.Lock(); defer mu.Unlock(); return current.Rules }
func currentProfile() string { mu.Lock(); defer mu.Unlock(); return current.Profile }

func cacheOf(home, id string) []byte {
	b, _ := os.ReadFile(filepath.Join(home, subCacheDir, id+".yaml"))
	return b
}

func hasMemberNamed(members []string, name string) bool {
	for _, m := range members {
		if m == name {
			return true
		}
	}
	return false
}

// --- parsing ---

func TestParseSubscriptionClashYAML(t *testing.T) {
	body := []byte(`
proxies:
  - {name: " HK 01 ", type: socks5, server: 127.0.0.1, port: 1080}
  - {name: "HK 01", type: socks5, server: 127.0.0.2, port: 1080}   # a repeated name: dropped, not numbered
  - {name: "US 01", type: socks5, server: 127.0.0.3, port: 1080}
  - {name: "Direct", type: direct}
  - {name: "Chained", type: socks5, server: 127.0.0.4, port: 1080, dialer-proxy: "HK 01"}
  - {type: socks5, server: 127.0.0.5, port: 1080}
  - {name: "Broken", type: vless, server: x.example.com}
  - "not a mapping"
`)
	c, err := parseSubscription("s1", body)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, n := range c.nodes {
		names = append(names, n.Name)
	}
	if strings.Join(names, "|") != "HK 01 · s1|US 01 · s1" {
		t.Fatalf("names = %q", names)
	}
	if c.duplicates != 1 || c.skipped != 5 {
		t.Errorf("duplicates %d skipped %d, want 1 and 5 (direct, dialer-proxy, no name, broken, not a mapping)", c.duplicates, c.skipped)
	}
	// The first of two equal names wins whatever the order of the rest.
	if c.nodes[0].Server != "127.0.0.1" {
		t.Errorf("the later duplicate won: %v", c.nodes[0])
	}
}

func TestParseSubscriptionShareLinks(t *testing.T) {
	links := "trojan://pw@a.example.com:443#Alpha\nss://YWVzLTI1Ni1nY206c2VjcmV0cHc@b.example.net:8388#Beta\ntrojan://pw@c.example.com:443#Alpha\nbogus line\n"
	for name, body := range map[string][]byte{
		"plain":  []byte(links),
		"base64": []byte(base64.StdEncoding.EncodeToString([]byte(links))),
		"crlf":   []byte(strings.ReplaceAll(links, "\n", "\r\n")),
	} {
		c, err := parseSubscription("s2", body)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var names []string
		for _, n := range c.nodes {
			names = append(names, n.Name)
		}
		if strings.Join(names, "|") != "Alpha · s2|Beta · s2" || c.duplicates != 1 || c.skipped != 1 {
			t.Errorf("%s: names %q duplicates %d skipped %d", name, names, c.duplicates, c.skipped)
		}
	}
}

func TestParseSubscriptionRefusals(t *testing.T) {
	cases := map[string]struct {
		body string
		want string
	}{
		"empty":          {"  \n", "empty"},
		"no proxies":     {"proxies: []\n", "no usable proxies"},
		"providers only": {"proxy-providers:\n  p1: {type: http, url: \"https://example.com/x?token=abc\", path: ./a.yaml}\nrules: []\n", "proxy-providers"},
		"other yaml":     {"mixed-port: 7890\nrules:\n  - MATCH,DIRECT\n", "no usable proxies"},
		"html":           {"<html><body>403 Forbidden</body></html>", "no usable proxies"},
	}
	for name, c := range cases {
		_, err := parseSubscription("s3", []byte(c.body))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
		var safe interface{ SafeToLog() bool }
		if err != nil && !errors.As(err, &safe) {
			t.Errorf("%s: the error is not marked as content-free", name)
		}
	}
}

// The parser's errors and everything mihomo logs while it runs carry nothing of the content, for the shapes that make
// yaml.v3 and the converter quote their input.
func TestParseSubscriptionNeverQuotesContent(t *testing.T) {
	markers := []string{"secret-uuid-1234", "leak-host", "LEAKKEY", "leak-vmess", "NoPort"}
	bodies := []string{
		"vless://secret-uuid-1234@leak-host.example.com#NoPort\nvmess://secret-uuid-1234@leak-vmess.example.com#NoPort\n",
		"proxies: \"vless://secret-uuid-1234@leak-host.example.com:443?pbk=LEAKKEY#NoPort\"\n",
		"proxies:\n  - vless://secret-uuid-1234@leak-host.example.com:443?pbk=LEAKKEY\n",
		"proxies: [ {name: \"leak-host\", type: vless, server: leak-host.example.com, uuid: secret-uuid-1234, reality-opts: {public-key: LEAKKEY}} ]\n",
		"vless://secret-uuid-1234@leak-host.example.com:443?pbk=LEAKKEY#a: b: [unbalanced\n",
		base64.StdEncoding.EncodeToString([]byte("vless://secret-uuid-1234@leak-host.example.com#NoPort")),
	}
	var errs []string
	logged := captureLog(t, func() {
		for _, b := range bodies {
			if _, err := parseSubscription("s4", []byte(b)); err != nil {
				errs = append(errs, err.Error())
			}
		}
	})
	if len(errs) == 0 {
		t.Fatal("none of the bodies was refused; the test proves nothing")
	}
	for _, text := range append(errs, logged) {
		for _, m := range markers {
			if strings.Contains(text, m) {
				t.Errorf("content %q reached a log or an error: %s", m, text)
			}
		}
	}
}

func TestProfileSubscriptionValidation(t *testing.T) {
	good := `{"version":1,"groups":[],"ruleSets":[],"systemDNSDomains":[],"subscriptions":[{"id":"ab12","name":"Main","interval":3600}]}`
	p, err := ParseProfile(good)
	if err != nil || len(p.Subscriptions) != 1 || p.Subscriptions[0].ID != "ab12" {
		t.Fatalf("good profile: %+v %v", p, err)
	}
	for name, subs := range map[string]string{
		"empty id":        `[{"id":"","name":"x","interval":0}]`,
		"slash in id":     `[{"id":"a/b","name":"x","interval":0}]`,
		"separator in id": `[{"id":"a b","name":"x","interval":0}]`,
		"long id":         `[{"id":"` + strings.Repeat("a", 33) + `","name":"x","interval":0}]`,
		"duplicate id":    `[{"id":"a","name":"x","interval":0},{"id":"a","name":"y","interval":0}]`,
		"empty name":      `[{"id":"a","name":"  ","interval":0}]`,
		"negative":        `[{"id":"a","name":"x","interval":-2}]`,
		"unknown field":   `[{"id":"a","name":"x","interval":0,"url":"https://e.com/?t=1"}]`,
	} {
		text := `{"version":1,"groups":[],"ruleSets":[],"systemDNSDomains":[],"subscriptions":` + subs + `}`
		if _, err := ParseProfile(text); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "t=1") {
			t.Errorf("%s: the error quotes the URL: %v", name, err)
		}
	}
	// SUB2: -1 is a subscription that never refreshes by itself.
	manual := `{"version":1,"groups":[],"ruleSets":[],"systemDNSDomains":[],"subscriptions":[{"id":"ab12","name":"Main","interval":-1}]}`
	if p, err := ParseProfile(manual); err != nil || p.Subscriptions[0].Interval != subIntervalManual {
		t.Errorf("manual interval: %+v %v", p, err)
	}
	// Absent decodes as none.
	if p, err := ParseProfile(`{"version":1,"groups":[],"ruleSets":[],"systemDNSDomains":[]}`); err != nil || len(p.Subscriptions) != 0 {
		t.Errorf("no subscriptions: %+v %v", p, err)
	}
}

func TestParseSecretURLs(t *testing.T) {
	m, err := ParseSecretURLs(`{"a":"https://e.com/x?t=1"}`)
	if err != nil || m["a"] != "https://e.com/x?t=1" {
		t.Fatalf("%v %v", m, err)
	}
	if m, err := ParseSecretURLs(""); err != nil || len(m) != 0 {
		t.Errorf("empty: %v %v", m, err)
	}
	for _, bad := range []string{`[1]`, `{"a":1}`, `not json https://e.com/x?t=1`} {
		if _, err := ParseSecretURLs(bad); err == nil || strings.Contains(err.Error(), "e.com") {
			t.Errorf("%q: err = %v", bad, err)
		}
	}
}

// --- running core ---

const subApp = "com.example.sub"

// Zero share links and a subscription without a cache: the core starts, the subscription is empty (what points at its
// nodes is blocked), the first fetch runs in the background and fills it; the cache is written (0600) and a restart
// with the server gone starts from it.
func TestSubscriptionColdStartAndCache(t *testing.T) {
	echo, echoAccepted := echoServer(t)
	node, relayed := socksServer(t, echo)
	srv := newSubServer(t, clashBody(socksYAML("A", node)))
	srv.hold()
	srv.userinfo = "upload=100; download=200; total=1000; expire=2000000000"
	home := testHome(t)
	_ = os.RemoveAll(home)
	rules := policyBlock("IN-USER,"+subApp+",A · s1") + "MATCH,DIRECT"
	opts := Options{HomeDir: home, Rules: rules, Profile: profileJSON(t, oneSub("s1", 3600)), SecretURLs: map[string]string{"s1": srv.url()}}
	startSubCore(t, opts)

	// Empty until the download is through: the policy's target does not exist, the flow is blocked.
	if st := subStatusOf(t, "s1"); st.Nodes != 0 || st.Error != "" {
		t.Fatalf("status before the first fetch: %+v", st)
	}
	if err := echoOnce(echo, Identity{Process: "p", User: subApp}); err == nil {
		t.Fatal("a flow got through while the subscription had no nodes")
	}
	if echoAccepted.Load() != 0 {
		t.Fatal("a blocked flow reached the destination")
	}
	if got := MissingTargets(); len(got) != 1 || got[0] != "A · s1" {
		t.Fatalf("missing targets = %v", got)
	}

	srv.release()
	waitUntil(t, 10*time.Second, "the background fetch to publish the node", func() bool { return subStatusOf(t, "s1").Nodes == 1 })
	st := subStatusOf(t, "s1")
	if st.Error != "" || st.UpdatedAt == 0 || st.Used != 300 || st.Total != 1000 || st.Expire != 2000000000 {
		t.Fatalf("status = %+v", st)
	}
	eventuallyEcho(t, echo, Identity{Process: "p", User: subApp}, 10*time.Second)
	if relayed.Load() == 0 {
		t.Error("the flow did not go through the subscription's node")
	}
	if len(MissingTargets()) != 0 {
		t.Errorf("missing targets after the fetch: %v", MissingTargets())
	}
	waitUntil(t, 5*time.Second, "the cache file", func() bool { return cacheOf(home, "s1") != nil })
	if got := string(cacheOf(home, "s1")); !strings.Contains(got, "socks5") {
		t.Fatalf("cache = %q", got)
	}
	if info, err := os.Stat(filepath.Join(home, subCacheDir, "s1.yaml")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("cache mode: %v %v", info, err)
	}
	if strings.Contains(Status(), subToken) {
		t.Errorf("the status holds the URL: %s", Status())
	}

	// Restart with the server gone: the cache is the first source, no network needed.
	Stop()
	srv.Close()
	startSubCore(t, Options{HomeDir: home, Rules: rules, Profile: opts.Profile, SecretURLs: opts.SecretURLs})
	if st := subStatusOf(t, "s1"); st.Nodes != 1 {
		t.Fatalf("status after a restart from the cache: %+v", st)
	}
	eventuallyEcho(t, echo, Identity{Process: "p", User: subApp}, 10*time.Second)
	if names := groupMembers(t, SelectGroup); !hasMemberNamed(names, "A · s1") {
		t.Errorf("节点选择 members = %v", names)
	}
}

// A refresh that fails at any step keeps the running nodes and the cache; the next good one replaces both.
func TestSubscriptionFailedRefreshKeepsNodesAndCache(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	srv := newSubServer(t, clashBody(socksYAML("A", node)))
	home := testHome(t)
	_ = os.RemoveAll(home)
	startSubCore(t, Options{HomeDir: home, Rules: "MATCH,DIRECT", Profile: profileJSON(t, oneSub("s1", 3600)), SecretURLs: map[string]string{"s1": srv.url()}})
	waitUntil(t, 10*time.Second, "the first fetch", func() bool { return subStatusOf(t, "s1").Nodes == 1 })
	// The cache is written right after the publish (the fetcher's commit check is the publish itself).
	waitUntil(t, 5*time.Second, "the cache file", func() bool { return cacheOf(home, "s1") != nil })
	good := string(cacheOf(home, "s1"))

	leaky := []byte("vless://secret-uuid-1234@leak-host.example.com#NoPort\nproxies: \"leak-host\"\n")
	steps := []struct {
		name string
		prep func()
		kind string
	}{
		{"server error", func() { srv.fail(503) }, "download"},
		{"garbage", func() { srv.set(leaky) }, "parse"},
		{"empty list", func() { srv.set([]byte("proxies: []\n")) }, "parse"},
		{"providers only", func() { srv.set([]byte("proxy-providers:\n  p: {type: http, url: \"https://e.com/x\"}\n")) }, "parse"},
		{"candidate refused", func() {
			srv.set(clashBody(socksYAML("B", node)))
			applyFault = func() error { return errors.New("refused by the test") }
		}, "apply"},
	}
	for _, step := range steps {
		step.prep()
		err := RefreshSubscription("s1")
		applyFault = nil
		var se *SubscriptionError
		if !errors.As(err, &se) || se.Kind != step.kind {
			t.Fatalf("%s: err = %v, want kind %s", step.name, err, step.kind)
		}
		for _, leak := range []string{subToken, "abc123", "secret-uuid-1234", "leak-host", srv.Listener.Addr().String()} {
			if strings.Contains(err.Error(), leak) || strings.Contains(Status(), leak) {
				t.Errorf("%s: %q leaked into the error or the status: %v / %s", step.name, leak, err, Status())
			}
		}
		st := subStatusOf(t, "s1")
		if st.Nodes != 1 || st.Error != step.kind || st.Reason == "" {
			t.Errorf("%s: status %+v", step.name, st)
		}
		if got := string(cacheOf(home, "s1")); got != good {
			t.Errorf("%s: the cache changed:\n%s", step.name, got)
		}
		if names := groupMembers(t, SelectGroup); !hasMemberNamed(names, "A · s1") || hasMemberNamed(names, "B · s1") {
			t.Errorf("%s: 节点选择 members = %v", step.name, names)
		}
	}

	// A good refresh replaces nodes and cache and clears the error.
	srv.set(clashBody(socksYAML("B", node)))
	if err := RefreshSubscription("s1"); err != nil {
		t.Fatal(err)
	}
	if st := subStatusOf(t, "s1"); st.Nodes != 1 || st.Error != "" {
		t.Errorf("status after a good refresh: %+v", st)
	}
	if names := groupMembers(t, SelectGroup); hasMemberNamed(names, "A · s1") || !hasMemberNamed(names, "B · s1") {
		t.Errorf("节点选择 members = %v", names)
	}
	if got := string(cacheOf(home, "s1")); got == good || !strings.Contains(got, "\"B\"") {
		t.Errorf("cache = %q", got)
	}
	entries, _ := os.ReadDir(filepath.Join(home, subCacheDir))
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Errorf("temp file left behind: %s", e.Name())
		}
	}
}

// Nothing the engine logs or reports carries the URL: not for a download that fails, a body that cannot be parsed, or
// an unreachable server.
func TestSubscriptionURLNeverReachesLogsOrErrors(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	srv := newSubServer(t, clashBody(socksYAML("A", node)))
	dead := freePort(t)
	deadURL := fmt.Sprintf("http://127.0.0.1:%d/sub/abc123?token=%s", dead, subToken)
	startSubCore(t, Options{Rules: "MATCH,DIRECT", ShareLinks: socksLink(node, "Live"), Profile: profileJSON(t, oneSub("s1", 3600)), SecretURLs: map[string]string{"s1": srv.url()}})
	waitUntil(t, 10*time.Second, "the first fetch", func() bool { return subStatusOf(t, "s1").Nodes == 1 })

	var texts []string
	logged := captureLog(t, func() {
		srv.fail(500)
		texts = append(texts, fmt.Sprint(RefreshSubscription("s1")))
		srv.set([]byte("vless://secret-uuid-1234@leak-host.example.com#NoPort"))
		texts = append(texts, fmt.Sprint(RefreshSubscription("s1")))
		// Unreachable: change the URL through Apply (an existing source takes a new URL for later refreshes).
		_, err := ApplyWithSecrets(currentLinks(), currentRules(), currentProfile(), map[string]string{"s1": deadURL})
		texts = append(texts, fmt.Sprint(err))
		time.Sleep(300 * time.Millisecond) // the immediate refresh a new URL triggers
		texts = append(texts, fmt.Sprint(RefreshSubscription("s1")))
		texts = append(texts, Status())
		// A new subscription that cannot be fetched.
		prof := oneSub("s1", 3600)
		prof.Subscriptions = append(prof.Subscriptions, ProfileSubscription{ID: "s2", Name: "Other", Interval: 3600})
		_, err = ApplyWithSecrets(currentLinks(), current.Rules, profileJSON(t, prof), map[string]string{"s1": deadURL, "s2": deadURL})
		texts = append(texts, fmt.Sprint(err))
	})
	texts = append(texts, logged)
	if st := subStatusOf(t, "s1"); st.Error != "download" {
		t.Errorf("status after the unreachable server: %+v", st)
	}
	for _, text := range texts {
		for _, leak := range []string{subToken, "abc123", "/sub/", "secret-uuid-1234", "leak-host"} {
			if strings.Contains(text, leak) {
				t.Errorf("%q leaked: %s", leak, text)
			}
		}
	}
}

// Names: `<name> · <id>`, a repeated name in one source is dropped and reported, a local node that has such a name is
// the one renamed, a node that takes a group's name is dropped, and region filters see the original name only.
func TestSubscriptionNamesGroupsAndFilters(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	srv := newSubServer(t, clashBody(
		socksYAML("HK 01", node), socksYAML("HK 01", node), socksYAML("Clash", node), socksYAML("Plain", node),
	))
	prof := oneSub("hk1", 3600) // the id contains "hk": a filter on the internal name would match every node
	prof.Groups = []ProfileGroup{
		{Name: "AI", Type: "select", Members: []string{SelectGroup}},
		{Name: "HK", Type: "url-test", Filter: "(?i)^hk"},
		{Name: "ByID", Type: "url-test", Filter: "hk1"},
		{Name: "Clash · hk1", Type: "select", Members: []string{SelectGroup}}, // a node whose internal name is this is dropped
	}
	// A local node whose name equals a subscription node's internal name must give way.
	links := socksLink(node, "Local") + "\n" + socksLink(node, "Plain · hk1")
	rules := policyBlock("IN-USER,"+subApp+",Plain · hk1") + "MATCH,DIRECT"
	startSubCore(t, Options{ShareLinks: links, Rules: rules, Profile: profileJSON(t, prof), SecretURLs: map[string]string{"hk1": srv.url()}})
	waitUntil(t, 10*time.Second, "the fetch", func() bool { return subStatusOf(t, "hk1").Nodes > 0 })

	st := subStatusOf(t, "hk1")
	if st.Nodes != 2 || st.Duplicates != 2 || st.Error != subErrDuplicateName {
		t.Errorf("status = %+v, want 2 nodes (HK 01, Plain), 2 duplicates (the repeated name and the node named like a group), error duplicate-name", st)
	}
	members := groupMembers(t, SelectGroup)
	for _, want := range []string{"Local", "Plain · hk1-2", "HK 01 · hk1", "Plain · hk1"} {
		if !hasMemberNamed(members, want) {
			t.Errorf("节点选择 lacks %q: %v", want, members)
		}
	}
	if hasMemberNamed(members, "Clash · hk1") {
		t.Errorf("a node named like a group is in 节点选择: %v", members)
	}
	if got := groupMembers(t, "HK"); strings.Join(got, "|") != "HK 01 · hk1" {
		t.Errorf("HK members = %v, want only HK 01", got)
	}
	// A filter is matched against the original name: the id in a subscription node's name decides nothing (only the
	// local node whose own name contains it matches).
	if got := groupMembers(t, "ByID"); strings.Join(got, "|") != "Plain · hk1-2" {
		t.Errorf("ByID members = %v, want only the local node", got)
	}
	if auto := groupMembers(t, AutoGroup); !hasMemberNamed(auto, "Plain · hk1") || !hasMemberNamed(auto, "HK 01 · hk1") {
		t.Errorf("自动选择 members = %v", auto)
	}
	// The policy names the subscription node (not the renamed local one): the target exists.
	if got := policyTargetFor(t, subApp); got != "Plain · hk1" || len(MissingTargets()) != 0 {
		t.Errorf("the policy rule targets %q, missing %v", got, MissingTargets())
	}
}

// policyTargetFor is the target of the IN-USER rule for a user in the running rules.
func policyTargetFor(t *testing.T, user string) string {
	t.Helper()
	for _, r := range cur.Load().rules {
		if r.Type == "InUser" && r.Payload == user {
			return r.Policy
		}
	}
	t.Fatalf("no IN-USER rule for %s", user)
	return ""
}

// Every refresh recomputes the groups from the merged node set: 节点选择, 自动选择, a region group, a select group and
// a chain's entry group (without the landing node), and a landing node that left upstream is reported as unused.
func TestSubscriptionRefreshRecomputesGroupsAndChains(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	srv := newSubServer(t, clashBody(socksYAML("HK 01", node), socksYAML("Land", node)))
	prof := oneSub("s1", 3600)
	prof.Groups = []ProfileGroup{{Name: "HK", Type: "url-test", Filter: "HK"}}
	prof.Chains = []ProfileChain{{Node: "Land · s1", Via: AutoGroup}}
	startSubCore(t, Options{ShareLinks: socksLink(node, "Local"), Rules: "MATCH," + SelectGroup, Profile: profileJSON(t, prof), SecretURLs: map[string]string{"s1": srv.url()}})
	waitUntil(t, 10*time.Second, "the fetch", func() bool { return subStatusOf(t, "s1").Nodes == 2 })

	entry := "Land · s1" + EntrySuffix
	if got := groupMembers(t, entry); hasMemberNamed(got, "Land · s1") || !hasMemberNamed(got, "HK 01 · s1") || !hasMemberNamed(got, "Local") {
		t.Errorf("entry group members = %v (never the landing node, every other automatic node)", got)
	}
	if auto := groupMembers(t, AutoGroup); hasMemberNamed(auto, "Land · s1") || !hasMemberNamed(auto, "HK 01 · s1") {
		t.Errorf("自动选择 members = %v (the landing node is out)", auto)
	}
	if !hasMemberNamed(groupMembers(t, SelectGroup), "Land · s1") {
		t.Error("the landing node is not selectable in 节点选择")
	}

	// Upstream: HK 01 goes, HK 02 and Mid come, the landing node goes.
	srv.set(clashBody(socksYAML("HK 02", node), socksYAML("Mid", node)))
	if err := RefreshSubscription("s1"); err != nil {
		t.Fatal(err)
	}
	if got := groupMembers(t, "HK"); strings.Join(got, "|") != "HK 02 · s1" {
		t.Errorf("HK members after the refresh = %v", got)
	}
	if auto := groupMembers(t, AutoGroup); hasMemberNamed(auto, "HK 01 · s1") || !hasMemberNamed(auto, "Mid · s1") || !hasMemberNamed(auto, "HK 02 · s1") {
		t.Errorf("自动选择 members after the refresh = %v", auto)
	}
	if c := chainByNode(t, "Land · s1"); c.Problem != chainUnused {
		t.Errorf("chain of the vanished landing node: %+v", c)
	}
	if _, ok := cur.Load().exits["HK 01 · s1"]; ok {
		t.Error("a vanished node is still registered")
	}
	if _, ok := cur.Load().exits["Mid · s1"]; !ok {
		t.Error("a new node is not registered")
	}
}

// Adding a subscription through Apply fetches its first candidate before anything is published, outside the engine's
// lock; a failure rejects the add and changes nothing; a subscription the profile drops is retired with its cache.
func TestApplyAddsAndRemovesSubscriptions(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	srv := newSubServer(t, clashBody(socksYAML("A", node)))
	home := testHome(t)
	_ = os.RemoveAll(home)
	rules := policyBlock("IN-USER,"+subApp+",A · s1") + "MATCH,DIRECT"
	startSubCore(t, Options{HomeDir: home, ShareLinks: socksLink(node, "Live"), Rules: rules, Profile: profileJSON(t, Profile{})})
	links := currentLinks()
	withSub := profileJSON(t, oneSub("s1", 3600))
	secrets := map[string]string{"s1": srv.url()}

	// Rejected: the server fails, no URL, an invalid URL. Nothing changes and no cache appears.
	srv.fail(500)
	for name, in := range map[string]map[string]string{"server error": secrets, "no url": {}, "bad url": {"s1": "ftp://" + srv.Listener.Addr().String() + "/x?t=" + subToken}} {
		_, err := ApplyWithSecrets(links, rules, withSub, in)
		if err == nil {
			t.Fatalf("%s: the add was accepted", name)
		}
		for _, leak := range []string{subToken, "abc123"} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("%s: the error leaks %q: %v", name, leak, err)
			}
		}
	}
	if strings.Contains(Status(), `"subscriptions"`) || cacheOf(home, "s1") != nil {
		t.Fatalf("a rejected add left state behind: %s", Status())
	}
	if _, ok := cur.Load().exits["A · s1"]; ok {
		t.Fatal("a node of a rejected subscription is registered")
	}

	// The download does not hold the engine's lock: Status answers while it is in flight.
	srv.set(clashBody(socksYAML("A", node)))
	srv.hold()
	hitsBefore := srv.hits.Load()
	done := make(chan error, 1)
	var res ApplyResult
	go func() {
		var err error
		res, err = ApplyWithSecrets(links, rules, withSub, secrets)
		done <- err
	}()
	waitUntil(t, 5*time.Second, "the download to start", func() bool {
		select {
		case err := <-done:
			t.Fatalf("apply returned early: %v", err)
		default:
		}
		return srv.hits.Load() > hitsBefore
	})
	answered := make(chan struct{})
	go func() { _ = Status(); close(answered) }()
	select {
	case <-answered:
	case <-time.After(2 * time.Second):
		t.Fatal("Status blocked while a first fetch was in flight")
	}
	if _, ok := cur.Load().exits["A · s1"]; ok {
		t.Fatal("the node was published before the fetch finished")
	}
	srv.release()
	if err := <-done; err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(res.Subscriptions) != 1 || res.Subscriptions[0].ID != "s1" || res.Subscriptions[0].Nodes != 1 || res.Subscriptions[0].Error != "" {
		t.Fatalf("apply result subscriptions = %+v", res.Subscriptions)
	}
	if _, ok := cur.Load().exits["A · s1"]; !ok {
		t.Fatal("the node is not registered")
	}
	if !strings.Contains(string(cacheOf(home, "s1")), "socks5") {
		t.Fatal("no cache after the add")
	}
	if len(res.MissingTargets) != 0 {
		t.Errorf("missing targets %v", res.MissingTargets)
	}

	// Applying the same thing again fetches nothing (the source exists).
	before := srv.hits.Load()
	if _, err := ApplyWithSecrets(links, rules, withSub, secrets); err != nil {
		t.Fatal(err)
	}
	if srv.hits.Load() != before {
		t.Errorf("a repeated apply downloaded again (%d -> %d)", before, srv.hits.Load())
	}

	// Remove it: the policy that named its node now has a missing target, the cache and the source are gone.
	res, err := Apply(links, rules, profileJSON(t, Profile{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.MissingTargets) != 1 || res.MissingTargets[0] != "A · s1" || len(res.Subscriptions) != 0 {
		t.Errorf("after the removal: missing %v subscriptions %+v", res.MissingTargets, res.Subscriptions)
	}
	if cacheOf(home, "s1") != nil {
		t.Error("the cache of a removed subscription is still there")
	}
	if _, ok := cur.Load().exits["A · s1"]; ok {
		t.Error("the node of a removed subscription is still registered")
	}
	if err := RefreshSubscription("s1"); err == nil {
		t.Error("a removed subscription can still be refreshed")
	}
}

// The interval refreshes by itself and picks up what changed upstream; the cache ages with it.
func TestSubscriptionRefreshesOnItsInterval(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	srv := newSubServer(t, clashBody(socksYAML("A", node)))
	startSubCore(t, Options{Rules: "MATCH,DIRECT", Profile: profileJSON(t, oneSub("s1", 1)), SecretURLs: map[string]string{"s1": srv.url()}})
	waitUntil(t, 10*time.Second, "the first fetch", func() bool { return subStatusOf(t, "s1").Nodes == 1 })
	srv.set(clashBody(socksYAML("A", node), socksYAML("B", node)))
	waitUntil(t, 15*time.Second, "the scheduled refresh to pick up the new node", func() bool { return subStatusOf(t, "s1").Nodes == 2 })
	srv.fail(500)
	hits := srv.hits.Load()
	waitUntil(t, 15*time.Second, "the failing refresh to be recorded", func() bool { return subStatusOf(t, "s1").Error == "download" })
	if st := subStatusOf(t, "s1"); st.Nodes != 2 {
		t.Errorf("a failing refresh changed the nodes: %+v", st)
	}
	if srv.hits.Load() == hits {
		t.Error("no request was made")
	}
}

// Stop ends the refresh loops: nothing is requested afterwards.
func TestSubscriptionStopsRefreshingWhenTheCoreStops(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	srv := newSubServer(t, clashBody(socksYAML("A", node)))
	startSubCore(t, Options{Rules: "MATCH,DIRECT", Profile: profileJSON(t, oneSub("s1", 1)), SecretURLs: map[string]string{"s1": srv.url()}})
	waitUntil(t, 10*time.Second, "the first fetch", func() bool { return subStatusOf(t, "s1").Nodes == 1 })
	Stop()
	time.Sleep(200 * time.Millisecond)
	hits := srv.hits.Load()
	time.Sleep(2500 * time.Millisecond)
	if n := srv.hits.Load(); n != hits {
		t.Errorf("%d requests after Stop", n-hits)
	}
	if err := RefreshSubscription("s1"); err == nil {
		t.Error("a refresh worked on a stopped core")
	}
}

// An unchanged body refreshes the timestamp; a download whose response has no subscription-userinfo header clears the
// usage (the provider stopped reporting it).
func TestSubscriptionSameBodyAndUserinfo(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	srv := newSubServer(t, clashBody(socksYAML("A", node)))
	srv.userinfo = "upload=1; download=2; total=30; expire=0"
	home := testHome(t)
	_ = os.RemoveAll(home)
	startSubCore(t, Options{HomeDir: home, Rules: "MATCH,DIRECT", Profile: profileJSON(t, oneSub("s1", 3600)), SecretURLs: map[string]string{"s1": srv.url()}})
	waitUntil(t, 10*time.Second, "the first fetch", func() bool { return subStatusOf(t, "s1").Nodes == 1 })
	first := subStatusOf(t, "s1")
	if first.Used != 3 || first.Total != 30 || first.Expire != 0 {
		t.Fatalf("userinfo = %+v", first)
	}
	usageFile := filepath.Join(home, subCacheDir, "s1.usage.json")
	if _, err := os.Stat(usageFile); err != nil {
		t.Fatalf("usage file after the first fetch: %v", err)
	}
	time.Sleep(10 * time.Millisecond)
	srv.mu.Lock()
	srv.userinfo = ""
	srv.mu.Unlock()
	if err := RefreshSubscription("s1"); err != nil {
		t.Fatal(err)
	}
	second := subStatusOf(t, "s1")
	if second.Used != 0 || second.Total != 0 || second.UpdatedAt < first.UpdatedAt {
		t.Errorf("status after an unchanged body without the header = %+v (was %+v)", second, first)
	}
	if _, err := os.Stat(usageFile); !os.IsNotExist(err) {
		t.Errorf("usage file after a download without the header: %v", err)
	}
}

// The usage is stored next to the cache (three numbers, mode 0600), restored when the core starts from the cache, replaced
// by a later download that has the header, and kept when a download fails.
func TestSubscriptionUsageSurvivesRestart(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	srv := newSubServer(t, clashBody(socksYAML("A", node)))
	srv.userinfo = "upload=100; download=200; total=1000; expire=2000000000"
	home := testHome(t)
	_ = os.RemoveAll(home)
	opts := Options{HomeDir: home, Rules: "MATCH,DIRECT", Profile: profileJSON(t, oneSub("s1", 3600)), SecretURLs: map[string]string{"s1": srv.url()}}
	startSubCore(t, opts)
	waitUntil(t, 10*time.Second, "the first fetch", func() bool { return subStatusOf(t, "s1").Nodes == 1 })

	usageFile := filepath.Join(home, subCacheDir, "s1.usage.json")
	data, err := os.ReadFile(usageFile)
	if err != nil {
		t.Fatalf("usage file: %v", err)
	}
	if info, _ := os.Stat(usageFile); info.Mode().Perm() != 0o600 {
		t.Errorf("usage file mode = %v", info.Mode().Perm())
	}
	for _, secret := range []string{subToken, "abc123", "http", "Subscription"} {
		if strings.Contains(string(data), secret) {
			t.Errorf("usage file holds %q: %s", secret, data)
		}
	}

	// A failed download keeps the stored usage, on screen and on disk.
	srv.fail(500)
	if err := RefreshSubscription("s1"); err == nil {
		t.Fatal("a failing download reported success")
	}
	if st := subStatusOf(t, "s1"); st.Used != 300 || st.Total != 1000 || st.Expire != 2000000000 {
		t.Fatalf("status after a failed download = %+v", st)
	}

	// A restart from the cache (server gone) restores it.
	Stop()
	srv.Close()
	startSubCore(t, Options{HomeDir: home, Rules: "MATCH,DIRECT", Profile: opts.Profile, SecretURLs: opts.SecretURLs})
	if st := subStatusOf(t, "s1"); st.Nodes != 1 || st.Used != 300 || st.Total != 1000 || st.Expire != 2000000000 {
		t.Fatalf("status after a restart from the cache = %+v", st)
	}
}

// A later download with the header replaces the stored usage; it is what the next start restores.
func TestSubscriptionUsageReplacedByLaterDownload(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	srv := newSubServer(t, clashBody(socksYAML("A", node)))
	srv.userinfo = "upload=1; download=2; total=30; expire=5"
	home := testHome(t)
	_ = os.RemoveAll(home)
	opts := Options{HomeDir: home, Rules: "MATCH,DIRECT", Profile: profileJSON(t, oneSub("s1", 3600)), SecretURLs: map[string]string{"s1": srv.url()}}
	startSubCore(t, opts)
	waitUntil(t, 10*time.Second, "the first fetch", func() bool { return subStatusOf(t, "s1").Nodes == 1 })

	srv.mu.Lock()
	srv.userinfo = "upload=10; download=20; total=300; expire=7"
	srv.mu.Unlock()
	if err := RefreshSubscription("s1"); err != nil {
		t.Fatal(err)
	}
	if st := subStatusOf(t, "s1"); st.Used != 30 || st.Total != 300 || st.Expire != 7 {
		t.Fatalf("status after the refresh = %+v", st)
	}
	Stop()
	srv.Close()
	startSubCore(t, Options{HomeDir: home, Rules: "MATCH,DIRECT", Profile: opts.Profile, SecretURLs: opts.SecretURLs})
	if st := subStatusOf(t, "s1"); st.Used != 30 || st.Total != 300 || st.Expire != 7 {
		t.Fatalf("status after a restart = %+v", st)
	}
}

// A subscription removed from the profile takes its usage file with the cache.
func TestSubscriptionUsageRemovedWithSubscription(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	srv := newSubServer(t, clashBody(socksYAML("A", node)))
	srv.userinfo = "upload=1; download=2; total=30; expire=5"
	home := testHome(t)
	_ = os.RemoveAll(home)
	startSubCore(t, Options{HomeDir: home, ShareLinks: socksLink(node, "Live"), Rules: "MATCH,DIRECT", Profile: profileJSON(t, oneSub("s1", 3600)), SecretURLs: map[string]string{"s1": srv.url()}})
	waitUntil(t, 10*time.Second, "the first fetch", func() bool { return subStatusOf(t, "s1").Nodes == 1 })
	if _, err := os.Stat(usagePath(filepath.Join(home, subCacheDir), "s1")); err != nil {
		t.Fatalf("usage file: %v", err)
	}
	if _, err := Apply(currentLinks(), "MATCH,DIRECT", profileJSON(t, Profile{})); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(filepath.Join(home, subCacheDir))
	for _, e := range entries {
		t.Errorf("left behind: %s", e.Name())
	}
}

// The status lists nodes by original name, protocol and server (host:port) for the app (it shows them while the core is
// off), and holds nothing of the credentials or the URL.
func TestSubscriptionStatusNodeList(t *testing.T) {
	srv := newSubServer(t, clashBody(ssYAML("香港 01", 1), socksYAML("Plain", 2)))
	startSubCore(t, Options{Rules: "MATCH,DIRECT", Profile: profileJSON(t, oneSub("s1", 3600)), SecretURLs: map[string]string{"s1": srv.url()}})
	waitUntil(t, 10*time.Second, "the first fetch", func() bool { return subStatusOf(t, "s1").Nodes == 2 })
	st := subStatusOf(t, "s1")
	want := []SubscriptionNode{{Name: "香港 01", Type: "ss", Server: "127.0.0.1:1", Security: "none"}, {Name: "Plain", Type: "socks5", Server: "127.0.0.1:2", Security: "none"}}
	if !slices.Equal(st.NodeList, want) {
		t.Fatalf("nodeList = %+v, want %+v", st.NodeList, want)
	}
	for _, leak := range []string{"secretpw", "aes-256-gcm", subToken, "abc123", srv.Listener.Addr().String(), "/sub/"} {
		if strings.Contains(Status(), leak) {
			t.Errorf("the status holds %q: %s", leak, Status())
		}
	}
}

// A refreshed body's usage is stored by the same step that writes its cache (writeCaches), not only afterwards by
// refresh(): a Stop between the two must not leave the new cache with the old usage.
func TestSubscriptionWriteCachesCommitsUsage(t *testing.T) {
	home := testHome(t)
	_ = os.RemoveAll(home)
	src := newSubSource("s1", 3600, "https://example.invalid/sub?token="+subToken, home)
	t.Cleanup(src.stop)
	src.setUserinfo("upload=1; download=2; total=30; expire=5")
	pl := &subPlan{contents: map[*subSource]*subContent{src: {raw: []byte("proxies: []\n")}}}
	if err := pl.writeCaches(); err != nil {
		t.Fatal(err)
	}
	src.loadUsage() // what a start from this cache reads
	if src.userinfo == nil || src.userinfo.Download != 3 || src.userinfo.Total != 30 || src.userinfo.Expire != 5 {
		t.Fatalf("usage after writeCaches = %+v", src.userinfo)
	}
	if _, err := os.Stat(usagePath(filepath.Join(home, subCacheDir), "s1")); err != nil {
		t.Fatalf("usage file: %v", err)
	}
}

func TestParseSubscriptionUsageToleratesProviderVariants(t *testing.T) {
	for _, c := range []struct {
		header string
		want   subscriptionUsage
	}{
		{"upload=1; download=2; total=30; expire=5", subscriptionUsage{1, 2, 30, 5}},
		{"Upload=1; DOWNLOAD=2 ;  Total = 30;Expire=5", subscriptionUsage{1, 2, 30, 5}},
		{"upload=0; download=1024.0; total=107374182400.0; expire=1893456000.9", subscriptionUsage{0, 1024, 107374182400, 1893456000}},
		{"total=1.07e11; download=2E3", subscriptionUsage{Total: 107000000000, Download: 2000}},
		{"upload=-1; download=-0.5; total=NaN; expire=Inf", subscriptionUsage{}},
		{"upload=1e30; download=abc; total=; expire=9223372036854775807", subscriptionUsage{Expire: 9223372036854775807}},
		{"upload=5; garbage; =7; total=9", subscriptionUsage{Upload: 5, Total: 9}},
	} {
		if got := parseSubscriptionUsage(c.header); *got != c.want {
			t.Errorf("%q: %+v, want %+v", c.header, *got, c.want)
		}
	}
}
