package engine

import (
	V2S "github.com/fly-go-run/AppRoute/V2/ruleset"

	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2R "github.com/fly-go-run/AppRoute/V2/rule"
)

// --- fixtures ---

// mrsBytes builds a mihomo binary rule set with mihomo's own writer.

// setServer is a local HTTP server for rule-set downloads: content and status per path, hits counted.
type setServer struct {
	*httptest.Server
	mu      sync.Mutex
	content map[string][]byte
	status  map[string]int
	hits    map[string]int
}

func newSetServer(t *testing.T) *setServer {
	t.Helper()
	s := &setServer{content: map[string][]byte{}, status: map[string]int{}, hits: map[string]int{}}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.hits[r.URL.Path]++
		code, body := s.status[r.URL.Path], s.content[r.URL.Path]
		s.mu.Unlock()
		if code != 0 {
			w.WriteHeader(code)
			return
		}
		if body == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *setServer) set(path string, body []byte) {
	s.mu.Lock()
	s.content[path], s.status[path] = body, 0
	s.mu.Unlock()
}

func (s *setServer) fail(path string, code int) {
	s.mu.Lock()
	s.status[path] = code
	s.mu.Unlock()
}

func (s *setServer) hitCount(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits[path]
}

func (s *setServer) totalHits() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, h := range s.hits {
		n += h
	}
	return n
}

// snapSet is a rule set with its bundled snapshot content.
type snapSet struct {
	name, url, behavior, format string
	interval                    int
	content                     []byte
}

func (s snapSet) ruleSet() ProfileRuleSet {
	return ProfileRuleSet{Name: s.name, URL: s.url, Behavior: s.behavior, Format: s.format, Interval: s.interval}
}

// writeSnapshot writes a snapshot folder (manifest and files) with fresh modification times, so the cache copies are
// not "old" and no set refreshes right after start unless a test wants it.
func writeSnapshot(t *testing.T, sets ...snapSet) string {
	t.Helper()
	dir := t.TempDir()
	var manifest strings.Builder
	manifest.WriteString("# test snapshot\n")
	for i, s := range sets {
		file := fmt.Sprintf("set%d.mrs", i)
		if err := os.WriteFile(filepath.Join(dir, file), s.content, 0o644); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&manifest, "%s %s\n", file, s.url)
	}
	if err := os.WriteFile(filepath.Join(dir, snapshotManifest), []byte(manifest.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func profileJSON(t testing.TB, p Profile) string {
	t.Helper()
	if p.Version == 0 {
		p.Version = 1
	}
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// testHome gives each test its own home directory (rule-set caches must not leak between tests).
func testHome(t *testing.T) string {
	return filepath.Join(homeDir, "p-"+strings.NewReplacer("/", "_", " ", "_").Replace(t.Name()))
}

// startProfile starts a core with a profile over a live SOCKS node (so the rule-set downloads, which go through the
// node selection, reach the local servers) and the probes on loopback.
func startProfile(t *testing.T, o Options) (port int, secret string) {
	t.Helper()
	localProbes(t)
	autoCheckInterval, fallbackCheckInterval = 3600, 3600
	if o.ShareLinks == "" {
		nodePort, _ := socksServer(t, 0)
		o.ShareLinks = socksLink(nodePort, "Live")
	}
	if o.HomeDir == "" {
		o.HomeDir = testHome(t)
	}
	o.ControllerPort, o.ControllerSecret = freePort(t), "test-secret"
	if _, err := Start(o); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(Stop)
	return o.ControllerPort, o.ControllerSecret
}

// matchRoute evaluates the live rules the way the tunnel does, without dialling anything: the rule type, its payload and
// the target of the first rule that matches a TCP flow to host:443. resolve maps a host to an address for rules that
// need one (nil: no lookup, as with no-resolve).
func matchRoute(t testing.TB, host string, resolve map[string]string) (rule, payload, target string) {
	t.Helper()
	m := &V2R.Meta{Network: V2R.TCP, DstPort: 443}
	if ip, err := netip.ParseAddr(host); err == nil {
		m.DstIP = ip
	} else {
		m.Domain = host
	}
	m.Resolve = func() netip.Addr { ip, _ := netip.ParseAddr(resolve[m.Domain]); return ip }
	if s := cur.Load(); s != nil {
		if i := s.Next(m, 0); i >= 0 {
			r := s.Rule(i)
			return r.Type, r.Payload, r.Policy
		}
	}
	return "", "", ""

}

// --- the profile contract ---

const specExample = `{
  "version": 1,
  "groups": [
    {"name": "AI", "type": "select", "members": ["节点选择", "香港节点", "美国节点"], "initial": "节点选择"},
    {"name": "香港节点", "type": "url-test", "filter": "🇭🇰|HK|Hong|香港", "interval": 600, "tolerance": 100}
  ],
  "ruleSets": [
    {"name": "ai", "url": "https://example.com/geosite/category-ai-!cn.mrs", "behavior": "domain", "format": "mrs", "interval": 86400}
  ],
  "systemDNSDomains": ["+.apple.com", "+.icloud.com"]
}`

func TestParseProfileSpecExample(t *testing.T) {
	p, err := ParseProfile(specExample)
	if err != nil || p == nil {
		t.Fatalf("err = %v", err)
	}
	if len(p.Groups) != 2 || p.Groups[1].Filter != "🇭🇰|HK|Hong|香港" || p.Groups[1].Members != nil || len(p.RuleSets) != 1 || len(p.SystemDNSDomains) != 2 {
		t.Fatalf("profile = %+v", p)
	}
	if p, err := ParseProfile(""); p != nil || err != nil {
		t.Fatalf("empty profile = %v, %v", p, err)
	}
}

func TestParseProfileRejectsInvalidInput(t *testing.T) {
	const tokenURL = "https://rules.example.com/path/secret-token-123?key=hunter2"
	set := func(mut func(s map[string]any)) string {
		s := map[string]any{"name": "s", "url": tokenURL, "behavior": "domain", "format": "mrs", "interval": 60}
		mut(s)
		b, _ := json.Marshal(map[string]any{"version": 1, "ruleSets": []any{s}})
		return string(b)
	}
	group := func(g map[string]any) string {
		b, _ := json.Marshal(map[string]any{"version": 1, "groups": []any{g}})
		return string(b)
	}
	twoGroups := func(a, b map[string]any) string {
		out, _ := json.Marshal(map[string]any{"version": 1, "groups": []any{a, b}})
		return string(out)
	}
	cases := map[string]string{
		"not json":              `{"version":`,
		"version 2":             `{"version":2}`,
		"no version":            `{}`,
		"unknown top field":     `{"version":1,"extra":true}`,
		"unknown group field":   group(map[string]any{"name": "g", "type": "select", "bogus": 1}),
		"trailing data":         `{"version":1} {"version":1}`,
		"wrong field type":      `{"version":1,"groups":[{"name":"g","type":"select","members":"x"}]}`,
		"unknown group type":    group(map[string]any{"name": "g", "type": "load-balance"}),
		"empty name":            group(map[string]any{"name": "", "type": "select"}),
		"reserved name":         group(map[string]any{"name": "direct", "type": "select"}),
		"reserved 节点选择":         group(map[string]any{"name": SelectGroup, "type": "select"}),
		"the update group name": group(map[string]any{"name": ruleUpdateGroup, "type": "select"}),
		"fallback suffix":       group(map[string]any{"name": "x" + FallbackSuffix, "type": "select"}),
		"negative interval":     group(map[string]any{"name": "g", "type": "url-test", "interval": -1}),
		"duplicate group":       twoGroups(map[string]any{"name": "g", "type": "select"}, map[string]any{"name": "g", "type": "select"}),
		"group cycle":           twoGroups(map[string]any{"name": "a", "type": "select", "members": []string{"b"}}, map[string]any{"name": "b", "type": "select", "members": []string{"a"}}),
		"self cycle":            group(map[string]any{"name": "a", "type": "select", "members": []string{"a"}}),
		"unknown behavior":      set(func(s map[string]any) { s["behavior"] = "geosite" }),
		"unknown format":        set(func(s map[string]any) { s["format"] = "xml" }),
		"list format":           set(func(s map[string]any) { s["format"] = "list" }),
		"mrs classical":         set(func(s map[string]any) { s["behavior"] = "classical" }),
		"file url":              set(func(s map[string]any) { s["url"] = "file:///etc/passwd" }),
		"no host":               set(func(s map[string]any) { s["url"] = "https:///x" }),
		"set name with comma":   set(func(s map[string]any) { s["name"] = "a,b" }),
		"negative set interval": set(func(s map[string]any) { s["interval"] = -5 }),
		"dns key prefix":        `{"version":1,"systemDNSDomains":["geosite:cn"]}`,
		"dns key with comma":    `{"version":1,"systemDNSDomains":["a.com,b.com"]}`,
		"dns invalid domain":    `{"version":1,"systemDNSDomains":["bad..domain"]}`,
	}
	for name, text := range cases {
		p, err := ParseProfile(text)
		if err == nil || p != nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		// The error names the problem, never the URL (a rule-set URL may carry a token).
		if strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "/path") {
			t.Errorf("%s: the error quotes the URL: %v", name, err)
		}
	}
	// Names that look alike but are not reserved are fine, and so is text format with classical behavior.
	ok := `{"version":1,"groups":[{"name":"DIRECT2","type":"select"}],"ruleSets":[{"name":"c","url":"http://h/x.txt","behavior":"classical","format":"text"}]}`
	if _, err := ParseProfile(ok); err != nil {
		t.Fatalf("valid profile rejected: %v", err)
	}
}

// --- groups ---

func names(groups []renderedGroup) []string {
	var out []string
	for _, g := range groups {
		out = append(out, g.name)
	}
	return out
}

func TestExpandGroupsRegionsAreExplicitAndCaseSensitive(t *testing.T) {
	nodes := []string{"🇭🇰 HK 01", "hong kong 02", "Russia 01", "US 01", "America 02", "US-West 03"}
	p := &Profile{Version: 1, Groups: []ProfileGroup{
		{Name: "香港节点", Type: groupTypeURLTest, Filter: "🇭🇰|HK|Hong|hong|香港", Interval: 600, Tolerance: 50},
		{Name: "美国节点", Type: groupTypeURLTest, Filter: "US|America"},
		{Name: "Pick", Type: groupTypeSelect, Members: []string{SelectGroup, "香港节点", "美国节点", "DIRECT", "Gone Node", "US 01"}, Initial: "香港节点"},
	}}
	groups, issues := expandGroups(p, nodes, nil, nil, nil)
	if len(issues) != 0 {
		t.Fatalf("issues = %v", issues)
	}
	byName := map[string]renderedGroup{}
	for _, g := range groups {
		byName[g.name] = g
	}
	if got := byName["香港节点"].members; !reflect.DeepEqual(got, []string{"🇭🇰 HK 01", "hong kong 02"}) {
		t.Errorf("香港节点 = %v", got)
	}
	// Case-sensitive: US does not match Russia.
	if got := byName["美国节点"].members; !reflect.DeepEqual(got, []string{"US 01", "America 02", "US-West 03"}) {
		t.Errorf("美国节点 = %v", got)
	}
	if got := byName["Pick"].members; !reflect.DeepEqual(got, []string{SelectGroup, "香港节点", "美国节点", "DIRECT", "US 01"}) {
		t.Errorf("Pick = %v (a node that is gone is dropped)", got)
	}
	// What the group builder gets: an explicit list, tolerance and interval, never a filter.
	// (A groupSpec has no filter to carry, and every group is lazy.)
	spec := byName["香港节点"].spec
	if spec.Tolerance != 50 || spec.Interval != 600 || spec.Expected != "204" || spec.URL != autoTestURL {
		t.Errorf("香港节点 config = %v", spec)
	}
	// A group comes after the groups it lists.
	if got := names(groups); got[len(got)-1] != "Pick" {
		t.Errorf("order = %v", got)
	}
}

func TestExpandGroupsEmptyBadAndNested(t *testing.T) {
	nodes := []string{"HK 01", "JP 01"}
	p := &Profile{Version: 1, Groups: []ProfileGroup{
		{Name: "Bad", Type: groupTypeURLTest, Filter: "(unclosed"},
		{Name: "Nobody", Type: groupTypeURLTest, Filter: "ZZ"},
		{Name: "Backquote", Type: groupTypeFallback, Filter: "HK`JP"}, // mihomo would split this; the engine reads one regex
		{Name: "OnlyEmpty", Type: groupTypeSelect, Members: []string{"Bad", "Nobody"}, Initial: "Bad"},
		{Name: "Chain", Type: groupTypeURLTest, Members: []string{"Nobody"}},
		{Name: "Mixed", Type: groupTypeSelect, Members: []string{"Bad", "HK 01", "Chain"}},
		{Name: "Slow", Type: groupTypeURLTest, Filter: "(a+)+$"},
	}}
	groups, issues := expandGroups(p, nodes, nil, nil, nil)
	byName := map[string]renderedGroup{}
	for _, g := range groups {
		byName[g.name] = g
	}
	for _, name := range []string{"Bad", "Nobody", "Backquote", "Chain"} {
		g := byName[name]
		if !g.empty || !reflect.DeepEqual(g.members, []string{"REJECT"}) || !g.spec.Hidden || !g.spec.Empty || len(g.spec.Members) != 0 {
			t.Errorf("%s = %+v, want a hidden group with a lone REJECT", name, g)
		}
	}
	// A select group emptied this way keeps 节点选择; a group that still has members just loses the empty one.
	if got := byName["OnlyEmpty"].members; !reflect.DeepEqual(got, []string{SelectGroup}) || byName["OnlyEmpty"].empty {
		t.Errorf("OnlyEmpty = %+v", byName["OnlyEmpty"])
	}
	if got := byName["Mixed"].members; !reflect.DeepEqual(got, []string{"HK 01"}) {
		t.Errorf("Mixed = %v", got)
	}
	// "(a+)+$" over short names is fine and simply matches nothing here.
	want := map[string]string{"Bad": "bad-filter", "Nobody": "no-match", "Backquote": "no-match", "Chain": "no-match", "Slow": "no-match"}
	got := map[string]string{}
	for _, is := range issues {
		got[is.Group] = is.Reason
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("issues = %v, want %v", got, want)
	}
	// The report never quotes the regex.
	if data, _ := json.Marshal(issues); strings.Contains(string(data), "unclosed") {
		t.Errorf("issues quote the filter: %s", data)
	}
}

func TestNodeNeverTakesAGroupName(t *testing.T) {
	prof := &Profile{Version: 1, Groups: []ProfileGroup{{Name: "AI", Type: groupTypeSelect}}}
	ns, err := importNodes("trojan://p@a.example.com:443#AI\ntrojan://p@b.example.com:443#"+ruleUpdateGroup, prof, "/h", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ns.nodes {
		if n := p.Name; n == "AI" || n == ruleUpdateGroup {
			t.Errorf("node named %q clashes with a group", n)
		}
	}
}

// --- node set ---

func TestNodeSetWithProfile(t *testing.T) {
	home := t.TempDir()
	prof := Profile{Version: 1,
		Groups: []ProfileGroup{
			{Name: "AI", Type: groupTypeSelect, Members: []string{SelectGroup, "区域"}, Initial: SelectGroup},
			{Name: "区域", Type: groupTypeURLTest, Filter: "HK", Interval: 600, Tolerance: 100},
		},
		RuleSets: []ProfileRuleSet{
			{Name: "ai", URL: "https://example.com/ai.mrs", Behavior: "domain", Format: "mrs", Interval: 600},
			{Name: "cust", URL: "https://example.com/c.txt", Behavior: "classical", Format: "text"},
		},
		SystemDNSDomains: []string{"+.apple.com", "+.icloud.com"},
	}
	ns, info, err := buildNodeSet(Options{HomeDir: home, ShareLinks: testLinks, Rules: "RULE-SET,ai,AI\nMATCH,节点选择", Profile: profileJSON(t, prof), ControllerPort: 19190, ControllerSecret: "s"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, statErr := os.Stat(filepath.Join(home, ruleSetDir)); statErr == nil {
		t.Error("building the node set must not touch the file system")
	}
	if len(info.GroupIssues) != 1 || info.GroupIssues[0].Group != "区域" {
		// testLinks has no node whose name matches HK except "HK-Reality": the filter matches it.
		t.Logf("issues = %v", info.GroupIssues)
	}
	var order []string
	byName := map[string]groupSpec{}
	for _, g := range ns.groups {
		order = append(order, g.Name)
		byName[g.Name] = g
	}
	if want := []string{SelectGroup, AutoGroup, "区域", "AI", ruleUpdateGroup}; !reflect.DeepEqual(order, want) {
		t.Fatalf("group order = %v, want %v (a group after the groups it lists, the update group last)", order, want)
	}
	if members := byName["区域"].Members; !reflect.DeepEqual(members, []string{"HK-Reality"}) {
		t.Errorf("区域 members = %v", members)
	}
	up := byName[ruleUpdateGroup]
	if up.Kind != kindFallback || !up.Hidden || !reflect.DeepEqual(up.Members, []string{SelectGroup, "DIRECT"}) || up.URL != fallbackProbeURL {
		t.Errorf("update group = %v", up)
	}
	if len(ns.sets) != 2 {
		t.Errorf("rule sets = %v", ns.sets)
	}
	if !reflect.DeepEqual(ns.dnsDomains, []string{"+.apple.com", "+.icloud.com"}) {
		t.Errorf("system DNS domains = %v", ns.dnsDomains)
	}
	// No profile: today's configuration (no rule sets, no policy, two groups).
	ns, _, err = buildNodeSet(Options{ShareLinks: testLinks, ControllerPort: 19190, ControllerSecret: "s"}, nil)
	if err != nil || len(ns.sets) != 0 || len(ns.dnsDomains) != 0 || len(ns.groups) != 2 {
		t.Errorf("a profile-less node set carries profile settings (err %v)", err)
	}
}

func TestRuleSetCachePathCarriesSourceHash(t *testing.T) {
	base := ruleSetDef{Name: "ai", URL: "https://a.example/x.mrs", Behavior: "domain", Format: "mrs"}
	same := cachePath("/h", base)
	other := base
	other.URL = "https://b.example/x.mrs"
	if cachePath("/h", other) == same {
		t.Error("a changed URL kept the cache path")
	}
	other = base
	other.Behavior = "ipcidr"
	if cachePath("/h", other) == same {
		t.Error("a changed behavior kept the cache path")
	}
	other = base
	other.Format = "text"
	if cachePath("/h", other) == same {
		t.Error("a changed format kept the cache path")
	}
	other = base
	other.Interval = 5
	if cachePath("/h", other) != same {
		t.Error("the interval must not move the cache")
	}
	weird := ruleSetDef{Name: "../../etc/x y", URL: "https://a.example/x", Behavior: "domain", Format: "mrs"}
	if p := cachePath("/h", weird); filepath.Dir(p) != filepath.Join("/h", ruleSetDir) {
		t.Errorf("a rule-set name escaped the cache directory: %s", p)
	}
}

// --- the committed snapshot and the default profile ---

func readDefaultProfile(t testing.TB) (profile string, rules string) {
	t.Helper()
	p, err := os.ReadFile("testdata/default_profile.json")
	if err != nil {
		t.Fatal(err)
	}
	r, err := os.ReadFile("testdata/default_rules.txt")
	if err != nil {
		t.Fatal(err)
	}
	return string(p), string(r)
}

const committedSnapshot = "../../TransparentProxy/RuleSets"

// The bundled snapshot covers every set of the default profile (matched by exact URL), every file in it parses as the
// set it is listed for, and nothing in the folder is unlisted. testdata/default_profile.json and default_rules.txt are
// DefaultProfile.make() as the app encodes it (a throwaway main.swift that writes RoutingProfileCoding.encode(profile) and
// the rules, compiled with `swiftc main.swift App/Logic/DefaultProfile.swift Shared/*.swift`); regenerate them when the
// default changes. Swift's DefaultProfileDriftTests checks DefaultProfile.make() against these files.
func TestSnapshotCoversDefaultProfile(t *testing.T) {
	profileText, _ := readDefaultProfile(t)
	prof, err := ParseProfile(profileText)
	if err != nil {
		t.Fatal(err)
	}
	if len(prof.RuleSets) != 22 {
		t.Fatalf("the default has %d rule sets, want 22", len(prof.RuleSets))
	}
	manifest := loadManifest(committedSnapshot)
	if len(manifest) != 22 {
		t.Fatalf("manifest lists %d sets", len(manifest))
	}
	listed := map[string]bool{snapshotManifest: true}
	for _, d := range ruleSetDefs(prof, "/h", nil) {
		file, ok := manifest[d.URL]
		if !ok {
			t.Errorf("%s: no snapshot for its URL", d.Name)
			continue
		}
		listed[file] = true
		if err := checkRuleSetFile(filepath.Join(committedSnapshot, file), d); err != nil {
			t.Errorf("%s (%s) does not load: %v", d.Name, file, err)
		}
	}
	entries, _ := os.ReadDir(committedSnapshot)
	for _, e := range entries {
		if !listed[e.Name()] {
			t.Errorf("%s is in the snapshot folder but not used by the default", e.Name())
		}
	}
}

func TestSnapshotMatchesByURLNotName(t *testing.T) {
	content := mrsBytes(t, V2S.Domain, "+.listed.example")
	dir := writeSnapshot(t, snapSet{url: "https://built-in.example/set.mrs", content: content})
	home := t.TempDir()
	manifest := loadManifest(dir)
	good := ruleSetDef{Name: "anything", URL: "https://built-in.example/set.mrs", Behavior: "domain", Format: "mrs"}
	good.path = cachePath(home, good)
	if err := ensureLocalData(good, dir, manifest); err != nil {
		t.Fatalf("a built-in URL under a different name: %v", err)
	}
	// Same name, different URL: not built in.
	foreign := ruleSetDef{Name: "set0", URL: "https://other.example/set.mrs", Behavior: "domain", Format: "mrs"}
	foreign.path = cachePath(home, foreign)
	if err := ensureLocalData(foreign, dir, manifest); err == nil {
		t.Fatal("a set that is not built in was seeded")
	}
	// A snapshot file of the wrong behavior is not used either.
	wrong := good
	wrong.Behavior = "ipcidr"
	wrong.path = cachePath(home, wrong)
	if err := ensureLocalData(wrong, dir, manifest); err == nil {
		t.Fatal("a snapshot of the wrong behavior was used")
	}
}

// --- the default profile on a running core ---

func TestDefaultProfileRoutes(t *testing.T) {
	profileText, rulesText := readDefaultProfile(t)
	// Region nodes named like the real ones; ports nobody listens on: nothing is dialled in this test.
	var links []string
	for _, n := range []string{"HK 01", "Tokyo 01", "US 01", "Russia 01"} {
		links = append(links, socksLink(freePort(t), n))
	}
	startProfile(t, Options{ShareLinks: strings.Join(links, "\n"), Rules: rulesText, Profile: profileText, SnapshotDir: freshCopy(t, committedSnapshot)})

	resolve := map[string]string{"example.org": "93.184.216.34"} // not a CN address
	cases := []struct{ host, rule, payload, target string }{
		{"chat.openai.com", "RuleSet", "geosite-openai", "OpenAI"},
		{"chatgpt.com", "RuleSet", "geosite-openai", "OpenAI"},
		{"claude.ai", "RuleSet", "geosite-anthropic", "Claude"},
		{"gemini.google.com", "RuleSet", "geosite-gemini", "Gemini"},
		{"perplexity.ai", "RuleSet", "geosite-ai", "其他国外 AI"},
		// Domestic AI is split off and checked first; it starts on DIRECT.
		{"chat.deepseek.com", "RuleSet", "geosite-ai-cn", "国内 AI"},
		{"kimi.com", "RuleSet", "geosite-ai-cn", "国内 AI"},
		{"tongyi.aliyun.com", "RuleSet", "geosite-ai-cn", "国内 AI"},
		{"www.youtube.com", "RuleSet", "geosite-youtube", "流媒体"},
		{"www.baidu.com", "RuleSet", "geosite-cn", "DIRECT"},
		{"example.org", "Match", "", SelectGroup},
		{"114.114.114.114", "RuleSet", "geoip-cn", "DIRECT"}, // a CN address literal
		{"93.184.216.34", "Match", "", SelectGroup},
		{"192.168.1.10", "AND", "((IPCIDR,192.168.0.0/16) && (NOT,(!(DstPort,53))))", "DIRECT"}, // the built-in local-network block sits above the sets (LAN1)
		{"docker.com", "RuleSet", "geosite-global", SelectGroup},
		// Every GitHub domain is also in geosite-microsoft; github comes first, so these are not 微软服务.
		{"github.com", "RuleSet", "geosite-github", SelectGroup},
		{"raw.githubusercontent.com", "RuleSet", "geosite-github", SelectGroup},
		{"www.microsoft.com", "RuleSet", "geosite-microsoft", "微软服务"},
		{"www.apple.com", "Domain", "www.apple.com", "DIRECT"}, // the captive block sits above the sets
		{"push.apple.com", "DomainSuffix", "push.apple.com", "DIRECT"},
	}
	for _, c := range cases {
		rule, payload, target := matchRoute(t, c.host, resolve)
		if rule != c.rule || payload != c.payload || target != c.target {
			t.Errorf("%s -> %s %q %q, want %s %q %q", c.host, rule, payload, target, c.rule, c.payload, c.target)
		}
	}
	// NF1: no region groups. A service group holds 节点选择, 自动选择, DIRECT and every node (the match-all filter).
	nodes := []string{"HK 01", "Tokyo 01", "US 01", "Russia 01"}
	if got := groupMembers(t, "其他国外 AI"); !reflect.DeepEqual(got, append([]string{SelectGroup, AutoGroup, "DIRECT"}, nodes...)) {
		t.Errorf("其他国外 AI = %v", got)
	}
	if got := groupMembers(t, "Claude"); !reflect.DeepEqual(got, append([]string{"其他国外 AI", SelectGroup, AutoGroup, "DIRECT"}, nodes...)) {
		t.Errorf("Claude = %v", got)
	}
	if now := cur.Load().exits["Claude"].(interface{ Now() string }).Now(); now != "其他国外 AI" {
		t.Errorf("Claude starts on %q, want 其他国外 AI", now)
	}
	if _, ok := cur.Load().exits["香港节点"]; ok {
		t.Error("the default has a region group")
	}
	if got := groupMembers(t, "苹果服务"); !reflect.DeepEqual(got, append([]string{"DIRECT", SelectGroup, AutoGroup}, nodes...)) {
		t.Errorf("苹果服务 = %v", got)
	}
	if got := groupMembers(t, "微软服务"); got[0] != "DIRECT" {
		t.Errorf("微软服务 = %v", got)
	}
	if now := cur.Load().exits["微软服务"].(interface{ Now() string }).Now(); now != "DIRECT" {
		t.Errorf("微软服务 starts on %q, want DIRECT", now)
	}
	if now := cur.Load().exits["国内 AI"].(interface{ Now() string }).Now(); now != "DIRECT" {
		t.Errorf("国内 AI starts on %q, want DIRECT", now)
	}
	if now := cur.Load().exits["其他国外 AI"].(interface{ Now() string }).Now(); now != SelectGroup {
		t.Errorf("其他国外 AI starts on %q, want %s", now, SelectGroup)
	}
	var st struct {
		RuleSets []RuleSetStatus `json:"ruleSets"`
		Issues   []GroupIssue    `json:"groupIssues"`
	}
	if err := json.Unmarshal([]byte(Status()), &st); err != nil || len(st.RuleSets) != 22 {
		t.Fatalf("status = %s", Status())
	}
	for _, s := range st.RuleSets {
		if s.Entries == 0 || s.Error != "" {
			t.Errorf("rule set %+v", s)
		}
	}
	if len(st.Issues) != 0 {
		t.Errorf("group issues = %v", st.Issues)
	}
	if strings.Contains(Status(), "github.com") || strings.Contains(Status(), "http") {
		t.Errorf("status carries a URL: %s", Status())
	}
}

func TestRestoreNativeSelectionsInheritsLegacyForeignAI(t *testing.T) {
	mkGroup := func(name string) *nativeSelect {
		x, err := nativeGroup(groupSpec{Name: name, Kind: kindSelect}, []V2X.Exit{theDirect, theReject})
		if err != nil {
			t.Fatalf("nativeGroup(%q): %v", name, err)
		}
		return x.(*nativeSelect)
	}
	ns := nodeSet{profileGroups: []renderedGroup{{name: "其他国外 AI", initial: "DIRECT"}}}

	// Stored choice under legacy name 「国外 AI」 carries over to 「其他国外 AI」 on cold start.
	group := mkGroup("其他国外 AI")
	next := restoreNativeSelections(map[string]V2X.Exit{"其他国外 AI": group}, nil, ns, map[string]string{"国外 AI": "REJECT"}, nil, nil)
	if group.Now() != "REJECT" || next["其他国外 AI"] != "REJECT" {
		t.Fatalf("cold start alias: now=%q next=%v", group.Now(), next)
	}

	// Live choice in old snapshot under 「国外 AI」 also carries over during hot apply.
	oldGroup := mkGroup("国外 AI")
	oldGroup.ForceSet("REJECT")
	fresh := mkGroup("其他国外 AI")
	next2 := restoreNativeSelections(map[string]V2X.Exit{"其他国外 AI": fresh}, &snapshot{exits: map[string]V2X.Exit{"国外 AI": oldGroup}}, ns, map[string]string{"国外 AI": "DIRECT"}, nil, nil)
	if fresh.Now() != "REJECT" || next2["其他国外 AI"] != "REJECT" {
		t.Fatalf("live alias: now=%q next=%v", fresh.Now(), next2)
	}
}

// freshCopy copies a snapshot folder with modification times of now (a snapshot older than a set's interval would be
// refreshed from the network right after start, which tests must not do).
func freshCopy(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

// --- benchmark: matching an unmatched domain stays in memory and fast ---

func BenchmarkUnmatchedDomainAgainstDefaultSets(b *testing.B) {
	profileText, rulesText := readDefaultProfile(b)
	startProfileForBench(b, profileText, rulesText)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// No resolve helper: the final resolving CN-IP set would do a DNS lookup by design and is not what is measured.
		if _, _, target := matchRoute(b, "unmatched-site-12345.org", nil); target != SelectGroup {
			b.Fatalf("target %q", target)
		}
	}
}

func startProfileForBench(b *testing.B, profileText, rulesText string) {
	b.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	ctlPort := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	snapshot := b.TempDir()
	entries, _ := os.ReadDir(committedSnapshot)
	for _, e := range entries {
		data, _ := os.ReadFile(filepath.Join(committedSnapshot, e.Name()))
		_ = os.WriteFile(filepath.Join(snapshot, e.Name()), data, 0o644) // fresh mtime: nothing refreshes during the run
	}
	// A node nobody listens on: nothing is dialled here.
	links := fmt.Sprintf("socks5://127.0.0.1:%d#Node", ctlPort)
	if _, err := Start(Options{HomeDir: filepath.Join(homeDir, "bench"), ShareLinks: links, Rules: rulesText, Profile: profileText, SnapshotDir: snapshot, ControllerPort: ctlPort, ControllerSecret: "bench"}); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(Stop)
}

func TestRestoreNestedForeignAISelections(t *testing.T) {
	const oldName, newName, holder = "国外 AI", "其他国外 AI", "办公"
	group := func(name string, members ...V2X.Exit) *nativeSelect {
		x, err := nativeGroup(groupSpec{Name: name, Kind: kindSelect}, members)
		if err != nil {
			t.Fatal(err)
		}
		return x.(*nativeSelect)
	}
	before := group(oldName, theReject)
	after := group(newName, theReject)
	old := &snapshot{exits: map[string]V2X.Exit{holder: group(holder, before, theDirect), oldName: before}}
	ns := nodeSet{profileGroups: []renderedGroup{{name: holder, initial: "DIRECT"}}}
	for _, tt := range []struct {
		name                  string
		old                   *snapshot
		stored, pending, want string
	}{
		{"cold", nil, oldName, "", newName},
		{"live", old, "DIRECT", "", newName},
		{"pending", nil, "DIRECT", oldName, newName},
		{"keep explicit choice", old, oldName, "DIRECT", "DIRECT"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			parent := group(holder, theDirect, after)
			exits := map[string]V2X.Exit{holder: parent, newName: after}
			next := restoreNativeSelections(exits, tt.old, ns, map[string]string{holder: tt.stored}, map[string]string{holder: tt.pending}, nil)
			if parent.Now() != tt.want || next[holder] != tt.want {
				t.Fatalf("live=%q stored=%q want %q", parent.Now(), next[holder], tt.want)
			}
		})
	}
	parent := group(holder, theDirect, before, after)
	restoreNativeSelections(map[string]V2X.Exit{holder: parent, newName: after, oldName: before}, nil, ns, map[string]string{holder: oldName}, nil, nil)
	if parent.Now() != oldName {
		t.Fatal("an existing member was renamed")
	}
}
