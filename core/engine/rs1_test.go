package engine

import (
	"errors"
	"fmt"
	V2S "github.com/fly-go-run/AppRoute/V2/ruleset"
	"net/http"
	"strings"
	"testing"
)

// RS1: rule sets added by address. Reading a Shadowrocket / Surge list, detecting what a download is, the limits, and the
// whole path through a running core.

func TestAnalyzeListReports(t *testing.T) {
	text := strings.Join([]string{
		"# blackmatrix7 style", "DOMAIN-SUFFIX,a.example", "DOMAIN-SUFFIX,b.example,REJECT", "DOMAIN,c.example,reject",
		"USER-AGENT,Foo", "SRC-IP-CIDR,10.0.0.0/8", "IP-CIDR,1.2.3.0/24,no-resolve", "DOMAIN-KEYWORD,x,REJECT,extended-matching",
	}, "\r\n")
	r := AnalyzeList(text)
	if r.Entries != 5 || r.WithPolicy != 3 || len(r.Policies) != 1 || r.Policies[0] != "REJECT" {
		t.Errorf("entries/policies = %+v", r)
	}
	if r.Unsupported != 1 || r.NotMeaningful != 1 || r.OptionsDropped != 1 {
		t.Errorf("left out = %+v", r)
	}
	if len(r.Samples) == 0 || len(r.Samples) > 5 || r.Samples[0] != "DOMAIN-SUFFIX,b.example,REJECT" {
		t.Errorf("samples = %v", r.Samples)
	}
	mixed := AnalyzeList("DOMAIN,a.example,DIRECT\nDOMAIN,b.example,Proxy")
	if len(mixed.Policies) != 2 {
		t.Errorf("mixed policies = %v", mixed.Policies)
	}
}

func TestProbeDetectsWhatADownloadIs(t *testing.T) {
	big := strings.Repeat("DOMAIN-SUFFIX,list.example\n", 3)
	cases := []struct {
		name, body, path  string
		behavior, format  string // the owner's corrections
		wantFormat, wantB string
		wantEntries       int
	}{
		{"domain text", "+.a.example\n.b.example\nc.example\n# note\n", "/d.txt", "", "", "text", "domain", 3},
		{"ip text", "1.2.3.0/24\n2001:db8::/32\n9.9.9.9\n", "/ip.txt", "", "", "text", "ipcidr", 2},
		{"classical text", "DOMAIN-SUFFIX,a.example\nIP-CIDR,10.0.0.0/8,no-resolve\n", "/c.txt", "", "", "text", "classical", 2},
		{"yaml domain", "payload:\n  - '+.a.example'\n  - 'b.example'\n", "/d.yaml", "", "", "yaml", "domain", 2},
		{"yaml classical", "payload:\n  - DOMAIN,a.example\n  - DOMAIN-SUFFIX,b.example\n", "/c.yaml", "", "", "yaml", "classical", 2},
		{"list by path", big, "/Surge/Foo/Foo.list", "", "", "list", "classical", 3},
		{"list by a policy", "DOMAIN,a.example,DIRECT\nDOMAIN,b.example,DIRECT\n", "/x.txt", "", "", "list", "classical", 2},
		{"list with a bom", "\xef\xbb\xbfDOMAIN,a.example\n", "/x.list", "", "", "list", "classical", 1},
		{"mrs domain", string(mrsBytes(t, V2S.Domain, "+.a.example", "b.example")), "/geosite/x.mrs", "", "", "mrs", "domain", 2},
		{"mrs ip", string(mrsBytes(t, V2S.IPCIDR, "1.2.3.0/24", "10.0.0.0/8")), "/geoip/x.mrs", "", "", "mrs", "ipcidr", 2},
		{"corrected behavior", "+.a.example\nb.example\n", "/x.txt", "domain", "", "text", "domain", 2},
		{"corrected format", "DOMAIN,a.example,DIRECT\n", "/x.list", "", "text", "text", "classical", 1},
	}
	for _, c := range cases {
		p, err := probeRuleSetBytes([]byte(c.body), c.behavior, c.format, c.path)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if p.Format != c.wantFormat || p.Behavior != c.wantB || p.Entries != c.wantEntries {
			t.Errorf("%s: %+v, want %s %s %d", c.name, p, c.wantFormat, c.wantB, c.wantEntries)
		}
	}
}

func TestProbeRefusesWhatIsNotARuleSet(t *testing.T) {
	cases := map[string]struct {
		body, behavior, format string
		want                   error
	}{
		"html":               {"<!DOCTYPE html><html><body>Not Found</body></html>", "", "", errProbeHTML},
		"html with space":    {"\n  <html>", "", "", errProbeHTML},
		"json":               {`{"message":"Not Found"}`, "", "", errProbeHTML},
		"empty":              {"  \n", "", "", errProbeEmpty},
		"comments only":      {"# nothing\n# here\n", "", "", errProbeEmpty},
		"prose":              {"Hello there.\nThis is not a rule set at all, is it?\nNo.\n", "", "", errProbeUnrecognised},
		"wrong type":         {"+.a.example\nb.example\n", "ipcidr", "", errProbeUnrecognised},
		"list not classical": {"DOMAIN,a.example\n", "domain", "list", errProbeUnrecognised},
		"mixed policies":     {"DOMAIN,a.example,DIRECT\nDOMAIN,b.example,REJECT\n", "", "", errProbeMixed},
		"mrs wrong type":     {string(mrsBytes(t, V2S.Domain, "a.example")), "ipcidr", "", errProbeUnrecognised},
		"only unsupported":   {"USER-AGENT,Foo\nURL-REGEX,^https://a\n", "", "list", errProbeEmpty},
	}
	for name, c := range cases {
		_, err := probeRuleSetBytes([]byte(c.body), c.behavior, c.format, "/x.list")
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

func TestProbeRefusesTooManyEntries(t *testing.T) {
	var lines []string
	for i := 0; i < 6; i++ {
		lines = append(lines, fmt.Sprintf("d%d.example", i))
	}
	mrs := mrsBytes(t, V2S.Domain, lines...) // built before the limit comes down: the converter obeys it too
	old := ruleSetLoadOptions.MaxEntries
	ruleSetLoadOptions.MaxEntries = 5
	t.Cleanup(func() { ruleSetLoadOptions.MaxEntries = old })
	if _, err := probeRuleSetBytes([]byte(strings.Join(lines, "\n")), "", "", "/x.txt"); !errors.Is(err, errProbeTooMany) {
		t.Errorf("text: %v", err)
	}
	if _, err := probeRuleSetBytes(mrs, "", "", "/x.mrs"); !errors.Is(err, errProbeTooMany) {
		t.Errorf("mrs: %v", err)
	}
	if _, err := probeRuleSetBytes([]byte(strings.Join(lines[:5], "\n")), "", "", "/x.txt"); err != nil {
		t.Errorf("exactly the limit: %v", err)
	}
}

func TestProbeRuleSetThroughTheRunningCore(t *testing.T) {
	if _, err := ProbeRuleSet("https://rules.example/a.list", "", ""); !errors.Is(err, errProbeNotRunning) {
		t.Fatalf("no core: %v", err)
	}
	srv := newSetServer(t)
	srv.set("/ok.list", []byte("DOMAIN-SUFFIX,probe.example,REJECT\nDOMAIN,x.probe.example,REJECT\n"))
	srv.set("/page.list", []byte("<html>404</html>"))
	srv.set("/mixed.list", []byte("DOMAIN,a.example,DIRECT\nDOMAIN,b.example,REJECT\n"))
	startProfile(t, Options{Rules: "MATCH," + SelectGroup, Profile: profileJSON(t, Profile{})})

	p, err := ProbeRuleSet(srv.URL+"/ok.list?token="+ruleSetKey, "", "")
	if err != nil || p.Format != "list" || p.Behavior != "classical" || p.Entries != 2 || p.Policy != "REJECT" {
		t.Fatalf("probe = %+v, %v", p, err)
	}
	for path, want := range map[string]error{"/page.list": errProbeHTML, "/mixed.list": errProbeMixed} {
		if _, err := ProbeRuleSet(srv.URL+path+"?token="+ruleSetKey, "", ""); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", path, err, want)
		}
	}
	srv.fail("/gone.list", http.StatusNotFound)
	_, err = ProbeRuleSet(srv.URL+"/gone.list?token="+ruleSetKey, "", "")
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("404: %v", err)
	}
	for _, leak := range []string{ruleSetKey, "gone.list", "127.0.0.1", "token"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("the error leaks %q: %v", leak, err)
		}
	}
	if _, err := ProbeRuleSet("file:///etc/passwd", "", ""); !errors.Is(err, errProbeAddress) {
		t.Errorf("file URL: %v", err)
	}
	// The probe added nothing.
	if strings.Contains(Status(), "probe.example") {
		t.Error("the probe changed the running core")
	}
}

func listSetProfile(name string) Profile {
	return Profile{RuleSets: []ProfileRuleSet{{Name: name, URL: secretPrefix + "rs-abc12345", Behavior: "classical", Format: "list", Interval: 3600}}}
}

// A list is applied with its policies and unsupported lines removed, routes by the RULE-SET line's target, and a later bad
// download (a web page, a list that is cut off) leaves the loaded data and the status says why.
func TestListSetRoutesByItsTargetAndKeepsDataOnABadUpdate(t *testing.T) {
	srv := newSetServer(t)
	body := "# list\nDOMAIN-SUFFIX,ads.example,REJECT\nDOMAIN,exact.example,REJECT\nIP-CIDR,203.0.113.0/24,REJECT,no-resolve\n" +
		"USER-AGENT,Foo\nSRC-IP-CIDR,0.0.0.0/0\nDOMAIN-KEYWORD,trackme,REJECT,extended-matching\n"
	srv.set("/l.list", []byte(body))
	secrets := map[string]string{"rs-abc12345": srv.URL + "/l.list?token=" + ruleSetKey}
	startProfile(t, Options{Rules: "MATCH," + SelectGroup, Profile: profileJSON(t, Profile{})})
	rules := "RULE-SET,ads,DIRECT\nMATCH," + SelectGroup

	res, err := ApplyWithSecrets(currentLinks(), rules, profileJSON(t, listSetProfile("ads")), secrets)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.RuleSets) != 1 || res.RuleSets[0].Entries != 4 {
		t.Fatalf("rule sets = %+v", res.RuleSets)
	}
	// The target of the RULE-SET line decides, not the REJECT inside the list.
	for host, want := range map[string]string{"x.ads.example": "DIRECT", "exact.example": "DIRECT", "a.trackme.net": "DIRECT"} {
		if _, payload, target := matchRoute(t, host, nil); payload != "ads" || target != want {
			t.Errorf("%s: %q %q", host, payload, target)
		}
	}
	if _, payload, _ := matchRoute(t, "203.0.113.9", nil); payload != "ads" {
		t.Errorf("ip line: %q", payload)
	}
	if _, payload, _ := matchRoute(t, "unrelated.example", nil); payload == "ads" {
		t.Error("an unrelated host matched")
	}
	if strings.Contains(currentProfile(), ruleSetKey) || strings.Contains(Status(), ruleSetKey) {
		t.Error("the URL reached the profile or the status")
	}

	// A web page instead of the list: refused, the loaded data stays.
	srv.set("/l.list", []byte("<html><body>maintenance</body></html>"))
	updateLiveSet(t, "ads")
	if st := ruleSetStatus(t, "ads"); st.Entries != 4 || st.Error == "" {
		t.Errorf("after a web page: %+v", st)
	}
	if _, payload, _ := matchRoute(t, "x.ads.example", nil); payload != "ads" {
		t.Error("the data was lost")
	}
	// A good update replaces it.
	srv.set("/l.list", []byte("DOMAIN-SUFFIX,other.example\n"))
	updateLiveSet(t, "ads")
	if st := ruleSetStatus(t, "ads"); st.Entries != 1 || st.Error != "" {
		t.Errorf("after a good update: %+v", st)
	}
}

// The download is cut at the size limit no more: a body one byte over fails, and what is loaded stays.
func TestOversizedRuleSetIsAnErrorNotACut(t *testing.T) {
	srv := newSetServer(t)
	srv.set("/big.txt", []byte(strings.Repeat("a.example\n", 10)))
	startProfile(t, Options{Rules: "MATCH," + SelectGroup, Profile: profileJSON(t, Profile{})})
	buf, err := fetchRuleSet(srv.URL+"/big.txt", "DIRECT", 50)
	if err == nil || buf != nil {
		t.Fatalf("over the limit: %d bytes, %v", len(buf), err)
	}
	if got := downloadReason(err); got != "the download is larger than the size limit" {
		t.Errorf("reason = %q", got)
	}
	if buf, err = fetchRuleSet(srv.URL+"/big.txt", "DIRECT", 100); err != nil || len(buf) != 100 {
		t.Errorf("exactly the limit: %d bytes, %v", len(buf), err)
	}
}

func updateLiveSet(t *testing.T, name string) {
	t.Helper()
	mu.Lock()
	l := liveSets[name]
	mu.Unlock()
	if l == nil {
		t.Fatalf("no live set %q", name)
	}
	_ = l.provider.Update()
}

// --- review round 1 ---

func TestMixedPoliciesFailEveryLoadAndTheOldDataStays(t *testing.T) {
	srv := newSetServer(t)
	srv.set("/l.list", []byte("DOMAIN-SUFFIX,one.example,REJECT\nDOMAIN-SUFFIX,two.example,REJECT\n"))
	secrets := map[string]string{"rs-abc12345": srv.URL + "/l.list?token=" + ruleSetKey}
	startProfile(t, Options{Rules: "MATCH," + SelectGroup, Profile: profileJSON(t, Profile{})})
	if _, err := ApplyWithSecrets(currentLinks(), "RULE-SET,ads,DIRECT\nMATCH,"+SelectGroup, profileJSON(t, listSetProfile("ads")), secrets); err != nil {
		t.Fatal(err)
	}
	// A refresh that brings a second policy is a failed load: the data stays and the status says so.
	srv.set("/l.list", []byte("DOMAIN-SUFFIX,one.example,REJECT\nDOMAIN-SUFFIX,two.example,DIRECT\nDOMAIN-SUFFIX,three.example\n"))
	updateLiveSet(t, "ads")
	if st := ruleSetStatus(t, "ads"); st.Entries != 2 || st.Error == "" {
		t.Errorf("after a mixed refresh: %+v", st)
	}
	if _, payload, _ := matchRoute(t, "one.example", nil); payload != "ads" {
		t.Error("the old data was lost")
	}
	if _, payload, _ := matchRoute(t, "three.example", nil); payload == "ads" {
		t.Error("the mixed list was loaded")
	}
	// The same check refuses it as a first download and as a cache file.
	if err := checkRuleSetBytes([]byte("DOMAIN,a.example,DIRECT\nDOMAIN,b.example,REJECT\n"), ruleSetDef{Behavior: "classical", Format: "list"}); err == nil {
		t.Error("a mixed list passed the shared check")
	}
	if err := checkRuleSetBytes([]byte("DOMAIN,a.example,DIRECT\nDOMAIN,b.example,DIRECT\n"), ruleSetDef{Behavior: "classical", Format: "list"}); err != nil {
		t.Errorf("one policy: %v", err)
	}
}

func TestRulesThatNeedExternalDataAreSkippedAndReported(t *testing.T) {
	for name, body := range map[string]string{
		"geoip":     "GEOIP,CN,DIRECT\nDOMAIN,a.example\n",
		"geosite":   "payload:\n  - GEOSITE,cn\n  - DOMAIN,a.example\n",
		"asn":       "IP-ASN,13335\nDOMAIN,a.example\n",
		"nested":    "DOMAIN,a.example\nAND,((GEOIP,CN),(DST-PORT,443))\n",
		"src geoip": "SRC-GEOIP,CN\nDOMAIN,a.example\n",
		"rule-set":  "RULE-SET,other\nDOMAIN,a.example\n",
	} {
		if p, err := probeRuleSetBytes([]byte(body), "classical", map[bool]string{true: "yaml", false: "text"}[strings.HasPrefix(body, "payload")], "/x.txt"); err != nil || p.Skipped != 1 || p.Entries != 1 {
			t.Errorf("%s: %+v %v", name, p, err)
		}
	}
	// Detected without a hint, such a file is a list: the lines are dropped and reported, never built.
	if p, err := probeRuleSetBytes([]byte("GEOIP,CN,DIRECT\nDOMAIN,a.example\n"), "", "", "/x.txt"); err != nil || p.Format != "list" || p.Entries != 1 {
		t.Errorf("detected: %+v %v", p, err)
	}
	// A keyword that spells a type is a keyword; a list drops such lines and reports them instead.
	if p, err := probeRuleSetBytes([]byte("DOMAIN-KEYWORD,geoip\nDOMAIN,geosite,x\n"), "classical", "text", "/x.txt"); err != nil || p.Entries != 2 {
		t.Errorf("keyword: %+v %v", p, err)
	}
	p, err := probeRuleSetBytes([]byte("GEOIP,CN,DIRECT\nDOMAIN,a.example\n"), "", "list", "/x.list")
	if err != nil || p.Entries != 1 || p.List.Unsupported != 1 {
		t.Errorf("list: %+v %v", p, err)
	}
	// The provider's own load skips them too (a refresh or a cache file never builds one).
	if n, err := countRuleSetBytes([]byte("GEOIP,CN\nDOMAIN,a.example\nAND,((GEOSITE,cn),(DST-PORT,1))\n"), ruleSetDef{Behavior: "classical", Format: "text"}); err != nil || n != 1 {
		t.Errorf("provider load: %d %v", n, err)
	}
}

func TestABOMDoesNotHideTheFirstLineOnAnyLoad(t *testing.T) {
	bom := "\xef\xbb\xbf"
	srv := newSetServer(t)
	srv.set("/l.list", []byte(bom+"DOMAIN-SUFFIX,first.example\nDOMAIN-SUFFIX,second.example\n"))
	secrets := map[string]string{"rs-abc12345": srv.URL + "/l.list?token=" + ruleSetKey}
	startProfile(t, Options{Rules: "MATCH," + SelectGroup, Profile: profileJSON(t, Profile{})})
	res, err := ApplyWithSecrets(currentLinks(), "RULE-SET,ads,DIRECT\nMATCH,"+SelectGroup, profileJSON(t, listSetProfile("ads")), secrets)
	if err != nil || res.RuleSets[0].Entries != 2 {
		t.Fatalf("add: %+v %v", res, err)
	}
	srv.set("/l.list", []byte(bom+"DOMAIN-SUFFIX,first.example\nDOMAIN-SUFFIX,second.example\nDOMAIN-SUFFIX,third.example\n"))
	updateLiveSet(t, "ads")
	if st := ruleSetStatus(t, "ads"); st.Entries != 3 || st.Error != "" {
		t.Errorf("refresh: %+v", st)
	}
	if _, payload, _ := matchRoute(t, "first.example", nil); payload != "ads" {
		t.Error("the first line was hidden")
	}
	for _, format := range []string{"text", "yaml"} {
		body := bom + "DOMAIN-SUFFIX,a.example\n"
		if format == "yaml" {
			body = bom + "payload:\n  - DOMAIN-SUFFIX,a.example\n"
		}
		if n, err := countRuleSetBytes([]byte(body), ruleSetDef{Behavior: "classical", Format: format}); err != nil || n != 1 {
			t.Errorf("%s: %d %v", format, n, err)
		}
	}
}

// All classical sources share the native loader's external-data exclusions.
func TestClassicalSourceReportsSkippedEntries(t *testing.T) {
	s, err := loadRuleSetBytes([]byte("DOMAIN,a.example\nGEOIP,CN\n"), ruleSetDef{Behavior: "classical", Format: "text"})
	if err != nil || s.Count() != 1 || s.Skipped() != 1 {
		t.Fatalf("set=%v err=%v", s, err)
	}
}

// Imported and user sources skip external-data entries consistently, including on reload.
func TestImportedClassicalSetReportsSkippedBeforeAndAfterAReload(t *testing.T) {
	body := []byte("payload:\n  - DOMAIN-SUFFIX,imp.example\n  - GEOSITE,cn\n")
	imported := ruleSetDef{Behavior: "classical", Format: "yaml"}
	user := ruleSetDef{Behavior: "classical", Format: "yaml"}
	first, err := countRuleSetBytes(body, imported)
	if err != nil {
		t.Fatal(err)
	}
	second, err := countRuleSetBytes(body, imported) // the cache load after a restart
	if err != nil || second != first {
		t.Fatalf("imported: %d then %d, %v", first, second, err)
	}
	guarded, err := countRuleSetBytes(body, user)
	if err != nil || guarded != 1 {
		t.Fatalf("user set: %d, %v", guarded, err)
	}
	if p, err := probeRuleSetBytes(body, "classical", "yaml", "/x.yaml"); err != nil || p.Skipped != 1 {
		t.Errorf("probe: %+v %v", p, err)
	}
	// Through a running core: the imported set routes its plain line before and after an apply of the same configuration.
	srv := newSetServer(t)
	srv.set("/imp.yaml", body)
	prof := Profile{
		RuleSets:     []ProfileRuleSet{{Name: "imported", URL: secretPrefix + "q1-r1", Behavior: "classical", Format: "yaml", Interval: 3600}},
		LocalSources: []ProfileLocalSource{{ID: "q1", Name: "f.yaml", RuleSets: []string{"imported"}}},
	}
	secrets := map[string]string{"q1-r1": srv.URL + "/imp.yaml?key=" + ruleSetKey}
	startProfile(t, Options{Rules: "MATCH," + SelectGroup, Profile: profileJSON(t, Profile{})})
	rules := "RULE-SET,imported,REJECT\nMATCH," + SelectGroup
	for i := 0; i < 2; i++ {
		if _, err := ApplyWithSecrets(currentLinks(), rules, profileJSON(t, prof), secrets); err != nil {
			t.Fatal(err)
		}
		if _, payload, target := matchRoute(t, "a.imp.example", nil); payload != "imported" || target != "REJECT" {
			t.Errorf("apply %d: %q %q", i+1, payload, target)
		}
	}
}
