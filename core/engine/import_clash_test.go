package engine

import (
	"encoding/json"
	"strings"
	"testing"
)

const clashSample = `
mixed-port: 7890
mode: rule
dns: {enable: true, nameserver: [1.1.1.1]}
tun: {enable: true}
hosts: {a.example.com: 1.2.3.4}
proxies:
  - {name: HK-01, type: ss, server: hk.example.com, port: 8388, cipher: aes-128-gcm, password: pw-hk-secret}
  - {name: "JP 01", type: ss, server: jp.example.com, port: 8388, cipher: aes-128-gcm, password: pw-jp-secret}
  - {name: Hop, type: ss, server: hop.example.com, port: 8388, cipher: aes-128-gcm, password: pw-hop-secret, dialer-proxy: HK-01}
  - {name: HK-01, type: ss, server: dup.example.com, port: 8388, cipher: aes-128-gcm, password: pw-dup-secret}
proxy-providers:
  airport: {type: http, url: "https://sub.example.com/x?token=hunter2-clash", interval: 3600, health-check: {enable: true}}
  trimmed: {type: http, url: "https://sub2.example.com/y", filter: "HK"}
  disk: {type: file, path: ./a.yaml}
proxy-groups:
  - {name: 节点选择, type: select, proxies: [自动选择, HK-01, DIRECT]}
  - {name: 自动选择, type: url-test, use: [airport], proxies: ["JP 01"], filter: "HK|JP` + "`" + `SG", exclude-filter: "过期", url: "https://x.example.com/204", interval: 300}
  - {name: Chain, type: relay, proxies: [HK-01, "JP 01"]}
  - {name: Hollow, type: select, proxies: [Missing]}
  - {name: Balance, type: load-balance, proxies: [HK-01], strategy: round-robin}
  - {name: Svc, type: select, proxies: [节点选择, Chain, DIRECT]}
  - {name: All, type: fallback, include-all: true}
  - {name: Excl, type: select, proxies: [HK-01], exclude-type: "ss"}
  - {name: Loop1, type: select, proxies: [Loop2]}
  - {name: Loop2, type: select, proxies: [Loop1]}
rule-providers:
  ads: {type: http, behavior: domain, format: yaml, url: "https://rules.example.com/ads.yaml?key=key-clash-secret", interval: 3600}
  cn: {type: http, behavior: ipcidr, format: mrs, url: https://rules.example.com/cn.mrs}
  disk: {type: file, behavior: domain, path: ./b.yaml}
  odd: {type: http, behavior: classical, format: mrs, url: https://rules.example.com/odd.mrs}
rules:
  - RULE-SET,ads,REJECT
  - DOMAIN-SUFFIX,example.com,节点选择
  - GEOSITE,cn,DIRECT
  - GEOIP,CN,DIRECT,no-resolve
  - GEOIP,LAN,DIRECT
  - PROCESS-NAME,curl,HK-01
  - DOMAIN-SUFFIX,x.com,Chain
  - SUB-RULE,(NETWORK,TCP),foo
  - IP-ASN,13335,DIRECT
  - AND,((DOMAIN,a.com),(NETWORK,UDP)),REJECT
  - AND,((GEOIP,CN),(NETWORK,UDP)),REJECT
  - DOMAIN,b.com,NoSuchGroup
  - RULE-SET,disk,DIRECT
  - DOMAIN-REGEX,^a,b$,DIRECT
  - DOMAIN-REGEX,(,DIRECT
  - MATCH,Svc
  - DOMAIN,after.com,DIRECT
`

func analyzeSample(t *testing.T) *ClashAnalysis {
	t.Helper()
	a, err := AnalyzeClash([]byte(clashSample), "ab12cd34")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func issuesOf(a *ClashAnalysis, kind, reason string) []ClashIssue {
	var out []ClashIssue
	for _, i := range a.Unsupported {
		if i.Kind == kind && i.Reason == reason {
			out = append(out, i)
		}
	}
	return out
}

func groupNamed(a *ClashAnalysis, name string) *ProfileGroup {
	for i := range a.Groups {
		if a.Groups[i].Name == name {
			return &a.Groups[i]
		}
	}
	return nil
}

func TestAnalyzeClashNodes(t *testing.T) {
	a := analyzeSample(t)
	if len(a.Nodes) != 2 || a.Nodes[0].Name != "HK-01" || a.Nodes[1].Name != "JP 01" || a.Nodes[0].Type != "ss" || a.Nodes[0].Server != "hk.example.com:8388" {
		t.Fatalf("nodes: %+v", a.Nodes)
	}
	if n := issuesOf(a, "node", "dialer-proxy"); len(n) != 1 || n[0].Count != 1 {
		t.Fatalf("dialer-proxy node not listed: %+v", a.Unsupported)
	}
	if n := issuesOf(a, "node", "duplicate"); len(n) != 1 || n[0].Count != 1 {
		t.Fatalf("duplicate not listed: %+v", a.Unsupported)
	}
	// The local source holds the usable nodes under their original names, and parses back as a source.
	if !strings.Contains(a.LocalYAML, "pw-hk-secret") || strings.Contains(a.LocalYAML, "pw-hop-secret") || strings.Contains(a.LocalYAML, "pw-dup-secret") {
		t.Fatalf("local yaml: %s", a.LocalYAML)
	}
	back, err := parseSubscription("ab12cd34", []byte(a.LocalYAML))
	if err != nil || len(back.nodes) != 2 || back.nodes[0].Name != "HK-01"+subNameSep+"ab12cd34" {
		t.Fatalf("round trip: %v %+v", err, back)
	}
}

func TestAnalyzeClashIgnoredSectionsAndProviders(t *testing.T) {
	a := analyzeSample(t)
	if strings.Join(a.Ignored, ",") != "dns,tun,hosts,listeners" {
		t.Fatalf("ignored: %v", a.Ignored)
	}
	if len(a.Providers) != 1 || a.Providers[0].Name != "airport" || a.Providers[0].ID != stableID("ab12cd34", "p", "airport") || a.Providers[0].Interval != 3600 {
		t.Fatalf("providers: %+v", a.Providers)
	}
	if got := issuesOf(a, "provider", "option"); len(got) != 1 || got[0].Item != "trimmed" || got[0].Detail != "filter" {
		t.Fatalf("filtered provider must be listed, not imported unfiltered: %+v", a.Unsupported)
	}
	if got := issuesOf(a, "provider", "type"); len(got) != 1 || got[0].Item != "disk" {
		t.Fatalf("file provider: %+v", a.Unsupported)
	}
}

func TestAnalyzeClashGroups(t *testing.T) {
	a := analyzeSample(t)
	// A name AppRoute keeps is renamed, and members and rules follow the new name.
	if a.Renamed["节点选择"] != "节点选择（导入）" || a.Renamed["自动选择"] != "自动选择（导入）" {
		t.Fatalf("renamed: %v", a.Renamed)
	}
	sel := groupNamed(a, "节点选择（导入）")
	if sel == nil || sel.Type != "select" || strings.Join(sel.Members, "|") != "自动选择（导入）|HK-01 · ab12cd34|DIRECT" {
		t.Fatalf("select group: %+v", sel)
	}
	auto := groupNamed(a, "自动选择（导入）")
	if auto == nil || auto.Type != "url-test" || auto.Filter != "(?:HK|JP)|(?:SG)" || auto.ExcludeFilter != "过期" ||
		strings.Join(auto.Sources, "|") != stableID("ab12cd34", "p", "airport") || strings.Join(auto.Members, "|") != "JP 01 · ab12cd34" || auto.Interval != 300 {
		t.Fatalf("url-test group: %+v", auto)
	}
	if !a.ProbeOptions {
		t.Fatal("the group's own probe url is replaced and must be said")
	}
	// Unsupported groups stay as hollow placeholders: a fallback group without members, so a rule that names one blocks.
	for _, name := range []string{"Chain", "Balance", "Excl", "Hollow"} {
		g := groupNamed(a, name)
		if g == nil || g.Type != groupTypeFallback || len(g.Members) != 0 || len(g.Sources) != 0 || g.Filter != "" {
			t.Fatalf("%s must be a hollow placeholder: %+v", name, g)
		}
	}
	if got := issuesOf(a, "group", "type"); len(got) != 2 {
		t.Fatalf("relay and load-balance: %+v", got)
	}
	if got := issuesOf(a, "group", "option"); len(got) != 1 || got[0].Item != "Excl" || got[0].Detail != "exclude-type" {
		t.Fatalf("exclude-type: %+v", got)
	}
	if got := issuesOf(a, "group", "member"); len(got) != 1 || got[0].Item != "Hollow" || got[0].Detail != "Missing" {
		t.Fatalf("missing member: %+v", got)
	}
	if got := issuesOf(a, "group", "no-members"); len(got) != 1 || got[0].Item != "Hollow" {
		t.Fatalf("no-members: %+v", got)
	}
	if got := issuesOf(a, "group", "cycle"); len(got) != 1 {
		t.Fatalf("cycle: %+v", got)
	}
	svc := groupNamed(a, "Svc")
	if svc == nil || strings.Join(svc.Members, "|") != "节点选择（导入）|Chain|DIRECT" {
		t.Fatalf("a hollow member stays listed (the core drops it): %+v", svc)
	}
	all := groupNamed(a, "All")
	if all == nil || strings.Join(all.Sources, "|") != "ab12cd34|"+stableID("ab12cd34", "p", "airport") {
		t.Fatalf("include-all draws from the local source and the provider: %+v", all)
	}
}

func TestAnalyzeClashRuleSets(t *testing.T) {
	a := analyzeSample(t)
	byName := map[string]ProfileRuleSet{}
	for _, s := range a.RuleSets {
		byName[s.Name] = s
	}
	ads := byName["ads"]
	if ads.URL != secretPrefix+stableID("ab12cd34", "r", "ads") || ads.Format != "yaml" || ads.Behavior != "domain" || ads.Interval != 3600 {
		t.Fatalf("ads: %+v", ads)
	}
	if a.Secrets[stableID("ab12cd34", "r", "ads")] != "https://rules.example.com/ads.yaml?key=key-clash-secret" {
		t.Fatalf("secrets: %v", a.Secrets)
	}
	// RS1: an address the owner brings is always a secret reference, whatever part of it holds the token.
	if cn := byName["cn"]; cn.URL != secretPrefix+stableID("ab12cd34", "r", "cn") || cn.Format != "mrs" || cn.Behavior != "ipcidr" ||
		a.Secrets[stableID("ab12cd34", "r", "cn")] != "https://rules.example.com/cn.mrs" {
		t.Fatalf("a plain URL is a secret too: %+v %v", cn, a.Secrets)
	}
	if byName["geosite-cn"].URL != ruleRepoBase+"/geosite/cn.txt" || byName["geoip-cn"].URL != ruleRepoBase+"/geoip/cn.txt" ||
		byName["geoip-private"].URL != ruleRepoBase+"/geoip/private.txt" || byName["geoip-cn"].Behavior != "ipcidr" ||
		byName["geosite-cn"].Behavior != "domain" || byName["geosite-cn"].Format != "text" || byName["geoip-cn"].Format != "text" {
		t.Fatalf("geo sets: %+v", byName)
	}
	if got := issuesOf(a, "ruleSet", "type"); len(got) != 1 || got[0].Item != "disk" {
		t.Fatalf("file rule set: %+v", a.Unsupported)
	}
	if got := issuesOf(a, "ruleSet", "format"); len(got) != 1 || got[0].Item != "odd" {
		t.Fatalf("mrs classical: %+v", a.Unsupported)
	}
}

func TestAnalyzeClashRules(t *testing.T) {
	a := analyzeSample(t)
	want := []string{
		"RULE-SET,ads,REJECT",
		"DOMAIN-SUFFIX,example.com,节点选择（导入）",
		"RULE-SET,geosite-cn,DIRECT",
		"RULE-SET,geoip-cn,DIRECT,no-resolve",
		"RULE-SET,geoip-private,DIRECT",
		"PROCESS-NAME,curl,HK-01 · ab12cd34",
		"DOMAIN-SUFFIX,x.com,Chain",
		"AND,((DOMAIN,a.com),(NETWORK,UDP)),REJECT",
		"DOMAIN-REGEX,^a,b$,DIRECT",
		"MATCH,Svc",
	}
	if strings.Join(a.Rules, "\n") != strings.Join(want, "\n") {
		t.Fatalf("rules:\n%s\nwant:\n%s", strings.Join(a.Rules, "\n"), strings.Join(want, "\n"))
	}
	if !a.HasMatch {
		t.Fatal("MATCH not seen")
	}
	reasons := map[string]string{}
	for _, i := range a.Unsupported {
		if i.Kind == "rule" {
			reasons[i.Item] = i.Reason + ":" + i.Detail
		}
	}
	for number, reason := range map[string]string{
		"8": "type:SUB-RULE", "9": "type:IP-ASN", "11": "type:AND", "12": "target:NoSuchGroup", "13": "rule-set:disk", "15": "invalid:DOMAIN-REGEX",
	} {
		if reasons[number] != reason {
			t.Fatalf("rule %s: got %q, want %q (%v)", number, reasons[number], reason, reasons)
		}
	}
	if _, ok := reasons["17"]; ok {
		t.Fatal("a rule after MATCH can never match and is not reported")
	}
}

// The candidate must be one the core accepts: every group, set and rule target of the analysis validates as a profile.
func TestAnalyzeClashCandidateIsAValidProfile(t *testing.T) {
	a := analyzeSample(t)
	prof := Profile{Version: 1, Groups: a.Groups, RuleSets: a.RuleSets, SystemDNSDomains: []string{},
		LocalSources:  []ProfileLocalSource{{ID: "ab12cd34", Name: "sample.yaml"}},
		Subscriptions: []ProfileSubscription{{ID: stableID("ab12cd34", "p", "airport"), Name: "airport"}}}
	text, _ := json.Marshal(prof)
	if _, err := ParseProfile(string(text)); err != nil {
		t.Fatal(err)
	}
}

// FX1 B: a token in the path of a rule-provider URL (https://host/<token>/rules.yaml) is as secret as one in the query.
func TestAnalyzeClashPathTokenRuleSetIsASecret(t *testing.T) {
	const address = "https://rules.example.com/tok-path-secret-7f3a/ads.yaml"
	text := strings.Replace(clashSample, "rule-providers:\n", "rule-providers:\n  pathset: {type: http, behavior: domain, format: yaml, url: \""+address+"\"}\n", 1)
	a, err := AnalyzeClash([]byte(text), "ab12cd34")
	if err != nil {
		t.Fatal(err)
	}
	id := stableID("ab12cd34", "r", "pathset")
	var set *ProfileRuleSet
	for i := range a.RuleSets {
		if a.RuleSets[i].Name == "pathset" {
			set = &a.RuleSets[i]
		}
	}
	if set == nil || set.URL != secretPrefix+id || a.Secrets[id] != address {
		t.Fatalf("the path token must be stored as a secret: %+v %v", set, a.Secrets)
	}
	prof := Profile{Version: 1, Groups: a.Groups, RuleSets: a.RuleSets}
	body, _ := json.Marshal(prof)
	if strings.Contains(string(body), "tok-path-secret-7f3a") {
		t.Fatalf("the path token reached the profile: %s", body)
	}
	defs := ruleSetDefs(&Profile{RuleSets: []ProfileRuleSet{*set}}, t.TempDir(), a.Secrets)
	found := false
	for _, d := range defs {
		if d.URL == address {
			found = true
		}
	}
	if !found {
		t.Fatalf("the set no longer resolves to its address for download: %+v", defs)
	}
}

func TestAnalyzeClashSecretsStayOutOfTheProfile(t *testing.T) {
	a := analyzeSample(t)
	prof := Profile{Version: 1, Groups: a.Groups, RuleSets: a.RuleSets}
	text, _ := json.Marshal(prof)
	for _, secret := range []string{"hunter2-clash", "key-clash-secret", "pw-hk-secret", "?token", "?key"} {
		if strings.Contains(string(text), secret) {
			t.Fatalf("%q reached the profile: %s", secret, text)
		}
		for _, issue := range a.Unsupported {
			if strings.Contains(issue.Item+issue.Detail+issue.Reason, secret) {
				t.Fatalf("%q reached an issue: %+v", secret, issue)
			}
		}
	}
}

func TestAnalyzeClashRefusals(t *testing.T) {
	for name, text := range map[string]string{
		"empty":       "",
		"not yaml":    "a: [b",
		"not a clash": "foo: bar\n",
		"list":        "- a\n- b\n",
		"no nodes":    "proxies: []\nrules:\n  - MATCH,DIRECT\n",
		"only broken": "proxies:\n  - {name: x, type: ss, port: 1, cipher: aes-128-gcm, password: sekret-broken}\n",
	} {
		_, err := AnalyzeClash([]byte(text), "ab12cd34")
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		var ce *ClashImportError
		if !asClashError(err, &ce) || strings.Contains(err.Error(), "sekret-broken") || strings.Contains(err.Error(), "a: [b") {
			t.Fatalf("%s: error %q must be ours and quote nothing", name, err)
		}
	}
	if _, err := AnalyzeClash([]byte("proxies: []"), "bad id!"); err == nil {
		t.Fatal("a bad id was accepted")
	}
}

func asClashError(err error, target **ClashImportError) bool {
	ce, ok := err.(*ClashImportError)
	if ok {
		*target = ce
	}
	return ok
}

func TestAnalyzeClashProvidersOnly(t *testing.T) {
	a, err := AnalyzeClash([]byte(`
proxy-providers:
  p: {type: http, url: "https://u:pw@sub.example.com/a"}
proxy-groups:
  - {name: Auto, type: url-test, use: [p]}
  - {name: Pick, type: select, use: [p], proxies: [DIRECT]}
rules:
  - MATCH,Pick
`), "ab12cd34")
	if err != nil {
		t.Fatal(err)
	}
	if a.LocalYAML != "" || len(a.Nodes) != 0 || len(a.Providers) != 1 {
		t.Fatalf("%+v", a)
	}
	if g := groupNamed(a, "Auto"); g == nil || len(g.Sources) != 1 || g.Sources[0] != stableID("ab12cd34", "p", "p") || g.Filter != "" {
		t.Fatalf("%+v", g)
	}
	if strings.Join(a.Rules, "|") != "MATCH,Pick" {
		t.Fatalf("%v", a.Rules)
	}
}

// Importing the same file again gives every provider and secret rule set the id it had, whatever else changed in the file.
func TestAnalyzeClashIDsDoNotDependOnPosition(t *testing.T) {
	first := analyzeSample(t)
	changed := strings.Replace(clashSample, "proxy-providers:\n", "proxy-providers:\n  aaa-new: {type: http, url: \"https://n.example.com/x\"}\n", 1)
	changed = strings.Replace(changed, "rule-providers:\n", "rule-providers:\n  aaa-set: {type: http, behavior: domain, format: mrs, url: \"https://n.example.com/x.mrs?k=1\"}\n", 1)
	second, err := AnalyzeClash([]byte(changed), "ab12cd34")
	if err != nil {
		t.Fatal(err)
	}
	if first.Providers[0].ID != second.Providers[1].ID || first.Providers[0].Name != "airport" {
		t.Fatalf("provider ids moved: %+v / %+v", first.Providers, second.Providers)
	}
	for id, url := range first.Secrets {
		if second.Secrets[id] != url {
			t.Fatalf("secret rule-set id %s moved", id)
		}
	}
}

// RD2: GEOSITE / GEOIP names map to the sets approute-rules publishes; a name it does not have is listed, not dropped.
func TestAnalyzeClashGeoNamesFollowTheCatalog(t *testing.T) {
	doc := `
proxies:
  - {name: HK-01, type: ss, server: hk.example.com, port: 8388, cipher: aes-128-gcm, password: pw}
rules:
  - GEOSITE,openai,DIRECT
  - GEOSITE,category-ai-!cn,DIRECT
  - GEOSITE,category-games,DIRECT
  - GEOIP,JP,DIRECT
  - GEOIP,US,DIRECT,no-resolve
  - GEOIP,RU,DIRECT
  - GEOIP,telegram,DIRECT
  - GEOSITE,gfw,DIRECT
  - GEOIP,xx,DIRECT
  - GEOIP,netflix,DIRECT
  - GEOSITE,google@cn,DIRECT
  - MATCH,DIRECT
`
	a, err := AnalyzeClash([]byte(doc), "ab12cd34")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"RULE-SET,geosite-openai,DIRECT",
		"RULE-SET,geosite-category-ai-!cn,DIRECT",
		"RULE-SET,geosite-category-games,DIRECT",
		"RULE-SET,geoip-jp,DIRECT",
		"RULE-SET,geoip-us,DIRECT,no-resolve",
		"RULE-SET,geoip-ru,DIRECT",
		"RULE-SET,geoip-telegram,DIRECT",
		"MATCH,DIRECT",
	}
	if strings.Join(a.Rules, "\n") != strings.Join(want, "\n") {
		t.Fatalf("rules:\n%s", strings.Join(a.Rules, "\n"))
	}
	for _, s := range a.RuleSets {
		kind := "geosite"
		if s.Behavior == "ipcidr" {
			kind = "geoip"
		}
		if s.Format != "text" || s.URL != ruleRepoBase+"/"+kind+"/"+strings.TrimPrefix(s.Name, kind+"-")+".txt" {
			t.Fatalf("set %+v", s)
		}
	}
	geo := issuesOf(a, "rule", "geo")
	var details []string
	for _, i := range geo {
		details = append(details, i.Item+":"+i.Detail)
	}
	if strings.Join(details, " ") != "8:GEOSITE,gfw 9:GEOIP,xx 10:GEOIP,netflix 11:GEOSITE,google@cn" {
		t.Fatalf("unsupported geo names: %v", details)
	}
}
