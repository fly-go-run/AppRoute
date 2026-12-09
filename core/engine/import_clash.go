package engine

import (
	"bytes"
	_ "embed"
	"fmt"
	"hash/fnv"
	"maps"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/dlclark/regexp2"
	V2R "github.com/fly-go-run/AppRoute/V2/rule"
	"gopkg.in/yaml.v3"
)

// IMP1: reading a Clash configuration. The file is read raw (never through mihomo's config.Parse, which would run the
// file's DNS, listeners and TUN) and only the subset AppRoute can honour is extracted into a candidate the app shows as a
// preview and, once confirmed, saves and applies through the same validated Apply as any other change. Whatever the
// subset does not cover is listed in `Unsupported`, never approximated: a group that cannot be mapped becomes a hollow
// placeholder (it blocks, like any group without members), so a rule that points at it fails closed instead of falling
// through to another exit.
//
// The analysis is pure (no core state, no network) and holds secrets (the local YAML with node passwords, provider and
// rule-set URLs with tokens): its result goes to the app and nowhere else, and no text of an error quotes the input.

const (
	clashMaxBytes       = 8 << 20
	clashMaxRules       = 30000
	clashRenameSuffix   = "（导入）"
	clashProviderPrefix = "p"
	clashRuleSetPrefix  = "r"
	ruleRepoBase        = "https://github.com/fly-go-run/approute-rules/raw/release" // App/Logic/DefaultProfile.swift `base`: keep identical
)

// ClashIssue is one thing the import left out or changed. Kind is node, provider, group, ruleSet, rule or section; Item
// names it (a group or provider name, a 1-based rule number, a section); Reason is a fixed code the app turns into text;
// Detail is the short specific (a type, an option, a member name), never a URL.
type ClashIssue struct {
	Kind   string `json:"kind"`
	Item   string `json:"item,omitempty"`
	Reason string `json:"reason"`
	Detail string `json:"detail,omitempty"`
	Count  int    `json:"count,omitempty"`
}

// ClashProvider is a `proxy-providers` entry offered as a subscription. URL is a secret.
type ClashProvider struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	URL      string `json:"url"`
	Interval int    `json:"interval"`
}

// ClashAnalysis is the candidate the file yields.
type ClashAnalysis struct {
	// LocalYAML is `proxies:` with the usable nodes under their original names (the content of the local source); empty
	// when the file has none. Nodes lists them for the preview (name, protocol, host:port; no credential).
	LocalYAML string             `json:"localYAML"`
	Nodes     []SubscriptionNode `json:"nodes"`
	Providers []ClashProvider    `json:"providers"`
	Groups    []ProfileGroup     `json:"groups"`
	RuleSets  []ProfileRuleSet   `json:"ruleSets"`
	// Secrets maps an id to a URL with userinfo or a query that the profile refers to as `secret:<id>` (rule sets).
	Secrets map[string]string `json:"secrets"`
	// Rules is the file's `rules:` converted, in order, up to and including its own MATCH.
	Rules []string `json:"rules"`
	// HasMatch says the file's rules end with a MATCH.
	HasMatch bool `json:"hasMatch"`
	// Renamed maps the file's group names that clash with a name AppRoute keeps to the names they were imported under.
	Renamed     map[string]string `json:"renamed"`
	Unsupported []ClashIssue      `json:"unsupported"`
	// Ignored lists the sections of the file that are never imported (dns, tun, ...).
	Ignored []string `json:"ignored"`
	// ProbeOptions: some groups carried their own probe url / timeout / lazy settings, replaced by AppRoute's.
	ProbeOptions bool `json:"probeOptions"`
}

// ClashImportError is a refused file; the text is ours and never quotes the file.
type ClashImportError struct{ Msg string }

func (e *ClashImportError) Error() string { return e.Msg }

func clashErr(msg string) error { return &ClashImportError{Msg: msg} }

var ignoredSections = []string{"dns", "tun", "sniffer", "listeners", "hosts", "script", "sub-rules", "tunnel", "ntp"}

var listenerKeys = []string{"port", "socks-port", "mixed-port", "redir-port", "tproxy-port"}

// groupOptions the import understands or that only tune probing; any other key makes the group unsupported.
var (
	groupKnown = map[string]bool{
		"name": true, "type": true, "proxies": true, "use": true, "filter": true, "exclude-filter": true,
		"include-all": true, "include-all-proxies": true, "include-all-providers": true,
		"interval": true, "tolerance": true,
	}
	groupProbe = map[string]bool{"url": true, "timeout": true, "lazy": true, "max-failed-times": true, "expected-status": true, "hidden": true, "icon": true}
)

var (
	providerKnown = map[string]bool{"type": true, "url": true, "interval": true, "path": true, "health-check": true, "size-limit": true, "proxy": true}
	ruleSetKnown  = map[string]bool{"type": true, "url": true, "behavior": true, "format": true, "interval": true, "path": true, "size-limit": true, "proxy": true}
)

// plainRuleTypes are the rule types the core takes as they are (everything mihomo parses without geodata, providers or
// a sub-rule section).
var plainRuleTypes = map[string]bool{
	"DOMAIN": true, "DOMAIN-SUFFIX": true, "DOMAIN-KEYWORD": true, "DOMAIN-REGEX": true, "DOMAIN-WILDCARD": true,
	"IP-CIDR": true, "IP-CIDR6": true, "IP-SUFFIX": true, "SRC-IP-CIDR": true, "SRC-IP-SUFFIX": true,
	"SRC-PORT": true, "DST-PORT": true, "IN-PORT": true, "IN-TYPE": true, "IN-USER": true, "IN-NAME": true,
	"PROCESS-NAME": true, "PROCESS-PATH": true, "PROCESS-NAME-REGEX": true, "PROCESS-PATH-REGEX": true,
	"PROCESS-NAME-WILDCARD": true, "PROCESS-PATH-WILDCARD": true, "NETWORK": true, "UID": true, "DSCP": true,
}

var logicRuleTypes = map[string]bool{"AND": true, "OR": true, "NOT": true}

// needsData: a logic rule that nests one of these cannot be checked or run without geodata, providers or sub-rules.
var nestedUnsupported = regexp.MustCompile(`(?i)(GEOIP|GEOSITE|RULE-SET|IP-ASN|SUB-RULE)`)

// ruleCatalogText is index.txt of the approute-rules release branch (RD2): the rule sets that exist, `geosite/<name>.txt`
// and `geoip/<cc>.txt`, one per line. A GEOSITE / GEOIP name outside it has no data to download and is listed as
// unsupported. A snapshot: refresh it by copying the release branch's index.txt over rulecatalog.txt.
//
//go:embed rulecatalog.txt
var ruleCatalogText string

var ruleCatalog = func() map[string]bool {
	m := map[string]bool{}
	for _, l := range strings.Fields(ruleCatalogText) {
		m[l] = true
	}
	return m
}()

// AnalyzeClash reads a Clash configuration and returns the candidate. localID is the id the local source will have (the
// internal name of a node is `<name> · <localID>`), generated by the app.
func AnalyzeClash(data []byte, localID string) (*ClashAnalysis, error) {
	if !subIDPattern.MatchString(localID) || len(localID) > 20 {
		return nil, clashErr("invalid source id")
	}
	body := bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	if len(body) == 0 {
		return nil, clashErr("the file is empty")
	}
	if len(body) > clashMaxBytes {
		return nil, clashErr("the file is too large")
	}
	var doc map[string]any
	if err := yaml.Unmarshal(body, &doc); err != nil || doc == nil {
		return nil, clashErr("the file is not a Clash configuration")
	}
	if doc["proxies"] == nil && doc["proxy-providers"] == nil && doc["proxy-groups"] == nil && doc["rules"] == nil && doc["rule-providers"] == nil {
		return nil, clashErr("the file is not a Clash configuration")
	}

	a := &ClashAnalysis{Secrets: map[string]string{}, Renamed: map[string]string{}}
	for _, key := range ignoredSections {
		if _, ok := doc[key]; ok {
			a.Ignored = append(a.Ignored, key)
		}
	}
	for _, key := range listenerKeys {
		if _, ok := doc[key]; ok {
			a.Ignored = append(a.Ignored, "listeners")
			break
		}
	}
	a.Ignored = uniqueStrings(a.Ignored)

	nodeNames := a.importNodes(doc, localID, body)
	providers := a.importProviders(doc, localID)
	if len(a.Nodes) == 0 && len(providers) == 0 {
		return nil, clashErr("the file has no usable proxies and no proxy-providers")
	}
	ruleSets := a.importRuleSets(doc, localID)
	groupNames := a.importGroups(doc, localID, nodeNames, providers)
	a.importRules(doc, localID, nodeNames, groupNames, ruleSets)
	return a, nil
}

// stableID is the id of a provider (`<localID>-p<hash>`) or a secret rule-set URL (`<localID>-r<hash>`): a function of the
// file's name for it, not of its position, so importing the same file again keeps every id and the internal names built
// from them (`<node> · <id>`), which app policies, rules and chains refer to.
func stableID(localID, prefix, name string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(name))
	return fmt.Sprintf("%s-%s%08x", localID, prefix, h.Sum32())
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func (a *ClashAnalysis) issue(i ClashIssue) { a.Unsupported = append(a.Unsupported, i) }

// --- proxies ---

// importNodes maps `proxies:` to the local source: the nodes mihomo accepts, under their original names. It returns the set
// of those names (a group member or a rule target may name one).
func (a *ClashAnalysis) importNodes(doc map[string]any, id string, raw []byte) map[string]bool {
	names := map[string]bool{}
	list, _ := doc["proxies"].([]any)
	if len(list) == 0 {
		return names
	}
	dialer := 0
	for _, e := range list {
		if m, ok := e.(map[string]any); ok {
			if _, chained := m["dialer-proxy"]; chained {
				dialer++
			}
		}
	}
	content, err := parseSubscription(id, raw)
	if err != nil {
		// No usable node: the file may still bring providers, so this is not a refusal by itself.
		a.issue(ClashIssue{Kind: "node", Reason: "none-usable", Count: len(list)})
		return names
	}
	var original []map[string]any
	for _, n := range content.nodes {
		def := maps.Clone(n.Fields) // the file's own definition, stored as it came; the exported name replaces the internal one
		name := originalName(n.Name, id)
		def["name"] = name
		names[name] = true
		original = append(original, def)
		a.Nodes = append(a.Nodes, SubscriptionNode{Name: name, Type: n.Type, Server: hostPort(n.Fields)})
	}
	out, err := yaml.Marshal(map[string]any{"proxies": original})
	if err != nil {
		a.Nodes = nil
		return map[string]bool{}
	}
	a.LocalYAML = string(out)
	if dialer > 0 {
		a.issue(ClashIssue{Kind: "node", Reason: "dialer-proxy", Count: dialer})
	}
	if other := content.skipped - dialer; other > 0 {
		a.issue(ClashIssue{Kind: "node", Reason: "unusable", Count: other})
	}
	if content.duplicates > 0 {
		a.issue(ClashIssue{Kind: "node", Reason: "duplicate", Count: content.duplicates})
	}
	return names
}

// --- proxy-providers ---

// importProviders offers `proxy-providers` as subscriptions; the returned map is by the file's provider name.
func (a *ClashAnalysis) importProviders(doc map[string]any, localID string) map[string]ClashProvider {
	out := map[string]ClashProvider{}
	raw, _ := doc["proxy-providers"].(map[string]any)
	for _, name := range sortedKeys(raw) {
		def, _ := raw[name].(map[string]any)
		if def == nil {
			a.issue(ClashIssue{Kind: "provider", Item: name, Reason: "invalid"})
			continue
		}
		if typ, _ := def["type"].(string); strings.ToLower(typ) != "http" {
			a.issue(ClashIssue{Kind: "provider", Item: name, Reason: "type", Detail: shortText(typ)})
			continue
		}
		if key := firstUnknownKey(def, providerKnown); key != "" {
			a.issue(ClashIssue{Kind: "provider", Item: name, Reason: "option", Detail: shortText(key)})
			continue
		}
		address, _ := def["url"].(string)
		if u, err := url.Parse(address); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			a.issue(ClashIssue{Kind: "provider", Item: name, Reason: "url"})
			continue
		}
		interval := intOf(def["interval"])
		if interval <= 0 {
			interval = defaultSubInterval
		}
		p := ClashProvider{ID: stableID(localID, clashProviderPrefix, name), Name: strings.TrimSpace(name), URL: address, Interval: interval}
		out[name] = p
		a.Providers = append(a.Providers, p)
	}
	return out
}

// --- rule-providers ---

// importRuleSets maps `rule-providers`; the returned set holds the names a RULE-SET rule may use (the file's, as
// written, and the sets generated for GEOIP / GEOSITE are added by the rules).
func (a *ClashAnalysis) importRuleSets(doc map[string]any, localID string) map[string]bool {
	known := map[string]bool{}
	raw, _ := doc["rule-providers"].(map[string]any)
	for _, name := range sortedKeys(raw) {
		def, _ := raw[name].(map[string]any)
		if def == nil {
			a.issue(ClashIssue{Kind: "ruleSet", Item: name, Reason: "invalid"})
			continue
		}
		if name == "" || strings.ContainsAny(name, ", \t\r\n()") {
			a.issue(ClashIssue{Kind: "ruleSet", Item: shortText(name), Reason: "name"})
			continue
		}
		if typ, _ := def["type"].(string); strings.ToLower(typ) != "http" {
			a.issue(ClashIssue{Kind: "ruleSet", Item: name, Reason: "type", Detail: shortText(typ)})
			continue
		}
		if key := firstUnknownKey(def, ruleSetKnown); key != "" {
			a.issue(ClashIssue{Kind: "ruleSet", Item: name, Reason: "option", Detail: shortText(key)})
			continue
		}
		behavior, _ := def["behavior"].(string)
		behavior = strings.ToLower(behavior)
		if behavior != behaviorDomain && behavior != behaviorIPCIDR && behavior != behaviorClassical {
			a.issue(ClashIssue{Kind: "ruleSet", Item: name, Reason: "behavior"})
			continue
		}
		format, _ := def["format"].(string)
		format = strings.ToLower(format)
		if format == "" {
			format = formatYAML // mihomo's default
		}
		if format != formatYAML && format != formatText && format != formatMRS || (format == formatMRS && behavior == behaviorClassical) {
			a.issue(ClashIssue{Kind: "ruleSet", Item: name, Reason: "format", Detail: shortText(format)})
			continue
		}
		address, _ := def["url"].(string)
		u, err := url.Parse(address)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			a.issue(ClashIssue{Kind: "ruleSet", Item: name, Reason: "url"})
			continue
		}
		interval := intOf(def["interval"])
		if interval <= 0 {
			interval = defaultSetInterval
		}
		// Like a set added by address in the app (RS1): the address always goes to the secrets, because a token can sit in the
		// query, the userinfo or the path and no check of the shape can tell a token from a folder name.
		id := stableID(localID, clashRuleSetPrefix, name)
		a.Secrets[id] = address
		ref := secretPrefix + id
		a.RuleSets = append(a.RuleSets, ProfileRuleSet{Name: name, URL: ref, Behavior: behavior, Format: format, Interval: interval})
		known[name] = true
	}
	return known
}

// --- proxy-groups ---

type clashGroup struct {
	raw   map[string]any
	name  string // as imported (renamed when it clashed)
	order int
}

// importGroups maps `proxy-groups`. It returns the names a rule target or member may use: every group of the file under its
// imported name, the unsupported ones included (as hollow placeholders).
func (a *ClashAnalysis) importGroups(doc map[string]any, localID string, nodes map[string]bool, providers map[string]ClashProvider) map[string]string {
	rawList, _ := doc["proxy-groups"].([]any)
	byFile := map[string]*clashGroup{} // the file's name -> group
	var groups []*clashGroup
	for _, e := range rawList {
		m, ok := e.(map[string]any)
		if !ok {
			a.issue(ClashIssue{Kind: "group", Reason: "invalid"})
			continue
		}
		name, _ := m["name"].(string)
		name = strings.TrimSpace(name)
		if name == "" {
			a.issue(ClashIssue{Kind: "group", Reason: "invalid"})
			continue
		}
		if byFile[name] != nil {
			a.issue(ClashIssue{Kind: "group", Item: name, Reason: "duplicate"})
			continue
		}
		g := &clashGroup{raw: m, name: name, order: len(groups)}
		if strings.ContainsAny(name, ",\r\n") {
			// A rule line cannot name it: it is left out, and a rule that points at it is reported with the rest.
			a.issue(ClashIssue{Kind: "group", Item: shortText(name), Reason: "name"})
			continue
		}
		if clashReserved(name) {
			g.name = name + clashRenameSuffix
			for clashReserved(g.name) || (byFile[g.name] != nil) {
				g.name += clashRenameSuffix
			}
			a.Renamed[name] = g.name
		}
		byFile[name] = g
		groups = append(groups, g)
	}
	imported := map[string]string{} // the file's name -> imported name
	for _, g := range groups {
		imported[strings.TrimSpace(g.raw["name"].(string))] = g.name
	}

	var out []ProfileGroup
	placeholder := func(g *clashGroup, reason, detail string) {
		a.issue(ClashIssue{Kind: "group", Item: shortText(g.name), Reason: reason, Detail: detail})
		out = append(out, ProfileGroup{Name: g.name, Type: groupTypeFallback})
	}
	for _, g := range groups {
		def := g.raw
		typ, _ := def["type"].(string)
		typ = strings.ToLower(typ)
		var kind string
		switch typ {
		case groupTypeSelect, groupTypeURLTest, groupTypeFallback:
			kind = typ
		default:
			placeholder(g, "type", shortText(typ))
			continue
		}
		if key := firstBlockingGroupKey(def); key != "" {
			placeholder(g, "option", shortText(key))
			continue
		}
		for key := range def {
			if groupProbe[key] {
				a.ProbeOptions = true
			}
		}
		pg := ProfileGroup{Name: g.name, Type: kind, Interval: intOf(def["interval"]), Tolerance: intOf(def["tolerance"])}
		if pg.Interval < 0 {
			pg.Interval = 0
		}
		if pg.Tolerance < 0 {
			pg.Tolerance = 0
		}
		for _, m := range stringList(def["proxies"]) {
			switch {
			case builtinMembers[m] && m != SelectGroup && m != AutoGroup:
				pg.Members = append(pg.Members, m)
			case imported[m] != "":
				pg.Members = append(pg.Members, imported[m])
			case nodes[m]:
				pg.Members = append(pg.Members, m+subNameSep+localID)
			default:
				a.issue(ClashIssue{Kind: "group", Item: shortText(g.name), Reason: "member", Detail: shortText(m)})
			}
		}
		sources := map[string]bool{}
		addSource := func(id string) {
			if !sources[id] {
				sources[id] = true
				pg.Sources = append(pg.Sources, id)
			}
		}
		for _, name := range stringList(def["use"]) {
			p, ok := providers[name]
			if !ok {
				a.issue(ClashIssue{Kind: "group", Item: shortText(g.name), Reason: "provider", Detail: shortText(name)})
				continue
			}
			addSource(p.ID)
		}
		includeAll, _ := def["include-all"].(bool)
		includeProxies, _ := def["include-all-proxies"].(bool)
		includeProviders, _ := def["include-all-providers"].(bool)
		if (includeAll || includeProxies) && len(a.Nodes) > 0 {
			addSource(localID)
		}
		if includeAll || includeProviders {
			for _, p := range a.Providers {
				addSource(p.ID)
			}
		}
		// mihomo applies `filter` to the nodes a group draws from providers (and include-all), never to its listed proxies; a
		// filter without such a source selects nothing there, so it is dropped as it is ignored.
		if len(pg.Sources) > 0 {
			var bad string
			if f, ok := def["filter"].(string); ok && strings.TrimSpace(f) != "" {
				pg.Filter = joinFilters(f)
				if !validRegex(pg.Filter) {
					bad = "filter"
				}
			}
			if f, ok := def["exclude-filter"].(string); ok && strings.TrimSpace(f) != "" {
				pg.ExcludeFilter = joinFilters(f)
				if !validRegex(pg.ExcludeFilter) {
					bad = "exclude-filter"
				}
			}
			if bad != "" {
				placeholder(g, "bad-filter", bad)
				continue
			}
		}
		if len(pg.Members) == 0 && len(pg.Sources) == 0 {
			placeholder(g, "no-members", "")
			continue
		}
		out = append(out, pg)
	}
	out = a.breakCycles(out)
	a.Groups = out
	return imported
}

// breakCycles turns every group that is part of a member cycle into a placeholder (mihomo refuses such a file too).
func (a *ClashAnalysis) breakCycles(groups []ProfileGroup) []ProfileGroup {
	for range len(groups) + 1 {
		index := map[string]int{}
		for i, g := range groups {
			index[g.Name] = i
		}
		const (
			visiting = iota + 1
			done
		)
		state := map[string]int{}
		cyclic := ""
		var visit func(name string) bool
		visit = func(name string) bool {
			switch state[name] {
			case visiting:
				cyclic = name
				return true
			case done:
				return false
			}
			state[name] = visiting
			for _, m := range groups[index[name]].Members {
				if _, ok := index[m]; ok && visit(m) {
					return true
				}
			}
			state[name] = done
			return false
		}
		found := false
		for _, g := range groups {
			if visit(g.Name) {
				found = true
				break
			}
		}
		if !found {
			return groups
		}
		a.issue(ClashIssue{Kind: "group", Item: shortText(cyclic), Reason: "cycle"})
		groups[index[cyclic]] = ProfileGroup{Name: cyclic, Type: groupTypeFallback}
	}
	return groups
}

func clashReserved(name string) bool {
	return reservedNames[strings.ToUpper(name)] || reservedNames[name] || name == ruleUpdateGroup ||
		strings.HasSuffix(name, FallbackSuffix) || strings.HasSuffix(name, EntrySuffix)
}

func firstBlockingGroupKey(def map[string]any) string {
	var keys []string
	for key := range def {
		if !groupKnown[key] && !groupProbe[key] {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	if len(keys) > 0 {
		return keys[0]
	}
	return ""
}

// joinFilters turns mihomo's backquote-separated filters into the one regex that matches whenever any of them does.
func joinFilters(f string) string {
	parts := strings.Split(f, "`")
	if len(parts) == 1 {
		return f
	}
	for i, p := range parts {
		parts[i] = "(?:" + p + ")"
	}
	return strings.Join(parts, "|")
}

func validRegex(pattern string) bool {
	re, err := regexp2.Compile(pattern, regexp2.None)
	if err != nil {
		return false
	}
	re.MatchTimeout = regexMatchTimeout
	_, err = re.MatchString("x")
	return err == nil
}

// --- rules ---

// importRules converts `rules:` in order. A rule the core cannot take is left out and listed; GEOIP and GEOSITE lines
// become RULE-SET lines over the approute-rules sets the default profile uses (the core has no geodata files).
func (a *ClashAnalysis) importRules(doc map[string]any, localID string, nodes map[string]bool, groups map[string]string, ruleSets map[string]bool) {
	list, _ := doc["rules"].([]any)
	if len(list) > clashMaxRules {
		list = list[:clashMaxRules]
		a.issue(ClashIssue{Kind: "rule", Reason: "too-many", Count: len(doc["rules"].([]any)) - clashMaxRules})
	}
	target := func(t string) (string, bool) {
		switch {
		case t == "DIRECT" || t == "REJECT" || t == "REJECT-DROP":
			return t, true
		case groups[t] != "":
			return groups[t], true
		case nodes[t]:
			return t + subNameSep + localID, true
		}
		return "", false
	}
	generated := map[string]bool{}
	for i, e := range list {
		line, ok := e.(string)
		number := strconv.Itoa(i + 1)
		if !ok {
			a.issue(ClashIssue{Kind: "rule", Item: number, Reason: "invalid"})
			continue
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		tp, payload, tgt, params := splitRuleLine(line)
		if tgt == "" {
			a.issue(ClashIssue{Kind: "rule", Item: number, Reason: "invalid", Detail: shortText(tp)})
			continue
		}
		if tp != "MATCH" && tp != "GEOIP" && tp != "GEOSITE" && tp != "RULE-SET" && !plainRuleTypes[tp] && !logicRuleTypes[tp] {
			a.issue(ClashIssue{Kind: "rule", Item: number, Reason: "type", Detail: shortText(tp)})
			continue
		}
		resolved, ok := target(tgt)
		if !ok {
			a.issue(ClashIssue{Kind: "rule", Item: number, Reason: "target", Detail: shortText(tgt)})
			continue
		}
		switch {
		case tp == "MATCH":
			a.Rules = append(a.Rules, "MATCH,"+resolved)
			a.HasMatch = true
			return // later rules can never match
		case tp == "GEOIP" || tp == "GEOSITE":
			set, ok := catalogGEOSet(tp, payload, params)
			if !ok {
				a.issue(ClashIssue{Kind: "rule", Item: number, Reason: "geo", Detail: shortText(tp + "," + payload)})
				continue
			}
			name := set.Name
			collision := false
			for _, old := range a.RuleSets {
				if old.Name == name && (old.URL != set.URL || old.Behavior != set.Behavior || old.Format != set.Format) {
					collision = true
				}
			}
			if collision {
				a.issue(ClashIssue{Kind: "rule", Item: number, Reason: "geo", Detail: shortText(name)})
				continue
			}
			if !generated[name] {
				generated[name] = true
				found := false
				for _, old := range a.RuleSets {
					if old.Name == name {
						found = true
					}
				}
				if !found {
					a.RuleSets = append(a.RuleSets, set)
				}
			}
			a.Rules = append(a.Rules, joinRule("RULE-SET", name, resolved, params))
		case tp == "RULE-SET":
			if !ruleSets[payload] {
				a.issue(ClashIssue{Kind: "rule", Item: number, Reason: "rule-set", Detail: shortText(payload)})
				continue
			}
			a.Rules = append(a.Rules, joinRule(tp, payload, resolved, params))
		default: // plain and logic types: the others were refused above
			if logicRuleTypes[tp] && nestedUnsupported.MatchString(payload) {
				a.issue(ClashIssue{Kind: "rule", Item: number, Reason: "type", Detail: shortText(tp)})
				continue
			}
			if !ruleParses(tp, payload, resolved, params) {
				a.issue(ClashIssue{Kind: "rule", Item: number, Reason: "invalid", Detail: shortText(tp)})
				continue
			}
			a.Rules = append(a.Rules, joinRule(tp, payload, resolved, params))
		}
	}
}

func joinRule(tp, payload, target string, params []string) string {
	switch tp {
	case "NOT", "OR", "AND", "DOMAIN-REGEX", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX":
		return tp + "," + payload + "," + target
	}
	return strings.Join(append([]string{tp, payload, target}, params...), ",")
}

// ruleParses runs V2R.Compile on a rule that needs no geodata, provider or sub-rule; a panic counts as invalid.
func ruleParses(tp, payload, target string, params []string) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	_, err := V2R.Compile(joinRule(tp, payload, target, params), nil)
	return err == nil
}

// --- helpers ---

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func firstUnknownKey(def map[string]any, known map[string]bool) string {
	var keys []string
	for k := range def {
		if !known[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	if len(keys) > 0 {
		return keys[0]
	}
	return ""
}

func stringList(v any) []string {
	list, _ := v.([]any)
	var out []string
	for _, e := range list {
		if s, ok := e.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func intOf(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case uint64:
		return int(n)
	case float64:
		return int(n)
	case string:
		i, _ := strconv.Atoi(n)
		return i
	}
	return 0
}

// shortText bounds a name that goes into an issue.
func shortText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 60 {
		return string(r[:60]) + "…"
	}
	return s
}

// splitRuleLine preserves open-content expressions while extracting the target.
func splitRuleLine(line string) (kind, payload, target string, params []string) {
	head, rest, ok := strings.Cut(line, ",")
	kind = strings.ToUpper(strings.TrimSpace(head))
	if !ok {
		return
	}
	if kind == "MATCH" {
		target = strings.TrimSpace(strings.Split(rest, ",")[0])
		return
	}
	if logicRuleTypes[kind] || kind == "DOMAIN-REGEX" || kind == "PROCESS-NAME-REGEX" || kind == "PROCESS-PATH-REGEX" {
		i := strings.LastIndexByte(rest, ',')
		if i < 0 {
			return
		}
		payload, target = strings.TrimSpace(rest[:i]), strings.TrimSpace(rest[i+1:])
		return
	}
	fields := strings.Split(rest, ",")
	for i := range fields {
		fields[i] = strings.TrimSpace(fields[i])
	}
	payload = fields[0]
	if len(fields) > 1 {
		target = fields[1]
	}
	if len(fields) > 2 {
		params = fields[2:]
	}
	return
}
