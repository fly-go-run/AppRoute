package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/dlclark/regexp2"
)

// Profile is what a rule line cannot express: policy groups, remote rule sets and system-DNS domains. It is the JSON
// the app stores under CoreConfigurationKey.profile (Shared/RoutingProfile.swift, RoutingProfile: keep the field
// names identical). Rules stay in the rules text and refer to groups and sets by name.
type Profile struct {
	Version          int              `json:"version"`
	Groups           []ProfileGroup   `json:"groups"`
	RuleSets         []ProfileRuleSet `json:"ruleSets"`
	SystemDNSDomains []string         `json:"systemDNSDomains"`
	// Chains are the two-hop connections (C1, chains.go); absent decodes as none.
	Chains []ProfileChain `json:"chains"`
	// Subscriptions are the remote node sources (subscriptions.go); absent decodes as none. Their URLs are not here:
	// they come in the provider configuration's secretURLs, keyed by id.
	Subscriptions []ProfileSubscription `json:"subscriptions"`
	// LocalSources are the node sources imported from a Clash file (IMP1, import_clash.go); absent decodes as none. Their
	// content (the file's `proxies:` as YAML, with passwords) is not here: it comes in the provider configuration, keyed by id.
	LocalSources []ProfileLocalSource `json:"localSources"`
	// Tailscale is the built-in Tailscale node (tailscale.go); absent means off.
	Tailscale *ProfileTailscale `json:"tailscale"`
	// IntranetDomains are the owner's own intranet suffixes (IN1, intranet.go), in the stored form NormalizeIntranetDomain
	// makes; absent decodes as none. Added to the built-in ones, they get the built-in 内网域名 rules.
	IntranetDomains []string `json:"intranetDomains"`
	// MixedPort is an optional loopback-only HTTP/SOCKS5 mixed proxy listener port (0 = off, 1024..65535 = on).
	MixedPort int `json:"mixedPort,omitempty"`
}

// ProfileLocalSource is a local YAML node source as the profile names it: no content (see secretURLs). Groups, RuleSets
// and Subscriptions list what the same import created, so deleting the import can take exactly those along; the core
// only checks that they are well-formed names.
type ProfileLocalSource struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"` // display only: the file name
	Groups        []string `json:"groups"`
	RuleSets      []string `json:"ruleSets"`
	Subscriptions []string `json:"subscriptions"`
	// Rules says the imported-rules area of the rules text came from this import.
	Rules bool `json:"rules"`
}

// ProfileGroup is a select / url-test / fallback group. Members may name 节点选择, 自动选择, DIRECT, REJECT, other
// profile groups or nodes; Filter adds every imported node whose name matches the regex (computed by the engine, see
// expandGroups). Initial is the select group's choice when none is stored.
type ProfileGroup struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Members   []string `json:"members"`
	Initial   string   `json:"initial"`
	Filter    string   `json:"filter"`
	Interval  int      `json:"interval"`
	Tolerance int      `json:"tolerance"`
	// Sources limits what Filter (and the group's computed members) draw from to the nodes of these sources (subscription or
	// local source ids); without Filter the group takes all of their nodes. Empty = every imported node (IMP1).
	Sources []string `json:"sources"`
	// ExcludeFilter removes the computed members (those from Filter or Sources) whose name matches this regex.
	ExcludeFilter string `json:"excludeFilter"`
}

// ProfileRuleSet is a remote rule set. Rules refer to it as RULE-SET,<name>,<target>[,no-resolve].
type ProfileRuleSet struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	Behavior string `json:"behavior"`
	Format   string `json:"format"`
	Interval int    `json:"interval"`
}

const (
	profileVersion     = 1
	defaultSetInterval = 86400
	groupTypeSelect    = "select"
	groupTypeURLTest   = "url-test"
	groupTypeFallback  = "fallback"
	formatMRS          = "mrs"
	formatText         = "text"
	formatYAML         = "yaml"
	formatList         = "list"
	behaviorDomain     = "domain"
	behaviorIPCIDR     = "ipcidr"
	behaviorClassical  = "classical"
	regexMatchTimeout  = 100 * time.Millisecond
)

// ProfileError is a rejected profile. Its text names the problem and at most a group or set name, never a URL, a
// filter or a quoted piece of the input.
type ProfileError struct{ Msg string }

func (e *ProfileError) Error() string { return "invalid profile: " + e.Msg }

func profileErr(format string, args ...any) error {
	return &ProfileError{Msg: fmt.Sprintf(format, args...)}
}

// builtinMembers are the non-node, non-profile names a group may list.
var builtinMembers = map[string]bool{
	"DIRECT": true, "REJECT": true, "REJECT-DROP": true, SelectGroup: true, AutoGroup: true,
}

// ParseProfile parses the profile JSON strictly: an unknown field, type, behavior or format, a bad name, a group cycle
// or a rule set the core cannot load fails with a redacted error and nothing is applied. An empty string is no
// profile (nil, nil).
func ParseProfile(text string) (*Profile, error) {
	if strings.TrimSpace(text) == "" {
		return nil, nil
	}
	dec := json.NewDecoder(strings.NewReader(text))
	dec.DisallowUnknownFields()
	var p Profile
	if err := dec.Decode(&p); err != nil {
		var typeErr *json.UnmarshalTypeError
		switch {
		case errors.As(err, &typeErr):
			return nil, profileErr("field %q has the wrong type", typeErr.Field)
		case strings.HasPrefix(err.Error(), "json: unknown field"):
			return nil, profileErr("unknown field")
		}
		return nil, profileErr("not valid JSON")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, profileErr("trailing data after the profile")
	}
	if p.Version != profileVersion {
		return nil, profileErr("unsupported version %d", p.Version)
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	if tailscaleOnly(&p) {
		return onlyTailscaleProfile(&p), nil
	}
	return &p, nil
}

func (p *Profile) validate() error {
	intranet, err := normalizeIntranetList(p.IntranetDomains)
	if err != nil {
		return profileErr("an intranet domain is invalid")
	}
	p.IntranetDomains = intranet
	if p.MixedPort != 0 && (p.MixedPort < 1024 || p.MixedPort > 65535) {
		return profileErr("mixedPort must be 0 or 1024..65535")
	}
	if p.Tailscale != nil {
		if err := p.Tailscale.validate(); err != nil {
			return err
		}
	}
	groups := map[string]*ProfileGroup{}
	for i := range p.Groups {
		g := &p.Groups[i]
		if g.Name == "" || g.Name != strings.TrimSpace(g.Name) {
			return profileErr("group %d has an empty or untrimmed name", i+1)
		}
		if reservedNames[strings.ToUpper(g.Name)] || reservedNames[g.Name] || g.Name == ruleUpdateGroup || strings.HasSuffix(g.Name, FallbackSuffix) || strings.HasSuffix(g.Name, EntrySuffix) {
			return profileErr("group name %q is reserved", g.Name)
		}
		if groups[g.Name] != nil {
			return profileErr("duplicate group name %q", g.Name)
		}
		switch g.Type {
		case groupTypeSelect, groupTypeURLTest, groupTypeFallback:
		default:
			return profileErr("group %q has an unknown type", g.Name)
		}
		if g.Interval < 0 || g.Tolerance < 0 {
			return profileErr("group %q has a negative interval or tolerance", g.Name)
		}
		groups[g.Name] = g
	}
	// A cycle through members could not be built into groups; refuse it here.
	const (
		visiting = iota + 1
		done
	)
	state := map[string]int{}
	var visit func(name string) error
	visit = func(name string) error {
		switch state[name] {
		case visiting:
			return profileErr("group %q is part of a cycle", name)
		case done:
			return nil
		}
		state[name] = visiting
		for _, m := range groups[name].Members {
			if m == "PASS" {
				return profileErr("PASS is not supported")
			}
			if groups[m] != nil {
				if err := visit(m); err != nil {
					return err
				}
			}
		}
		state[name] = done
		return nil
	}
	for i := range p.Groups {
		if err := visit(p.Groups[i].Name); err != nil {
			return err
		}
	}

	sets := map[string]bool{}
	for i := range p.RuleSets {
		s := &p.RuleSets[i]
		if s.Name == "" || strings.ContainsAny(s.Name, ", \t\r\n") {
			return profileErr("rule set %d has an empty name or one with spaces or commas", i+1)
		}
		if sets[s.Name] {
			return profileErr("duplicate rule set name %q", s.Name)
		}
		sets[s.Name] = true
		// The URL is never quoted in an error: it may carry a token. A URL that does (or has userinfo) is not written here:
		// `secret:<id>` refers to the provider configuration's secretURLs (IMP1).
		if id, ok := secretRef(s.URL); ok {
			if !subIDPattern.MatchString(id) {
				return profileErr("rule set %q has an invalid URL", s.Name)
			}
		} else if u, err := url.Parse(s.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return profileErr("rule set %q has an invalid URL", s.Name)
		}
		switch s.Behavior {
		case behaviorDomain, behaviorIPCIDR, behaviorClassical:
		default:
			return profileErr("rule set %q has an unknown behavior", s.Name)
		}
		switch s.Format {
		case formatMRS:
			if s.Behavior == behaviorClassical {
				return profileErr("rule set %q: the mrs format has no classical behavior", s.Name)
			}
		case formatText, formatYAML:
		case formatList:
			// A Shadowrocket / Surge list (RS1) is read as classical lines: policies and options are removed (rulelist.go).
			if s.Behavior != behaviorClassical {
				return profileErr("rule set %q: the list format has only the classical behavior", s.Name)
			}
		default:
			return profileErr("rule set %q has an unknown format", s.Name)
		}
		if s.Interval < 0 {
			return profileErr("rule set %q has a negative interval", s.Name)
		}
	}

	for _, d := range p.SystemDNSDomains {
		if !validDNSPattern(d) {
			return profileErr("a system DNS domain is invalid")
		}
	}
	if err := p.validateSubscriptions(); err != nil {
		return err
	}
	if err := p.validateLocalSources(groups); err != nil {
		return err
	}
	return p.validateChains(groups)
}

// GroupIssue says why a group has no members (or a filter that did nothing); reported, never silent.
type GroupIssue struct {
	Group  string `json:"group"`
	Reason string `json:"reason"` // "bad-filter" (the regex does not compile or times out) or "no-match" (no node matched)
}

// renderedGroup is a profile group expanded over the imported nodes.
type renderedGroup struct {
	spec    groupSpec // the group definition the native group builder reads
	name    string
	kind    string
	initial string
	members []string
	empty   bool // url-test / fallback without members: hollow (REJECT), hidden, left out of every member list
}

// expandGroups turns the profile's groups into group definitions over nodeNames, in dependency order (a group after
// the groups it lists). Region members are computed here with regexp2, as an explicit list: a group never carries a
// filter, so a cleared filter cannot select every node. A filter that does not compile, or that matches no node,
// leaves the group without members; a url-test / fallback group like that is hollow (a lone REJECT, so a flow pointed
// at it is blocked, never sent direct), hidden, and left out of every member list that names it. A select group emptied
// that way keeps 节点选择.
//
// chained are the landing nodes (C1): a url-test / fallback group never picks one by itself, so they are left out of
// those groups' members, listed or computed (a select group keeps them: choosing one by hand is how it is used).
//
// labels maps a node's internal name to the name a filter is matched against: a subscription node is matched by its
// original name, so the source id in its internal name never decides a region.
//
// origins maps a node's internal name to the id of the source it came from (subscription or local source; local share-link
// nodes have none): a group with `sources` draws its computed members from those sources only.
func expandGroups(p *Profile, nodeNames []string, chained map[string]bool, labels, origins map[string]string) (groups []renderedGroup, issues []GroupIssue) {
	if p == nil {
		return nil, nil
	}
	byName := map[string]*ProfileGroup{}
	for i := range p.Groups {
		byName[p.Groups[i].Name] = &p.Groups[i]
	}
	nodes := map[string]bool{}
	for _, n := range nodeNames {
		nodes[n] = true
	}

	var order []*ProfileGroup
	placed := map[string]bool{}
	var place func(g *ProfileGroup)
	place = func(g *ProfileGroup) {
		if placed[g.Name] {
			return
		}
		placed[g.Name] = true // validate() ruled out cycles
		for _, m := range g.Members {
			if dep := byName[m]; dep != nil {
				place(dep)
			}
		}
		order = append(order, g)
	}
	for i := range p.Groups {
		place(&p.Groups[i])
	}

	hollow := map[string]bool{}
	for _, g := range order {
		var members []string
		seen := map[string]bool{}
		add := func(name string) {
			if !seen[name] {
				seen[name] = true
				members = append(members, name)
			}
		}
		for _, m := range g.Members {
			switch {
			case builtinMembers[m]:
				add(m)
			case byName[m] != nil:
				if !hollow[m] {
					add(m)
				}
			case nodes[m]:
				if g.Type == groupTypeSelect || !chained[m] {
					add(m)
				}
			} // a name that is none of these (a node that left the subscription) is dropped
		}
		var issue string
		if g.Filter != "" || len(g.Sources) > 0 {
			candidates := nodeNames
			if len(g.Sources) > 0 {
				from := map[string]bool{}
				for _, id := range g.Sources {
					from[id] = true
				}
				candidates = nil
				for _, n := range nodeNames {
					if from[origins[n]] {
						candidates = append(candidates, n)
					}
				}
			}
			if g.Type != groupTypeSelect && len(chained) > 0 {
				var kept []string
				for _, n := range candidates {
					if !chained[n] {
						kept = append(kept, n)
					}
				}
				candidates = kept
			}
			matched, err := candidates, error(nil)
			if g.Filter != "" {
				matched, err = matchNodes(g.Filter, candidates, labels)
			}
			if err == nil && g.ExcludeFilter != "" {
				var excluded []string
				if excluded, err = matchNodes(g.ExcludeFilter, matched, labels); err == nil {
					drop := map[string]bool{}
					for _, n := range excluded {
						drop[n] = true
					}
					var rest []string
					for _, n := range matched {
						if !drop[n] {
							rest = append(rest, n)
						}
					}
					matched = rest
				}
			}
			if err != nil {
				issue = "bad-filter"
			} else {
				for _, n := range matched {
					add(n)
				}
				if len(matched) == 0 {
					issue = "no-match"
				}
			}
		}
		rg := renderedGroup{name: g.Name, kind: g.Type, initial: g.Initial}
		if len(members) == 0 {
			// A select group that draws from sources (IMP1) is hollow like the automatic kinds: it was imported from a file
			// whose group named nodes that are not there, and routing its traffic through 节点选择 instead would be a guess.
			if g.Type == groupTypeSelect && len(g.Sources) == 0 {
				members = []string{SelectGroup}
			} else {
				rg.empty = true
				hollow[g.Name] = true
				members = []string{"REJECT"}
				if issue == "" {
					issue = "no-match"
				}
			}
		}
		// A "no-match" on a group that still has other members is not worth reporting.
		if issue == "no-match" && !rg.empty {
			issue = ""
		}
		if issue != "" {
			issues = append(issues, GroupIssue{Group: g.Name, Reason: issue})
		}
		rg.members = members
		rg.spec = groupConfig(g, members, rg.empty)
		groups = append(groups, rg)
	}
	return groups, issues
}

// matchNodes returns the names matching the regex (case-sensitive, so `US` does not match `Russia`). The match is
// bounded in time, so a pathological pattern cannot stall a rebuild.
func matchNodes(filter string, names []string, labels map[string]string) ([]string, error) {
	re, err := regexp2.Compile(filter, regexp2.None)
	if err != nil {
		return nil, err
	}
	re.MatchTimeout = regexMatchTimeout
	var out []string
	for _, n := range names {
		label := n
		if l, ok := labels[n]; ok {
			label = l
		}
		ok, err := re.MatchString(label)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, n)
		}
	}
	return out, nil
}

// groupConfig is the group built for g over members; empty makes it hollow (no members, hidden), whatever members says.
func groupConfig(g *ProfileGroup, members []string, empty bool) groupSpec {
	spec := groupSpec{Name: g.Name, Members: members}
	switch g.Type {
	case groupTypeSelect:
		spec.Kind = kindSelect
	case groupTypeURLTest:
		spec.Kind = kindURLTest
		spec.URL = autoTestURL
		spec.Expected = "204"
		spec.Interval = orDefault(g.Interval, autoCheckInterval)
		spec.Tolerance = orDefault(g.Tolerance, 100)
		spec.MaxFailed = 3
	case groupTypeFallback:
		// Same probe as the policy fallback groups (see fallbackProbeURL): it must answer through a proxy and directly.
		spec.Kind = kindFallback
		spec.URL = fallbackProbeURL
		spec.Expected = fallbackProbeStatus
		spec.Interval = orDefault(g.Interval, fallbackCheckInterval)
		spec.MaxFailed = 2
	}
	if empty {
		spec.Members, spec.Empty, spec.Hidden = nil, true, true
	}
	return spec
}

func orDefault(v, def int) int {
	if v > 0 {
		return v
	}
	return def
}

// secretRef reads the id of a `secret:<id>` reference.
func secretRef(u string) (string, bool) {
	return strings.CutPrefix(u, secretPrefix)
}

const secretPrefix = "secret:"

// validateLocalSources checks the local sources, and that a group's `sources` are well-formed ids.
func (p *Profile) validateLocalSources(groups map[string]*ProfileGroup) error {
	ids := map[string]bool{}
	for _, s := range p.Subscriptions {
		ids[s.ID] = true
	}
	for i, s := range p.LocalSources {
		if !subIDPattern.MatchString(s.ID) {
			return profileErr("local source %d has an invalid id", i+1)
		}
		if ids[s.ID] {
			return profileErr("duplicate source id %q", s.ID)
		}
		ids[s.ID] = true
		if strings.TrimSpace(s.Name) == "" || len(s.Name) > subMaxNameLen {
			return profileErr("local source %q has an empty or too long name", s.ID)
		}
	}
	// A group may list a source that is not (or no longer) there, e.g. a subscription deleted after an import: it then draws
	// no member from it (hollow when nothing else is left, so what points at it is blocked). Only the shape is checked.
	for _, g := range p.Groups {
		for _, id := range g.Sources {
			if !subIDPattern.MatchString(id) {
				return profileErr("group %q names an invalid source", g.Name)
			}
		}
	}
	return nil
}

func validDNSPattern(s string) bool {
	s = strings.TrimSuffix(s, ".")
	if strings.HasPrefix(s, "+.") || strings.HasPrefix(s, "*.") {
		s = s[2:]
	}
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, c := range label {
			if c <= 32 || strings.ContainsRune("*+/:,", c) {
				return false
			}
		}
	}
	return true
}
