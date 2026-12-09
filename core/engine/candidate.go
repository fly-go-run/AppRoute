package engine

import (
	"errors"
	"reflect"
	"strings"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
	V2R "github.com/fly-go-run/AppRoute/V2/rule"
)

// configCandidate owns only resources created for an unpublished configuration.
// Reused nodes, groups, DNS state and rule sets always remain owned by the live snapshot.
type configCandidate struct {
	next      *snapshot
	nodes     *nodePlan
	info      BuildInfo
	previous  *snapshot
	reused    map[string]*liveRuleSet
	committed bool
}

func (c *configCandidate) discard() {
	if c == nil || c.committed {
		return
	}
	if c.next != nil {
		closeNativeGroups(c.next.exits, c.previous)
		for name, set := range c.next.sets {
			if c.reused[name] == nil {
				_ = set.Close()
			}
		}
	}
	if c.nodes != nil {
		c.nodes.discard()
	}
}

func candidateRules(o Options, ns nodeSet) BuildInfo {
	info := ns.info
	parsed := parseRules(o.Rules, ns.targets, ns.intranet)
	if ns.tailscale != nil {
		parsed = parsed.withTailscaleBlock()
	}
	info.MissingTargets, info.ruleLines, info.fallbackGroups = parsed.missing, parsed.lines, parsed.fallbacks
	info.ruleTexts = append([]string(nil), parsed.rules...)
	if !parsed.hasMatch {
		info.ruleTexts = append(info.ruleTexts, "MATCH,"+SelectGroup)
	}
	return info
}

func prepareCandidate(o Options, ns nodeSet, previous *snapshot, reuse map[string]*liveRuleSet) (_ *configCandidate, err error) {
	c := &configCandidate{info: candidateRules(o, ns), previous: previous, reused: reuse}
	defer func() {
		if err != nil {
			c.discard()
		}
	}()
	c.nodes, err = prepareNodes(ns.nodes, ns.tailscale)
	if err != nil {
		return nil, err
	}
	sets, err := nativeRuleSets(ns.sets, reuse)
	if err != nil {
		return nil, errors.New("a rule set could not be loaded")
	}
	c.next = &snapshot{sets: sets}
	// The same test as the node plan's reuse, so a reused node never sits under rebuilt groups and a replaced one always rebuilds them.
	rebuild := previous == nil || !sameNodes(currentNode.nodes, ns.nodes) || !reflect.DeepEqual(currentNode.groups, ns.groups)
	c.next.exits, c.next.order, err = buildNativeGroups(ns, c.info.fallbackGroups, c.nodes.nodes, previous, rebuild)
	if err != nil {
		return nil, err
	}
	c.next.matcher, err = V2R.Compile(strings.Join(c.info.ruleTexts, "\n"), setLookup(sets))
	if err != nil {
		var pe *V2R.ParseError
		if errors.As(err, &pe) && pe.Line > 0 && pe.Line <= len(c.info.ruleLines) {
			return nil, &RuleError{Line: c.info.ruleLines[pe.Line-1]}
		}
		return nil, errors.New("the rules could not be compiled")
	}
	for i, r := range c.next.matcher.Rules() {
		if r.Target == "PASS" || c.next.exits[r.Target] == nil {
			if i < len(c.info.ruleLines) {
				return nil, &RuleError{Line: c.info.ruleLines[i]}
			}
			return nil, errors.New("invalid rule target")
		}
		c.next.rules = append(c.next.rules, nativeRuleInfo(r))
	}
	if previous != nil {
		c.next.dns, c.next.names = previous.dns, previous.names
	}
	return c, nil
}

// Rule descriptors are the stable event/REST vocabulary consumed by Swift.
func nativeRuleInfo(r V2R.Rule) V2D.RuleInfo {
	names := map[string]string{
		"DOMAIN": "Domain", "DOMAIN-SUFFIX": "DomainSuffix", "DOMAIN-KEYWORD": "DomainKeyword", "DOMAIN-REGEX": "DomainRegex", "DOMAIN-WILDCARD": "DomainWildcard",
		"IP-CIDR": "IPCIDR", "IP-CIDR6": "IPCIDR", "SRC-IP-CIDR": "SrcIPCIDR", "IP-SUFFIX": "IPSuffix", "SRC-IP-SUFFIX": "SrcIPSuffix",
		"SRC-PORT": "SrcPort", "DST-PORT": "DstPort", "IN-PORT": "InPort", "IN-USER": "InUser", "IN-NAME": "InName", "IN-TYPE": "InType",
		"PROCESS-NAME": "ProcessName", "PROCESS-PATH": "ProcessPath", "PROCESS-NAME-REGEX": "ProcessNameRegex", "PROCESS-PATH-REGEX": "ProcessPathRegex",
		"PROCESS-NAME-WILDCARD": "ProcessNameWildcard", "PROCESS-PATH-WILDCARD": "ProcessPathWildcard", "NETWORK": "Network", "RULE-SET": "RuleSet", "MATCH": "Match", "AND": "AND", "OR": "OR", "NOT": "NOT",
	}
	typ := names[r.Type]
	if r.Src && (r.Type == "IP-CIDR" || r.Type == "IP-CIDR6") {
		typ = "SrcIPCIDR"
	}
	if r.Src && r.Type == "IP-SUFFIX" {
		typ = "SrcIPSuffix"
	}
	payload := r.Payload
	switch r.Type {
	case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "NETWORK":
		payload = strings.ToLower(payload)
	case "IN-TYPE":
		payload = strings.ToUpper(payload)
	case "AND", "OR", "NOT":
		var parts []string
		for _, child := range r.Children {
			c := nativeRuleInfo(child)
			parts = append(parts, "("+c.Type+","+c.Payload+")")
		}
		if r.Type == "NOT" {
			payload = "(!" + parts[0] + ")"
		} else {
			sep := " && "
			if r.Type == "OR" {
				sep = " || "
			}
			payload = "(" + strings.Join(parts, sep) + ")"
		}
	}
	return V2D.RuleInfo{Type: typ, Payload: payload, Policy: r.Target}
}
