package engine

import (
	"encoding/json"
	"regexp"
	"strings"
)

// migrateRawGEO converts only top-level supported GEO rules using the same
// published catalogue as Clash imports. An unsupported line rejects the whole
// candidate; it is never silently dropped or approximated by another set.
func migrateRawGEO(o Options, prof *Profile) (Options, *Profile, error) {
	lines := normalizeLines(o.Rules)
	var additions []ProfileRuleSet
	var reports []GEOMigration
	existing := map[string]ProfileRuleSet{}
	if prof != nil {
		for _, s := range prof.RuleSets {
			existing[s.Name] = s
		}
	}
	for i, line := range lines {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kind, payload, target, params := splitRuleLine(line)
		if logicRuleTypes[kind] && nestedGEO.MatchString(payload) {
			return o, prof, &RuleError{Line: i + 1}
		}
		if kind != "GEOIP" && kind != "GEOSITE" {
			continue
		}
		if target == "" {
			return o, prof, &RuleError{Line: i + 1}
		}
		set, ok := catalogGEOSet(kind, payload, params)
		if !ok {
			return o, prof, &RuleError{Line: i + 1}
		}
		name := set.Name
		reports = append(reports, GEOMigration{Line: i + 1, RuleSet: name, Target: target, DataChanged: true, PolicySensitive: target == "DIRECT" || target == "REJECT" || target == "REJECT-DROP"})
		if old, ok := existing[name]; ok {
			if old.URL != set.URL || old.Behavior != set.Behavior || old.Format != set.Format {
				return o, prof, &RuleError{Line: i + 1}
			}
		} else {
			additions = append(additions, set)
			existing[name] = set
		}
		lines[i] = joinRule("RULE-SET", name, target, params)
	}
	if len(additions) > 0 {
		next := Profile{Version: 1}
		if prof != nil {
			next = *prof
		}
		next.RuleSets = append(append([]ProfileRuleSet(nil), next.RuleSets...), additions...)
		prof = &next
	}
	if len(reports) > 0 {
		o.geoMigrations = reports
	}
	o.Rules = strings.Join(lines, "\n")
	// Keep the migrated profile in the runtime input so later refreshes retain its sets.
	if len(additions) > 0 {
		data, err := json.Marshal(prof)
		if err != nil {
			return o, prof, err
		}
		o.Profile = string(data)
	}
	return o, prof, nil
}

// Only GEO leaves need migration; ordinary nested RULE-SET leaves remain the
// native compiler's responsibility. A domain containing "geoip" is not a type.
var nestedGEO = regexp.MustCompile(`(?i)\(\s*(?:GEOIP|GEOSITE)\s*,`)

// GEOMigration explicitly reports a data-source change, never equivalence with
// the retired GeoSite/GeoIP databases. Targets help identify direct/block rules.
type GEOMigration struct {
	Line            int    `json:"line"`
	RuleSet         string `json:"ruleSet"`
	Target          string `json:"target"`
	DataChanged     bool   `json:"dataChanged"`
	PolicySensitive bool   `json:"policySensitive"`
}

func catalogGEOSet(kind, payload string, params []string) (ProfileRuleSet, bool) {
	for _, p := range params {
		if p != "no-resolve" {
			return ProfileRuleSet{}, false
		}
	}
	code := strings.ToLower(payload)
	if code == "lan" {
		code = "private"
	}
	path := strings.ToLower(kind) + "/" + code + ".txt"
	if !ruleCatalog[path] {
		return ProfileRuleSet{}, false
	}
	behavior := behaviorDomain
	if kind == "GEOIP" {
		behavior = behaviorIPCIDR
	}
	return ProfileRuleSet{Name: strings.ToLower(kind) + "-" + code, URL: ruleRepoBase + "/" + path, Behavior: behavior, Format: formatText, Interval: defaultSetInterval}, true
}
