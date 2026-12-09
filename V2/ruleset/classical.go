package ruleset

import (
	"strings"

	"github.com/fly-go-run/AppRoute/V2/rule"
)

// Classical sets: every entry is a rule without a target (`DOMAIN-SUFFIX,example.com`, `IP-CIDR,10.0.0.0/8,no-resolve`,
// `AND,((...),(...))`), compiled by the same matcher the rules text uses, so a rule means the same inside a set and outside.
// A set matches when any of its rules does.

// setTarget stands in for the target the matcher's text form requires; nothing reads it.
const setTarget = "SET"

type classicalSet struct {
	mt    *rule.Matcher
	count int
	skip  int
}

func (s *classicalSet) Count() int   { return s.count }
func (s *classicalSet) Skipped() int { return s.skip }

func (s *classicalSet) Match(m *rule.Meta) bool { return s.mt.Next(m, 0) >= 0 }

// maxRuleLen: a rule in a set is a type, a value and a few options; the longest real ones are logic rules of a few hundred bytes.
// A longer entry is skipped before it is parsed, because the logic parser copies the rest of the expression at every level.
const maxRuleLen = 4096

type classicalBuilder struct {
	rules []rule.Rule
	skip  int
}

// A set may hold the rules that read the connection, not the ones that choose a target or point at another set.
func (b *classicalBuilder) add(entry string) {
	if len(entry) > maxRuleLen {
		b.skip++
		return
	}
	line, ok := withTarget(entry)
	if !ok {
		b.skip++
		return
	}
	rs, err := rule.Parse(line)
	if err != nil || len(rs) != 1 {
		b.skip++
		return
	}
	b.rules = append(b.rules, rs[0])
}

// withTarget writes an entry in the matcher's text form by putting a target after the content (the types whose content may
// hold commas take it last, as in the rules text).
func withTarget(entry string) (string, bool) {
	head, rest, ok := strings.Cut(entry, ",")
	if !ok {
		return "", false
	}
	switch tp := strings.ToUpper(strings.TrimSpace(head)); tp {
	case "MATCH", "RULE-SET", "SUB-RULE":
		return "", false
	case "AND", "OR", "NOT", "DOMAIN-REGEX", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX":
		return entry + "," + setTarget, true
	default:
		fields := strings.Split(rest, ",")
		line := tp + "," + strings.TrimSpace(fields[0]) + "," + setTarget
		for _, p := range fields[1:] {
			line += "," + strings.TrimSpace(p)
		}
		return line, true
	}
}

func (b *classicalBuilder) finish() (Set, error) {
	// Line numbers tell which rule the matcher refuses.
	for i := range b.rules {
		b.rules[i].Line = i + 1
	}
	rules := b.rules
	mt, err := rule.CompileRules(rules, nil)
	if err != nil {
		// One rule that cannot be built (a bad expression, a nested rule set) must not take the others with it: keep those
		// that compile on their own.
		kept := rules[:0:0]
		for _, r := range rules {
			if _, err := rule.CompileRules([]rule.Rule{r}, nil); err != nil {
				b.skip++
				continue
			}
			kept = append(kept, r)
		}
		rules = kept
		if len(rules) > 0 {
			mt, err = rule.CompileRules(rules, nil)
		}
		if err != nil {
			rules, mt = nil, nil
		}
	}
	if mt == nil {
		mt, _ = rule.CompileRules(nil, nil)
	}
	return &classicalSet{mt: mt, count: len(rules), skip: b.skip}, nil
}
