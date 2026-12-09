package rule

import (
	"fmt"
	"strings"
)

// Rule is one parsed rule, in the order of the text.
type Rule struct {
	Line    int    // 1-based line of the text (0 for a part of a logic rule)
	Type    string // upper case: DOMAIN-SUFFIX, AND, RULE-SET, MATCH ...
	Payload string // the content as written (a logic rule: the parenthesised expression)
	Target  string // empty for a part of a logic rule
	Params  []string
	// NoResolve and Src are the two parameters that change what a rule judges; both are set for the source-address
	// types and for `src`, which implies no-resolve.
	NoResolve, Src bool
	// Children are the parts of AND / OR / NOT, in order.
	Children []Rule
}

// ParseError names the line (1-based) of the text that could not be read; it never quotes the rule, which may hold
// a pasted secret.
type ParseError struct {
	Line int
	Msg  string
}

func (e *ParseError) Error() string { return fmt.Sprintf("rule on line %d: %s", e.Line, e.Msg) }

// Parse reads the rules text: one rule per line, `TYPE,content,target[,parameters]` or `MATCH,target`, the logic types
// with their parenthesised parts, blank lines and `#` comments skipped. Fields are split at every comma, as the proxy
// engine does, so a regular expression or a logic expression keeps its commas (everything between the type and the
// last field).
func Parse(text string) ([]Rule, error) {
	var out []Rule
	for n, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		r, err := parseFields(line, true, 0)
		if err != nil {
			return nil, &ParseError{Line: n + 1, Msg: err.Error()}
		}
		r.Line = n + 1
		out = append(out, r)
	}
	return out, nil
}

// supported is every type Compile understands. UID and DSCP mean nothing for a flow handed over by the system.
var supported = map[string]bool{
	"MATCH": true, "RULE-SET": true, "AND": true, "OR": true, "NOT": true,
	"DOMAIN": true, "DOMAIN-SUFFIX": true, "DOMAIN-KEYWORD": true, "DOMAIN-REGEX": true, "DOMAIN-WILDCARD": true,
	"IP-CIDR": true, "IP-CIDR6": true, "IP-SUFFIX": true, "SRC-IP-CIDR": true, "SRC-IP-SUFFIX": true,
	"SRC-PORT": true, "DST-PORT": true, "IN-PORT": true, "IN-TYPE": true, "IN-USER": true, "IN-NAME": true,
	"PROCESS-NAME": true, "PROCESS-PATH": true, "PROCESS-NAME-REGEX": true, "PROCESS-PATH-REGEX": true,
	"PROCESS-NAME-WILDCARD": true, "PROCESS-PATH-WILDCARD": true, "NETWORK": true,
}

// lineKind says how the text after the type is cut. Most types read `content[,target[,params...]]`; the two kinds
// below are the exceptions.
type lineKind uint8

const (
	// kindFields is the usual layout: content, target, then parameters, one field each.
	kindFields lineKind = iota
	// kindTargetOnly is MATCH: the only field is the target.
	kindTargetOnly
	// kindOpenContent are the types whose content may hold commas (a regular expression, a logic expression): the
	// target is the last field, nothing follows it, and everything before it is the content.
	kindOpenContent
)

var kindOf = map[string]lineKind{
	"MATCH": kindTargetOnly,
	"AND":   kindOpenContent, "OR": kindOpenContent, "NOT": kindOpenContent,
	"DOMAIN-REGEX": kindOpenContent, "PROCESS-NAME-REGEX": kindOpenContent, "PROCESS-PATH-REGEX": kindOpenContent,
}

// splitTrim cuts s at commas and drops the spaces around each piece (only spaces: a tab stays part of the field).
func splitTrim(s string) []string {
	f := strings.Split(s, ",")
	for i := range f {
		f[i] = strings.Trim(f[i], " ")
	}
	return f
}

// cutLine fills the type, content, target and parameters of a line `TYPE,content[,target][,params]` (withTarget) or of
// a part of a logic rule, which has no target. It checks nothing but the type; the caller judges what is missing.
func cutLine(s string, withTarget bool) (Rule, error) {
	head, rest, hasRest := strings.Cut(s, ",")
	r := Rule{Type: strings.ToUpper(strings.Trim(head, " "))}
	if !supported[r.Type] {
		return Rule{}, fmt.Errorf("unsupported type")
	}
	if !hasRest {
		return r, nil
	}
	switch kindOf[r.Type] {
	case kindTargetOnly:
		r.Target = splitTrim(rest)[0]
	case kindOpenContent:
		content := rest
		if withTarget {
			// The target starts after the last comma; with no comma there is no content in front of it.
			i := strings.LastIndexByte(rest, ',')
			content, r.Target = rest[:max(i, 0)], strings.Trim(rest[i+1:], " ")
		}
		r.Payload = strings.Join(splitTrim(content), ",")
	default:
		f := splitTrim(rest)
		r.Payload = f[0]
		f = f[1:]
		if withTarget && len(f) > 0 {
			r.Target, f = f[0], f[1:]
		}
		if len(f) > 0 {
			r.Params = f
		}
	}
	return r, nil
}

// maxLogicDepth bounds how deep AND / OR / NOT may nest. Each level re-cuts the rest of the expression, so the work grows with the
// depth times the length; real rules nest two or three levels.
const maxLogicDepth = 32

// parseFields reads one line (or one part of a logic rule) into a rule and judges it.
func parseFields(s string, withTarget bool, depth int) (Rule, error) {
	if depth > maxLogicDepth {
		return Rule{}, fmt.Errorf("logic rules nested too deep")
	}
	r, err := cutLine(s, withTarget)
	if err != nil {
		return Rule{}, err
	}
	if withTarget && r.Target == "" {
		return Rule{}, fmt.Errorf("no target")
	}
	if r.Type != "MATCH" && r.Payload == "" {
		return Rule{}, fmt.Errorf("no content")
	}
	switch r.Type {
	case "IP-CIDR", "IP-CIDR6", "IP-SUFFIX", "RULE-SET":
		for _, p := range r.Params {
			r.Src = r.Src || p == "src"
		}
		r.NoResolve = r.Src
		for _, p := range r.Params {
			r.NoResolve = r.NoResolve || p == "no-resolve"
		}
	case "SRC-IP-CIDR", "SRC-IP-SUFFIX":
		r.Src, r.NoResolve = true, true
	}
	if r.Type == "AND" || r.Type == "OR" || r.Type == "NOT" {
		kids, err := parseParts(r.Payload, depth)
		if err != nil {
			return Rule{}, err
		}
		if r.Type == "NOT" && len(kids) != 1 {
			return Rule{}, fmt.Errorf("NOT needs exactly one part")
		}
		if len(kids) == 0 {
			return Rule{}, fmt.Errorf("no parts")
		}
		r.Children = kids
	}
	return r, nil
}

// parseParts reads the parts of a logic payload `((A,x),(B,y))`: the top-level parenthesised groups inside the outer pair.
func parseParts(payload string, level int) ([]Rule, error) {
	if !strings.HasPrefix(payload, "(") || !strings.HasSuffix(payload, ")") {
		return nil, fmt.Errorf("payload format")
	}
	var kids []Rule
	depth, start := 0, 0
	for i := 0; i < len(payload); i++ {
		switch payload[i] {
		case '(':
			depth++
			if depth == 2 {
				start = i + 1
			}
		case ')':
			if depth == 0 {
				return nil, fmt.Errorf("unbalanced parentheses")
			}
			depth--
			if depth == 1 {
				k, err := parseFields(payload[start:i], false, level+1)
				if err != nil {
					return nil, err
				}
				if k.Type == "MATCH" {
					return nil, fmt.Errorf("MATCH inside a logic rule")
				}
				kids = append(kids, k)
			}
		}
	}
	if depth != 0 {
		return nil, fmt.Errorf("unbalanced parentheses")
	}
	return kids, nil
}
