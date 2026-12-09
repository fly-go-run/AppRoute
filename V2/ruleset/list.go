package ruleset

import (
	"sort"
	"strings"
)

// Shadowrocket / Surge rule lists. A `.list` line is `TYPE,value[,policy][,option...]`; a rule set's policy is the RULE-SET
// line's target, so the loader keeps `TYPE,value[,no-resolve]` and nothing else. The same reading feeds the loader and the
// add sheet's report (Analyze), so what the owner is told is what the kernel does.

// listTypes maps the list dialects' rule types to the classical types. A type that is not here is unsupported; GEOIP and
// IP-ASN are not, because the kernel carries no GeoIP or ASN database.
var listTypes = map[string]string{
	"DOMAIN": "DOMAIN", "DOMAIN-SUFFIX": "DOMAIN-SUFFIX", "DOMAIN-KEYWORD": "DOMAIN-KEYWORD", "DOMAIN-WILDCARD": "DOMAIN-WILDCARD",
	"IP-CIDR": "IP-CIDR", "IP-CIDR6": "IP-CIDR6",
	"PROCESS-NAME": "PROCESS-NAME", "DST-PORT": "DST-PORT", "DEST-PORT": "DST-PORT",
}

// listSourceTypes match the connection's source, which in AppRoute is its own synthetic address and port: kept out, reported.
var listSourceTypes = map[string]bool{"SRC-IP": true, "SRC-IP-CIDR": true, "SRC-PORT": true, "IN-PORT": true}

// listIPTypes are the types `no-resolve` means something for.
var listIPTypes = map[string]bool{"IP-CIDR": true, "IP-CIDR6": true}

type listOutcome int

const (
	listKept listOutcome = iota
	listComment
	listUnsupported   // a type or shape the kernel cannot run: left out
	listNotMeaningful // matches the source address or port: left out
)

// listLine is one line read as a list line.
type listLine struct {
	outcome        listOutcome
	entry          string // the classical entry kept
	policy         string // the embedded policy, upper-cased ("" = none)
	optionsDropped bool   // an option that has no effect here was removed (extended-matching, pre-matching, ...)
}

func classifyListLine(raw string) listLine {
	line := strings.TrimSpace(raw)
	if line == "" || line[0] == '#' || line[0] == ';' || strings.HasPrefix(line, "//") {
		return listLine{outcome: listComment}
	}
	fields := strings.Split(line, ",")
	for i := range fields {
		fields[i] = strings.TrimSpace(fields[i])
	}
	kind := strings.ToUpper(fields[0])
	if listSourceTypes[kind] {
		return listLine{outcome: listNotMeaningful}
	}
	mapped, ok := listTypes[kind]
	if !ok || len(fields) < 2 || fields[1] == "" {
		return listLine{outcome: listUnsupported}
	}
	out := listLine{outcome: listKept}
	entry := []string{mapped, fields[1]}
	for _, f := range fields[2:] {
		switch lower := strings.ToLower(f); {
		case lower == "no-resolve":
			if listIPTypes[mapped] {
				entry = append(entry, "no-resolve")
			}
		case lower == "extended-matching" || lower == "pre-matching" || lower == "force-remote-dns" || strings.Contains(f, "="):
			out.optionsDropped = true
		case f == "":
		case out.policy == "":
			out.policy = strings.ToUpper(f)
		default:
			out.optionsDropped = true
		}
	}
	out.entry = strings.Join(entry, ",")
	return out
}

// ListReport says what reading a list did: what was kept, which policies the lines carried and what was left out. It holds
// lines of a public list but never the list's address.
type ListReport struct {
	Entries        int      `json:"entries"`
	WithPolicy     int      `json:"withPolicy,omitempty"`
	Policies       []string `json:"policies,omitempty"` // distinct, upper-cased, sorted
	Unsupported    int      `json:"unsupported,omitempty"`
	NotMeaningful  int      `json:"notMeaningful,omitempty"`
	OptionsDropped int      `json:"optionsDropped,omitempty"`
	Samples        []string `json:"samples,omitempty"` // the first lines that were changed or left out
}

const listSampleCount = 5

// Analyze reads a whole list the way Load will.
func Analyze(text string) ListReport {
	var r ListReport
	policies := map[string]bool{}
	sample := func(line string) {
		if len(r.Samples) < listSampleCount {
			line = strings.TrimSpace(line)
			if len(line) > 120 {
				line = line[:120]
			}
			r.Samples = append(r.Samples, line)
		}
	}
	for _, raw := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		l := classifyListLine(raw)
		switch l.outcome {
		case listComment:
		case listKept:
			r.Entries++
			if l.policy != "" {
				r.WithPolicy++
				policies[l.policy] = true
				sample(raw)
			} else if l.optionsDropped {
				sample(raw)
			}
			if l.optionsDropped {
				r.OptionsDropped++
			}
		case listUnsupported:
			r.Unsupported++
			sample(raw)
		case listNotMeaningful:
			r.NotMeaningful++
			sample(raw)
		}
	}
	for p := range policies {
		r.Policies = append(r.Policies, p)
	}
	sort.Strings(r.Policies)
	return r
}
