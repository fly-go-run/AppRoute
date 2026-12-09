package engine

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	V2S "github.com/fly-go-run/AppRoute/V2/ruleset"
)

// Reading a rule set the owner is about to add by address (RS1): download it once, work out what it is and how many entries it
// holds, and say so without adding anything. The reasons are fixed sentences that quote neither the address nor the content.

var (
	errProbeHTML         = errors.New("the address returned a web page, not a rule set")
	errProbeEmpty        = errors.New("the rule set has no usable entries")
	errProbeUnrecognised = errors.New("the content is not a rule set of the chosen type")
	errProbeTooMany      = errors.New("the rule set has too many entries")
	errProbeMixed        = errListMixed
	errProbeExternal     = errors.New("the rule set has rules that need external data")
	errProbeAddress      = errors.New("the address is not a web address")
	errProbeNotRunning   = errors.New("the core is not running")
)

// RuleSetProbe is the reading of a downloaded rule set.
type RuleSetProbe struct {
	Format   string `json:"format"`   // yaml | text | mrs | list
	Behavior string `json:"behavior"` // domain | ipcidr | classical
	Entries  int    `json:"entries"`
	Skipped  int    `json:"skipped,omitempty"`
	// Policy is the one policy a list's lines carry (upper-cased), "" when none.
	Policy string      `json:"policy,omitempty"`
	List   *ListReport `json:"list,omitempty"`
}

// ProbeRuleSet downloads rawURL the way the rule-set updates do (through the hidden update group of the running core) and
// reads it. behavior and format are the owner's corrections ("" = detect). It changes no state.
func ProbeRuleSet(rawURL, behavior, format string) (*RuleSetProbe, error) {
	if u, err := url.Parse(rawURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || len(rawURL) > 4096 {
		return nil, errProbeAddress
	}
	mu.Lock()
	up := running.Load()
	mu.Unlock()
	if !up {
		return nil, errProbeNotRunning
	}
	buf, err := fetchRuleSet(rawURL, downloadProxy(), ruleSetSizeLimit)
	if err != nil {
		return nil, errors.New(downloadReason(err))
	}
	u, _ := url.Parse(rawURL)
	return probeRuleSetBytes(buf, behavior, format, u.Path)
}

// fetchRuleSet downloads one rule set through proxy ("" = direct); a body over limit bytes is an error.
func fetchRuleSet(rawURL, proxy string, limit int64) ([]byte, error) {
	return downloadBytes(context.Background(), rawURL, proxy, limit, nil)
}

var zstdMagic = []byte{0x28, 0xB5, 0x2F, 0xFD}

// probeRuleSetBytes is ProbeRuleSet after the download. path is the address's path, a hint for the list format only.
func probeRuleSetBytes(buf []byte, behavior, format, path string) (*RuleSetProbe, error) {
	buf = bytes.TrimPrefix(buf, []byte("\xef\xbb\xbf"))
	if len(contentLines(string(buf))) == 0 && !bytes.HasPrefix(buf, zstdMagic) {
		return nil, errProbeEmpty
	}
	head := strings.ToLower(string(bytes.TrimSpace(buf[:min(len(buf), 64)])))
	if !bytes.HasPrefix(buf, zstdMagic) && (strings.HasPrefix(head, "<") || strings.HasPrefix(head, "{")) {
		return nil, errProbeHTML
	}

	probe := &RuleSetProbe{Format: format, Behavior: behavior}
	var lines []string
	if bytes.HasPrefix(buf, zstdMagic) {
		if probe.Format == "" {
			probe.Format = formatMRS
		}
	} else {
		lines = contentLines(string(buf))
		if probe.Format == "" {
			probe.Format = detectTextFormat(string(buf), lines, path)
		}
	}
	if probe.Format == formatMRS {
		return probeMRS(buf, probe)
	}
	if probe.Behavior == "" {
		probe.Behavior = detectBehavior(entriesOf(lines, probe.Format))
		if probe.Behavior == "" {
			return nil, errProbeUnrecognised
		}
	}
	def := ruleSetDef{Behavior: probe.Behavior, Format: probe.Format}
	if probe.Format == formatList && probe.Behavior != behaviorClassical {
		return nil, errProbeUnrecognised
	}
	set, err := loadRuleSetBytes(buf, def)
	if err != nil {
		if errors.Is(err, V2S.ErrEmpty) && probe.Behavior != behaviorClassical {
			return nil, errProbeUnrecognised
		}
		return nil, probeReason(err)
	}
	count := set.Count()
	probe.Entries, probe.Skipped = count, set.Skipped()
	if probe.Format == formatList {
		report := AnalyzeList(string(buf))
		if len(report.Policies) > 1 {
			return nil, errProbeMixed
		}
		if len(report.Policies) == 1 {
			probe.Policy = report.Policies[0]
		}
		probe.List = &report
	} else if count*2 < len(entriesOf(lines, probe.Format)) && probe.Behavior != behaviorClassical {
		// Most lines were not entries of this type: the file is something else, or the type is wrong.
		return nil, errProbeUnrecognised
	}
	return probe, nil
}

func probeMRS(buf []byte, probe *RuleSetProbe) (*RuleSetProbe, error) {
	candidates := []string{behaviorDomain, behaviorIPCIDR}
	if probe.Behavior != "" {
		candidates = []string{probe.Behavior}
	}
	var last error = errProbeUnrecognised
	for _, b := range candidates {
		if b == behaviorClassical {
			continue
		}
		count, err := countRuleSetBytes(buf, ruleSetDef{Behavior: b, Format: formatMRS})
		if err == nil {
			probe.Behavior, probe.Entries = b, count
			return probe, nil
		}
		if last = probeReason(err); errors.Is(last, errProbeTooMany) {
			return nil, last
		}
	}
	return nil, last
}

func probeReason(err error) error {
	switch {
	case errors.Is(err, V2S.ErrTooMany):
		return errProbeTooMany
	case errors.Is(err, V2S.ErrEmpty):
		return errProbeEmpty
	case errors.Is(err, errListMixed):
		return errProbeMixed
	}
	return errProbeUnrecognised
}

// contentLines are the lines that are neither blank nor comments.
func contentLines(text string) []string {
	var out []string
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' || line[0] == ';' || strings.HasPrefix(line, "//") {
			continue
		}
		out = append(out, line)
	}
	return out
}

// detectTextFormat: a `payload:` (or `rules:`) key is mihomo YAML; classical lines are a list when the path says so or a line
// has something only the list reading removes, else plain text.
func detectTextFormat(text string, lines []string, path string) string {
	for _, l := range lines {
		if l == "payload:" || l == "rules:" || strings.HasPrefix(l, "payload:") {
			return formatYAML
		}
	}
	classical := 0
	for _, l := range lines {
		if classicalLine.MatchString(l) {
			classical++
		}
	}
	if classical == 0 || classical*2 < len(lines) {
		return formatText
	}
	if strings.HasSuffix(strings.ToLower(path), ".list") {
		return formatList
	}
	r := AnalyzeList(text)
	if r.WithPolicy > 0 || r.Unsupported > 0 || r.NotMeaningful > 0 || r.OptionsDropped > 0 {
		return formatList
	}
	return formatText
}

var classicalLine = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*,`)

// entriesOf are the payload entries of a yaml set (`- 'x'` lines) or the content lines themselves.
func entriesOf(lines []string, format string) []string {
	if format != formatYAML {
		return lines
	}
	var out []string
	for _, l := range lines {
		if strings.HasPrefix(l, "-") {
			e := strings.TrimSpace(strings.TrimPrefix(l, "-"))
			e = strings.Trim(e, `'"`)
			if e != "" {
				out = append(out, e)
			}
		}
	}
	return out
}

// detectBehavior reads the first entries: classical lines start with a rule type, an IP set holds only addresses and
// prefixes, a domain set the rest. A set that is none of them clearly (less than 90 % of the sample) is not recognised.
func detectBehavior(entries []string) string {
	var classical, cidr, domain, n int
	for _, e := range entries {
		if n++; n > 500 {
			break
		}
		switch {
		case classicalLine.MatchString(e):
			classical++
		case isCIDREntry(e):
			cidr++
		default:
			domain++
		}
	}
	total := classical + cidr + domain
	switch {
	case total == 0:
		return ""
	case classical*10 >= total*9:
		return behaviorClassical
	case cidr*10 >= total*9:
		return behaviorIPCIDR
	case domain*10 >= total*9:
		return behaviorDomain
	}
	return ""
}

func isCIDREntry(e string) bool {
	if _, err := netip.ParsePrefix(e); err == nil {
		return true
	}
	_, err := netip.ParseAddr(e)
	return err == nil
}
