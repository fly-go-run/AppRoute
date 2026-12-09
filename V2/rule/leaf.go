package rule

import (
	"fmt"
	"github.com/dlclark/regexp2"
	"log"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Set answers RULE-SET rules. The caller owns the data (download, cache, refresh); the matcher only asks. A set whose
// entries are addresses calls m.ResolveIP() itself before it reads m.DstIP, which a no-resolve rule turns into a no-op.
// Sets are asked from any goroutine and must not keep the Meta.
type Set interface {
	Match(m *Meta) bool
}

// Sets finds the set of a RULE-SET rule by name when the matcher is compiled.
type Sets interface {
	Lookup(name string) (Set, bool)
}

type leafKind uint8

const (
	kDomain leafKind = iota + 1
	kSuffix
	kKeyword
	kDomainRegex
	kWildcard
	kIPCIDR
	kIPSuffix
	kPort
	kEq // one of several strings equals a Meta field
	kEqFold
	kFieldRegex
	kFieldWildcard
	kNetwork
	kSet
	kMatch
)

// field names a string field of Meta.
type field uint8

const (
	fInUser field = iota + 1
	fInName
	fInType
	fProcess
	fProcessPath
)

func (m *Meta) field(f field) string {
	switch f {
	case fInUser:
		return m.InUser
	case fInName:
		return m.InName
	case fInType:
		return m.InType
	case fProcess:
		return m.Process
	default:
		return m.ProcessPath
	}
}

// portField selects the port a port rule reads.
type portField uint8

const (
	pDst portField = iota + 1
	pSrc
	pIn
)

type portRange struct{ lo, hi uint16 }

type leaf struct {
	kind  leafKind
	f     field
	pf    portField
	s     string   // domain, keyword (lower case), wildcard pattern (lower case)
	dot   string   // "." + suffix
	list  []string // kEq values
	re    *regexp2.Regexp
	reLog *reTimeout // set with re
	pfx   netip.Prefix
	ports []portRange
	net   Network
	set   Set
	nores bool // never resolve (also set for the source address)
	src   bool
}

// The proxy engine compares the connection's name as it is and the rule's text in lower case, so a name with capitals
// matches no domain rule; the process rules are the ones that ignore case.

func (l *leaf) eval(m *Meta) bool {
	switch l.kind {
	case kMatch:
		return true
	case kDomain:
		return m.Domain == l.s
	case kSuffix:
		return m.Domain == l.s || strings.HasSuffix(m.Domain, l.dot)
	case kKeyword:
		return strings.Contains(m.Domain, l.s)
	case kDomainRegex:
		return reMatch(l.re, l.reLog, m.Domain)
	case kWildcard:
		return wildcard(l.s, m.Domain, false)
	case kIPCIDR:
		return l.cidrMatch(m)
	case kIPSuffix:
		ip := l.address(m)
		return suffixBits(l.pfx.Addr(), ip, l.pfx.Bits())
	case kPort:
		return inPorts(l.ports, m.port(l.pf))
	case kEq:
		v := m.field(l.f)
		for _, s := range l.list {
			if s == v {
				return true
			}
		}
		return false
	case kEqFold:
		v := m.field(l.f)
		for _, s := range l.list {
			if strings.EqualFold(v, s) {
				return true
			}
		}
		return false
	case kFieldRegex:
		return reMatch(l.re, l.reLog, m.field(l.f))
	case kFieldWildcard:
		v := m.field(l.f)
		if !isASCII(v) {
			return wildcard(l.s, strings.ToLower(v), false)
		}
		return wildcard(l.s, v, true) // the pattern is already lower case; folding in place keeps the match free of allocations
	case kNetwork:
		return m.Network == l.net
	case kSet:
		return l.evalSet(m)
	}
	return false
}

// runePool holds the rune buffers regexp2 works on (it converts a string to runes itself, which allocates every call).
var runePool = sync.Pool{New: func() any { b := make([]rune, 0, 256); return &b }}

// regexTimeout bounds one match: a pattern with nested repetition can take exponential time on a name that almost
// matches, and it would stall the flow (and the rule matching behind it) that asked.
const regexTimeout = 100 * time.Millisecond

// reTimeout says once, for one rule, that its pattern ran out of time (the name is not logged here: the flow log has it).
type reTimeout struct {
	once         sync.Once
	typ, pattern string
}

func (t *reTimeout) note() {
	t.once.Do(func() {
		log.Printf("[V2] rule %s %q ran longer than %v on a name and counts as no match", t.typ, t.pattern, regexTimeout)
	})
}

// compileRegex builds the pattern of a regular-expression rule with the time limit.
func compileRegex(l *leaf, r *Rule) error {
	re, err := regexp2.Compile(r.Payload, regexp2.IgnoreCase)
	if err != nil {
		return err
	}
	re.MatchTimeout = regexTimeout
	l.re, l.reLog = re, &reTimeout{typ: r.Type, pattern: r.Payload}
	return nil
}

// reMatch asks a regular expression the way the proxy engine does: a match error is no match, and the only error left
// is the time limit. The string becomes runes exactly as []rune(s) would make them, in a pooled buffer.
func reMatch(re *regexp2.Regexp, note *reTimeout, s string) bool {
	bp := runePool.Get().(*[]rune)
	rs := (*bp)[:0]
	for _, r := range s {
		rs = append(rs, r)
	}
	ok, err := re.MatchRunes(rs)
	if err != nil {
		note.note()
	}
	*bp = rs[:0]
	runePool.Put(bp)
	return ok
}

// address is the address an IP rule judges; a destination is looked up first unless the rule forbids it.
func (l *leaf) address(m *Meta) netip.Addr {
	if l.src {
		return m.SrcIP
	}
	if !l.nores {
		m.ResolveIP()
	}
	return m.DstIP
}

func (l *leaf) cidrMatch(m *Meta) bool {
	ip := l.address(m)
	return ip.IsValid() && l.pfx.Contains(ip.WithZone(""))
}

func (m *Meta) port(pf portField) uint16 {
	switch pf {
	case pSrc:
		return m.SrcPort
	case pIn:
		return m.InPort
	default:
		return m.DstPort
	}
}

func inPorts(rs []portRange, p uint16) bool {
	for _, r := range rs {
		if r.lo <= p && p <= r.hi {
			return true
		}
	}
	return false
}

func (l *leaf) evalSet(m *Meta) bool {
	prev, prevSwap := m.noResolve, m.swapped
	if l.src {
		m.SrcIP, m.DstIP = m.DstIP, m.SrcIP
		m.SrcPort, m.DstPort = m.DstPort, m.SrcPort
		m.swapped = !m.swapped
	}
	if l.nores {
		m.noResolve = true
	}
	ok := l.set.Match(m)
	m.noResolve = prev
	if l.src {
		m.SrcIP, m.DstIP = m.DstIP, m.SrcIP
		m.SrcPort, m.DstPort = m.DstPort, m.SrcPort
		m.swapped = prevSwap
	}
	return ok
}

// suffixBits reports whether the last bits bits of ip equal those of base; the two must be of the same length.
func suffixBits(base, ip netip.Addr, bits int) bool {
	if !ip.IsValid() || base.Is4() != ip.Is4() {
		return false
	}
	a, b := base.As16(), ip.As16()
	for i := 15; i >= 0 && bits > 0; i-- {
		n := min(bits, 8)
		mask := byte(0xff) >> (8 - n)
		if a[i]&mask != b[i]&mask {
			return false
		}
		bits -= n
	}
	return true
}

// wildcard matches s against a pattern in which * stands for any run of characters (possibly none) and ? for exactly one
// byte; with fold the ASCII capitals of s count as lower case. Backtracking is limited to the last *, so it is linear in practice.
func wildcard(pattern, s string, fold bool) bool {
	if pattern == "" {
		return s == ""
	}
	p, i := 0, 0
	star, mark := -1, 0
	for i < len(s) {
		c := s[i]
		if fold && 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, i
			p++
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == c):
			p++
			i++
		case star >= 0:
			mark++
			p, i = star+1, mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

// maxPortRanges bounds a port list. inPorts walks the list for every flow a rule sees, so the bound keeps that walk
// short; 32 is far above any list written by hand (the usual one is a handful of ports and one range), and a longer
// list belongs in a rule set.
const maxPortRanges = 32

// parsePorts reads a port list: `80`, `1000-2000`, or several of them joined with `/` or `,`. A range may be written
// from either end (`90-80` is `80-90`), spaces and square brackets around a number are ignored, empty pieces are
// skipped, and ranges that overlap are kept as they are.
func parsePorts(payload string) ([]portRange, error) {
	if strings.TrimSpace(payload) == "*" {
		return nil, fmt.Errorf("no ports") // "any port" is written by leaving the rule out, not as a list
	}
	var pieces []string
	for _, p := range strings.FieldsFunc(payload, func(r rune) bool { return r == '/' || r == ',' }) {
		if p = strings.TrimSpace(p); p != "" {
			pieces = append(pieces, p)
		}
	}
	if len(pieces) == 0 {
		return nil, fmt.Errorf("no ports")
	}
	if len(pieces) > maxPortRanges {
		return nil, fmt.Errorf("too many ranges")
	}
	out := make([]portRange, 0, len(pieces))
	for _, p := range pieces {
		loText, hiText, isRange := strings.Cut(p, "-")
		if strings.Contains(hiText, "-") {
			return nil, fmt.Errorf("invalid port range")
		}
		lo, err := portNumber(loText)
		if err != nil {
			return nil, err
		}
		hi := lo
		if isRange {
			if hi, err = portNumber(hiText); err != nil {
				return nil, err
			}
		}
		out = append(out, portRange{min(lo, hi), max(lo, hi)})
	}
	return out, nil
}

// portNumber reads one decimal port (0-65535); only digits count, and the brackets and spaces around them are dropped.
func portNumber(s string) (uint16, error) {
	n, err := strconv.ParseUint(strings.Trim(s, "[ ]"), 10, 16)
	if err != nil {
		return 0, fmt.Errorf("invalid port")
	}
	return uint16(n), nil
}

// splitNames reads a list written with / ; no part may be empty.
func splitNames(payload string) ([]string, error) {
	parts := strings.Split(payload, "/")
	for i, p := range parts {
		parts[i] = strings.TrimSpace(p)
		if parts[i] == "" {
			return nil, fmt.Errorf("empty name")
		}
	}
	return parts, nil
}

// newLeaf builds the leaf of a rule that is not a logic rule.
func newLeaf(r *Rule, sets Sets) (leaf, error) {
	l := leaf{nores: r.NoResolve, src: r.Src}
	var err error
	switch r.Type {
	case "MATCH":
		l.kind = kMatch
	case "DOMAIN":
		l.kind, l.s = kDomain, strings.ToLower(r.Payload)
	case "DOMAIN-SUFFIX":
		l.kind, l.s = kSuffix, strings.ToLower(r.Payload)
		l.dot = "." + l.s
	case "DOMAIN-KEYWORD":
		l.kind, l.s = kKeyword, strings.ToLower(r.Payload)
	case "DOMAIN-REGEX":
		l.kind = kDomainRegex
		err = compileRegex(&l, r)
	case "DOMAIN-WILDCARD":
		l.kind, l.s = kWildcard, strings.ToLower(r.Payload)
	case "IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR":
		l.kind = kIPCIDR
		l.pfx, err = netip.ParsePrefix(r.Payload)
	case "IP-SUFFIX", "SRC-IP-SUFFIX":
		l.kind = kIPSuffix
		l.pfx, err = netip.ParsePrefix(r.Payload)
	case "DST-PORT", "SRC-PORT", "IN-PORT":
		l.kind = kPort
		l.pf = map[string]portField{"DST-PORT": pDst, "SRC-PORT": pSrc, "IN-PORT": pIn}[r.Type]
		l.ports, err = parsePorts(r.Payload)
	case "IN-USER", "IN-NAME":
		l.kind = kEq
		l.f = map[string]field{"IN-USER": fInUser, "IN-NAME": fInName}[r.Type]
		l.list, err = splitNames(r.Payload)
	case "IN-TYPE":
		l.kind, l.f = kEq, fInType
		var names []string
		if names, err = splitNames(r.Payload); err == nil {
			for _, n := range names {
				// SOCKS stands for both versions.
				if n = strings.ToUpper(n); n == "SOCKS" {
					l.list = append(l.list, "SOCKS4", "SOCKS5")
				} else {
					l.list = append(l.list, n)
				}
			}
		}
	case "PROCESS-NAME", "PROCESS-PATH":
		l.kind, l.f, l.list = kEqFold, fProcess, []string{r.Payload}
		if r.Type == "PROCESS-PATH" {
			l.f = fProcessPath
		}
	case "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX":
		l.kind, l.f = kFieldRegex, fProcess
		if r.Type == "PROCESS-PATH-REGEX" {
			l.f = fProcessPath
		}
		err = compileRegex(&l, r)
	case "PROCESS-NAME-WILDCARD", "PROCESS-PATH-WILDCARD":
		l.kind, l.s, l.f = kFieldWildcard, strings.ToLower(r.Payload), fProcess
		if r.Type == "PROCESS-PATH-WILDCARD" {
			l.f = fProcessPath
		}
	case "NETWORK":
		l.kind = kNetwork
		switch strings.ToUpper(r.Payload) {
		case "TCP":
			l.net = TCP
		case "UDP":
			l.net = UDP
		default:
			err = fmt.Errorf("unknown network")
		}
	case "RULE-SET":
		l.kind = kSet
		var ok bool
		if sets != nil {
			l.set, ok = sets.Lookup(r.Payload)
		}
		if !ok {
			return l, fmt.Errorf("rule set not available")
		}
	default:
		return l, fmt.Errorf("unsupported type")
	}
	if err != nil {
		return l, fmt.Errorf("invalid content")
	}
	return l, nil
}
