package rule

import (
	"sort"
	"strings"
)

// Matcher finds the first rule of a compiled text that matches a connection. It is immutable and safe for concurrent
// use; the Sets it asks must be too.
type Matcher struct {
	rules  []Rule
	steps  []step
	stepAt []int32 // rule index -> index of the step that covers it
}

// minRun is the shortest stretch of same-kind rules that is worth an index; a shorter one is cheaper to test one by one.
const minRun = 4

type stepKind uint8

const (
	stSingle stepKind = iota
	stDomains
	stIPs
	stEqs
)

type step struct {
	kind   stepKind
	lo, hi int32 // rule indexes [lo, hi)
	single *node
	doms   *domainRun
	ips    *ipRun
	eqs    *eqRun
}

type nodeOp uint8

const (
	opLeaf nodeOp = iota
	opAnd
	opOr
	opNot
)

// node is one rule's condition: a leaf or a logic combination of nodes.
type node struct {
	op   nodeOp
	kids []node
	l    leaf
}

func (n *node) eval(m *Meta) bool {
	switch n.op {
	case opLeaf:
		return n.l.eval(m)
	case opAnd:
		for i := range n.kids {
			if !n.kids[i].eval(m) {
				return false
			}
		}
		return true
	case opOr:
		for i := range n.kids {
			if n.kids[i].eval(m) {
				return true
			}
		}
		return false
	default: // opNot
		return !n.kids[0].eval(m)
	}
}

func newNode(r *Rule, sets Sets) (node, error) {
	switch r.Type {
	case "AND", "OR", "NOT":
		n := node{op: map[string]nodeOp{"AND": opAnd, "OR": opOr, "NOT": opNot}[r.Type]}
		for i := range r.Children {
			k, err := newNode(&r.Children[i], sets)
			if err != nil {
				return node{}, err
			}
			n.kids = append(n.kids, k)
		}
		return n, nil
	}
	l, err := newLeaf(r, sets)
	return node{l: l}, err
}

// Compile parses text and builds the matcher. sets answers the RULE-SET rules (it may be nil when the text has none);
// a set that cannot be found, an unsupported type or an invalid content is an error naming the line.
func Compile(text string, sets Sets) (*Matcher, error) {
	rules, err := Parse(text)
	if err != nil {
		return nil, err
	}
	return CompileRules(rules, sets)
}

// CompileRules builds the matcher of already parsed rules.
func CompileRules(rules []Rule, sets Sets) (*Matcher, error) {
	mt := &Matcher{rules: rules, stepAt: make([]int32, len(rules))}
	nodes := make([]node, len(rules))
	for i := range rules {
		n, err := newNode(&rules[i], sets)
		if err != nil {
			return nil, &ParseError{Line: rules[i].Line, Msg: err.Error()}
		}
		nodes[i] = n
	}
	for lo := 0; lo < len(rules); {
		hi := lo + 1
		ck := classOf(&nodes[lo])
		for ck != (classKey{}) && hi < len(rules) && classOf(&nodes[hi]) == ck {
			hi++
		}
		var st step
		if hi-lo >= minRun {
			st = buildRun(ck, nodes[lo:hi], lo)
		} else {
			hi = lo + 1 // a short stretch is not an index: only the first rule becomes a step of its own
			st = step{kind: stSingle, single: &nodes[lo]}
		}
		st.lo, st.hi = int32(lo), int32(hi)
		for i := lo; i < hi; i++ {
			mt.stepAt[i] = int32(len(mt.steps))
		}
		mt.steps = append(mt.steps, st)
		lo = hi
	}
	return mt, nil
}

// Rules returns the parsed rules, in order. The slice is the matcher's own and must not be changed.
func (mt *Matcher) Rules() []Rule { return mt.rules }

// Next returns the index of the first rule at or after from that matches m, or -1.
func (mt *Matcher) Next(m *Meta, from int) int {
	if from < 0 {
		from = 0
	}
	if from >= len(mt.rules) {
		return -1
	}
	f := int32(from)
	for si := int(mt.stepAt[from]); si < len(mt.steps); si++ {
		st := &mt.steps[si]
		lo := max(f, st.lo)
		switch st.kind {
		case stSingle:
			if st.single.eval(m) {
				return int(lo)
			}
		case stDomains:
			if i := st.doms.next(m, lo); i >= 0 {
				return int(i)
			}
		case stIPs:
			if i := st.ips.next(m, lo); i >= 0 {
				return int(i)
			}
		case stEqs:
			if i := st.eqs.next(m, lo); i >= 0 {
				return int(i)
			}
		}
	}
	return -1
}

// classKey says which index a rule can join; runs are stretches of consecutive rules with the same key. A rule joins
// by its first condition (the rule itself, or the first part of an AND) when everything after that condition is free
// of side effects, so the index can find the candidates and the rest is checked on them alone.
type classKey struct {
	class class
	src   bool // clIP
	nores bool // clIP
}

type class uint8

const (
	clNone class = iota
	clDomain
	clIP
	clEq
)

// split returns the first condition of a rule and the conditions that must hold besides it (nil for a plain leaf).
func split(n *node) (*leaf, []node, bool) {
	switch {
	case n.op == opLeaf:
		return &n.l, nil, true
	case n.op == opAnd && len(n.kids) > 0 && n.kids[0].op == opLeaf:
		return &n.kids[0].l, n.kids[1:], true
	}
	return nil, nil, false
}

// pure reports whether evaluating the nodes can have no effect besides the answer: no lookup of the destination and no
// question to a rule set (which may look it up).
func pure(ns []node) bool {
	for i := range ns {
		n := &ns[i]
		if n.op != opLeaf {
			if !pure(n.kids) {
				return false
			}
			continue
		}
		switch n.l.kind {
		case kSet:
			return false
		case kIPCIDR, kIPSuffix:
			if !n.l.nores {
				return false
			}
		}
	}
	return true
}

func classOf(n *node) classKey {
	l, rest, ok := split(n)
	if !ok || !pure(rest) {
		return classKey{}
	}
	switch l.kind {
	case kDomain, kSuffix, kKeyword, kDomainRegex, kWildcard:
		return classKey{class: clDomain}
	case kIPCIDR:
		return classKey{class: clIP, src: l.src, nores: l.nores}
	case kEq, kEqFold:
		return classKey{class: clEq}
	}
	return classKey{}
}

func buildRun(ck classKey, nodes []node, base int) step {
	res := residuals{base: int32(base), rest: make([][]node, len(nodes))}
	for i := range nodes {
		_, res.rest[i], _ = split(&nodes[i])
	}
	switch ck.class {
	case clDomain:
		return step{kind: stDomains, doms: newDomainRun(nodes, base, res)}
	case clIP:
		return step{kind: stIPs, ips: newIPRun(ck, nodes, base, res)}
	default:
		return step{kind: stEqs, eqs: newEqRun(nodes, base, res)}
	}
}

// residuals holds, per rule of a run, the conditions that must hold besides the one the index answers.
type residuals struct {
	base int32
	rest [][]node
}

func (r *residuals) ok(idx int32, m *Meta) bool {
	rest := r.rest[idx-r.base]
	for i := range rest {
		if !rest[i].eval(m) {
			return false
		}
	}
	return true
}

// firstOK returns the first rule of the ascending list that is at least from, below limit (when limit >= 0) and whose
// other conditions hold, or -1.
func (r *residuals) firstOK(list []int32, from, limit int32, m *Meta) int32 {
	for _, v := range list {
		if v < from {
			continue
		}
		if limit >= 0 && v >= limit {
			return -1
		}
		if r.ok(v, m) {
			return v
		}
	}
	return -1
}

// ---- domains: exact names and suffixes in hash tables, the rest tested in order ----

type domainRun struct {
	keywords *keywordIndex
	res      residuals
	exact    map[string][]int32
	suffix   map[string][]int32
	slow     []slowRule // keyword, regular expression, wildcard
}

type slowRule struct {
	idx int32
	l   *leaf
}

func newDomainRun(nodes []node, base int, res residuals) *domainRun {
	d := &domainRun{res: res, exact: map[string][]int32{}, suffix: map[string][]int32{}}
	for i := range nodes {
		l, _, _ := split(&nodes[i])
		idx := int32(base + i)
		switch l.kind {
		case kDomain:
			d.exact[l.s] = append(d.exact[l.s], idx)
		case kSuffix:
			d.suffix[l.s] = append(d.suffix[l.s], idx)
		default:
			d.slow = append(d.slow, slowRule{idx, l})
		}
	}
	if rustKeywords {
		d.keywords = indexKeywords(d.slow)
	}
	return d
}

func (d *domainRun) next(m *Meta, from int32) int32 {
	host := m.Domain
	best := int32(-1)
	if len(d.exact) > 0 {
		best = d.res.firstOK(d.exact[host], from, -1, m)
	}
	if len(d.suffix) > 0 {
		// The name itself and every part of it after a dot are the candidate suffixes.
		for tail := host; ; {
			if i := d.res.firstOK(d.suffix[tail], from, best, m); i >= 0 {
				best = i
			}
			k := strings.IndexByte(tail, '.')
			if k < 0 {
				break
			}
			tail = tail[k+1:]
		}
	}
	slow := d.slow
	if rustKeywords && d.keywords != nil {
		start := 0
		if from > slow[0].idx {
			start = sort.Search(len(slow), func(i int) bool { return slow[i].idx >= from })
		}
		i := d.keywords.next(host, start)
		if i < 0 || (best >= 0 && slow[i].idx >= best) {
			return best
		}
		if d.res.ok(slow[i].idx, m) {
			return slow[i].idx
		}
		// An AND rejected the earliest candidate. Scan the remaining rules
		// once instead of re-running the automaton for each rejected hit.
		slow = slow[i+1:]
	}
	for i := range slow {
		s := &slow[i]
		if s.idx < from {
			continue
		}
		if best >= 0 && s.idx >= best {
			break
		}
		if s.l.eval(m) && d.res.ok(s.idx, m) {
			return s.idx
		}
	}
	return best
}

// ---- addresses: one hash table per prefix length ----

type ipRun struct {
	res        residuals
	src, nores bool
	tabs       []ipTab
}

type ipTab struct {
	v4   bool
	bits int // significant bits in the 16-byte form (96 + the prefix length for IPv4)
	m    map[[16]byte][]int32
}

func mask16(a [16]byte, bits int) [16]byte {
	for i := bits / 8; i < 16; i++ {
		if i == bits/8 && bits%8 != 0 {
			a[i] &= 0xff << (8 - bits%8)
		} else {
			a[i] = 0
		}
	}
	return a
}

func newIPRun(ck classKey, nodes []node, base int, res residuals) *ipRun {
	r := &ipRun{res: res, src: ck.src, nores: ck.nores}
	for i := range nodes {
		l, _, _ := split(&nodes[i])
		p := l.pfx
		v4 := p.Addr().Is4()
		bits := p.Bits()
		if v4 {
			bits += 96
		}
		key := mask16(p.Addr().As16(), bits)
		var tab *ipTab
		for t := range r.tabs {
			if r.tabs[t].v4 == v4 && r.tabs[t].bits == bits {
				tab = &r.tabs[t]
			}
		}
		if tab == nil {
			r.tabs = append(r.tabs, ipTab{v4: v4, bits: bits, m: map[[16]byte][]int32{}})
			tab = &r.tabs[len(r.tabs)-1]
		}
		tab.m[key] = append(tab.m[key], int32(base+i))
	}
	return r
}

func (r *ipRun) next(m *Meta, from int32) int32 {
	if !r.nores && !r.src {
		m.ResolveIP()
	}
	ip := m.DstIP
	if r.src {
		ip = m.SrcIP
	}
	if !ip.IsValid() {
		return -1
	}
	v4 := ip.Is4()
	a := ip.As16()
	best := int32(-1)
	for t := range r.tabs {
		tab := &r.tabs[t]
		if tab.v4 != v4 {
			continue
		}
		if i := r.res.firstOK(tab.m[mask16(a, tab.bits)], from, best, m); i >= 0 {
			best = i
		}
	}
	return best
}

// ---- exact strings (user, inbound name, inbound type, process): one hash table per field ----

type eqRun struct {
	res  residuals
	tabs []eqTab
}

type eqTab struct {
	f    field
	fold bool
	m    map[string][]int32 // exact value, or (fold) the ASCII value in lower case
	// all lists every entry in rule order; it is what a value that cannot be folded in place is tested against.
	all []eqEntry
	// odd lists the entries whose text is not ASCII (fold only): the table cannot hold them.
	odd []eqEntry
}

type eqEntry struct {
	idx int32
	val string
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func newEqRun(nodes []node, base int, res residuals) *eqRun {
	r := &eqRun{res: res}
	for i := range nodes {
		l, _, _ := split(&nodes[i])
		fold := l.kind == kEqFold
		var tab *eqTab
		for t := range r.tabs {
			if r.tabs[t].f == l.f && r.tabs[t].fold == fold {
				tab = &r.tabs[t]
			}
		}
		if tab == nil {
			r.tabs = append(r.tabs, eqTab{f: l.f, fold: fold, m: map[string][]int32{}})
			tab = &r.tabs[len(r.tabs)-1]
		}
		idx := int32(base + i)
		for _, v := range l.list {
			tab.all = append(tab.all, eqEntry{idx, v})
			switch {
			case !fold:
				tab.m[v] = append(tab.m[v], idx)
			case isASCII(v):
				k := strings.ToLower(v)
				tab.m[k] = append(tab.m[k], idx)
			default:
				tab.odd = append(tab.odd, eqEntry{idx, v})
			}
		}
	}
	return r
}

func (r *eqRun) next(m *Meta, from int32) int32 {
	best := int32(-1)
	for t := range r.tabs {
		tab := &r.tabs[t]
		v := m.field(tab.f)
		if v == "" {
			continue
		}
		if !tab.fold {
			if i := r.res.firstOK(tab.m[v], from, best, m); i >= 0 {
				best = i
			}
			continue
		}
		var buf [512]byte
		if len(v) <= len(buf) && isASCII(v) {
			for i := 0; i < len(v); i++ {
				c := v[i]
				if 'A' <= c && c <= 'Z' {
					c += 'a' - 'A'
				}
				buf[i] = c
			}
			if i := r.res.firstOK(tab.m[string(buf[:len(v)])], from, best, m); i >= 0 { // no allocation for a map key built this way
				best = i
			}
			for _, e := range tab.odd {
				if e.idx >= from && (best < 0 || e.idx < best) && strings.EqualFold(v, e.val) && r.res.ok(e.idx, m) {
					best = e.idx
				}
			}
			continue
		}
		for _, e := range tab.all { // ascending by rule index
			if e.idx >= from && (best < 0 || e.idx < best) && strings.EqualFold(v, e.val) && r.res.ok(e.idx, m) {
				best = e.idx
				break
			}
		}
	}
	return best
}

// Stats counts how the rules were compiled: rules tested one by one, and the rules held by each kind of index (a
// diagnostic and a test aid).
type Stats struct{ Rules, Single, Domains, IPs, Strings int }

// Stats reports how the matcher is organised.
func (mt *Matcher) Stats() Stats {
	st := Stats{Rules: len(mt.rules)}
	for _, s := range mt.steps {
		n := int(s.hi - s.lo)
		switch s.kind {
		case stSingle:
			st.Single += n
		case stDomains:
			st.Domains += n
		case stIPs:
			st.IPs += n
		case stEqs:
			st.Strings += n
		}
	}
	return st
}
