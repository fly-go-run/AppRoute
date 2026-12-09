package ruleset

import (
	"math"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
	"unsafe"

	"github.com/fly-go-run/AppRoute/V2/rule"
)

// Domain sets.
//
// An entry is a name in one of these forms (lower case; capitals in a pattern are folded):
//
//	www.example.com    exactly that name
//	*.example.com      one label in that place (also in the middle: a.*.example.com)
//	.example.com       any name below example.com, not example.com itself
//	+.example.com      example.com and any name below it
//
// The names are stored reversed (the way a suffix match walks them) in a trie laid out level by level, which is also the shape
// of the mrs file's body, so one structure serves a text set and an mrs set. Child c of the label at index i is node i+1:
// nodes are numbered in the order their incoming labels are stored, the root being node 0, and a node's labels are the stretch
// labels[lo:lo+deg[n]] in ascending byte order, where lo is found from base (the first label of every 16th node) and the
// degrees of the nodes before n within its group of 16: 1.25 bytes a node, not the 4 of a table of positions. A key ends at a
// node whose leaf bit is set.

const (
	starLabel = '*' // one whole label
	plusLabel = '+' // "everything below", always the last byte of a reversed key (the first label of the name)
	// maxStarDepth bounds the nesting of wildcard branches a lookup follows. A real set has a few; a crafted mrs file must not
	// be able to grow the call stack with it.
	maxStarDepth = 64
)

type domainTrie struct {
	labels []byte
	deg    []uint8  // number of labels of each node
	base   []uint32 // index in labels of the first label of nodes 0, 16, 32, ...
	leaves []uint64 // bit n: a key ends at node n
	count  int
	skip   int
}

func (t *domainTrie) Count() int   { return t.count }
func (t *domainTrie) Skipped() int { return t.skip }

// span is the stretch of labels of node n.
func (t *domainTrie) span(n uint32) (lo, hi uint32) {
	lo = t.base[n>>4]
	for _, d := range t.deg[n&^15 : n] {
		lo += uint32(d)
	}
	return lo, lo + uint32(t.deg[n])
}

// newTrie builds the compact form from the label list and the index of each node's first label (len = nodes + 1, the last one
// the number of labels). A node with more than 255 labels (every byte value in one place) is not a domain set.
func newTrie(labels []byte, starts []uint32, leaves []uint64) (*domainTrie, error) {
	nodes := len(starts) - 1
	t := &domainTrie{labels: labels, leaves: leaves, deg: make([]uint8, nodes), base: make([]uint32, (nodes+15)/16)}
	for n := 0; n < nodes; n++ {
		d := starts[n+1] - starts[n]
		if d > 255 || starts[n+1] < starts[n] {
			return nil, ErrInvalid
		}
		t.deg[n] = uint8(d)
		if n&15 == 0 {
			t.base[n>>4] = starts[n]
		}
	}
	return t, nil
}

func (t *domainTrie) leaf(n uint32) bool {
	w := n >> 6
	return int(w) < len(t.leaves) && t.leaves[w]>>(n&63)&1 != 0
}

// Match asks the set about the name the connection is for; a bare address has none and never matches.
func (t *domainTrie) Match(m *rule.Meta) bool { return t.has(m.Domain) }

func (t *domainTrie) has(domain string) bool {
	if domain == "" || len(t.deg) == 0 {
		return false
	}
	key, rev := domain, true
	for i := 0; i < len(domain); i++ {
		if domain[i] >= utf8.RuneSelf {
			// Stored keys reverse a name by characters, which equals reversing its bytes only for ASCII.
			key, rev = reverseRunes(strings.ToLower(domain)), false
			break
		}
	}
	return t.walk(0, 0, key, rev, 0)
}

// at is the i-th byte of the reversed, lower-case name.
func at(key string, rev bool, i int) byte {
	if !rev {
		return key[i]
	}
	c := key[len(key)-1-i]
	if 'A' <= c && c <= 'Z' {
		c += 'a' - 'A'
	}
	return c
}

func (t *domainTrie) walk(node uint32, i int, key string, rev bool, depth int) bool {
	n := len(key)
	for {
		if i == n {
			return t.leaf(node)
		}
		c := at(key, rev, i)
		next := uint32(0)
		lo, hi := t.span(node)
		for e := lo; e < hi; e++ {
			l := t.labels[e]
			if l > c && l > plusLabel {
				break // ascending: nothing after this can be c, and the wildcards (the smallest bytes) are behind us
			}
			switch l {
			case plusLabel:
				return true // the name continues below an entry written +.name or .name
			case starLabel:
				// One label: up to the next dot (the label may be empty), then carry on after it.
				if depth >= maxStarDepth {
					continue
				}
				j := i
				for j < n && at(key, rev, j) != '.' {
					j++
				}
				if j == n {
					if t.leaf(e + 1) {
						return true
					}
				} else if t.walk(e+1, j, key, rev, depth+1) {
					return true
				}
			default:
				if l == c {
					next = e + 1
				}
			}
		}
		if next == 0 {
			return false
		}
		node, i = next, i+1
	}
}

func reverseRunes(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

// reverseKey reverses a name by characters (bytes for ASCII).
func reverseKey(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return reverseRunes(s)
		}
	}
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		b[len(s)-1-i] = s[i]
	}
	return string(b)
}

// domainBuilder collects the keys of a text or yaml set. The keys are written one after another into a single buffer and
// sorted as strings that point into it, so a set of a hundred thousand names costs a few allocations, not a few hundred
// thousand.
type domainBuilder struct {
	arena []byte
	ends  []int32 // end of each key in arena
	count int
	skip  int
	over  bool // the keys would not fit the 32-bit offsets
}

// put stores a key: the pattern reversed by characters (bytes for ASCII).
func (b *domainBuilder) put(pattern string) {
	// Offsets are 32 bit. The byte budget keeps real input far below this; the check keeps the arithmetic safe whatever
	// the budget is (a case change can make a name longer, so allow 3 bytes for each).
	if b.over || len(b.arena) > math.MaxInt32-3*len(pattern)-1 {
		b.over = true
		return
	}
	ascii := true
	for i := 0; i < len(pattern); i++ {
		if pattern[i] >= utf8.RuneSelf {
			ascii = false
			break
		}
	}
	if ascii {
		for i := len(pattern) - 1; i >= 0; i-- {
			b.arena = append(b.arena, pattern[i])
		}
	} else {
		b.arena = append(b.arena, reverseRunes(pattern)...)
	}
	b.ends = append(b.ends, int32(len(b.arena)))
}

func (b *domainBuilder) add(entry string) {
	pattern, ok := validDomainPattern(entry)
	if !ok {
		b.skip++
		return
	}
	switch {
	case strings.HasPrefix(pattern, "+."):
		b.put(pattern[2:])
		b.put(pattern)
	case pattern[0] == '.':
		b.put("+" + pattern)
	default:
		b.put(pattern)
	}
	b.count++
}

func (b *domainBuilder) finish() (Set, error) {
	if b.over {
		return nil, ErrTooMany
	}
	keys := make([]string, len(b.ends))
	arena := unsafe.String(unsafe.SliceData(b.arena), len(b.arena)) // the buffer is not written again
	start := int32(0)
	for i, end := range b.ends {
		keys[i] = arena[start:end]
		start = end
	}
	t, err := buildTrie(keys)
	if err != nil {
		return nil, err
	}
	t.count, t.skip = b.count, b.skip
	return t, nil
}

// validDomainPattern lower-cases a pattern and reports whether it is well formed: not empty, no trailing dot, no space at
// either end, no empty label (except the first, which is the `.example.com` form), `+` only as the whole first label of a
// name with more labels, `*` only as a whole label. A `/` is never part of a domain (a CIDR or a path in the wrong file).
// maxNameLen: a name is at most 253 bytes; a pattern may add the two bytes of `+.`.
const maxNameLen = 255

func validDomainPattern(s string) (string, bool) {
	if s == "" || s[len(s)-1] == '.' || strings.IndexByte(s, '/') >= 0 {
		return "", false
	}
	if r, _ := utf8.DecodeRuneInString(s); unicode.IsSpace(r) {
		return "", false
	}
	if r, _ := utf8.DecodeLastRuneInString(s); unicode.IsSpace(r) {
		return "", false
	}
	if len(s) > maxNameLen {
		return "", false
	}
	s = strings.ToLower(s)
	// Label by label: no empty label except an empty first one (the `.example.com` form); `+` only as the whole first label
	// of a name with more labels; `*` only as a whole label.
	first := true
	for rest := s; ; first = false {
		label, tail, more := strings.Cut(rest, ".")
		if label == "" && (!first || !more) {
			return "", false
		}
		if strings.IndexByte(label, '+') >= 0 && (label != "+" || !first || !more) {
			return "", false
		}
		if strings.IndexByte(label, '*') >= 0 && label != "*" {
			return "", false
		}
		if !more {
			break
		}
		rest = tail
	}
	return s, true
}

type keyRange struct{ lo, hi int32 }

// buildTrie lays the keys out level by level. The keys are sorted and made unique first, so a key that is a prefix of another
// comes first in its range and ends the node.
func buildTrie(keys []string) (*domainTrie, error) {
	if len(keys) == 0 {
		return &domainTrie{}, nil
	}
	var labels []byte
	var starts []uint32
	var leaves []uint64
	sort.Strings(keys)
	uniq := keys[:1]
	for _, k := range keys[1:] {
		if k != uniq[len(uniq)-1] {
			uniq = append(uniq, k)
		}
	}
	keys = uniq
	queue := []keyRange{{0, int32(len(keys))}}
	var next []keyRange
	for col := 0; len(queue) > 0; col++ {
		for _, r := range queue {
			node := len(starts)
			starts = append(starts, uint32(len(labels)))
			lo := r.lo
			if len(keys[lo]) == col {
				for node>>6 >= len(leaves) {
					leaves = append(leaves, 0)
				}
				leaves[node>>6] |= 1 << (uint(node) & 63)
				lo++
			}
			for j := int(lo); j < int(r.hi); {
				from := j
				c := keys[from][col]
				for j < int(r.hi) && keys[j][col] == c {
					j++
				}
				next = append(next, keyRange{int32(from), int32(j)})
				labels = append(labels, c)
			}
		}
		queue, next = next, queue[:0]
	}
	starts = append(starts, uint32(len(labels)))
	return newTrie(labels, starts, leaves)
}
