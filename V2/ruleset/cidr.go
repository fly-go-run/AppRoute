package ruleset

import (
	"bytes"
	"net/netip"
	"sort"

	"github.com/fly-go-run/AppRoute/V2/rule"
)

// Address sets: sorted, merged ranges, IPv4 as pairs of uint32 and IPv6 as pairs of 16 bytes, found by binary search. An IPv4
// address and an IPv4-mapped IPv6 address (::ffff:a.b.c.d) are different addresses here, as they are for netip.Prefix.Contains,
// so a set written with one form does not match the other.

type v4Range struct{ from, to uint32 }
type v6Range struct{ from, to [16]byte }

type cidrSet struct {
	v4    []v4Range
	v6    []v6Range
	count int
	skip  int
}

func (s *cidrSet) Count() int   { return s.count }
func (s *cidrSet) Skipped() int { return s.skip }

// Match asks the set about the destination address. The lookup of a name happens first unless the rule forbids it.
func (s *cidrSet) Match(m *rule.Meta) bool {
	m.ResolveIP()
	return s.contains(m.DstIP)
}

func (s *cidrSet) contains(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	if ip.Is4() {
		a := ip.As4()
		x := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
		i := sort.Search(len(s.v4), func(i int) bool { return s.v4[i].from > x })
		return i > 0 && x <= s.v4[i-1].to
	}
	x := ip.As16() // a zone is not part of the address
	i := sort.Search(len(s.v6), func(i int) bool { return bytes.Compare(s.v6[i].from[:], x[:]) > 0 })
	return i > 0 && bytes.Compare(x[:], s.v6[i-1].to[:]) <= 0
}

// maxPrefixLen: the longest prefix is an IPv6 address with a zone and a length; anything longer is not one.
const maxPrefixLen = 64

// cidrBuilder collects the prefixes of a text or yaml set.
type cidrBuilder struct {
	v4    []v4Range
	v6    []v6Range
	count int
	skip  int
}

func (b *cidrBuilder) add(entry string) {
	if len(entry) > maxPrefixLen {
		b.skip++
		return
	}
	p, err := netip.ParsePrefix(entry)
	if err != nil {
		b.skip++
		return
	}
	p = p.Masked()
	a := p.Addr()
	if a.Is4() {
		lo := a.As4()
		from := uint32(lo[0])<<24 | uint32(lo[1])<<16 | uint32(lo[2])<<8 | uint32(lo[3])
		b.v4 = append(b.v4, v4Range{from, from | (1<<(32-uint(p.Bits())) - 1)})
	} else {
		from := a.As16()
		to := from
		for i := p.Bits(); i < 128; i++ {
			to[i/8] |= 0x80 >> (i % 8)
		}
		b.v6 = append(b.v6, v6Range{from, to})
	}
	b.count++
}

func (b *cidrBuilder) finish() (Set, error) {
	s := &cidrSet{count: b.count, skip: b.skip}
	s.v4, s.v6 = mergeV4(b.v4), mergeV6(b.v6)
	return s, nil
}

// mergeV4 sorts the ranges and joins those that overlap or touch.
func mergeV4(rs []v4Range) []v4Range {
	less := func(i, j int) bool { return rs[i].from < rs[j].from }
	if !sort.SliceIsSorted(rs, less) {
		sort.Slice(rs, less)
	}
	out := rs[:0]
	for _, r := range rs {
		if n := len(out); n > 0 && (r.from <= out[n-1].to || r.from-1 == out[n-1].to) {
			out[n-1].to = max(out[n-1].to, r.to)
			continue
		}
		out = append(out, r)
	}
	return out[:len(out):len(out)]
}

func mergeV6(rs []v6Range) []v6Range {
	less := func(i, j int) bool { return bytes.Compare(rs[i].from[:], rs[j].from[:]) < 0 }
	if !sort.SliceIsSorted(rs, less) {
		sort.Slice(rs, less)
	}
	out := rs[:0]
	for _, r := range rs {
		if n := len(out); n > 0 {
			last := &out[n-1]
			if bytes.Compare(r.from[:], last.to[:]) <= 0 || isNext(last.to, r.from) {
				if bytes.Compare(r.to[:], last.to[:]) > 0 {
					last.to = r.to
				}
				continue
			}
		}
		out = append(out, r)
	}
	return out[:len(out):len(out)]
}

// isNext reports whether b is the address right after a.
func isNext(a, b [16]byte) bool {
	for i := 15; i >= 0; i-- {
		a[i]++
		if a[i] != 0 {
			break
		}
	}
	return a == b
}
