package ruleset

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/fly-go-run/AppRoute/V2/rule"
)

// keys lists the stored keys of a domain set as the entries that would make it (reversed back), for tests.
func (t *domainTrie) keys() []string {
	var out []string
	var rec func(n uint32, cur []byte)
	rec = func(n uint32, cur []byte) {
		if t.leaf(n) {
			out = append(out, reverseKey(string(cur)))
		}
		lo, hi := t.span(n)
		for e := lo; e < hi; e++ {
			rec(e+1, append(cur[:len(cur):len(cur)], t.labels[e]))
		}
	}
	rec(0, nil)
	return out
}

// encodeMRS writes a set in the mrs layout (see mrs.go) so the reader is tested on shapes beyond the bundled lists (see mrs_fixtures_test.go).
// It is test code: the product only reads the format.
func encodeMRS(t testing.TB, s Set) []byte {
	t.Helper()
	var body bytes.Buffer
	body.Write(mrsMagic[:])
	w := func(v any) { _ = binary.Write(&body, binary.BigEndian, v) }
	switch s := s.(type) {
	case *domainTrie:
		body.WriteByte(mrsDomain)
		w(int64(s.count))
		w(int64(0))
		body.WriteByte(1)
		w(int64(len(s.leaves)))
		for _, x := range s.leaves {
			w(x)
		}
		var bitmap []uint64
		pos := 0
		set := func(i int) {
			for i>>6 >= len(bitmap) {
				bitmap = append(bitmap, 0)
			}
			bitmap[i>>6] |= 1 << (uint(i) & 63)
		}
		for n := range s.deg {
			pos += int(s.deg[n]) // the 0 bits of the node's labels
			set(pos)
			pos++
		}
		w(int64(len(bitmap)))
		for _, x := range bitmap {
			w(x)
		}
		w(int64(len(s.labels)))
		body.Write(s.labels)
	case *cidrSet:
		body.WriteByte(mrsIPCIDR)
		w(int64(s.count))
		w(int64(0))
		body.WriteByte(1)
		w(int64(len(s.v4) + len(s.v6)))
		for _, r := range s.v4 {
			from, to := netip.AddrFrom4([4]byte{byte(r.from >> 24), byte(r.from >> 16), byte(r.from >> 8), byte(r.from)}),
				netip.AddrFrom4([4]byte{byte(r.to >> 24), byte(r.to >> 16), byte(r.to >> 8), byte(r.to)})
			a, b := from.As16(), to.As16()
			body.Write(a[:])
			body.Write(b[:])
		}
		for _, r := range s.v6 {
			body.Write(r.from[:])
			body.Write(r.to[:])
		}
	default:
		t.Fatalf("cannot encode %T", s)
	}
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	return enc.EncodeAll(body.Bytes(), nil)
}

func mustLoad(t testing.TB, text string, b Behavior, f Format) Set {
	t.Helper()
	s, err := Load([]byte(text), b, f, Options{})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return s
}

func matchDomain(s Set, d string) bool { return s.Match(&rule.Meta{Domain: d}) }

func matchIP(s Set, ip string) bool { return s.Match(&rule.Meta{DstIP: netip.MustParseAddr(ip)}) }

// encodeRaw compresses a body as it is.
func encodeRaw(t testing.TB, body []byte) []byte {
	t.Helper()
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	return enc.EncodeAll(body, nil)
}
