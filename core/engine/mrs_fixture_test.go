package engine

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"sort"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	V2S "github.com/fly-go-run/AppRoute/V2/ruleset"
)

// mrsBytes is a fixture writer for the documented MRS container layout. It uses
// no legacy converter; the production reader is checked against these bytes.
func mrsBytes(t testing.TB, behavior V2S.Behavior, lines ...string) []byte {
	t.Helper()
	var body bytes.Buffer
	body.Write([]byte{'M', 'R', 'S', 1})
	w := func(v any) {
		if e := binary.Write(&body, binary.BigEndian, v); e != nil {
			t.Fatal(e)
		}
	}
	if behavior == V2S.Domain {
		body.WriteByte(0)
	} else {
		body.WriteByte(1)
	}
	w(int64(len(lines)))
	w(int64(0))
	body.WriteByte(1)
	if behavior == V2S.Domain {
		type vertex struct {
			children map[byte]*vertex
			leaf     bool
		}
		root := &vertex{}
		add := func(s string) {
			n := root
			runes := []rune(s)
			for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
				runes[i], runes[j] = runes[j], runes[i]
			}
			for _, b := range []byte(string(runes)) {
				if n.children == nil {
					n.children = map[byte]*vertex{}
				}
				if n.children[b] == nil {
					n.children[b] = &vertex{}
				}
				n = n.children[b]
			}
			n.leaf = true
		}
		for _, line := range lines {
			line = strings.ToLower(line)
			if strings.HasPrefix(line, "+.") {
				add(line[2:])
			}
			if strings.HasPrefix(line, ".") {
				line = "+" + line
			}
			add(line)
		}
		var leaves, bitmap []uint64
		var labels []byte
		set := func(bits *[]uint64, n int) {
			for len(*bits) <= n/64 {
				*bits = append(*bits, 0)
			}
			(*bits)[n/64] |= 1 << uint(n%64)
		}
		queue := []*vertex{root}
		pos := 0
		for i := 0; i < len(queue); i++ {
			n := queue[i]
			if n.leaf {
				set(&leaves, i)
			}
			keys := []int{}
			for k := range n.children {
				keys = append(keys, int(k))
			}
			sort.Ints(keys)
			for _, k := range keys {
				labels = append(labels, byte(k))
				queue = append(queue, n.children[byte(k)])
				pos++
			}
			set(&bitmap, pos)
			pos++
		}
		w(int64(len(leaves)))
		for _, v := range leaves {
			w(v)
		}
		w(int64(len(bitmap)))
		for _, v := range bitmap {
			w(v)
		}
		w(int64(len(labels)))
		body.Write(labels)
	} else {
		w(int64(len(lines)))
		for _, line := range lines {
			p, e := netip.ParsePrefix(line)
			if e != nil {
				t.Fatal(e)
			}
			p = p.Masked()
			a := p.Addr().As16()
			b := a
			bits := p.Bits()
			if p.Addr().Is4() {
				bits += 96
			}
			for i := bits; i < 128; i++ {
				b[i/8] |= 1 << uint(7-i%8)
			}
			body.Write(a[:])
			body.Write(b[:])
		}
	}
	enc, e := zstd.NewWriter(nil)
	if e != nil {
		t.Fatal(e)
	}
	defer enc.Close()
	return enc.EncodeAll(body.Bytes(), nil)
}
