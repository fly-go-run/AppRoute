package anytls

import (
	"crypto/md5"
	"encoding/hex"
	"math/rand/v2"
	"strconv"
	"strings"
)

// The padding scheme (docs/protocol.md of the AnyTLS project): "stop" is the number of TLS writes the scheme shapes
// (packet 0 is the authentication, packet 1 the settings and the first request, packet 2 the first data of the user);
// "N=" lists, for packet N, the plaintext sizes of the TLS writes it is cut into, "min-max" for a size drawn from
// that range and "c" for a check: stop padding when no data is left.

const checkMark = -1

// maxPadSize keeps a padding frame's data length inside the frame header's 16 bits.
const maxPadSize = 0xFFFF

const defaultScheme = `stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000`

type padItem struct {
	lo, hi int // lo == hi: a fixed size
	check  bool
}

type padScheme struct {
	raw  []byte
	md5  string
	stop uint32
	pkts map[uint32][]padItem
}

// parseScheme reads a scheme in the text form the server sends; ok is false when it has no usable "stop".
func parseScheme(raw []byte) (*padScheme, bool) {
	p := &padScheme{raw: raw, pkts: map[uint32][]padItem{}}
	sum := md5.Sum(raw)
	p.md5 = hex.EncodeToString(sum[:])
	haveStop := false
	for _, line := range strings.Split(string(raw), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		if k == "stop" {
			n, err := strconv.ParseUint(v, 10, 32)
			if err != nil {
				return nil, false
			}
			p.stop, haveStop = uint32(n), true
			continue
		}
		pkt, err := strconv.ParseUint(k, 10, 32)
		if err != nil {
			continue
		}
		var items []padItem
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if part == "c" {
				items = append(items, padItem{check: true})
				continue
			}
			a, b, ok := strings.Cut(part, "-")
			if !ok {
				continue
			}
			lo, err1 := strconv.Atoi(a)
			hi, err2 := strconv.Atoi(b)
			if err1 != nil || err2 != nil || lo <= 0 || hi <= 0 {
				continue
			}
			if lo > hi {
				lo, hi = hi, lo
			}
			items = append(items, padItem{lo: min(lo, maxPadSize), hi: min(hi, maxPadSize)})
		}
		p.pkts[uint32(pkt)] = items
	}
	return p, haveStop
}

// sizes draws the plaintext sizes for packet pkt; checkMark stands for "c".
func (p *padScheme) sizes(pkt uint32) []int {
	items := p.pkts[pkt]
	if len(items) == 0 {
		return nil
	}
	out := make([]int, len(items))
	for i, it := range items {
		switch {
		case it.check:
			out[i] = checkMark
		case it.lo == it.hi:
			out[i] = it.lo
		default:
			out[i] = it.lo + rand.IntN(it.hi-it.lo+1)
		}
	}
	return out
}

var defaultPadScheme = func() *padScheme {
	p, ok := parseScheme([]byte(defaultScheme))
	if !ok {
		panic("anytls: default padding scheme")
	}
	return p
}()
