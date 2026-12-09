package ruleset

import (
	"encoding/binary"
	"math/bits"
	"net/netip"

	"github.com/klauspost/compress/zstd"
)

// The mrs container, as written by mihomo's converter and published by MetaCubeX/meta-rules-dat. This reader is written from
// the layout below (learned from the files and the format's description), not copied from any implementation.
//
//	zstd frame holding, all integers big endian:
//	  "MRS" 0x01                      magic and version
//	  1 byte                          behaviour: 0 domain, 1 ipcidr
//	  int64                           number of entries
//	  int64 n, n bytes                reserved, skipped
//	  body, by behaviour:
//	    domain: 1 byte version (1); int64 a, a uint64    the leaf bits, one per node
//	                                int64 b, b uint64    the label bitmap: per node in order, one 0 bit for each of its labels, then a 1 bit
//	                                int64 c, c bytes     the labels in node order (the trie of trie.go: node n+1 hangs below label n)
//	    ipcidr: 1 byte version (1); int64 r, r times (from, to) as 16 bytes each   the ranges, an IPv4 address in its ::ffff: form

var mrsMagic = [4]byte{'M', 'R', 'S', 1}

const (
	mrsDomain byte = 0
	mrsIPCIDR byte = 1
	// maxMRSBytes bounds what a file may expand to (the file is zstd-compressed, so the download limit does not bound it). The
	// biggest default set is about 0.5 MB; 2 million entries stay far below this.
	maxMRSBytes = 256 << 20
)

func loadMRS(buf []byte, behavior Behavior, o Options) (Set, error) {
	if behavior == Classical {
		return nil, ErrInvalid
	}
	dec, err := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(maxMRSBytes), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, ErrInvalid
	}
	defer dec.Close()
	raw, err := dec.DecodeAll(buf, nil)
	if err != nil {
		if err == zstd.ErrDecoderSizeExceeded {
			return nil, ErrTooMany
		}
		return nil, ErrInvalid
	}
	r := &mrsReader{b: raw}
	var magic [4]byte
	copy(magic[:], r.take(4))
	want := mrsDomain
	if behavior == IPCIDR {
		want = mrsIPCIDR
	}
	if r.bad || magic != mrsMagic || r.byte() != want {
		return nil, ErrInvalid
	}
	count := r.int64()
	if r.bad {
		return nil, ErrInvalid
	}
	if count < 0 || count > int64(o.MaxEntries) {
		return nil, ErrTooMany
	}
	r.take(r.length(1)) // reserved
	if r.bad || r.byte() != 1 {
		return nil, ErrInvalid
	}
	switch behavior {
	case Domain:
		return readDomainBody(r, int(count))
	default:
		return readCIDRBody(r, int(count))
	}
}

// mrsReader reads big-endian values from a byte slice; the first short read sets bad and every later read gives zero values.
type mrsReader struct {
	b   []byte
	bad bool
}

func (r *mrsReader) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad = true
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *mrsReader) byte() byte {
	if p := r.take(1); len(p) == 1 {
		return p[0]
	}
	return 0
}

func (r *mrsReader) int64() int64 {
	if p := r.take(8); len(p) == 8 {
		return int64(binary.BigEndian.Uint64(p))
	}
	return 0
}

// length reads a count and checks that count items of size bytes are still there.
func (r *mrsReader) length(size int) int {
	n := r.int64()
	if r.bad || n < 0 || n > int64(len(r.b)/size) {
		r.bad = true
		return 0
	}
	return int(n)
}

func readDomainBody(r *mrsReader, count int) (Set, error) {
	words := func() []uint64 {
		n := r.length(8)
		p := r.take(n * 8)
		out := make([]uint64, n)
		for i := range out {
			out[i] = binary.BigEndian.Uint64(p[i*8:])
		}
		return out
	}
	leaves := words()
	bitmap := words()
	nl := r.length(1)
	labels := r.take(nl)
	if r.bad || len(leaves) == 0 || len(bitmap) == 0 || len(labels) == 0 {
		return nil, ErrInvalid
	}
	// One 1 bit ends each node; the k-th of them sits behind k node ends and as many labels as there are 0 bits before it, so
	// node k+1 starts at (position - k).
	nodes := len(labels) + 1
	starts := make([]uint32, 1, nodes+1)
	k := 0
	for wi, w := range bitmap {
		for w != 0 {
			pos := wi*64 + bits.TrailingZeros64(w)
			w &= w - 1
			starts = append(starts, uint32(pos-k))
			k++
			if k > nodes {
				return nil, ErrInvalid
			}
		}
	}
	if k != nodes || int(starts[nodes]) != len(labels) {
		return nil, ErrInvalid
	}
	t, err := newTrie(append([]byte(nil), labels...), starts, leaves)
	if err != nil {
		return nil, err
	}
	t.count = count
	return t, nil
}

func readCIDRBody(r *mrsReader, count int) (Set, error) {
	n := r.length(32)
	if r.bad || n < 1 {
		return nil, ErrInvalid
	}
	b := &cidrBuilder{}
	for i := 0; i < n; i++ {
		from := netip.AddrFrom16([16]byte(r.take(16))).Unmap()
		to := netip.AddrFrom16([16]byte(r.take(16))).Unmap()
		switch {
		case from.Is4() && to.Is4():
			f, t := from.As4(), to.As4()
			b.v4 = append(b.v4, v4Range{binary.BigEndian.Uint32(f[:]), binary.BigEndian.Uint32(t[:])})
		case !from.Is4() && !to.Is4():
			b.v6 = append(b.v6, v6Range{from.As16(), to.As16()})
		default:
			return nil, ErrInvalid
		}
	}
	for _, x := range b.v4 {
		if x.from > x.to {
			return nil, ErrInvalid
		}
	}
	s := &cidrSet{count: count}
	s.v4, s.v6 = mergeV4(b.v4), mergeV6(b.v6)
	return s, nil
}
