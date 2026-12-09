package vless

import (
	"bytes"
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

type collectWriter struct {
	writes [][]byte
}

func (c *collectWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	var b []byte
	for _, x := range mb {
		b = append(b, x.Bytes()...)
	}
	c.writes = append(c.writes, b)
	buf.ReleaseMulti(mb)
	return nil
}

// The header and the first packet leave in one write, however big the first packet is, and later writes pass through.
func TestFirstOutSendsOneWrite(t *testing.T) {
	for _, size := range []int{0, 1, 1024, 8000, 8192, 20000} {
		w := &collectWriter{}
		o := &firstOut{next: w}
		hdr := bytes.Repeat([]byte{'h'}, 30)
		_, _ = o.Write(hdr)
		payload := bytes.Repeat([]byte{'p'}, size)
		if size > 0 {
			mb := buf.MergeBytes(nil, payload)
			if err := o.WriteMultiBuffer(mb); err != nil {
				t.Fatal(err)
			}
		}
		if len(w.writes) != 0 {
			t.Fatalf("size %d: %d writes before the flush", size, len(w.writes))
		}
		if err := o.flush(); err != nil {
			t.Fatal(err)
		}
		if len(w.writes) != 1 || !bytes.Equal(w.writes[0], append(append([]byte(nil), hdr...), payload...)) {
			t.Fatalf("size %d: %d writes, first %d bytes", size, len(w.writes), len(w.writes[0]))
		}
		_ = o.WriteMultiBuffer(buf.MergeBytes(nil, []byte("later")))
		if len(w.writes) != 2 || string(w.writes[1]) != "later" {
			t.Fatalf("size %d: pass-through gave %q", size, w.writes[1:])
		}
	}
}

type discardWriter struct{}

func (discardWriter) WriteMultiBuffer(mb buf.MultiBuffer) error { buf.ReleaseMulti(mb); return nil }

// The first write of a Vision flow: a header, a 1 KiB padded packet, one write.
func BenchmarkFirstOut1KiB(b *testing.B) {
	hdr := make([]byte, 40)
	payload := make([]byte, 1024)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		o := &firstOut{next: discardWriter{}}
		_, _ = o.Write(hdr)
		_ = o.WriteMultiBuffer(buf.MergeBytes(nil, payload))
		_ = o.flush()
	}
}
