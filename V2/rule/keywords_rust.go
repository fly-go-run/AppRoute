//go:build approute_rust && cgo

package rule

/*
#cgo CFLAGS: -I${SRCDIR}/../../rust-core/include
#include "approute_rust.h"
*/
import "C"

import (
	"encoding/binary"
	"runtime"
	"unsafe"
)

const rustKeywords = true

type keywordIndex struct{ ptr *C.ArKeywords }

// Keep short lists and mixed regex/wildcard runs on Go. Rust returns
// offsets into slow, so the original rule numbers and AND checks stay here.
func indexKeywords(rules []slowRule) *keywordIndex {
	if len(rules) < 32 {
		return nil
	}
	var buf []byte
	for _, r := range rules {
		if r.l.kind != kKeyword || uint64(len(r.l.s)) > 1<<32-1 {
			return nil
		}
		buf = binary.LittleEndian.AppendUint32(buf, uint32(len(r.l.s)))
		buf = append(buf, r.l.s...)
	}
	ptr := C.ar_keywords_new((*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(buf))), C.size_t(len(buf)))
	if ptr == nil {
		return nil
	}
	k := &keywordIndex{ptr}
	runtime.AddCleanup(k, func(p *C.ArKeywords) { C.ar_keywords_free(p) }, ptr)
	return k
}

func (k *keywordIndex) next(host string, from int) int {
	i := C.ar_keywords_next(k.ptr, (*C.uint8_t)(unsafe.Pointer(unsafe.StringData(host))), C.size_t(len(host)), C.size_t(from))
	runtime.KeepAlive(k)
	return int(i)
}
