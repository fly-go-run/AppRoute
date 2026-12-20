package fakeip

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Measure retained heap separately from the allocation cost of restoring a
// populated pool. Never touch a user's state file.
func TestPoolRestoreMemory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fakeip.v2")
	prefix := netip.MustParsePrefix("198.18.0.0/16")
	p := mustOpen(t, path, prefix)
	const count = 32768
	name := func(i int) string { return fmt.Sprintf("node-%05d.example.test", i) }
	for i := range count {
		p.Lookup(name(i))
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	p = nil
	sample := func() runtime.MemStats {
		runtime.GC()
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		return ms
	}
	before := sample()
	q, err := Open(Options{Prefix: prefix, Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	after := sample()
	t.Logf("restore %d: %.2f MiB heap, %.2f MiB allocated", count, float64(int64(after.HeapAlloc)-int64(before.HeapAlloc))/(1<<20), float64(after.TotalAlloc-before.TotalAlloc)/(1<<20))
	if q.Len() != count || q.Info().Loaded != count {
		t.Fatalf("restored %d", q.Len())
	}
	for i := range count {
		v := u32ToAddr(q.first + uint32(i))
		if got, ok := q.Host(v); !ok || got != name(i) || q.Lookup(got) != v {
			t.Fatalf("mapping %d", i)
		}
	}

	before = sample()
	q.persistMu.Lock()
	q.records = 2*count + 4097
	q.compactIfNeededLocked(count)
	q.persistMu.Unlock()
	after = sample()
	if q.records != count || q.PersistErrors() != 0 {
		t.Fatal("compaction failed")
	}
	t.Logf("compact %d: %.2f MiB allocated", count, float64(after.TotalAlloc-before.TotalAlloc)/(1<<20))
}

func TestPoolStreamingReplayMovesAndTornTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fakeip.v2")
	prefix := netip.MustParsePrefix("198.18.0.0/16")
	base := addrToU32(prefix.Addr())
	long := strings.Repeat("a", 65535)
	data := headerBytes(prefix)
	for _, e := range []struct {
		v    uint32
		name string
	}{
		{4, "move.test"}, {63, ""}, {64, long}, {1400, "move.test"}, {1400, "replace.test"}, {2048, "move.test"},
	} {
		data = append(data, recordBytes(recAssign, base+e.v, e.name)...)
	}
	data = append(data, recordBytes(recCursor, base+2048, "")...)
	if err := os.WriteFile(path, append(data, recAssign, 1, 2), 0600); err != nil {
		t.Fatal(err)
	}
	p := mustOpen(t, path, prefix)
	defer p.Close()
	if !p.Info().Truncated || p.Len() != 4 || p.NeedsSync() {
		t.Fatalf("restored %+v len=%d", p.Info(), p.Len())
	}
	if f, err := os.Stat(path); err != nil || f.Size() != int64(len(data)) {
		t.Fatal("torn tail not removed")
	}
	if _, ok := p.Host(u32ToAddr(base + 4)); ok {
		t.Fatal("stale reverse mapping")
	}
	for v, want := range map[uint32]string{63: "", 64: long, 1400: "replace.test", 2048: "move.test"} {
		if got, ok := p.Host(u32ToAddr(base + v)); !ok || got != want {
			t.Fatalf("bad reverse mapping %d", v)
		}
	}
	if p.Lookup("next.test") != u32ToAddr(base+2049) || !p.NeedsSync() {
		t.Fatal("wrong cursor or clean dirty bit")
	}
	if err := p.Sync(); err != nil || p.NeedsSync() {
		t.Fatalf("sync %v", err)
	}
}
