package fakeip

import (
	"errors"
	"fmt"
	"hash/crc32"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

var product = netip.MustParsePrefix("198.18.0.1/16")

func mustOpen(t *testing.T, path string, prefix netip.Prefix) *Pool {
	t.Helper()
	p, err := Open(Options{Prefix: prefix, Path: path})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLayoutMatchesMihomo(t *testing.T) {
	p := mustOpen(t, "", product)
	if p.Gateway() != netip.MustParseAddr("198.18.0.1") || p.Broadcast() != netip.MustParseAddr("198.18.255.255") {
		t.Fatalf("gateway %v broadcast %v", p.Gateway(), p.Broadcast())
	}
	if got := p.Lookup("a.example.com"); got != netip.MustParseAddr("198.18.0.4") {
		t.Fatalf("first address %v, want 198.18.0.4", got)
	}
	if got := p.Lookup("b.example.com"); got != netip.MustParseAddr("198.18.0.5") {
		t.Fatalf("second address %v", got)
	}
	for _, c := range []struct {
		ip   string
		fake bool
	}{
		{"198.18.0.0", true},
		{"198.18.0.1", false},
		{"198.18.0.2", false}, // service addresses used by another tunnel
		{"::ffff:198.18.0.3", false},
		{"198.18.0.4", true},
		{"198.18.255.254", true},
		{"198.18.255.255", false},
		{"198.19.0.4", false},
		{"198.17.255.255", false},
		{"::ffff:198.18.0.9", true},
		{"2001:db8::1", false},
	} {
		if got := p.IsFake(netip.MustParseAddr(c.ip)); got != c.fake {
			t.Errorf("IsFake(%s) = %v, want %v", c.ip, got, c.fake)
		}
	}
	for _, bad := range []string{"198.18.0.1/31", "198.18.0.1/30", "fd00::/64"} {
		if _, err := Open(Options{Prefix: netip.MustParsePrefix(bad)}); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestLookupIsCaseInsensitiveAndStable(t *testing.T) {
	p := mustOpen(t, "", product)
	a := p.Lookup("Example.COM")
	if b := p.Lookup("example.com"); a != b {
		t.Fatalf("one name, two addresses: %v %v", a, b)
	}
	if h, ok := p.Host(a); !ok || h != "example.com" {
		t.Fatalf("host %q %v", h, ok)
	}
	if _, ok := p.Host(netip.MustParseAddr("198.18.9.9")); ok {
		t.Fatal("an unissued address has a name")
	}
	if p.Exists(netip.MustParseAddr("198.18.9.9")) || !p.Exists(a) {
		t.Fatal("Exists")
	}
}

// The cursor wraps and evicts; nothing about time recycles an address.
func TestWrapEvictsByCursorOnly(t *testing.T) {
	p := mustOpen(t, "", netip.MustParsePrefix("10.0.0.0/28")) // issues .4 to .14
	var addrs []netip.Addr
	for i := 0; i < 11; i++ {
		addrs = append(addrs, p.Lookup(fmt.Sprintf("n%d.test", i)))
	}
	if addrs[0] != netip.MustParseAddr("10.0.0.4") || addrs[10] != netip.MustParseAddr("10.0.0.14") {
		t.Fatalf("range %v .. %v", addrs[0], addrs[10])
	}
	for i, a := range addrs { // all alive before the wrap, whatever has passed since they were issued
		if h, ok := p.Host(a); !ok || h != fmt.Sprintf("n%d.test", i) {
			t.Fatalf("%v maps to %q", a, h)
		}
	}
	w := p.Lookup("wrapped.test")
	if w != addrs[0] {
		t.Fatalf("wrapped to %v, want %v", w, addrs[0])
	}
	if h, _ := p.Host(addrs[0]); h != "wrapped.test" {
		t.Fatalf("%v maps to %q", addrs[0], h)
	}
	// The evicted name gets a fresh address, the others are untouched.
	again := p.Lookup("n0.test")
	if again != addrs[1] {
		t.Fatalf("n0 re-issued as %v, want %v", again, addrs[1])
	}
	if h, _ := p.Host(addrs[2]); h != "n2.test" {
		t.Fatalf("%v maps to %q", addrs[2], h)
	}
	if p.Len() != 11 {
		t.Fatalf("%d mappings", p.Len())
	}
}

func TestPersistenceSurvivesCleanCloseAndKill(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fakeip.v2")
	p := mustOpen(t, path, product)
	want := map[string]netip.Addr{}
	for i := 0; i < 50; i++ {
		n := fmt.Sprintf("host%d.example.com", i)
		want[n] = p.Lookup(n)
	}
	// Kill: the process is gone, nothing was closed or synced; what the file holds is what the OS accepted.
	k := mustOpen(t, path, product)
	if k.Info().Loaded != 50 || k.Info().Truncated || k.Info().Reset != "" {
		t.Fatalf("info after a kill: %+v", k.Info())
	}
	for n, a := range want {
		if h, ok := k.Host(a); !ok || h != n {
			t.Fatalf("after a kill %v maps to %q", a, h)
		}
		if k.Lookup(n) != a {
			t.Fatalf("%s moved", n)
		}
	}
	// The cursor continues where it was: the next name takes the next address, not an old one.
	if next, last := k.Lookup("new.example.com"), want["host49.example.com"]; next != last.Next() {
		t.Fatalf("next %v, want %v", next, last.Next())
	}
	_ = p.Close()
	_ = k.Close()

	c := mustOpen(t, path, product)
	if c.Info().Loaded != 51 {
		t.Fatalf("after a clean close: %+v", c.Info())
	}
	if next := c.Lookup("again.example.com"); next != want["host49.example.com"].Next().Next() {
		t.Fatalf("cursor after a clean close: %v", next)
	}
}

// Every way the end of the file can be cut: Open keeps the complete records before the cut and the cursor agrees with them.
func TestTornTailKeepsTheCompleteRecords(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fakeip.v2")
	p := mustOpen(t, path, product)
	for i := 0; i < 5; i++ {
		p.Lookup(fmt.Sprintf("h%d.test", i))
	}
	full, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	last := recordBytes(recAssign, 0, "h4.test")
	for cut := 1; cut < len(last); cut++ {
		cutPath := filepath.Join(dir, fmt.Sprintf("cut%d", cut))
		if err := os.WriteFile(cutPath, full[:len(full)-cut], 0o600); err != nil {
			t.Fatal(err)
		}
		q := mustOpen(t, cutPath, product)
		if q.Len() != 4 || !q.Info().Truncated {
			t.Fatalf("cut %d: %d mappings, info %+v", cut, q.Len(), q.Info())
		}
		if a := q.Lookup("h4.test"); a != netip.MustParseAddr("198.18.0.8") {
			t.Fatalf("cut %d: the cursor is at %v", cut, a)
		}
		_ = q.Close()
		// What was appended after the repair reads back.
		r := mustOpen(t, cutPath, product)
		if r.Len() != 5 || r.Info().Truncated {
			t.Fatalf("cut %d: after repair %d mappings, info %+v", cut, r.Len(), r.Info())
		}
		_ = r.Close()
	}
	// A flipped bit in the middle ends the replay there.
	bad := append([]byte(nil), full...)
	bad[headerLen+len(last)*2+3] ^= 0xff
	badPath := filepath.Join(dir, "bad")
	_ = os.WriteFile(badPath, bad, 0o600)
	if q := mustOpen(t, badPath, product); q.Len() != 2 || !q.Info().Truncated {
		t.Fatalf("damaged record: %d mappings, %+v", q.Len(), q.Info())
	}
}

// A state the code cannot use must not keep the pool from opening: it moves to .bad (replacing an older one), the pool
// starts empty and works, and what it writes afterwards reads back.
func TestUnusableExistingFilesAreSetAsideAndTheNextStartIsEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fakeip.v2")
	p := mustOpen(t, path, product)
	p.Lookup("a.test")
	_ = p.Close()
	original, _ := os.ReadFile(path)
	future := headerBytes(product)
	future[5] = 9
	copy(future[headerLen-4:], crcOf(future[:headerLen-4]))
	for _, c := range []struct {
		name   string
		data   []byte
		prefix netip.Prefix
		reset  string
	}{
		{"prefix", original, netip.MustParsePrefix("198.19.0.1/16"), "prefix"},
		{"header", []byte("bad"), product, "header"},
		{"empty", []byte{}, product, "header"},
		{"version", future, product, "version"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_ = os.WriteFile(path+".bad", []byte("older"), 0600)
			_ = os.WriteFile(path, c.data, 0600)
			q, e := Open(Options{Prefix: c.prefix, Path: path})
			if e != nil {
				t.Fatalf("bad state kept the pool from opening: %v", e)
			}
			if q.Len() != 0 || q.Info().Reset != c.reset {
				t.Fatalf("%d mappings, info %+v", q.Len(), q.Info())
			}
			got, _ := os.ReadFile(path + ".bad")
			if string(got) != string(c.data) {
				t.Fatal("the unusable state was not kept as .bad")
			}
			if a := q.Lookup("b.test"); !a.IsValid() {
				t.Fatal("the new pool does not issue")
			}
			_ = q.Close()
			r, e := Open(Options{Prefix: c.prefix, Path: path})
			if e != nil || r.Len() != 1 || r.Info().Reset != "" {
				t.Fatalf("restart: %v", e)
			}
			_ = r.Close()
		})
	}
}

func TestFlushIsPersistedAndRestartsTheCursor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fakeip.v2")
	p := mustOpen(t, path, product)
	p.Lookup("a.test")
	p.Lookup("b.test")
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	if p.Len() != 0 {
		t.Fatal("not empty after Flush")
	}
	if a := p.Lookup("c.test"); a != netip.MustParseAddr("198.18.0.4") {
		t.Fatalf("after Flush the cursor is at %v", a)
	}
	q := mustOpen(t, path, product)
	if q.Len() != 1 {
		t.Fatalf("after a restart %d mappings", q.Len())
	}
	if h, _ := q.Host(netip.MustParseAddr("198.18.0.4")); h != "c.test" {
		t.Fatalf("%q", h)
	}
}

// After the cursor wrapped, every allocation supersedes a record; the log is rewritten so it does not grow without
// bound, and the rewritten file replays to the same pool.
func TestCompactionKeepsTheStateAndBoundsTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fakeip.v2")
	p := mustOpen(t, path, netip.MustParsePrefix("10.0.0.0/28")) // 11 addresses
	for i := 0; i < 20000; i++ {
		p.Lookup(fmt.Sprintf("n%d.test", i))
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() > 200*1024 {
		t.Fatalf("log is %d bytes after 20000 allocations over 11 addresses", st.Size())
	}
	entries, cursor, cycle := p.Snapshot()
	q := mustOpen(t, path, netip.MustParsePrefix("10.0.0.0/28"))
	e2, c2, y2 := q.Snapshot()
	if len(e2) != len(entries) || c2 != cursor || y2 != cycle || !cycle {
		t.Fatalf("replay: %d entries cursor %v cycle %v, want %d %v %v", len(e2), c2, y2, len(entries), cursor, cycle)
	}
	for _, e := range entries {
		if h, ok := q.Host(e.Addr); !ok || h != e.Host {
			t.Fatalf("%v: %q", e.Addr, h)
		}
	}
	if p.Lookup("next.test") != q.Lookup("next.test") {
		t.Fatal("the cursors differ after the rewrite")
	}
}

func TestPersistenceFailureDoesNotFailLookups(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fakeip.v2")
	p := mustOpen(t, path, product)
	_ = p.log.f.Close() // the disk went away
	a := p.Lookup("a.test")
	if !a.IsValid() || p.PersistErrors() == 0 {
		t.Fatalf("address %v, %d persistence errors", a, p.PersistErrors())
	}
	if h, _ := p.Host(a); h != "a.test" {
		t.Fatal("the mapping is not kept in memory")
	}
}

func TestConcurrentLookupsNeverShareAnAddress(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fakeip.v2")
	p := mustOpen(t, path, product)
	var wg sync.WaitGroup
	var mu sync.Mutex
	got := map[netip.Addr]string{}
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				n := fmt.Sprintf("w%d-%d.test", w, i)
				a := p.Lookup(n)
				_, _ = p.Host(a)
				p.IsFake(a)
				mu.Lock()
				if other, ok := got[a]; ok && other != n {
					t.Errorf("%v issued to %q and %q", a, other, n)
				}
				got[a] = n
				mu.Unlock()
				if i%100 == 0 {
					_ = p.Sync()
				}
			}
		}()
	}
	wg.Wait()
	q := mustOpen(t, path, product)
	if q.Len() != 4000 {
		t.Fatalf("%d mappings after the race, want 4000", q.Len())
	}
}

// After a failed append and no new names, Sync must not report success while the file lacks the mappings: it rewrites the
// whole state, and fails for as long as the rewrite does.
func TestSyncRewritesABrokenLogAndFailsWhileThatFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fakeip.v2")
	p := mustOpen(t, path, product)
	p.Lookup("a.test")
	p.log.inject = func(b []byte) (int, error) { return 0, errors.New("disk full") }
	p.Lookup("b.test") // in memory only
	p.log.inject = nil
	if !p.log.broken || p.PersistErrors() != 1 {
		t.Fatalf("broken %v, %d errors", p.log.broken, p.PersistErrors())
	}
	_ = os.Mkdir(path+".tmp", 0o700) // the rewrite cannot be made
	if err := p.Sync(); err == nil || !p.log.broken || p.PersistErrors() != 2 {
		t.Fatalf("Sync on a broken log with a failing rewrite: %v, broken %v, %d errors", err, p.log.broken, p.PersistErrors())
	}
	_ = os.Remove(path + ".tmp")
	if err := p.Sync(); err != nil || p.log.broken || p.PersistErrors() != 2 {
		t.Fatalf("Sync after the disk is back: %v, broken %v, %d errors", err, p.log.broken, p.PersistErrors())
	}
	_ = p.Close()
	if q := mustOpen(t, path, product); q.Len() != 2 {
		t.Fatalf("%d mappings after a restart, want 2", q.Len())
	}
}

func crcOf(b []byte) []byte {
	v := crc32.ChecksumIEEE(b)
	return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}

// A write that stops half way leaves a torn record in the middle of the log; the next change rewrites the whole state, so
// nothing written after it is lost at the next start.
func TestShortWriteIsRepairedByARewrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fakeip.v2")
	p := mustOpen(t, path, product)
	p.Lookup("a.test")
	p.Lookup("b.test")
	p.log.inject = func(b []byte) (int, error) {
		n, _ := p.log.f.Write(b[:len(b)/2])
		return n, errors.New("disk full")
	}
	c := p.Lookup("c.test") // fails to persist; the mapping is in memory
	if p.PersistErrors() != 1 {
		t.Fatalf("%d persistence errors", p.PersistErrors())
	}
	// The disk is still failing: the rewrite fails too, and the file stays marked.
	p.log.inject = nil
	realRename := p.log.path
	_ = os.Mkdir(realRename+".tmp", 0o700) // a directory in the way makes the rewrite fail
	d := p.Lookup("d.test")
	if !p.log.broken || p.PersistErrors() != 2 {
		t.Fatalf("broken %v, %d errors", p.log.broken, p.PersistErrors())
	}
	_ = os.Remove(realRename + ".tmp")
	e := p.Lookup("e.test") // the disk is back: rewrite, then go on appending
	if p.log.broken {
		t.Fatal("still marked after a successful rewrite")
	}
	f := p.Lookup("f.test")
	_ = p.Close()

	q := mustOpen(t, path, product)
	if q.Info().Truncated || q.Len() != 6 {
		t.Fatalf("after a reopen: %d mappings, %+v", q.Len(), q.Info())
	}
	for name, a := range map[string]netip.Addr{"c.test": c, "d.test": d, "e.test": e, "f.test": f} {
		if h, _ := q.Host(a); h != name {
			t.Fatalf("%v maps to %q, want %s", a, h, name)
		}
	}
	if next := q.Lookup("g.test"); next != f.Next() {
		t.Fatalf("the cursor continues at %v, want %v", next, f.Next())
	}
}

func TestHostOutOfRangeFastPathAndConcurrentSync(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fakeip.v2")
	p := mustOpen(t, path, product)
	defer p.Close()

	// Real and reserved addresses outside [first, last) must never match.
	for _, s := range []string{"1.1.1.1", "8.8.8.8", "198.18.0.0", "198.18.0.1", "198.18.0.2", "198.18.0.3", "198.18.255.255", "198.19.0.4", "2001:db8::1"} {
		if h, ok := p.Host(netip.MustParseAddr(s)); ok || h != "" {
			t.Fatalf("Host(%s) = %q, %v; want empty, false", s, h, ok)
		}
	}

	first := p.Lookup("stable.example.com")
	var wg sync.WaitGroup
	stop := make(chan struct{})
	// Concurrent readers hitting Host/Len/Snapshot while writers allocate and Sync/Flush run.
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			realIP := netip.MustParseAddr("8.8.8.8")
			for {
				select {
				case <-stop:
					return
				default:
				}
				_, _ = p.Host(first)
				_, _ = p.Host(realIP)
				_ = p.Len()
				_, _, _ = p.Snapshot()
			}
		}()
	}
	for i := 0; i < 200; i++ {
		p.Lookup(fmt.Sprintf("conc-%d.test", i))
		if i%25 == 0 {
			if err := p.Sync(); err != nil {
				t.Errorf("Sync: %v", err)
			}
		}
	}
	close(stop)
	wg.Wait()
	if h, ok := p.Host(first); !ok || h != "stable.example.com" {
		t.Fatalf("Host(%v) = %q, %v", first, h, ok)
	}
}

// A concurrent Lookup for the same newly allocated host must not return the address before the
// state-file write has completed; otherwise a crash right after the second caller returns would lose
// an address already handed out to a client.
func TestLookupConcurrentWaitsForPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fakeip.v2")
	p := mustOpen(t, path, product)
	defer p.Close()

	entered := make(chan struct{})
	release := make(chan struct{})
	p.log.inject = func(b []byte) (int, error) {
		close(entered)
		<-release
		return p.log.f.Write(b)
	}

	res1 := make(chan netip.Addr, 1)
	go func() { res1 <- p.Lookup("race.example.com") }()

	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("first Lookup never reached state-file write")
	}

	res2 := make(chan netip.Addr, 1)
	go func() { res2 <- p.Lookup("race.example.com") }()

	select {
	case got := <-res2:
		t.Fatalf("concurrent Lookup returned %v before state-file write finished", got)
	case <-time.After(50 * time.Millisecond):
	}

	close(release)
	a1 := <-res1
	a2 := <-res2
	if a1 != a2 {
		t.Fatalf("concurrent Lookups disagreed: %v vs %v", a1, a2)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	q := mustOpen(t, path, product)
	defer q.Close()
	if h, ok := q.Host(a1); !ok || h != "race.example.com" {
		t.Fatalf("after reopen: Host(%v) = %q, %v; want race.example.com", a1, h, ok)
	}
}

func BenchmarkPoolHostRealIP(b *testing.B) {
	p, err := Open(Options{Prefix: product})
	if err != nil {
		b.Fatal(err)
	}
	p.Lookup("example.com")
	realIP := netip.MustParseAddr("1.1.1.1")
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, _ = p.Host(realIP)
		}
	})
}

func BenchmarkPoolHostFakeIP(b *testing.B) {
	p, err := Open(Options{Prefix: product})
	if err != nil {
		b.Fatal(err)
	}
	fakeIP := p.Lookup("example.com")
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, _ = p.Host(fakeIP)
		}
	})
}
