package engine

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
)

func TestNameTablesWildcardSplit(t *testing.T) {
	n := &nameTables{hosts: map[string][]netip.Addr{}, mapped: map[netip.Addr]rememberedName{}}
	ipExact := netip.MustParseAddr("10.0.0.1")
	ipStar := netip.MustParseAddr("10.0.0.2")
	ipPlus1 := netip.MustParseAddr("10.0.0.3")
	ipPlus2 := netip.MustParseAddr("10.0.0.4")
	ipDeep := netip.MustParseAddr("10.0.0.5")

	n.addHost("Exact.Example.", ipExact)
	if len(n.wildcards) != 0 {
		t.Fatalf("exact host entered wildcards: %+v", n.wildcards)
	}
	if got := n.Addresses("miss.example"); got != nil {
		t.Fatalf("miss with empty wildcards = %v", got)
	}

	n.addHost("*.star.example", ipStar)
	n.addHost("+.plus.example", ipPlus1)
	n.addHost("+.plus.example", ipPlus2)
	n.addHost("*.sub.plus.example", ipDeep)

	if len(n.hosts) != 1 || len(n.wildcards) != 3 {
		t.Fatalf("hosts=%d wildcards=%d, want 1 and 3", len(n.hosts), len(n.wildcards))
	}
	if got := n.Addresses("exact.example"); len(got) != 1 || got[0] != ipExact {
		t.Fatalf("exact = %v", got)
	}
	if got := n.Addresses("star.example"); got != nil {
		t.Fatalf("*.star.example should not match apex: %v", got)
	}
	if got := n.Addresses("a.star.example"); len(got) != 1 || got[0] != ipStar {
		t.Fatalf("a.star.example = %v", got)
	}
	if got := n.Addresses("plus.example"); len(got) != 2 || got[0] != ipPlus1 || got[1] != ipPlus2 {
		t.Fatalf("plus.example = %v", got)
	}
	if got := n.Addresses("a.plus.example"); len(got) != 2 || got[0] != ipPlus1 {
		t.Fatalf("a.plus.example = %v", got)
	}
	if got := n.Addresses("x.sub.plus.example"); len(got) != 1 || got[0] != ipDeep {
		t.Fatalf("longest suffix match failed: %v", got)
	}
}

func TestSyntheticAddrAtomicPrefix(t *testing.T) {
	t.Cleanup(func() { _ = SetEnhancedMode(EnhancedOff, "") })
	if !syntheticAddr(netip.MustParseAddr("198.18.0.4")) {
		t.Fatal("default fake range not synthetic")
	}
	if syntheticAddr(netip.MustParseAddr("10.200.0.4")) {
		t.Fatal("unrelated range marked synthetic")
	}
	if err := SetEnhancedMode(EnhancedOn, "10.200.0.1/16"); err != nil {
		t.Fatal(err)
	}
	if !syntheticAddr(netip.MustParseAddr("10.200.0.4")) {
		t.Fatal("updated fake range not synthetic")
	}
	if got := fakeRangePrefix(); got != netip.MustParsePrefix("10.200.0.0/16") {
		t.Fatalf("fakeRangePrefix = %v", got)
	}
}

func TestEngineReadLockDoesNotBlockTryRLock(t *testing.T) {
	// Status, MissingTargets, prefetchRuleSets and catchUpRuleSets must use RLock so MatchDirect's TryRLock succeeds concurrently.
	mu.RLock()
	defer mu.RUnlock()
	if !mu.TryRLock() {
		t.Fatal("TryRLock failed while RLock held")
	}
	mu.RUnlock()
	_ = MissingTargets()
	_ = Status()
}

func TestConnRegistryForEachAndSummary(t *testing.T) {
	reg := newConnRegistry()
	var localCalls atomic.Int32
	trA := reg.Join(ConnInfo{Network: "tcp", Chain: []string{"DIRECT"}, Upload: 5}, func() net.Addr {
		localCalls.Add(1)
		return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1}
	}, nil)
	trB := reg.Join(ConnInfo{Network: "udp", Chain: []string{"Node"}}, nil, nil)
	trA.AddUp(10)
	trA.AddDown(20)
	trB.AddUp(30)
	trB.AddDown(40)

	seen := map[string]ConnInfo{}
	reg.ForEach(func(c *ConnInfo) {
		seen[c.ID] = *c
	})
	if len(seen) != 2 || localCalls.Load() != 0 {
		t.Fatalf("ForEach saw %d rows, localCalls=%d", len(seen), localCalls.Load())
	}
	up, down, count := reg.ConnSummary()
	if up != 45 || down != 60 || count != 2 {
		t.Fatalf("ConnSummary = %d/%d/%d, want 45/60/2", up, down, count)
	}
	_ = trA.Close()
	up, down, count = reg.ConnSummary()
	if up != 45 || down != 60 || count != 1 {
		t.Fatalf("ConnSummary after close = %d/%d/%d, want 45/60/1", up, down, count)
	}
}

func TestUDPRawReaderAndReplyBufPooling(t *testing.T) {
	swiftFD, coreConn, err := datagramPair()
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(swiftFD)
	defer coreConn.Close()

	uc, ok := coreConn.(*net.UnixConn)
	if !ok {
		t.Fatalf("expected *net.UnixConn, got %T", coreConn)
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	rr := newUDPRawReader(rc)
	defer rr.release()

	// Write a datagram from the Swift side and read it via udpRawReader.
	payload := []byte("hello-udp-raw")
	if _, err := syscall.Write(swiftFD, payload); err != nil {
		t.Fatal(err)
	}
	_ = coreConn.SetReadDeadline(time.Now().Add(time.Second))
	got, flags, err := rr.read()
	if err != nil || string(got) != string(payload) || flags&syscall.MSG_TRUNC != 0 {
		t.Fatalf("read = %q flags=%x err=%v", got, flags, err)
	}

	// Next read with a short deadline hits EAGAIN (releasing bp) and times out cleanly.
	_ = coreConn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	_, _, err = rr.read()
	if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("expected timeout error, got %v", err)
	}
	if rr.bp != nil {
		t.Fatal("udpRawReader retained buffer after EAGAIN/timeout")
	}

	// Verify reply buffer pool sizing and release.
	small := getUDPReplyBuf(128)
	if small.bp == nil || cap(*small.bp) != udpReplySmallCap {
		t.Fatalf("small reply buf cap=%d", cap(small.data))
	}
	small.release()
	large := getUDPReplyBuf(4096)
	if large.bp == nil || cap(*large.bp) != udpMaxMessage {
		t.Fatalf("large reply buf cap=%d", cap(large.data))
	}
	large.release()
}

func TestUDPDiagnosticsConcurrentLockFree(t *testing.T) {
	d := isolatedOBS2Diagnostics()
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				d.udpObservation(V2D.UDPDiagnostic{Event: V2D.UDPSent, Exit: V2D.UDPExitDirect, Bytes: 10})
				d.udpObservation(V2D.UDPDiagnostic{Event: V2D.UDPReceived, Exit: V2D.UDPExitProxy, Bytes: 20})
				d.udpObservation(V2D.UDPDiagnostic{Event: V2D.UDPWriteError, Exit: V2D.UDPExitProxy})
				d.udpDrop(V2D.DropQueueFull, 1)
				d.udpDeliveryError()
			}
		}()
	}
	wg.Wait()
	values := obs2Window(d, d.began.Add(diagnosticWindow))
	if len(values) != 2 || values[1].UDP == nil {
		t.Fatalf("windows = %+v", values)
	}
	u := values[1].UDP
	if u.Direct.SentPackets != 4000 || u.Direct.SentBytes != 40000 ||
		u.Proxy.ReceivedPackets != 4000 || u.Proxy.ReceivedBytes != 80000 ||
		u.Proxy.WriteErrors != 4000 || u.QueueDrops != 4000 || u.DeliveryErrors != 4000 {
		t.Fatalf("unexpected counters: %+v", u)
	}
}

func BenchmarkSyntheticAddr(b *testing.B) {
	ip := netip.MustParseAddr("1.1.1.1")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = syntheticAddr(ip)
	}
}

func BenchmarkNameTablesAddressesMiss(b *testing.B) {
	n := &nameTables{hosts: map[string][]netip.Addr{}, mapped: map[netip.Addr]rememberedName{}}
	for i := 0; i < 200; i++ {
		n.addHost("host-"+string(rune('a'+i%26))+".local", netip.MustParseAddr("127.0.0.1"))
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = n.Addresses("www.example.com")
	}
}
