package engine

import (
	"context"
	"fmt"

	"runtime"
	"testing"
	"time"
)

// NT1 review: a tested node's adapter must really be closed. QUIC based adapters keep a session, its goroutines and its
// keepalives until Close; a Close that does nothing (outbound.Base) leaves all of it behind for every test.

// settledGoroutines waits for the goroutine count to come back to at most want (QUIC teardown is asynchronous).
func settledGoroutines(want int) int {
	n := runtime.NumGoroutine()
	for i := 0; i < 100 && n > want; i++ {
		time.Sleep(50 * time.Millisecond)
		n = runtime.NumGoroutine()
	}
	return n
}

func TestTestedHysteria2NodeLeavesNoSessionBehind(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	nodeTestProbe(t)
	hyPort, handshakes := hysteria2Server(t)
	link := fmt.Sprintf("hysteria2://pw@127.0.0.1:%d?insecure=1&sni=localhost#Hy2", hyPort)
	// One warm-up run: lazily started package goroutines are not the test's.
	if r := nodeTestOne(t, link); r.Ms < 1 {
		t.Fatalf("warm-up = %+v", r)
	}
	before := settledGoroutines(0)
	for i := 0; i < 3; i++ {
		if r := nodeTestOne(t, link); r.Ms < 1 {
			t.Fatalf("run %d = %+v", i, r)
		}
	}
	if handshakes.Load() < 4 {
		t.Fatalf("handshakes = %d: each test builds its own session", handshakes.Load())
	}
	if after := settledGoroutines(before + 2); after > before+2 {
		t.Fatalf("goroutines %d -> %d: tested Hysteria 2 sessions stayed alive", before, after)
	}
}

func TestTestedTuicNodeLeavesNoSessionBehind(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	nodeTestProbe(t)
	port := tuicServer(t)
	def := tuicNodeFor(port, nil)

	probe := func() {
		proxy, err := nativeNodeFixture(def)
		if err != nil {
			t.Fatal(err)
		}
		defer proxy.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if ms, err := proxy.URLTest(ctx, nodeTestURL, ""); err != nil || ms == 0 {
			t.Fatalf("URLTest = %d, %v", ms, err)
		}
	}
	probe() // warm-up
	before := settledGoroutines(0)
	for i := 0; i < 3; i++ {
		probe()
	}
	if after := settledGoroutines(before + 2); after > before+2 {
		t.Fatalf("goroutines %d -> %d: tested TUIC sessions stayed alive", before, after)
	}
}
