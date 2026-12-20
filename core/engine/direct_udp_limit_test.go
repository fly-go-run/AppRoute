package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

type limitTestSockets struct {
	failNext bool
}

func (s *limitTestSockets) dial(context.Context, []netip.AddrPort, familyPref) (net.Conn, error) {
	return nil, errors.New("unused")
}

func (s *limitTestSockets) listen(_ context.Context, network string) (net.PacketConn, error) {
	if s.failNext {
		s.failNext = false
		return nil, errors.New("synthetic bind failure")
	}
	if network == "udp6" {
		return net.ListenPacket("udp6", "[::1]:0")
	}
	return net.ListenPacket("udp4", "127.0.0.1:0")
}

func TestDirectUDPSocketLimit(t *testing.T) {
	prevLimit := directUDPSocketLimit.Load()
	prevActive := directUDPSocketActive.Load()
	prevPeak := directUDPSocketPeak.Load()
	prevRejected := directUDPSocketRejected.Load()
	directUDPSocketActive.Store(0)
	directUDPSocketPeak.Store(0)
	directUDPSocketRejected.Store(0)
	SetDirectUDPSocketLimit(2)
	t.Cleanup(func() {
		directUDPSocketLimit.Store(prevLimit)
		directUDPSocketActive.Store(prevActive)
		directUDPSocketPeak.Store(prevPeak)
		directUDPSocketRejected.Store(prevRejected)
	})

	socks := &limitTestSockets{}
	x := newDirect("DIRECT", directOptions{socks: socks})
	dial4 := &V2X.Dial{Dest: V2X.Dest{IP: netip.MustParseAddr("127.0.0.1"), Port: 9}}

	// Failed listen must not leak a slot.
	socks.failNext = true
	if _, err := x.ListenUDP(context.Background(), dial4); err == nil {
		t.Fatal("expected synthetic listen error")
	}
	if got := DirectUDPSocketStats().Active; got != 0 {
		t.Fatalf("failed listen leaked slot: active=%d", got)
	}

	r1, err := x.ListenUDP(context.Background(), dial4)
	if err != nil {
		t.Fatalf("ListenUDP 1: %v", err)
	}
	r2, err := x.ListenUDP(context.Background(), dial4)
	if err != nil {
		_ = r1.Conn.Close()
		t.Fatalf("ListenUDP 2: %v", err)
	}

	// 3rd socket hits the limit with a final error so the dispatcher does not retry.
	_, err = x.ListenUDP(context.Background(), dial4)
	if !errors.Is(err, ErrDirectUDPSocketLimit) {
		_ = r1.Conn.Close()
		_ = r2.Conn.Close()
		t.Fatalf("ListenUDP 3 err = %v, want ErrDirectUDPSocketLimit", err)
	}
	var de *V2X.DialError
	if !errors.As(err, &de) || !de.Final {
		_ = r1.Conn.Close()
		_ = r2.Conn.Close()
		t.Fatalf("expected final DialError on limit hit, got %T (%v)", err, err)
	}

	// Dual-stack 2nd socket in slotFor must also honor the limit.
	dpc := r1.Conn.(*directPacketConn)
	if _, err := dpc.slotFor(false); !errors.Is(err, ErrDirectUDPSocketLimit) {
		_ = r1.Conn.Close()
		_ = r2.Conn.Close()
		t.Fatalf("slotFor(v6) at cap err = %v, want ErrDirectUDPSocketLimit", err)
	}

	// Closing r2 frees 1 slot -> r1 can now open its 2nd family socket, and closing r1 releases both slots.
	p1 := uint16(dpc.LocalAddr().(*net.UDPAddr).Port)
	p2 := uint16(r2.Conn.(*directPacketConn).LocalAddr().(*net.UDPAddr).Port)
	if !IsDirectUDPOutboundPort(p1) || !IsDirectUDPOutboundPort(p2) {
		_ = r1.Conn.Close()
		_ = r2.Conn.Close()
		t.Fatalf("expected active DIRECT UDP ports %d and %d to be tracked", p1, p2)
	}
	_ = r2.Conn.Close()
	if IsDirectUDPOutboundPort(p2) {
		_ = r1.Conn.Close()
		t.Fatalf("expected closed DIRECT UDP port %d to be untracked", p2)
	}
	if got := DirectUDPSocketStats().Active; got != 1 {
		_ = r1.Conn.Close()
		t.Fatalf("after closing r2, active=%d, want 1", got)
	}
	slot2, err := dpc.slotFor(false)
	if err != nil {
		_ = r1.Conn.Close()
		t.Fatalf("slotFor(v6) after freeing slot: %v", err)
	}
	p1v6 := uint16(slot2.pc.LocalAddr().(*net.UDPAddr).Port)
	if !IsDirectUDPOutboundPort(p1v6) {
		_ = r1.Conn.Close()
		t.Fatalf("expected dual-stack 2nd socket port %d to be tracked", p1v6)
	}
	if got := DirectUDPSocketStats().Active; got != 2 {
		_ = r1.Conn.Close()
		t.Fatalf("after dual-stack slotFor, active=%d, want 2", got)
	}
	_ = r1.Conn.Close()
	// Closing twice must not underflow.
	_ = r1.Conn.Close()
	if IsDirectUDPOutboundPort(p1) || IsDirectUDPOutboundPort(p1v6) {
		t.Fatalf("expected both ports %d and %d to be untracked after close", p1, p1v6)
	}

	st := DirectUDPSocketStats()
	if st.Active != 0 || st.Peak != 2 || st.Limit != 2 || st.Rejected != 2 {
		t.Fatalf("unexpected final stats: %+v", st)
	}
}

func TestRESTMetricsIncludesUDPLimits(t *testing.T) {
	SetTProxyUDPStatsHandler(func() any {
		return map[string]any{"active": 3, "localActive": 1, "maxTotal": 2048, "maxLocal": 256, "loopbackDropped": 0}
	})
	SetRouterConflictsHandler(func() any {
		return map[string]any{"severity": "critical", "activeTables": []string{"inet passwall2"}}
	})
	t.Cleanup(func() {
		SetTProxyUDPStatsHandler(nil)
		SetRouterConflictsHandler(nil)
	})

	h := newRESTHandlerWithOptions("s", true)
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics = %d, want 200", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode /metrics: %v", err)
	}
	if _, ok := body["directUDPSockets"]; !ok {
		t.Fatalf("/metrics missing directUDPSockets: %v", body)
	}
	tp, ok := body["tproxyUDP"].(map[string]any)
	if !ok || tp["maxLocal"] != float64(256) || tp["maxTotal"] != float64(2048) {
		t.Fatalf("/metrics unexpected tproxyUDP: %#v", body["tproxyUDP"])
	}
	cf, ok := body["conflicts"].(map[string]any)
	if !ok || cf["severity"] != "critical" {
		t.Fatalf("/metrics unexpected conflicts: %#v", body["conflicts"])
	}
}
