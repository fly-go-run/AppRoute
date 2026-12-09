package group

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
)

// leaf is a fake node, DIRECT or REJECT. A direct leaf refuses a strict dial itself, as the real DIRECT dial does.
type leaf struct {
	name     string
	kind     Kind
	udp      bool
	err      error
	entry    []string
	consumed int
	tcp, pkt atomic.Int32
}

func (l *leaf) Name() string                { return l.name }
func (l *leaf) Kind() Kind                  { return l.kind }
func (l *leaf) SupportsUDP() bool           { return l.udp }
func (l *leaf) Unwrap(Network, bool) Member { return nil }
func (l *leaf) ResetSession()               {}
func (l *leaf) Close() error                { return nil }
func (l *leaf) refuse(d *Dial) error {
	if l.kind == KindDirect && d.Dest.Strict {
		return ErrStrictDirect
	}
	return l.err
}

func (l *leaf) DialTCP(_ context.Context, d *Dial) (TCPResult, error) {
	l.tcp.Add(1)
	if err := l.refuse(d); err != nil {
		return TCPResult{}, err
	}
	a, _ := net.Pipe()
	return TCPResult{Conn: a, Chain: []string{l.name}, Entry: l.entry, Consumed: l.consumed}, nil
}

func (l *leaf) ListenUDP(_ context.Context, d *Dial) (UDPResult, error) {
	l.pkt.Add(1)
	if !l.udp {
		return UDPResult{}, ErrNoUDP
	}
	if err := l.refuse(d); err != nil {
		return UDPResult{}, err
	}
	return UDPResult{Chain: []string{l.name}}, nil
}

func node(name string) *leaf { return &leaf{name: name, kind: KindProxy, udp: true} }
func direct() *leaf          { return &leaf{name: "DIRECT", kind: KindDirect, udp: true} }
func reject() *leaf          { return &leaf{name: "REJECT", kind: KindReject} }
func sel(t *testing.T, name string, o SelectOptions, ms ...Member) *Select {
	t.Helper()
	s, err := NewSelect(name, ms, o)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSelectPicksFirstThenSet(t *testing.T) {
	a, b := node("A"), node("B")
	var changes []string
	s := sel(t, "G", SelectOptions{OnChange: func(n string, r Reason) { changes = append(changes, n) }}, a, b)
	if s.Now() != "A" || s.Current(false) != Member(a) {
		t.Fatalf("default pick = %s", s.Now())
	}
	if err := s.Set("B"); err != nil || s.Now() != "B" {
		t.Fatalf("Set B: %v, now %s", err, s.Now())
	}
	if len(changes) != 1 || changes[0] != "G" {
		t.Fatalf("OnChange calls = %v", changes)
	}
	if err := s.Set("nope"); err == nil || s.Now() != "B" || len(changes) != 1 {
		t.Fatalf("an unknown member must change nothing: %v, now %s, calls %v", err, s.Now(), changes)
	}
}

func TestSelectForceSetIsSilentAndIgnoresUnknown(t *testing.T) {
	calls := 0
	s := sel(t, "G", SelectOptions{OnChange: func(string, Reason) { calls++ }}, node("A"), node("B"))
	s.ForceSet("B")
	if s.Now() != "B" || calls != 0 {
		t.Fatalf("ForceSet B: now %s, calls %d", s.Now(), calls)
	}
	s.ForceSet("gone") // a stored choice whose member vanished: the first member, as before
	if s.Now() != "A" || calls != 0 {
		t.Fatalf("ForceSet unknown: now %s, calls %d", s.Now(), calls)
	}
}

func TestSelectDuplicateNamesUseFirst(t *testing.T) {
	a1, a2 := node("A"), node("A")
	s := sel(t, "G", SelectOptions{}, node("X"), a1, a2)
	_ = s.Set("A")
	if s.Current(false) != Member(a1) {
		t.Fatal("a repeated name must pick its first occurrence")
	}
}

func TestSelectNeedsMembers(t *testing.T) {
	if _, err := NewSelect("G", nil, SelectOptions{}); err == nil {
		t.Fatal("a group without members must be refused")
	}
}

func TestSelectTCPResultCarriesActualChainEntryConsumed(t *testing.T) {
	n := node("N")
	n.entry, n.consumed = []string{"Entry", "E1"}, 7
	inner := sel(t, "Inner", SelectOptions{}, n)
	outer := sel(t, "Outer", SelectOptions{}, inner)
	r, err := outer.DialTCP(context.Background(), &Dial{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Conn.Close()
	if got := join(r.Chain); got != "Outer>Inner>N" {
		t.Fatalf("chain = %s", got)
	}
	if join(r.Entry) != "Entry>E1" || r.Consumed != 7 {
		t.Fatalf("entry %v, consumed %d", r.Entry, r.Consumed)
	}
}

func TestSelectOnlyDialsTheChosenMember(t *testing.T) {
	a, b := node("A"), node("B")
	s := sel(t, "G", SelectOptions{}, a, b)
	_ = s.Set("B")
	r, err := s.DialTCP(context.Background(), &Dial{})
	if err != nil {
		t.Fatal(err)
	}
	r.Conn.Close()
	if a.tcp.Load() != 0 || b.tcp.Load() != 1 {
		t.Fatalf("dials: A %d, B %d", a.tcp.Load(), b.tcp.Load())
	}
}

func TestSelectMemberErrorPassesThroughAndNeverFallsBack(t *testing.T) {
	boom := errors.New("boom")
	a, b := node("A"), node("B")
	a.err = boom
	s := sel(t, "G", SelectOptions{}, a, b)
	if _, err := s.DialTCP(context.Background(), &Dial{}); err != boom {
		t.Fatalf("err = %v", err)
	}
	if b.tcp.Load() != 0 {
		t.Fatal("a failed member must not send the dial to another one")
	}
}

// The strict flow never takes DIRECT: chosen directly, through a nested group, and for UDP; the nested case is refused by
// the leaf, the direct case by the group before any attempt.
func TestSelectStrictNeverReachesDirect(t *testing.T) {
	d := direct()
	s := sel(t, "G", SelectOptions{}, node("A"), d)
	_ = s.Set("DIRECT")
	if _, err := s.DialTCP(context.Background(), &Dial{Dest: Dest{Strict: true}}); !errors.Is(err, ErrStrictDirect) {
		t.Fatalf("TCP err = %v", err)
	}
	if d.tcp.Load() != 0 {
		t.Fatal("the group must refuse before dialling DIRECT")
	}
	if _, err := s.ListenUDP(context.Background(), &Dial{Dest: Dest{Strict: true}}); !errors.Is(err, ErrStrictDirect) {
		t.Fatalf("UDP err = %v", err)
	}

	nested := sel(t, "Outer", SelectOptions{}, sel(t, "Inner", SelectOptions{}, d))
	if _, err := nested.DialTCP(context.Background(), &Dial{Dest: Dest{Strict: true}}); !errors.Is(err, ErrStrictDirect) {
		t.Fatalf("nested TCP err = %v", err)
	}
	if _, err := nested.ListenUDP(context.Background(), &Dial{Dest: Dest{Strict: true}}); !errors.Is(err, ErrStrictDirect) {
		t.Fatalf("nested UDP err = %v", err)
	}

	// Not strict (or covered by the local-network exception, which the caller expresses by leaving Strict off): DIRECT is fine.
	r, err := s.DialTCP(context.Background(), &Dial{})
	if err != nil {
		t.Fatalf("non-strict DIRECT: %v", err)
	}
	r.Conn.Close()
}

func TestSelectRejectIsNotRefusedAsStrict(t *testing.T) {
	s := sel(t, "G", SelectOptions{}, reject())
	r, err := s.DialTCP(context.Background(), &Dial{Dest: Dest{Strict: true}})
	if err != nil {
		t.Fatalf("a strict flow sent to REJECT is the policy's own answer: %v", err)
	}
	r.Conn.Close()
}

func TestSelectUDP(t *testing.T) {
	tcpOnly := node("TCPOnly")
	tcpOnly.udp = false
	s := sel(t, "G", SelectOptions{}, tcpOnly, node("U"))
	if s.SupportsUDP() {
		t.Fatal("a group on a node without UDP carries none")
	}
	if _, err := s.ListenUDP(context.Background(), &Dial{}); !errors.Is(err, ErrNoUDP) {
		t.Fatalf("err = %v (a node without UDP must not fall back to another member)", err)
	}
	_ = s.Set("U")
	if !s.SupportsUDP() {
		t.Fatal("a group on a UDP node carries UDP")
	}
	r, err := s.ListenUDP(context.Background(), &Dial{})
	if err != nil || join(r.Chain) != "G>U" {
		t.Fatalf("UDP chain %v, err %v", r.Chain, err)
	}

	off := sel(t, "Off", SelectOptions{DisableUDP: true}, node("U"))
	if off.SupportsUDP() {
		t.Fatal("DisableUDP")
	}
	if _, err := off.ListenUDP(context.Background(), &Dial{}); !errors.Is(err, ErrNoUDP) {
		t.Fatalf("DisableUDP dial err = %v", err)
	}
}

func TestSelectUnwrapIsSideEffectFree(t *testing.T) {
	a, b := node("A"), node("B")
	s := sel(t, "G", SelectOptions{}, a, b)
	_ = s.Set("B")
	for _, n := range []Network{TCP, UDP} {
		for _, touch := range []bool{false, true} {
			if got := s.Unwrap(n, touch); got != Member(b) {
				t.Fatalf("Unwrap(%d, %v) = %v", n, touch, got)
			}
		}
	}
	if a.tcp.Load()+b.tcp.Load()+a.pkt.Load()+b.pkt.Load() != 0 {
		t.Fatal("a query must not dial")
	}
	if b.Unwrap(TCP, true) != nil {
		t.Fatal("a node picks nothing")
	}
}

// Set while flows dial (run with -race): every dial lands on one member, never a torn choice.
func TestSelectConcurrentSetAndDial(t *testing.T) {
	a, b := node("A"), node("B")
	s := sel(t, "G", SelectOptions{OnChange: func(string, Reason) {}}, a, b)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				r, err := s.DialTCP(context.Background(), &Dial{})
				if err != nil {
					t.Error(err)
					return
				}
				if c := join(r.Chain); c != "G>A" && c != "G>B" {
					t.Errorf("chain %s", c)
				}
				r.Conn.Close()
			}
		}()
	}
	for j := 0; j < 200; j++ {
		_ = s.Set([]string{"A", "B"}[j%2])
	}
	wg.Wait()
}

func join(s []string) string {
	out := ""
	for i, v := range s {
		if i > 0 {
			out += ">"
		}
		out += v
	}
	return out
}
