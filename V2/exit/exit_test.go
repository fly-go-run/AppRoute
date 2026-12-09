package exit

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// stub is an Exit that is a group when next is set.
type stub struct {
	name string
	kind Kind
	next map[Network]Exit
}

func (s *stub) Name() string      { return s.name }
func (s *stub) Kind() Kind        { return s.kind }
func (s *stub) SupportsUDP() bool { return false }
func (s *stub) Unwrap(n Network, _ bool) Exit {
	if x := s.next[n]; x != nil {
		return x
	}
	return nil
}
func (s *stub) DialTCP(context.Context, *Dial) (TCPResult, error) { return TCPResult{}, nil }
func (s *stub) ListenUDP(context.Context, *Dial) (UDPResult, error) {
	return UDPResult{}, nil
}
func (s *stub) ResetSession() {}
func (s *stub) Close() error  { return nil }

func TestPredictChainAndLeafWalkNestedGroupsPerNetwork(t *testing.T) {
	tcpNode := &stub{name: "TCP node"}
	udpNode := &stub{name: "UDP node"}
	inner := &stub{name: "Inner", kind: KindGroup, next: map[Network]Exit{TCP: tcpNode, UDP: udpNode}}
	outer := &stub{name: "Outer", kind: KindGroup, next: map[Network]Exit{TCP: inner, UDP: inner}}

	if got := strings.Join(PredictChain(outer, TCP), ">"); got != "Outer>Inner>TCP node" {
		t.Errorf("TCP chain %q", got)
	}
	if got := strings.Join(PredictChain(outer, UDP), ">"); got != "Outer>Inner>UDP node" {
		t.Errorf("UDP chain %q", got)
	}
	if l := Leaf(outer, UDP); l != Exit(udpNode) {
		t.Errorf("UDP leaf %v", l.Name())
	}
	if l := Leaf(tcpNode, TCP); l != Exit(tcpNode) {
		t.Errorf("a node is its own leaf, got %v", l.Name())
	}
}

// A group that points back at itself must not loop.
func TestPredictChainAndLeafStopAtTheDepthLimit(t *testing.T) {
	loop := &stub{name: "Loop", kind: KindGroup, next: map[Network]Exit{}}
	loop.next[TCP] = loop
	if n := len(PredictChain(loop, TCP)); n != maxDepth {
		t.Errorf("chain of %d entries, want %d", n, maxDepth)
	}
	if Leaf(loop, TCP) != Exit(loop) {
		t.Error("the leaf of a loop is the loop")
	}
}

func TestPolicyRefusalWrapsAndUnwraps(t *testing.T) {
	inner := errors.New("refused")
	var err error = &PolicyRefusal{Err: inner}
	var p *PolicyRefusal
	if !errors.As(err, &p) || !errors.Is(err, inner) || err.Error() != "refused" {
		t.Errorf("refusal %v", err)
	}
}

// cands is a group that may dial any of its members (a url-test or fallback group).
type cands struct {
	stub
	members []Exit
}

func (c *cands) Candidates() []Exit { return c.members }

func TestMayEndDirectAndAttemptContext(t *testing.T) {
	direct := &stub{name: "DIRECT", kind: KindDirect}
	node := &stub{name: "Node", kind: KindProxy}
	sel := &stub{name: "Select", kind: KindGroup, next: map[Network]Exit{TCP: node}}
	fb := &cands{stub: stub{name: "Fallback", kind: KindGroup, next: map[Network]Exit{TCP: node}}, members: []Exit{node, direct}}
	outer := &stub{name: "Outer", kind: KindGroup, next: map[Network]Exit{TCP: fb}}
	for _, tc := range []struct {
		x    Exit
		want bool
	}{{direct, true}, {node, false}, {sel, false}, {fb, true}, {outer, true}} {
		if got := MayEndDirect(tc.x, TCP); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.x.Name(), got, tc.want)
		}
	}

	d := &Dial{NodeTimeout: time.Second}
	ctx, cancel := AttemptContext(context.Background(), node, d)
	if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > time.Second {
		t.Errorf("a node's attempt: deadline %v %v, want the node budget", dl, ok)
	}
	cancel()
	for _, x := range []Exit{direct, sel} {
		ctx, cancel := AttemptContext(context.Background(), x, d)
		if _, ok := ctx.Deadline(); ok {
			t.Errorf("%s: the attempt got a deadline of its own", x.Name())
		}
		cancel()
	}
}
