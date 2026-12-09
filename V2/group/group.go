// Package group is AppRoute's own policy groups (docs/specs/V2-R5-groups.md). A group picks one of its members for a
// connection and hands the dial to it; groups nest, because a group is a member too. It imports nothing outside the
// standard library and V2/exit: the engine gives it members (nodes, DIRECT, REJECT, other groups) through the Member interface and
// turns its results back into whatever the rest of the engine speaks.
//
// Select is the group picked by hand (R5a). URLTest and Fallback (R5b) add the shared health check (check.go, probe.go) and
// fast failover (race.go) on the same interface.
//
// The strict rule (a strict flow never leaves DIRECT, the local network aside) is held by the member that actually
// dials DIRECT: its DialTCP / ListenUDP refuses a Dial with Dest.Strict set. A group also refuses at once when the member it
// chose is DIRECT itself, so a group never depends on a leaf's goodwill, but it does not predict what a nested group
// would pick: that group makes its own choice and its own check at dial time.
package group

import (
	"context"
	"errors"

	"github.com/fly-go-run/AppRoute/V2/exit"
)

// The exit types live in V2/exit, which the dispatcher and the engine share with the groups; the names below keep this
// package's own vocabulary (a group's choices are Members).
type (
	// Network is the transport a member is asked about: a group may pick differently for TCP and UDP.
	Network = exit.Network
	// Kind is what a member is.
	Kind = exit.Kind
	// Member is what a group chooses between and dials through.
	Member = exit.Exit
	// Dial is what one attempt needs; the strict flag is Dial.Dest.Strict (set by the caller for a strict flow that the
	// local-network exception does not cover).
	Dial = exit.Dial
	Dest = exit.Dest
	// TCPResult and UDPResult are a successful attempt.
	TCPResult = exit.TCPResult
	UDPResult = exit.UDPResult
	// Health is what the checks found about one member for one probe URL.
	Health        = exit.Health
	PolicyRefusal = exit.PolicyRefusal
)

const (
	TCP = exit.TCP
	UDP = exit.UDP

	KindProxy  = exit.KindProxy  // a node
	KindDirect = exit.KindDirect // the DIRECT adapter itself (a group that may choose it is KindGroup)
	KindReject = exit.KindReject // REJECT and its relatives: the policy's answer, not a node
	KindGroup  = exit.KindGroup  // a group; Unwrap says what it picks
)

// Errors a group returns itself. A member's own errors pass through unchanged.
var (
	ErrStrictDirect = exit.ErrStrictDirect
	ErrNoUDP        = exit.ErrNoUDP
)

// Checked is a Member the checks can measure.
type Checked interface {
	Member
	exit.Checked
}

// Reason says why a group's choice changed.
type Reason uint8

const (
	// Manual: someone picked a member (Set). The embedder closes what ran through the old one at once.
	Manual Reason = iota
	// Auto: the group's own checks moved the choice (R5b). The embedder holds back while the network is down or settling.
	Auto
)

// memberFault reports whether err says the member failed (as opposed to the policy refusing the dial).
func memberFault(err error) bool {
	var p *PolicyRefusal
	return err != nil && !errors.As(err, &p) && !errors.Is(err, ErrStrictDirect) && !errors.Is(err, ErrNoUDP) &&
		!errors.Is(err, context.Canceled)
}

// prepend puts a group's name in front of a member's chain.
func prepend(name string, chain []string) []string {
	out := make([]string, 0, len(chain)+1)
	out = append(out, name)
	return append(out, chain...)
}
