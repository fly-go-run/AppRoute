package engine

import (
	"net"
	"net/netip"
	"time"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
)

// The connection snapshot interface shared by V2-R9 S2 and S3 (docs/specs/V2-R9-S0-interfaces.md §5). S3's registry
// implements it; S2's REST /connections, traffic.go, choices.go and network.go read and control connections through it
// only, so the two steps can be built in parallel. One row is one application connection: a TCP flow, or a UDP
// association. The hop to a chain's entry, the engine's own internal downloads and DNS answered by the core are not rows.

// ConnInfo is a copy of one row at the moment it was read.
type ConnInfo struct {
	ID      string
	Network string // "tcp" | "udp"
	Start   time.Time
	// SrcPort is the synthetic port the event stream uses for this flow (REST metadata.sourcePort).
	SrcPort     uint16
	Host        string // the name the flow was judged by; empty when it went by address
	DstIP       netip.Addr
	DstPort     uint16
	Rule        string
	RulePayload string
	// Chain is outermost first (the rule's target first, the node last), as in the events. REST reverses it once, on
	// output, because the app's /connections expects innermost first.
	Chain            []string
	Entry            []string // the real entry of a chained node, outermost first
	Upload, Download int64
	// InUser, Process and ProcessPath are the flow's identity as the extension sent it (not normalised: InUser is not always a
	// bundle id). Only the minute counter reads them; /connections does not show them.
	InUser, Process, ProcessPath string
	// LocalIP is the local address of the outgoing socket, zero when unknown; network.go closes the rows whose address
	// vanished.
	LocalIP netip.Addr

	// flow is the engine's state of a TCP flow, for the registry's hooks (decisions.go); nil for a UDP association.
	flow *flowState
}

// ConnTotals are the registry's byte totals since the core started (REST uploadTotal / downloadTotal).
type ConnTotals struct{ Upload, Download int64 }

// ConnSource is the read side: REST, traffic.go, choices.go, network.go.
type ConnSource interface {
	Connections() ([]ConnInfo, ConnTotals)
	Count() int
}

// ConnControl closes rows: network.go (vanished address, a different network), choices.go and apply.go (connections
// through a member that is no longer chosen or no longer exists), Stop. CloseWhere returns how many it closed; closing a
// row twice is a no-op.
type ConnControl interface {
	CloseWhere(pick func(*ConnInfo) bool) int
	CloseAll() int
}

// ConnSink is the write side, used by the dispatcher's observer: Join registers a row and returns the tracker the relay
// counts bytes into and closes (V2D.Tracker). localAddr is asked once, lazily, for ConnInfo.LocalIP; kill ends the
// connection from outside. SetHooks replaces statistic.SetTrackerHooks for decisions.go and traffic.go.
type ConnSink interface {
	Join(info ConnInfo, localAddr func() net.Addr, kill func()) V2D.Tracker
	SetHooks(added, closed func(*ConnInfo))
}
