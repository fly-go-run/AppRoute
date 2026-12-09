package engine

import (
	"errors"
	"strings"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2R "github.com/fly-go-run/AppRoute/V2/rule"
)

// RoutePreview is where a flow would go under the current rules. It never dials and registers no connection.
type RoutePreview struct {
	Rule    string `json:"rule"`
	Payload string `json:"payload"`
	// CandidateChain is the rule's adapter followed by what each group currently resolves to, outermost first. A preview
	// does not count as a use of a group, and a url-test group's choice can differ at the real dial (the TCP race may pick
	// another member), so this is the candidate, not a promise.
	CandidateChain []string `json:"candidateChain"`
	// Outcome is "direct", "proxy", "reject" or "udp-unsupported" (UDP only: the matched node cannot carry it); also
	// "strict-direct" (a strict flow whose route ends at DIRECT: the real dial refuses it) and "quic-blocked" (UDP/443 whose
	// final policy is a proxy: the real flow is closed so the client retries over TCP).
	Outcome string `json:"outcome"`
	// Mode is ModeGlobal or ModeDirect when the matched rule is the outbound mode's MATCH, as a real flow's event would stamp it.
	Mode string `json:"mode,omitempty"`
}

// PreviewRoute runs the real path's metadata preprocessing (a fake IP is restored, an IP-literal name becomes an IP) and
// rule matching for one destination and reports the decision. It may resolve DNS when an IP rule needs it and may update a
// url-test group's cached choice; it does nothing else. network is "tcp" or "udp". flags as for OpenTCPWithFlags.
func PreviewRoute(host string, port uint16, network string, id Identity, flags Flags) (RoutePreview, error) {
	m, err := previewMatch(host, port, network, id, flags)
	if err != nil {
		return RoutePreview{}, err
	}
	return m.preview, nil
}

// routeMatch is a destination matched against the rules without being a flow: the dispatcher's decision for it (names
// restored, an IP rule's address looked up), the exit it picked and the preview built from them.
type routeMatch struct {
	meta    V2D.Meta // the destination after names were restored
	dest    V2X.Dest // as the exits get it, the strict flag included
	exit    V2X.Exit // the rule's policy
	preview RoutePreview
}

// previewMatch is PreviewRoute's matching. The engine lock is held for the match only: a diagnosis (DG1) that dials afterwards must
// never make a start or an apply wait behind its probe.
func previewMatch(host string, port uint16, network string, id Identity, flags Flags) (routeMatch, error) {

	if !running.Load() {
		return routeMatch{}, errors.New("core is not running")
	}
	if host == "" || port == 0 {
		return routeMatch{}, errors.New("missing destination")
	}
	if flags&FlagStrict != 0 && flags&FlagDirect != 0 {
		return routeMatch{}, ErrStrictDirect
	}
	nw, en := V2R.TCP, V2X.TCP
	switch strings.ToLower(network) {
	case "tcp":
		network = "tcp"
	case "udp":
		network, nw, en = "udp", V2R.UDP, V2X.UDP
	default:
		return routeMatch{}, errors.New("network must be tcp or udp")
	}
	// The decision reads the exits' chain without counting a use of a group: a preview is not a use. It needs the flow's
	// metadata only (the rules never read Flow.Ext).
	d, err := theV2Dispatcher().Decide(&V2D.Flow{Meta: destinationMeta(host, port, id, flags)}, nw)
	out := RoutePreview{}
	if d.Exit != nil {
		out.CandidateChain = V2X.PredictChain(d.Exit, en)
	}
	out.Rule, out.Payload = d.Rule.Type, d.Rule.Payload
	out.Mode = modeOf(out.Rule, out.CandidateChain)
	switch {
	case err != nil:
		return routeMatch{}, err
	case d.NoUDP:
		out.Outcome = "udp-unsupported"
	default:
		switch V2X.Leaf(d.Exit, en).Kind() {
		case V2X.KindDirect:
			out.Outcome = "direct"
		case V2X.KindReject:
			out.Outcome = "reject"
		default:
			out.Outcome = "proxy"
		}
	}
	// What the real path does after the match, which the match alone does not say.
	switch {
	case out.Outcome == "direct" && d.Meta.Strict && d.Dest.Strict:
		out.Outcome = "strict-direct"
	case network == "udp" && port == udpQUICPort && (out.Outcome == "proxy" || out.Outcome == "udp-unsupported"):
		out.Outcome = "quic-blocked"
	}
	return routeMatch{meta: d.Meta, dest: d.Dest, exit: d.Exit, preview: out}, nil
}
