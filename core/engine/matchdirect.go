package engine

import (
	"errors"
	"net/netip"

	V2D "github.com/fly-go-run/AppRoute/V2/dispatch"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2R "github.com/fly-go-run/AppRoute/V2/rule"
)

// DirectMatch is a yes of MatchDirect: the rule that decided and the route it ends at, as a flow's event would carry them.
type DirectMatch struct {
	Rule    string   `json:"rule"`
	Payload string   `json:"payload"`
	Chain   []string `json:"chain"`
	// Mode is ModeGlobal or ModeDirect when the matched rule is the outbound mode's MATCH.
	Mode string `json:"mode,omitempty"`
}

// MatchDirect says whether the current rules send a flow of the given network ("tcp" or "udp") to host:port straight to DIRECT, so
// the extension may leave the flow to the system (BP1, BP2). It is asked at flow entry and must never make the flow wait, so it
// does no I/O:
//   - the engine lock is only tried: a start, reload or apply in progress, or a core that is not running, answers no;
//   - no lookup is made and no name is sniffed or restored;
//   - with a hostname (BP1) the metadata is the real TCP path's (OpenTCPWithHint): host is the name the app used, ip the address the
//     system resolved for it ("" when unknown) and only the dial hint (SystemAddr), never filling the IP rules, so a no-resolve IP
//     rule is skipped exactly as there, and a rule that would resolve gives no;
//   - by address (BP2) host is empty (or itself an address literal) and ip is the destination. An eligible TCP flow must
//     reach the sniffer first, so its TLS SNI or HTTP Host can affect the rule match. For the remaining flows the address
//     fills the IP rules. A fake, benchmark-range or unspecified address gives no;
//   - the answer is yes only when the route is literal DIRECT, or select groups whose current choice leads to DIRECT. A
//     url-test, fallback or any other group may choose differently at the dial, REJECT is not direct, and a node never is.
//
// The flow is not strict and not forced direct: those never get here. It counts no use of a group and registers nothing.
func MatchDirect(network, host, ip string, port uint16, id Identity) (DirectMatch, bool) {
	rn, en := V2R.TCP, V2X.TCP
	switch network {
	case "tcp":
	case "udp":
		rn, en = V2R.UDP, V2X.UDP
	default:
		return DirectMatch{}, false
	}
	if !mu.TryRLock() {
		return DirectMatch{}, false
	}
	defer mu.RUnlock()
	if !running.Load() || port == 0 {
		return DirectMatch{}, false
	}
	byAddress := host == ""
	if !byAddress {
		if a, _ := splitZone(host); parseAddrOrZero(a).IsValid() {
			byAddress, ip = true, host
		}
	}
	var m V2D.Meta
	if byAddress {
		m = destinationMeta(ip, port, id, 0)
		if !m.IP.IsValid() || syntheticAddr(m.IP) || m.IP.IsUnspecified() {
			return DirectMatch{}, false
		}
	} else {
		m = destinationMeta(host, port, id, 0)
		if m.Host == "" {
			return DirectMatch{}, false
		}
		if addr, err := netip.ParseAddr(ip); err == nil {
			addr = addr.WithZone("").Unmap()
			// A fake or benchmark-range address stands for no real host; the system cannot reach it either.
			if syntheticAddr(addr) || addr.IsUnspecified() {
				return DirectMatch{}, false
			}
			if port != dnsPort {
				m.SystemAddr = systemAddrFor(ip)
			}
		}
	}
	dispatcher := theV2Dispatcher()
	if rn == V2R.TCP && byAddress && dispatcher.CanSniffTCP(m) {
		return DirectMatch{}, false
	}
	d, err := dispatcher.Decide(&V2D.Flow{Meta: m, NoLookup: true}, rn)
	if err != nil {
		// DNS query with a known queried name whose rules reached an IP rule without a lookup (e.g. an unlisted
		// corporate domain hitting geoip-cn): fall back to deciding the resolver's IP itself (BP2) or allowing a
		// local-network system resolver (DNS9), so unlisted domestic/intranet queries still stay with the system.
		if port == dnsPort && !byAddress && errors.Is(err, V2D.ErrUndecidable) && ip != "" {
			rm := destinationMeta(ip, port, id, 0)
			if rm.IP.IsValid() && !syntheticAddr(rm.IP) && !rm.IP.IsUnspecified() {
				if rd, rerr := dispatcher.Decide(&V2D.Flow{Meta: rm, NoLookup: true}, rn); rerr == nil && !rd.NoUDP && rd.Exit != nil {
					if chain, ok := directChainBySelect(rd.Exit, en); ok {
						return DirectMatch{Rule: rd.Rule.Type, Payload: rd.Rule.Payload, Chain: chain, Mode: modeOf(rd.Rule.Type, chain)}, true
					}
				}
				if localNetwork(rm.IP) {
					return DirectMatch{}, true
				}
			}
		}
		return DirectMatch{}, false
	}
	if d.NoUDP || d.Exit == nil {
		return DirectMatch{}, false
	}
	chain, ok := directChainBySelect(d.Exit, en)
	if !ok {
		return DirectMatch{}, false
	}
	return DirectMatch{Rule: d.Rule.Type, Payload: d.Rule.Payload, Chain: chain, Mode: modeOf(d.Rule.Type, chain)}, true
}

func parseAddrOrZero(s string) netip.Addr {
	a, _ := netip.ParseAddr(s)
	return a
}

// directChainBySelect: x is DIRECT, or a select group whose current member is, down to DIRECT; the chain walked, outermost first.
// Only select groups are followed: their choice changes by hand and never at a dial. The chain is collected in this one walk, so a
// group switched meanwhile is never unwrapped a second time (an auto group's Unwrap may wait for its pick).
func directChainBySelect(x V2X.Exit, en V2X.Network) ([]string, bool) {
	var chain []string
	for i := 0; i < 16 && x != nil; i++ {
		chain = append(chain, x.Name())
		switch x.Kind() {
		case V2X.KindDirect:
			return chain, true
		case V2X.KindGroup:
			if _, ok := x.(*nativeSelect); !ok {
				return nil, false
			}
			x = x.Unwrap(en, false)
		default:
			return nil, false
		}
	}
	return nil, false
}
