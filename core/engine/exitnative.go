package engine

import (
	"context"
	"errors"
	"net/netip"
	"slices"

	V2D "github.com/fly-go-run/AppRoute/V2/dns"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2R "github.com/fly-go-run/AppRoute/V2/rule"
)

// The engine's DIRECT and REJECT: process-wide singletons every path a flow can take uses (a rule's policy and a group's
// member alike). They are never closed.

var (
	theDirect     = newDirect("DIRECT", engineDirectOptions())
	theReject     = &reject{name: "REJECT"}
	theRejectDrop = &reject{name: "REJECT-DROP"}
)

func engineDirectOptions() directOptions {
	return directOptions{
		socks:      plainSockets,
		resolve:    resolveDirect,
		isLocal:    localNetwork,
		systemAddr: intranetDialAddr,
		hintOK:     func(hint netip.Addr) bool { return !syntheticAddr(hint) },
		source:     flowSource,

		domestic:     resolveDomestic,
		domesticName: appleName,
	}
}

// appleRuleSetURL is the built-in geosite-apple set's source (TransparentProxy/RuleSets/manifest.txt, DefaultProfile.swift).
const appleRuleSetURL = ruleRepoBase + "/geosite/apple.txt"

// appleName: DIRECT looks host up in the domestic resolvers too (DNS6). It is in the live rule set whose URL is the built-in
// Apple one (a renamed copy counts, another URL does not), and no name whose answer must come from the local network: the
// captive-portal probes (before a login only the local DNS works), intranet names and split-DNS zones.
func appleName(host string) bool {
	name := ruleHost(host)
	if name == "" || slices.Contains(captiveHosts, name) || forwardsDNS(name) {
		return false
	}
	s := cur.Load()
	if s == nil {
		return false
	}
	m := &V2R.Meta{Domain: name}
	for _, set := range s.sets {
		if set.def.URL == appleRuleSetURL && set.Match(m) {
			return true
		}
	}
	return false
}

// resolveDomestic is the lookup of the domestic role.
func resolveDomestic(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := lookupNative(ctx, "domestic", host, V2D.Any)
	if err != nil {
		return nil, nativeFailure(err)
	}
	return ips, nil
}

// localNetwork is the engine's one judgement of the local-network exception: the table of V2/exit, less the enhanced-mode
// fake-IP range (it cannot be local whatever its range is configured to, so a fake IP never gets the exception).
func localNetwork(ip netip.Addr) bool { return V2X.IsLocalAddr(ip) && !syntheticAddr(ip) }

// resolveDirect is the lookup of the direct role: the names a DIRECT connection dials.
func resolveDirect(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := lookupNative(ctx, "direct", host, V2D.Any)
	if err != nil {
		return nil, nativeFailure(err)
	}
	return ips, nil
}

// flowSource is the address a flow came from, as the loopback check compares it with the sockets DIRECT opened.
func flowSource(ext any) netip.AddrPort {
	switch x := ext.(type) {
	case *v2Flow:
		return x.md.SourceAddrPort()
	case *flowMetadata:
		return x.SourceAddrPort()
	}
	return netip.AddrPort{}
}

// nativeFailure types the failures the resolver reports with sentinels, so exit.Classify and the dispatcher's retry loop
// see them as they see the exits' own. Any other error comes back unchanged.
func nativeFailure(err error) error {
	if err == nil {
		return nil
	}
	var de *V2X.DialError
	if errors.As(err, &de) {
		return err
	}
	if errors.Is(err, V2D.ErrNoAddress) || errors.Is(err, V2D.ErrNoServers) || errors.Is(err, V2D.ErrClosed) {
		return &V2X.DialError{Kind: V2X.FailDNS, Final: true, Err: err}
	}
	return err
}

// classifyFailure is the typed error of a failed dial at an exit of the given kind: the resolver's sentinels first, then
// the classification every exit shares.
func classifyFailure(err error, k V2X.Kind) *V2X.DialError {
	return V2X.Classify(nativeFailure(err), k)
}
