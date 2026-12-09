package engine

import (
	"slices"
	"strings"

	V2N "github.com/fly-go-run/AppRoute/V2/node"
)

// C1, chain proxy: a landing node dials its server through an entry (mihomo `dialer-proxy`), so the website sees the
// landing node's IP while the connection reaches it over the entry's route. Two hops at most.
//
//   - The entry is a node N: the landing proxy gets `dialer-proxy: N`.
//   - The entry is a group (自动选择 or a url-test / fallback profile group): the engine builds a hidden group
//     `<landing> · 入口` of the same type over that group's nodes, minus the landing node and minus every chained node,
//     so no loop through the group can exist, and the landing proxy gets `dialer-proxy: <landing> · 入口`. Only nodes
//     are members (no DIRECT, REJECT or nested group): an entry never leaves DIRECT.
//   - An entry that cannot work (node or group gone, group without nodes, UDP-based landing) points `dialer-proxy` at an
//     empty hidden group (a lone REJECT): every dial through the landing fails and the configuration still loads, never a
//     silent single hop. The problem is reported in Status().chains.
//
// A landing node is used only when chosen: it is left out of 自动选择 and of the profile's url-test / fallback groups,
// listed or computed by a filter (a region group left empty by that is the usual hollow group), and stays in 节点选择 and
// the select groups, and a valid rule and policy target.
//
// mihomo resolves `dialer-proxy` by name at dial time, so a rebuilt entry group does not replace the landing proxy
// object: the landing keeps its object (and connections) while its definition is unchanged.

// EntrySuffix marks the hidden entry group of a landing node (Shared/RoutingProfile.swift, RoutingProfile.entrySuffix:
// keep both identical). Like FallbackSuffix it is reserved for the app's own groups.
const EntrySuffix = " · 入口"

// ProfileChain says that landing node `Node` connects through `Via` (a node name, 自动选择 or a url-test / fallback
// profile group).
type ProfileChain struct {
	Node string `json:"node"`
	Via  string `json:"via"`
}

// Chain problems reported by Status().chains.
const (
	chainMissingVia = "missing-via" // the entry node or group no longer exists
	chainEmptyEntry = "empty-entry" // the entry group has no node left for this landing node
	chainUDPLanding = "udp-landing" // the landing node's transport is UDP based (v1 supports TCP transports)
	chainUnused     = "unused"      // the landing node is not imported (kept, does nothing)
)

// ChainStatus is one chain as the core runs it. It never holds a server address or a credential.
type ChainStatus struct {
	Node       string `json:"node"`
	Via        string `json:"via"`
	EntryGroup string `json:"entryGroup,omitempty"`
	Problem    string `json:"problem,omitempty"`
}

// udpLandingTypes are the node types whose own packets are UDP: they cannot dial through a TCP entry.
var udpLandingTypes = map[string]bool{"hysteria": true, "hysteria2": true, "tuic": true, "wireguard": true}

// forbiddenVia are the names an entry may never be: DIRECT would leave the chain, REJECT and PASS are not nodes, and
// 节点选择 (like any select group) is the user's choice, which may be the landing node or DIRECT.
func forbiddenVia(name string) bool {
	return reservedNames[name] || reservedNames[strings.ToUpper(name)] || name == ruleUpdateGroup
}

func (p *Profile) validateChains(groups map[string]*ProfileGroup) error {
	landings := map[string]bool{}
	for i, c := range p.Chains {
		if c.Node == "" || c.Node != strings.TrimSpace(c.Node) || c.Via == "" || c.Via != strings.TrimSpace(c.Via) {
			return profileErr("chain %d has an empty or untrimmed node or entry", i+1)
		}
		if landings[c.Node] {
			return profileErr("chain %d: a node has at most one entry", i+1)
		}
		landings[c.Node] = true
	}
	for i, c := range p.Chains {
		switch {
		case c.Via == c.Node:
			return profileErr("chain %d: a node cannot be its own entry", i+1)
		case c.Via != AutoGroup && forbiddenVia(c.Via):
			return profileErr("chain %d: the entry cannot be DIRECT, REJECT or a select group", i+1)
		case strings.HasSuffix(c.Via, EntrySuffix) || strings.HasSuffix(c.Via, FallbackSuffix):
			return profileErr("chain %d: the entry name is reserved", i+1)
		}
		if g := groups[c.Via]; g != nil && g.Type == groupTypeSelect {
			return profileErr("chain %d: the entry cannot be a select group", i+1)
		}
		if groups[c.Via] == nil && landings[c.Via] {
			return profileErr("chain %d: the entry is itself a chained node (two hops at most)", i+1)
		}
	}
	return nil
}

// withDialerProxy is d reached through the entry. Hysteria 2 and TUIC build no outbound over an entry (V2N lists
// `dialer-proxy` among their unsupported options), which a chain meets only as the udp-landing problem; the definition
// says so, as reading it again with the entry would.
func withDialerProxy(d V2N.Def, entry string) V2N.Def {
	d.DialerProxy = entry
	if (d.Type == V2N.TypeHysteria2 || d.Type == V2N.TypeTUIC) && !slices.Contains(d.Unsupported, "dialer-proxy") {
		d.Unsupported, d.Config = append(slices.Clone(d.Unsupported), "dialer-proxy"), nil
	}
	return d
}

// applyChains sets the entry of the landing nodes in nodes and returns the hidden entry groups and the status of
// every chain. rendered are the profile's groups already expanded over names; groups are the group entries built so far
// (自动选择 and the profile's groups), whose probe and tuning an entry group copies.
func applyChains(prof *Profile, nodes []V2N.Def, names []string, rendered []renderedGroup, groups []groupSpec) (entryGroups []groupSpec, status []ChainStatus) {
	if prof == nil || len(prof.Chains) == 0 {
		return nil, nil
	}
	index := map[string]int{}
	for i, d := range nodes {
		index[d.Name] = i
	}
	chained := map[string]bool{}
	for _, c := range prof.Chains {
		chained[c.Node] = true
	}
	base := map[string]groupSpec{}
	for _, g := range groups {
		base[g.Name] = g
	}
	byName := map[string]*renderedGroup{}
	for i := range rendered {
		byName[rendered[i].name] = &rendered[i]
	}

	// leaves lists the nodes behind a group name, in the group's member order: nested groups are flattened, DIRECT,
	// REJECT and PASS dropped.
	var leaves func(name string, seen map[string]bool, out *[]string)
	leaves = func(name string, seen map[string]bool, out *[]string) {
		if seen[name] {
			return
		}
		seen[name] = true
		switch {
		case name == AutoGroup || name == SelectGroup:
			*out = append(*out, names...)
		case byName[name] != nil:
			for _, m := range byName[name].members {
				switch {
				case m == "DIRECT" || m == "REJECT" || m == "REJECT-DROP" || m == "PASS":
				case m == AutoGroup || m == SelectGroup || byName[m] != nil:
					leaves(m, seen, out)
				default:
					*out = append(*out, m)
				}
			}
		}
	}

	for _, c := range prof.Chains {
		st := ChainStatus{Node: c.Node, Via: c.Via}
		at, imported := index[c.Node]
		if !imported {
			st.Problem = chainUnused
			status = append(status, st)
			continue
		}
		hidden := c.Node + EntrySuffix
		empty := func(problem string) {
			st.Problem, st.EntryGroup = problem, hidden
			nodes[at] = withDialerProxy(nodes[at], hidden)
			entryGroups = append(entryGroups, groupSpec{Name: hidden, Kind: kindSelect, Empty: true, Hidden: true})
		}
		_, viaIsNode := index[c.Via]
		switch {
		case udpLandingTypes[strings.ToLower(nodes[at].Type)]:
			empty(chainUDPLanding)
		case viaIsNode && c.Via != c.Node:
			nodes[at] = withDialerProxy(nodes[at], c.Via) // a node entry: the landing proxy dials through it directly
		case c.Via == AutoGroup || (byName[c.Via] != nil && byName[c.Via].kind != groupTypeSelect):
			var members []string
			seen := map[string]bool{}
			var all []string
			leaves(c.Via, map[string]bool{}, &all)
			for _, m := range all {
				if i, ok := index[m]; m == c.Node || chained[m] || seen[m] || !ok || !nodes[i].Supported() {
					continue
				}
				seen[m] = true
				members = append(members, m)
			}
			if len(members) == 0 {
				empty(chainEmptyEntry)
				break
			}
			entry := base[c.Via] // the entry group probes and tunes like the group it stands for
			entry.Name, entry.Members, entry.Hidden, entry.Empty = hidden, members, true, false
			entryGroups = append(entryGroups, entry)
			st.EntryGroup = hidden
			nodes[at] = withDialerProxy(nodes[at], hidden)
		default:
			empty(chainMissingVia)
		}
		status = append(status, st)
	}
	return entryGroups, status
}

// chainedNodes are the imported nodes that have an entry (a chain whose node is not imported changes nothing).
func chainedNodes(prof *Profile, names []string) map[string]bool {
	if prof == nil || len(prof.Chains) == 0 {
		return nil
	}
	imported := map[string]bool{}
	for _, n := range names {
		imported[n] = true
	}
	out := map[string]bool{}
	for _, c := range prof.Chains {
		if imported[c.Node] {
			out[c.Node] = true
		}
	}
	return out
}
