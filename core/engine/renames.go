package engine

import (
	"sort"
	"strings"
	"unicode"

	V2N "github.com/fly-go-run/AppRoute/V2/node"
)

// R1: a subscription update that renames a node (same type, server and port, new name) must not leave what pointed at the old
// name pointing at nothing. The core finds the successors here; it carries the select groups' choices over itself (apply.go,
// settleSelections), and reports the moves in the subscription's status for the app, which owns the app policies, chain
// entries and custom group members and rewrites them in one validated version.

const maxRenames = 2000 // per subscription; a feed that renames more than this at once gets no moves at all (see matchRenames)

// NodeRename is one moved node as the status reports it: original names (the source's own), not the internal ones.
type NodeRename struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// nodeKey is what makes a node the same server endpoint: its type, host (case-insensitive) and port. "" = the definition does
// not say, so the node is never matched.
func nodeKey(n map[string]any) string {
	typ, _ := n["type"].(string)
	hp := hostPort(n)
	if typ == "" || hp == "" {
		return ""
	}
	return strings.ToLower(typ) + "|" + strings.ToLower(hp)
}

// normalizedName folds a node name for the tie-break: case, spaces and punctuation are not a difference.
func normalizedName(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// matchRenames maps the internal names of the nodes that disappeared from old to the internal names of their successors in
// next, both lists of one subscription id:
//
//   - a successor is a node of next that old did not have, with the same type, server and port;
//   - several successors: the one with the same original name, else the one whose name is the same after folding case, spaces
//     and punctuation; still more than one (or none) means no move;
//   - a successor claimed by two vanished nodes stays with the one whose name matches it that way, else with neither.
//
// A node that really is gone, or whose server changed, has no entry.
func matchRenames(id string, old, next []V2N.Def) map[string]string {
	oldNames := make(map[string]bool, len(old))
	for _, n := range old {
		oldNames[n.Name] = true
	}
	nextNames := make(map[string]bool, len(next))
	fresh := map[string][]string{} // key -> names of the nodes that are new
	for _, n := range next {
		name := n.Name
		nextNames[name] = true
		if oldNames[name] {
			continue
		}
		if key := nodeKey(n.Fields); key != "" {
			fresh[key] = append(fresh[key], name)
		}
	}
	pick := func(gone string, candidates []string) string {
		if len(candidates) == 1 {
			return candidates[0]
		}
		want := originalName(gone, id)
		for _, fold := range []func(string) string{func(s string) string { return s }, normalizedName} {
			var same []string
			for _, c := range candidates {
				if fold(originalName(c, id)) == fold(want) {
					same = append(same, c)
				}
			}
			if len(same) == 1 {
				return same[0]
			}
		}
		return ""
	}
	chosen := map[string]string{} // vanished name -> successor
	claims := map[string][]string{}
	for _, n := range old {
		name := n.Name
		if nextNames[name] {
			continue
		}
		key := nodeKey(n.Fields)
		if key == "" || len(fresh[key]) == 0 {
			continue
		}
		if to := pick(name, fresh[key]); to != "" {
			chosen[name] = to
			claims[to] = append(claims[to], name)
		}
	}
	out := map[string]string{}
	for from, to := range chosen {
		if len(claims[to]) == 1 {
			out[from] = to
			continue
		}
		// Two vanished nodes want the same successor: it goes to the one it is named like, if exactly one is.
		var named []string
		for _, other := range claims[to] {
			if normalizedName(originalName(other, id)) == normalizedName(originalName(to, id)) {
				named = append(named, other)
			}
		}
		if len(named) == 1 && named[0] == from {
			out[from] = to
		}
	}
	if len(out) > maxRenames {
		return nil
	}
	return out
}

// foldRenames adds the moves of one update to the ones already known for the source, so a rename followed by another still
// leads from the first name to the last, and an entry whose target left again, or whose source name came back, is dropped.
// known maps internal names; present is the node set after the update.
func foldRenames(known, moves map[string]string, present map[string]bool) map[string]string {
	out := map[string]string{}
	for from, to := range known {
		if present[from] {
			continue // the node is back: the name means it again
		}
		if present[to] {
			out[from] = to
		} else if next, ok := moves[to]; ok && present[next] {
			out[from] = next
		}
	}
	for from, to := range moves {
		out[from] = to
	}
	if len(out) > maxRenames {
		return known
	}
	return out
}

// renameList is the status form of a source's moves, sorted for a stable report.
func renameList(id string, moves map[string]string) []NodeRename {
	if len(moves) == 0 {
		return nil
	}
	out := make([]NodeRename, 0, len(moves))
	for from, to := range moves {
		out = append(out, NodeRename{From: originalName(from, id), To: originalName(to, id)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		return out[i].To < out[j].To
	})
	return out
}

// profileWithMoves is the profile with the names a node was renamed from replaced by the names it has now, in the explicit
// members and initial choice of groups and in the chains' landing nodes and entries. The app rewrites its stored profile the
// same way a moment later (NodeRenames); until it has, a select group must not lose the member its stored choice was carried
// to, nor a chain its node. The profile text the core keeps is not touched. p is not modified.
func profileWithMoves(p *Profile, moves map[string]string) *Profile {
	if p == nil || len(moves) == 0 {
		return p
	}
	move := func(name string) string {
		if to, ok := moves[name]; ok {
			return to
		}
		return name
	}
	out := *p
	out.Groups = make([]ProfileGroup, len(p.Groups))
	for i, g := range p.Groups {
		g.Members = append([]string(nil), g.Members...)
		for j, m := range g.Members {
			g.Members[j] = move(m)
		}
		g.Initial = move(g.Initial)
		out.Groups[i] = g
	}
	out.Chains = make([]ProfileChain, len(p.Chains))
	for i, c := range p.Chains {
		c.Node, c.Via = move(c.Node), move(c.Via)
		out.Chains[i] = c
	}
	return &out
}
