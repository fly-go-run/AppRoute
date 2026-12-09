package engine

import (
	"strings"
	"testing"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

// The dispatcher's view of the configuration (docs/specs/V2-R9-S0-interfaces.md §1): published with every start and
// apply, unchanged nodes keep their exit objects, V2's groups appear as themselves, and Stop withdraws it.
func TestSnapshotFollowsStartApplyAndStop(t *testing.T) {
	localProbes(t)
	f := newNodeFixture(t)
	startCoreWithLinks(t, f.links("A", "B"), "MATCH,"+SelectGroup)

	first := cur.Load()
	if first == nil || first.Version == 0 {
		t.Fatalf("no snapshot after Start: %+v", first)
	}
	if got := (snapSource{}).Current(); got == nil || got.(*snapshot) != first {
		t.Fatalf("the source hands out %v, not the published snapshot", got)
	}
	// The built-in direct blocks come first; the last rule is the one given.
	if last := len(first.rules) - 1; last < 1 || first.Rule(last).Type != "Match" || first.Rule(last).Policy != SelectGroup {
		t.Fatalf("last of %d rules = %+v", len(first.rules), first.rules[len(first.rules)-1])
	}
	for _, name := range []string{"A", "B", "DIRECT", "REJECT", SelectGroup, AutoGroup} {
		if _, ok := first.Exit(name); !ok {
			t.Errorf("no exit named %q", name)
		}
	}
	for _, name := range []string{"DIRECT", "REJECT", "REJECT-DROP"} {
		x, ok := first.Exit(name)
		if !ok {
			t.Fatalf("missing builtin %s", name)
		}
		if _, ok := capability[V2X.Reporter](first, x); !ok {
			t.Errorf("%s lost REST reporting", name)
		}
		if _, ok := capability[V2X.Checked](first, x); !ok {
			t.Errorf("%s lost delay capability", name)
		}
	}
	// A group is the V2 group itself (the dispatcher does not go through the mihomo adapter); a node is the native exit.
	sel, _ := first.Exit(SelectGroup)
	if _, ok := sel.(*nativeSelect); !ok {
		t.Errorf("%s is %T, want the V2 select group", SelectGroup, sel)
	}
	auto, _ := first.Exit(AutoGroup)
	if _, ok := auto.(*nativeAuto); !ok {
		t.Errorf("%s is %T, want the V2 auto group", AutoGroup, auto)
	}
	a, _ := first.Exit("A")
	if m, ok := a.(*nodeExit); !ok || m != liveNodes["A"] || m.Kind() != V2X.KindProxy {
		t.Errorf("A is %T", a)
	}
	if d, _ := first.Exit("DIRECT"); d.Kind() != V2X.KindDirect {
		t.Errorf("DIRECT is kind %v", d.Kind())
	}
	if r, _ := first.Exit("REJECT"); r.Kind() != V2X.KindReject {
		t.Errorf("REJECT is kind %v", r.Kind())
	}
	// The chain a dial would take: the group, then what it resolves to down to the leaf.
	chain := V2X.PredictChain(sel, V2X.TCP)
	if len(chain) < 2 || chain[0] != SelectGroup || chain[len(chain)-1] != V2X.Leaf(sel, V2X.TCP).Name() {
		t.Errorf("predicted chain %q", strings.Join(chain, ">"))
	}

	if _, err := UpdateNodes(f.links("A", "B", "C")); err != nil {
		t.Fatal(err)
	}
	second := cur.Load()
	if second == first || second.Version <= first.Version {
		t.Fatalf("the update did not publish a newer snapshot (versions %d, %d)", first.Version, second.Version)
	}
	// Unchanged nodes keep their exit objects; the groups are rebuilt; the old snapshot is not modified.
	for _, name := range []string{"A", "B"} {
		x1, _ := first.Exit(name)
		x2, _ := second.Exit(name)
		if x1 != x2 {
			t.Errorf("node %s got a new exit object", name)
		}
	}
	if sel2, _ := second.Exit(SelectGroup); sel2 == sel {
		t.Error("the rebuilt group kept its object")
	}
	if _, ok := second.Exit("C"); !ok {
		t.Error("the new node has no exit")
	}
	if _, ok := first.Exit("C"); ok {
		t.Error("the new node leaked into the snapshot a flow may still hold")
	}

	Stop()
	if got := (snapSource{}).Current(); got != nil {
		t.Fatalf("a snapshot is still published after Stop: %v", got)
	}
}
