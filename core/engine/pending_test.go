package engine

import (
	"testing"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

func nowOfGroup(name string) string {
	return cur.Load().exits[name].(V2X.Chooser).Now()
}

func pendingStart(t *testing.T, links string, prof Profile) Options {
	t.Helper()
	localProbes(t)
	autoCheckInterval, fallbackCheckInterval = 3600, 3600
	t.Cleanup(func() { SetPendingSelections(nil) })
	return startOptions(t, Options{HomeDir: testHome(t), ShareLinks: links, Rules: "MATCH,Pick", Profile: profileJSON(t, prof)})
}

// UX10: a choice made while AppRoute was off is in force from the first moment of the next run (the group already points at it
// when the controller answers, before the core serves a flow), is stored like any other choice, and a later choice made while
// running is not overridden by a restart without pending choices.
func TestPendingSelectionsApplyAtStart(t *testing.T) {
	n1, _ := socksServer(t, 0)
	n2, _ := socksServer(t, 0)
	links := socksLink(n1, "N1") + "\n" + socksLink(n2, "N2")
	prof := Profile{Groups: []ProfileGroup{{Name: "Pick", Type: groupTypeSelect, Members: []string{SelectGroup, "DIRECT"}, Initial: SelectGroup}}}
	opts := pendingStart(t, links, prof)
	seedSelections(t, opts.HomeDir, map[string]string{SelectGroup: "N1", "Pick": SelectGroup})

	var atServe struct{ node, pick string }
	beforeRunningHook = func() { atServe.node, atServe.pick = nowOfGroup(SelectGroup), nowOfGroup("Pick") }
	t.Cleanup(func() { beforeRunningHook = nil })
	SetPendingSelections(map[string]string{SelectGroup: "N2", "Pick": "DIRECT"})
	if _, err := Start(opts); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(Stop)
	if atServe.node != "N2" || atServe.pick != "DIRECT" {
		t.Fatalf("when the controller answered the groups used %q and %q, want the pending N2 and DIRECT", atServe.node, atServe.pick)
	}
	if nowOfGroup(SelectGroup) != "N2" || nowOfGroup("Pick") != "DIRECT" {
		t.Fatalf("running: %q and %q", nowOfGroup(SelectGroup), nowOfGroup("Pick"))
	}
	if storedSelection(t, SelectGroup) != "N2" || storedSelection(t, "Pick") != "DIRECT" {
		t.Fatal("pending choices were not persisted")
	}

	// The app dropped them once the core served: a later choice made while running survives a restart.
	selectNode(t, opts.ControllerPort, opts.ControllerSecret, SelectGroup, "N1")
	Stop()
	SetPendingSelections(nil)
	if _, err := Start(opts); err != nil {
		t.Fatal(err)
	}
	if nowOfGroup(SelectGroup) != "N1" || nowOfGroup("Pick") != "DIRECT" {
		t.Fatalf("after a restart without pending choices: %q and %q, want N1 and DIRECT", nowOfGroup(SelectGroup), nowOfGroup("Pick"))
	}
}

// A pending choice that names a member the group no longer lists, or a group this configuration does not have, is ignored: the
// stored choice applies and nothing is stored for it.
func TestPendingSelectionsIgnoreNonMembers(t *testing.T) {
	n1, _ := socksServer(t, 0)
	n2, _ := socksServer(t, 0)
	links := socksLink(n1, "N1") + "\n" + socksLink(n2, "N2")
	prof := Profile{Groups: []ProfileGroup{{Name: "Pick", Type: groupTypeSelect, Members: []string{SelectGroup, "DIRECT"}, Initial: SelectGroup}}}
	opts := pendingStart(t, links, prof)
	seedSelections(t, opts.HomeDir, map[string]string{SelectGroup: "N1", "Pick": "DIRECT"})

	SetPendingSelections(map[string]string{SelectGroup: "Removed node", "Pick": "N1", "Gone": "N1"})
	if _, err := Start(opts); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(Stop)
	if nowOfGroup(SelectGroup) != "N1" {
		t.Errorf("节点选择 = %q, want the stored N1 (the pending member does not exist)", nowOfGroup(SelectGroup))
	}
	// N1 is a node, not a member of Pick (its members are 节点选择 and DIRECT).
	if nowOfGroup("Pick") != "DIRECT" {
		t.Errorf("Pick = %q, want the stored DIRECT (N1 is not a member)", nowOfGroup("Pick"))
	}
	if stored := storedSelection(t, "Gone"); stored != "" {
		t.Errorf("a missing group choice was stored: %q", stored)
	}
}

// A start that fails keeps the pending choices for its retry (which carries none), a successful start consumes them, and a
// restart after that never replays them over a choice made while running.
func TestPendingSelectionsSurviveAFailedStartAndAreConsumedOnSuccess(t *testing.T) {
	n1, _ := socksServer(t, 0)
	n2, _ := socksServer(t, 0)
	links := socksLink(n1, "N1") + "\n" + socksLink(n2, "N2")
	opts := pendingStart(t, links, Profile{})
	opts.Rules = "MATCH," + SelectGroup
	seedSelections(t, opts.HomeDir, map[string]string{SelectGroup: "N1"})

	SetPendingSelections(map[string]string{SelectGroup: "N2"})
	broken := opts
	broken.Rules = "NOT-A-RULE,x,DIRECT"
	if _, err := Start(broken); err == nil {
		t.Fatal("control: the broken start must fail")
	}
	if len(pendingSelections()) == 0 {
		t.Fatal("the failed start consumed the pending choices")
	}
	// The retry sets nothing (the extension's retry configuration carries none) and still starts on the pending choice.
	if _, err := Start(opts); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(Stop)
	if nowOfGroup(SelectGroup) != "N2" {
		t.Fatalf("after the retry 节点选择 = %q, want the pending N2", nowOfGroup(SelectGroup))
	}
	if len(pendingSelections()) != 0 {
		t.Fatal("a successful start left the pending choices behind")
	}
	// A switch made while running survives a restart that sets nothing.
	selectNode(t, opts.ControllerPort, opts.ControllerSecret, SelectGroup, "N1")
	Stop()
	if _, err := Start(opts); err != nil {
		t.Fatal(err)
	}
	if nowOfGroup(SelectGroup) != "N1" {
		t.Fatalf("a restart replayed the pending choice over the live one: %q", nowOfGroup(SelectGroup))
	}
}
