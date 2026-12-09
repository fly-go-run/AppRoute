package engine

import (
	"slices"
	"testing"
	"time"
)

// V2-R9 S3 review: a chained node's entry hop is not a row, so what runs through the entry (its group and the member it used)
// is in the landing row's Entry, and the paths that close "what runs through X" read Entry as well as Chain.

// joinRow registers a fake row and returns whether it has been killed.
func joinRow(t *testing.T, info ConnInfo) func() bool {
	t.Helper()
	killed := make(chan struct{})
	tr := theConns.Join(info, nil, func() {
		select {
		case <-killed:
		default:
			close(killed)
		}
	})
	t.Cleanup(func() { _ = tr.Close() })
	return func() bool {
		select {
		case <-killed:
			return true
		default:
			return false
		}
	}
}

func TestEntryGroupSwitchClosesTheRowsThroughTheOldEntry(t *testing.T) {
	hidden := "Landing" + EntrySuffix
	viaA := joinRow(t, ConnInfo{ID: "via-a", Network: "tcp", Chain: []string{SelectGroup, "Landing"}, Entry: []string{hidden, "EntryA"}})
	viaB := joinRow(t, ConnInfo{ID: "via-b", Network: "tcp", Chain: []string{SelectGroup, "Landing"}, Entry: []string{hidden, "EntryB"}})
	direct := joinRow(t, ConnInfo{ID: "direct", Network: "tcp", Chain: []string{"DIRECT"}})
	otherGroup := joinRow(t, ConnInfo{ID: "other", Network: "tcp", Chain: []string{SelectGroup, "Landing2"}, Entry: []string{"Landing2" + EntrySuffix, "EntryA"}})
	// A UDP change does not touch a TCP row.
	closeThroughChoices([]choiceChange{{group: hidden, from: "EntryA", udp: true}})
	if viaA() {
		t.Fatal("a UDP change closed a TCP row")
	}
	closeThroughChoices([]choiceChange{{group: hidden, from: "EntryA"}})
	if !viaA() {
		t.Error("the entry group left EntryA and the row through it stayed")
	}
	if viaB() || direct() || otherGroup() {
		t.Errorf("rows that do not run through EntryA were closed: viaB %v direct %v otherGroup %v", viaB(), direct(), otherGroup())
	}
}

// Apply retires an entry node by name and keeps the landing node: rows that name it only in Entry are collected too.
func TestConnsThroughReadsTheEntry(t *testing.T) {
	joinRow(t, ConnInfo{ID: "chained", Network: "tcp", Chain: []string{SelectGroup, "Landing"}, Entry: []string{"EntryA"}})
	joinRow(t, ConnInfo{ID: "plain", Network: "tcp", Chain: []string{SelectGroup, "Landing"}})
	got := connsThrough(map[string]bool{"EntryA": true})
	if !got["chained"] || got["plain"] || len(got) != 1 {
		t.Fatalf("collected %v, want only the chained row", got)
	}
	if n := closeConns(got); n != 1 {
		t.Errorf("closed %d, want 1", n)
	}
}

// End to end: the entry group is a fallback group; when it moves from EntryA to EntryB the connection through A is cut and
// one that does not run through A stays.
func TestChainEntryGroupMoveClosesTheConnectionThroughTheOldEntry(t *testing.T) {
	fastRecheck(t)
	choiceDebounce = 10 * time.Millisecond
	t.Cleanup(func() { choiceDebounce = 50 * time.Millisecond })
	e := newChainEnv(t)
	startProfile(t, chainOpts(t, e.links("EntryA", "EntryB", "Landing"), chainRules("Landing"), Profile{
		Groups: []ProfileGroup{{Name: "入口组", Type: groupTypeFallback, Members: []string{"EntryA", "EntryB"}, Interval: 1}},
		Chains: []ProfileChain{{Node: "Landing", Via: "入口组"}},
	}))
	hidden := "Landing" + EntrySuffix
	waitUntil(t, 10*time.Second, "the entry group to start on EntryA", func() bool { m, _ := choiceOf(t, hidden); return m == "EntryA" })
	chained := dialFlags(t, "127.0.0.1", e.echo, Identity{Process: "p", User: chainApp}, 49101, 0)
	plain := dialFlags(t, "127.0.0.1", e.echo, Identity{Process: "q", User: "com.example.plain"}, 49102, 0)
	expectEcho(t, chained)
	expectEcho(t, plain)
	row := rowsByPort()[49101]
	if !slices.Equal(row.Entry, []string{hidden, "EntryA"}) || row.Chain[len(row.Chain)-1] != "Landing" {
		t.Fatalf("row chain %v entry %v, want the landing node through [%s EntryA]", row.Chain, row.Entry, hidden)
	}

	e.entryAMute.Store(true) // A stays up but never answers: a check records it dead and the group moves
	measure(t, "EntryA")
	waitUntil(t, 20*time.Second, "the entry group to move to EntryB", func() bool {
		m, _ := choiceOf(t, hidden)
		return m == "EntryB"
	})
	expectEOF(t, chained)
	expectEcho(t, plain)
}

// End to end: an Apply that replaces the entry node by name (same name, another server) while the landing node stays
// closes the chained connection that ran through the old entry.
func TestApplyReplacingTheEntryNodeClosesTheChainedConnection(t *testing.T) {
	e := newChainEnv(t)
	startProfile(t, chainOpts(t, e.links("EntryA", "Landing"), chainRules("Landing"),
		Profile{Chains: []ProfileChain{{Node: "Landing", Via: "EntryA"}}}))
	chained := dialFlags(t, "127.0.0.1", e.echo, Identity{Process: "p", User: chainApp}, 49103, 0)
	plain := dialFlags(t, "127.0.0.1", e.echo, Identity{Process: "q", User: "com.example.plain"}, 49104, 0)
	expectEcho(t, chained)
	expectEcho(t, plain)
	if row := rowsByPort()[49103]; !slices.Equal(row.Entry, []string{"EntryA"}) {
		t.Fatalf("row entry %v, want [EntryA]", row.Entry)
	}

	other, _ := socksServer(t, e.landing) // the same name, another server
	if _, err := UpdateNodes(socksLink(other, "EntryA") + "\n" + socksLink(e.landing, "Landing")); err != nil {
		t.Fatal(err)
	}
	expectEOF(t, chained)
	expectEcho(t, plain)
}
