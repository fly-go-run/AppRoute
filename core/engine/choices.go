package engine

import (
	"sync"
	"time"
)

// R1: connections follow the policy. A select group switched by hand, or a url-test / fallback group whose member changed
// after a health check, moves new connections to the new member at once; the open ones stayed on the old one, and a UDP
// association that keeps sending never matched the rules again. The core now closes the connections and UDP associations
// that run through the old member of a group whose choice changed (Surge: "Killed due to policy changed"); the ones that run
// through another member, or another group, are not touched. A closed UDP association is dialled again on the next datagram
// (U1), which matches the rules anew, so a strict flow whose group now resolves to DIRECT is refused there (K2) as ever.
//
// A choice is read from the group (exit.Chooser, of the published snapshot) and compared with the one seen last. Manual switches are told by a
// hook in the groups' Set; health-check driven changes are found by the watch loop that already ticks (recheck.go), and V2's
// groups also tell when a finished check moved their choice (reason Auto), which is looked at like a tick: neither runs while
// the network is offline or in its quiet window (N1), so an outage that marks every node dead does not cut anything. A choice that moved to a member that is not alive is not a move either: with every node dead the group points
// at its first member, and the recovery should find the old choice unchanged.

var choice struct {
	mu   sync.Mutex
	last map[string]string // group name -> member it used for TCP when last looked at; nil while the core is not running
	// lastUDP is the same for UDP: a url-test or fallback group hands UDP to the first member that carries it, which moves
	// without the TCP choice moving (and the other way round); each protocol closes only what changed for it.
	lastUDP map[string]string
	timer   *time.Timer // a pending evaluation after a switch
	// manual: a switch by hand is among what the pending evaluation answers for. It always evaluates; one that only follows
	// a finished check waits out the offline and quiet windows like the watch does.
	manual bool
}

// choiceDebounce coalesces the notifications of one switch (and of an apply that restores several selections).
var choiceDebounce = 50 * time.Millisecond

// choiceChange is a group whose choice moved off `from`, for TCP or (udp) for UDP.
type choiceChange struct {
	group, from string
	udp         bool
}

func startChoiceWatch() {
	choice.mu.Lock()
	snapshotChoicesLocked()
	choice.mu.Unlock()
}

func stopChoiceWatch() {
	choice.mu.Lock()
	choice.last, choice.lastUDP = nil, nil
	choice.manual = false
	if choice.timer != nil {
		choice.timer.Stop()
		choice.timer = nil
	}
	choice.mu.Unlock()
}

// snapshotChoicesLocked records what every choosing group uses now, without closing anything (a start or an apply decides
// its own connections). choice.mu is held.
func snapshotChoicesLocked() {
	last, lastUDP := map[string]string{}, map[string]string{}
	for name, ch := range choosers(cur.Load()) {
		last[name], _ = ch.Choice()
		if member, _, ok := ch.UDPChoice(); ok {
			lastUDP[name] = member
		}
	}
	choice.last, choice.lastUDP = last, lastUDP
}

// publishWithChoices runs publish (the swap of a new configuration) and records the new groups' choices before any
// evaluation can compare them with the old ones.
func publishWithChoices(publish func()) {
	choice.mu.Lock()
	defer choice.mu.Unlock()
	publish()
	if choice.last != nil {
		snapshotChoicesLocked()
	}
}

// kickChoices is the groups' hook: look at the choices soon. manual says whether someone switched the group (Set) or a
// check of the group moved its choice (V2's groups tell this; mihomo's tell only the first).
func kickChoices(manual bool) {
	choice.mu.Lock()
	defer choice.mu.Unlock()
	if choice.last == nil {
		return
	}
	choice.manual = choice.manual || manual
	if choice.timer != nil {
		return
	}
	choice.timer = time.AfterFunc(choiceDebounce, func() {
		choice.mu.Lock()
		choice.timer = nil
		fromWatch := !choice.manual
		choice.manual = false
		choice.mu.Unlock()
		evaluateChoices(fromWatch)
	})
}

// evaluateChoices compares every choosing group with what it used last and closes the connections through the member it left.
// fromWatch: the caller is the periodic watch, which stays out of an offline network or its quiet window; a manual switch
// (from the timer) is always evaluated.
func evaluateChoices(fromWatch bool) {
	if fromWatch && !networkUsable() {
		return
	}
	choice.mu.Lock()
	if choice.last == nil || !running.Load() {
		choice.mu.Unlock()
		return
	}
	var changes []choiceChange
	for name, ch := range choosers(cur.Load()) {
		member, alive := ch.Choice() // first: it drops a url-test group's cached fastest member, which UDPChoice reads
		prev, known := choice.last[name]
		switch {
		case !known:
			choice.last[name] = member
		case prev == member:
		case !alive:
			// Every member is down and the group points at its first: not a decision, keep the old choice to compare with.
		default:
			choice.last[name] = member
			changes = append(changes, choiceChange{group: name, from: prev})
		}
		umember, ualive, uok := ch.UDPChoice()
		if !uok {
			// No member carries UDP any more (the node whose absence sent UDP to DIRECT is back, and it has none): what ran
			// through the member the group had is closed; the next datagram matches again and is refused as udp-unsupported.
			if uprev, uknown := choice.lastUDP[name]; uknown {
				delete(choice.lastUDP, name)
				changes = append(changes, choiceChange{group: name, from: uprev, udp: true})
			}
			continue
		}
		uprev, uknown := choice.lastUDP[name]
		switch {
		case !uknown:
			choice.lastUDP[name] = umember
		case uprev == umember:
		case !ualive:
		default:
			choice.lastUDP[name] = umember
			changes = append(changes, choiceChange{group: name, from: uprev, udp: true})
		}
	}
	choice.mu.Unlock()
	if len(changes) > 0 {
		closeThroughChoices(changes)
	}
}

// chainThrough reports whether a connection's chain (the outermost group first, the exit last, as in the events and the
// registry) passes through a change's group by the member it left: the group's name is followed by the old member's.
func chainThrough(chain []string, changes []choiceChange, udp bool) bool {
	for i := 0; i+1 < len(chain); i++ {
		for _, c := range changes {
			if c.udp == udp && chain[i] == c.group && chain[i+1] == c.from {
				return true
			}
		}
	}
	return false
}

// closeThroughChoices closes the TCP connections and UDP associations (the rows' kill ends them, so the next datagram of their
// destination matches the rules again) whose chain passes through the changed groups' old members.
func closeThroughChoices(changes []choiceChange) {
	// A chained node's entry is not in Chain (that ends at the landing node): the entry group and the member it used are in
	// Entry, laid out the same way, so a switch of the entry group closes what runs through the member it left.
	theConns.CloseWhere(func(c *ConnInfo) bool {
		udp := c.Network == "udp"
		return chainThrough(c.Chain, changes, udp) || chainThrough(c.Entry, changes, udp)
	})
}
