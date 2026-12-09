package engine

import (
	"net/netip"
	"testing"
	"time"
)

// Live report (2026-10-10): a UDP flow to a fake IP was matched by the private-address set and left DIRECT. The cause there
// was outside the core (enhanced mode was off and another client's pool had issued the address), but the guarantees the
// reports assumed are the core's, so they are pinned here with the rules the live profile has: the private set contains the
// whole fake range, and a flow to a fake IP must be turned back into its domain first or fail, never meet an address rule.
func rulesFor(name string) string {
	return "DOMAIN," + name + ",REJECT\nIP-CIDR,198.18.0.0/15,DIRECT,no-resolve\nMATCH,DIRECT"
}

// A UDP destination that is a fake IP is restored to its domain before the rules run: the domain rule wins over the address
// rule that covers the fake range.
func TestUDPFakeIPIsRestoredBeforeAddressRules(t *testing.T) {
	echo := newUDPEcho(t, "127.0.0.1")
	startEnhancedCore(t, "", rulesFor("stun.fake.test"))
	events := collectEvents(t)
	fake := fakeIPOf(t, "stun.fake.test")
	app := openUDPFlow(t, udpApp1, 52060, 0)
	app.sendTo(netip.AddrPortFrom(fake, uint16(echo.port)), []byte("x"))
	app.expectSilence(300 * time.Millisecond)
	app.send([]byte{udpControl})
	last := lastEvent(events.end(t, 52060))
	if last.Host != "stun.fake.test" || last.Rule != "Domain" || chainLast(last) != "REJECT" {
		t.Errorf("final event %+v", last)
	}
	if len(echo.sources()) != 0 {
		t.Error("the datagram reached the destination")
	}
}

// The same with the default profile (its private set holds 198.18.0.0/15, its Google set matches the name).
func TestUDPFakeIPIsRestoredWithTheDefaultProfile(t *testing.T) {
	enableEnhanced(t)
	profileText, rulesText := readDefaultProfile(t)
	startProfile(t, Options{Rules: rulesText, Profile: profileText, SnapshotDir: freshCopy(t, committedSnapshot)})
	events := collectEvents(t)
	fake := fakeIPOf(t, "stun.l.google.com")
	app := openUDPFlow(t, udpApp1, 52061, 0)
	app.sendTo(netip.AddrPortFrom(fake, 19302), []byte("x"))
	app.expectSilence(300 * time.Millisecond)
	app.send([]byte{udpControl})
	last := lastEvent(events.end(t, 52061))
	if last.Host != "stun.l.google.com" || last.RulePayload != "geosite-google" || last.DstIP != fake.String() {
		t.Errorf("final event %+v", last)
	}
}

// A fake IP without a mapping fails before any rule: neither a private-address rule nor the default profile's private set
// sends it DIRECT, for a plain, a strict and a direct-flagged flow.
func TestUDPUnmappedFakeIPNeverMeetsAddressRules(t *testing.T) {
	echo := newUDPEcho(t, "127.0.0.1")
	for name, start := range map[string]func(){
		"address rule": func() { startEnhancedCore(t, "", rulesFor("unused.fake.test")) },
		"default profile": func() {
			enableEnhanced(t)
			profileText, rulesText := readDefaultProfile(t)
			startProfile(t, Options{Rules: rulesText, Profile: profileText, SnapshotDir: freshCopy(t, committedSnapshot)})
		},
	} {
		t.Run(name, func(t *testing.T) {
			start()
			events := collectEvents(t)
			for i, flags := range []Flags{0, FlagStrict, FlagDirect} {
				port := uint16(52070 + i)
				app := openUDPFlow(t, udpApp1, port, flags)
				app.sendTo(netip.AddrPortFrom(netip.MustParseAddr("198.18.200.200"), uint16(echo.port)), []byte("x"))
				app.expectSilence(300 * time.Millisecond)
				app.send([]byte{udpControl})
				last := lastEvent(events.end(t, port))
				if last.Failure != "dns" || last.Reason != "fake-ip-missing" || last.HasDecision {
					t.Errorf("flags %d: final event %+v", flags, last)
				}
			}
			if len(echo.sources()) != 0 {
				t.Error("an unmapped fake IP was dialled")
			}
		})
	}
}

// TCP without a hostname from the system: a plain connection to a fake IP (nothing to sniff) is restored from the pool.
func TestTCPFakeIPWithoutHostnameIsRestoredBeforeAddressRules(t *testing.T) {
	echo, accepted := echoServer(t)
	startEnhancedCore(t, "", rulesFor("tcp.fake.test"))
	events := collectEvents(t)
	fake := fakeIPOf(t, "tcp.fake.test")
	conn := dialFlags(t, fake.String(), echo, Identity{Process: "p", User: "com.example.app"}, 49140, 0)
	_, _ = tryEcho(conn, 2*time.Second)
	ev := events.endWithin(t, 49140, 3*time.Second)
	if ev.Host != "tcp.fake.test" || ev.Rule != "Domain" || chainLast(ev) != "REJECT" {
		t.Errorf("event %+v", ev)
	}
	if accepted.Load() != 0 {
		t.Error("the destination accepted a connection")
	}
}

// An unmapped fake IP over TCP never reaches the address rule either.
func TestTCPUnmappedFakeIPNeverMeetsAddressRules(t *testing.T) {
	echo, accepted := echoServer(t)
	startEnhancedCore(t, "", rulesFor("unused.fake.test"))
	events := collectEvents(t)
	for i, flags := range []Flags{0, FlagStrict, FlagDirect} {
		port := uint16(49150 + i)
		conn := dialFlags(t, "198.18.88.88", echo, Identity{Process: "p", User: "com.example.app"}, port, flags)
		_, _ = tryEcho(conn, 2*time.Second)
		ev := events.endWithin(t, port, 3*time.Second)
		if ev.Failure != "dns" || ev.Reason != "fake-ip-missing" || ev.HasDecision {
			t.Errorf("flags %d: event %+v", flags, ev)
		}
	}
	if accepted.Load() != 0 {
		t.Error("an unmapped fake IP was dialled")
	}
}
