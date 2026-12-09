package engine

import (
	"bytes"
	"fmt"
	"os"
	"reflect"
	"sort"
	"testing"
	"time"
)

// V2-R4b (docs/specs/V2-R4b-udp-dispatcher.md): UDP flows decided by V2's session, since V2-R9 S1 the only path.

type udpScenario struct {
	name string
	// run starts the core, drives one flow (token = its source port) and returns what the app saw and the flow's events.
	run func(t *testing.T, port uint16) (seen []string, evs []Event)
	// wantSeen is what the app must have seen; check the flow's events.
	wantSeen []string
	check    func(t *testing.T, evs []Event)
}

// udpEventWith finds the event that carries a rule and chain (and is the closed one when closed is set).
func udpEventWith(evs []Event, rule string, chain []string, closed bool) (Event, bool) {
	for _, ev := range evs {
		if ev.Rule == rule && reflect.DeepEqual(ev.Chain, chain) && (!closed || ev.Closed) {
			return ev, true
		}
	}
	return Event{}, false
}

func udpScenarios() []udpScenario {
	end := func(t *testing.T, app *udpApp, ev *collector, port uint16) []Event {
		app.send([]byte{udpControl})
		return ev.end(t, port)
	}
	return []udpScenario{
		{name: "two destinations through DIRECT", wantSeen: []string{"ok"}, check: func(t *testing.T, evs []Event) {
			if ev, ok := udpEventWith(evs, "Match", []string{"DIRECT"}, true); !ok || !ev.HasBytes || ev.Upload != 6 || ev.Download != 6 || ev.Failure != "" {
				t.Errorf("events %+v, want a closed Match/DIRECT event with 6 bytes each way", evs)
			}
		}, run: func(t *testing.T, port uint16) ([]string, []Event) {
			a, b := newUDPEcho(t, "127.0.0.1"), newUDPEcho(t, "127.0.0.1")
			startCore(t, "MATCH,DIRECT")
			ev := collectEvents(t)
			app := openUDPFlow(t, udpApp1, port, 0)
			app.expectEcho(lo(a.port), []byte("one"))
			app.expectEcho(lo(b.port), []byte("two"))
			return []string{"ok"}, end(t, app, ev, port)
		}},
		{name: "different policies in one flow", wantSeen: []string{"ok", "0"}, check: func(t *testing.T, evs []Event) {
			if ev, ok := udpEventWith(evs, "DstPort", []string{"SS"}, true); !ok || ev.Upload != 2 || ev.Download != 2 {
				t.Errorf("events %+v, want the node's association with 2 bytes each way", evs)
			}
			if _, ok := udpEventWith(evs, "Match", []string{"DIRECT"}, false); !ok {
				t.Errorf("events %+v, want the DIRECT destination decided on its own", evs)
			}
		}, run: func(t *testing.T, port uint16) ([]string, []Event) {
			ssPort, _ := ssUDPServer(t, "secretpw")
			direct, viaNode, rejected := newUDPEcho(t, "127.0.0.1"), newUDPEcho(t, "127.0.0.1"), newUDPEcho(t, "127.0.0.1")
			startCoreWithLinks(t, ssLink(ssPort, "SS"), fmt.Sprintf("DST-PORT,%d,SS\nDST-PORT,%d,REJECT\nMATCH,DIRECT", viaNode.port, rejected.port))
			ev := collectEvents(t)
			app := openUDPFlow(t, udpApp1, port, 0)
			app.expectEcho(lo(direct.port), []byte("a"))
			app.expectEcho(lo(viaNode.port), []byte("b"))
			app.sendTo(lo(rejected.port), []byte("c"))
			app.expectSilence(300 * time.Millisecond)
			return []string{"ok", fmt.Sprint(len(rejected.sources()))}, end(t, app, ev, port)
		}},
		{name: "node without UDP", wantSeen: []string{"0"}, check: func(t *testing.T, evs []Event) {
			ev, ok := udpEventWith(evs, "InUser", []string{"NoUDP"}, true)
			if !ok || ev.Failure != FailureUDPUnsupported {
				t.Errorf("events %+v, want the closed event of the node with %s", evs, FailureUDPUnsupported)
			}
		}, run: func(t *testing.T, port uint16) ([]string, []Event) {
			echo := newUDPEcho(t, "127.0.0.1")
			tcpOnly, _ := socksServer(t, 0)
			startCoreWithLinks(t, socksLink(tcpOnly, "NoUDP"), "IN-USER,com.example.udp,NoUDP\nMATCH,DIRECT")
			ev := collectEvents(t)
			app := openUDPFlow(t, udpApp1, port, 0)
			app.sendTo(lo(echo.port), []byte("x"))
			app.expectSilence(300 * time.Millisecond)
			return []string{fmt.Sprint(len(echo.sources()))}, end(t, app, ev, port)
		}},
		{name: "strict flow to DIRECT", wantSeen: []string{"true 2", "0"}, check: func(t *testing.T, evs []Event) {
			ev, ok := udpEventWith(evs, "Match", []string{"DIRECT"}, true)
			if !ok || ev.Failure != "strict-direct" {
				t.Errorf("events %+v, want the closed event with strict-direct", evs)
			}
		}, run: func(t *testing.T, port uint16) ([]string, []Event) {
			echo := newUDPEcho(t, "127.0.0.1")
			startCore(t, "MATCH,DIRECT")
			ev := collectEvents(t)
			app := openUDPFlow(t, udpApp1, port, FlagStrict)
			app.sendTo(lo(echo.port), []byte("strict"))
			r := app.read(3 * time.Second)
			return []string{fmt.Sprint(r.closed, r.reason), fmt.Sprint(len(echo.sources()))}, ev.end(t, port)
		}},
		{name: "QUIC to a proxy", wantSeen: []string{"true 1", "0"}, check: func(t *testing.T, evs []Event) {
			ev, ok := udpEventWith(evs, "InUser", []string{"SS"}, true)
			if !ok || ev.Failure != FailureQUICBlocked {
				t.Errorf("events %+v, want the closed event with %s", evs, FailureQUICBlocked)
			}
		}, run: func(t *testing.T, port uint16) ([]string, []Event) {
			ssPort, _ := ssUDPServer(t, "secretpw")
			viaNode := newUDPEcho(t, "127.0.0.1")
			old := udpQUICPort
			udpQUICPort = uint16(viaNode.port)
			t.Cleanup(func() { udpQUICPort = old })
			startCoreWithLinks(t, ssLink(ssPort, "SS"), "IN-USER,com.example.udp,SS\nMATCH,DIRECT")
			ev := collectEvents(t)
			app := openUDPFlow(t, udpApp1, port, 0)
			app.sendTo(lo(viaNode.port), []byte("quic"))
			r := app.read(3 * time.Second)
			return []string{fmt.Sprint(r.closed, r.reason), fmt.Sprint(len(viaNode.sources()))}, ev.end(t, port)
		}},
	}
}

// The UDP flows of the V2 session end with the bytes, decisions and events the policy calls for.
func TestV2UDPScenarios(t *testing.T) {
	for i, sc := range udpScenarios() {
		t.Run(sc.name, func(t *testing.T) {
			seen, evs := sc.run(t, uint16(45100+10*i))
			Stop()
			if !reflect.DeepEqual(seen, sc.wantSeen) {
				t.Errorf("the app saw %v, want %v", seen, sc.wantSeen)
			}
			sc.check(t, normalize(evs))
		})
	}
}

// A rough sanity number, not a benchmark (the machine is shared): round-trip latency and echo rate of one DIRECT flow
// on each path. APPROUTE_UDP_BENCH=1 go test ./engine -run TestUDPRough -v
func TestUDPRough(t *testing.T) {
	if os.Getenv("APPROUTE_UDP_BENCH") == "" {
		t.Skip("set APPROUTE_UDP_BENCH=1")
	}
	for _, name := range []string{"v2"} {
		echo := newUDPEcho(t, "127.0.0.1")
		startCore(t, "MATCH,DIRECT")
		app := openUDPFlow(t, udpApp1, 46001, 0)
		payload := bytes.Repeat([]byte("u"), 512)
		app.expectEcho(lo(echo.port), payload) // the association exists from here
		const rounds = 3000
		rtts := make([]time.Duration, 0, rounds)
		for i := 0; i < rounds; i++ {
			start := time.Now()
			app.sendTo(lo(echo.port), payload)
			if r := app.read(2 * time.Second); r.err != nil {
				t.Fatalf("%s: round %d: %v", name, i, r.err)
			}
			rtts = append(rtts, time.Since(start))
		}
		sort.Slice(rtts, func(i, j int) bool { return rtts[i] < rtts[j] })
		// Pipelined: a window of 64 datagrams in flight.
		const total, window = 20000, 64
		start := time.Now()
		sent, got := 0, 0
		for got < total {
			for sent < total && sent-got < window {
				app.sendTo(lo(echo.port), payload)
				sent++
			}
			if r := app.read(2 * time.Second); r.err != nil {
				break // a lost datagram ends the run; the rate below counts what arrived
			}
			got++
		}
		el := time.Since(start)
		t.Logf("%-6s rtt p50 %v p95 %v; pipelined %d/%d echoes in %v = %.0f packets/s", name, rtts[rounds/2], rtts[rounds*95/100], got, total, el.Round(time.Millisecond), float64(got)/el.Seconds())
		Stop()
	}
}
