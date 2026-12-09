package engine

import (
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// V2-R9 S3 (docs/specs/V2-R9-standalone.md): the connection registry that replaced mihomo's tunnel/statistic.

// --- the registry itself ---

func TestRegistryJoinCountsAndLeaves(t *testing.T) {
	reg := newConnRegistry()
	var added, closed []ConnInfo
	reg.SetHooks(func(c *ConnInfo) { added = append(added, *c) }, func(c *ConnInfo) { closed = append(closed, *c) })
	var kills atomic.Int32
	tr := reg.Join(ConnInfo{Network: "tcp", Rule: "Match", Chain: []string{"G", "N"}, Upload: 7}, nil, func() { kills.Add(1) })
	reg.Join(ConnInfo{Network: "udp", Chain: []string{"DIRECT"}}, nil, nil)

	if reg.Count() != 2 {
		t.Fatalf("count %d, want 2", reg.Count())
	}
	if len(added) != 2 || added[0].ID == "" || added[0].Start.IsZero() {
		t.Fatalf("added hook saw %+v", added)
	}
	tr.AddUp(100)
	tr.AddDown(1000)
	rows, tot := reg.Connections()
	if len(rows) != 2 || rows[0].Network != "tcp" || rows[1].Network != "udp" {
		t.Fatalf("rows %+v, want tcp then udp in join order", rows)
	}
	if rows[0].Upload != 107 || rows[0].Download != 1000 || tot != (ConnTotals{Upload: 107, Download: 1000}) {
		t.Fatalf("row %+v totals %+v, want 107 up (7 sent with the first packet) and 1000 down", rows[0], tot)
	}

	// The close: out of the list, final bytes to the hook once, the connection ended (kill is idempotent and may be called again).
	_ = tr.Close()
	_ = tr.Close()
	tr.AddDown(5) // bytes that arrive after the close still count in the totals, not in a row
	if reg.Count() != 1 || kills.Load() == 0 {
		t.Fatalf("count %d kills %d after the close", reg.Count(), kills.Load())
	}
	if len(closed) != 1 || closed[0].ID != rows[0].ID || closed[0].Upload != 107 || closed[0].Download != 1000 {
		t.Fatalf("closed hook saw %+v", closed)
	}
	if _, tot := reg.Connections(); tot != (ConnTotals{Upload: 107, Download: 1005}) {
		t.Fatalf("totals %+v, want them to survive the close", tot)
	}
}

func TestRegistryCloseWhereAndCloseAll(t *testing.T) {
	reg := newConnRegistry()
	killed := map[string]bool{}
	var mu sync.Mutex
	for _, name := range []string{"a", "b", "c"} {
		reg.Join(ConnInfo{ID: name, Chain: []string{name}}, nil, func() { mu.Lock(); killed[name] = true; mu.Unlock() })
	}
	if n := reg.CloseWhere(func(c *ConnInfo) bool { return c.ID != "b" }); n != 2 {
		t.Fatalf("closed %d, want 2", n)
	}
	if n := reg.CloseWhere(func(c *ConnInfo) bool { return c.ID != "b" }); n != 0 {
		t.Fatalf("closed %d the second time, want 0", n)
	}
	mu.Lock()
	if !killed["a"] || !killed["c"] || killed["b"] {
		t.Fatalf("killed %v", killed)
	}
	mu.Unlock()
	if n := reg.CloseAll(); n != 1 || reg.Count() != 0 {
		t.Fatalf("CloseAll closed %d, %d left", n, reg.Count())
	}
}

// Many flows join, count and leave at once; the totals and the count come out exact.
func TestRegistryUnderConcurrentFlows(t *testing.T) {
	reg := newConnRegistry()
	const flows, bytesEach = 200, 1000
	var wg sync.WaitGroup
	for range flows {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tr := reg.Join(ConnInfo{Network: "tcp"}, nil, func() {})
			for range 10 {
				tr.AddUp(bytesEach / 10)
				tr.AddDown(bytesEach / 10)
				reg.Connections()
			}
			_ = tr.Close()
		}()
	}
	wg.Wait()
	if _, tot := reg.Connections(); reg.Count() != 0 || tot != (ConnTotals{Upload: flows * bytesEach, Download: flows * bytesEach}) {
		t.Fatalf("count %d totals %+v", reg.Count(), tot)
	}
}

// The local address is asked once, lazily, and only when somebody reads rows.
func TestRegistryAsksTheLocalAddressLazilyAndOnce(t *testing.T) {
	reg := newConnRegistry()
	var asked atomic.Int32
	reg.Join(ConnInfo{}, func() net.Addr {
		asked.Add(1)
		return &net.TCPAddr{IP: net.ParseIP("10.1.2.3"), Port: 9}
	}, nil)
	if asked.Load() != 0 {
		t.Fatal("asked at Join")
	}
	for range 3 {
		rows, _ := reg.Connections()
		if rows[0].LocalIP.String() != "10.1.2.3" {
			t.Fatalf("LocalIP %v", rows[0].LocalIP)
		}
	}
	if asked.Load() != 1 {
		t.Fatalf("asked %d times", asked.Load())
	}
}

// --- the chain direction: the registry, the events and the V2 observer list the chain outermost first; mihomo's tracker listed
// it innermost first, and these two consumers were written for that ---

func TestChainThroughReadsTheChainOutermostFirst(t *testing.T) {
	change := []choiceChange{{group: "节点选择", from: "HK 01"}}
	for _, tc := range []struct {
		name  string
		chain []string
		udp   bool
		want  bool
	}{
		{"through the old member", []string{"节点选择", "HK 01"}, false, true},
		{"through another member", []string{"节点选择", "JP 01"}, false, false},
		{"the old member behind another group", []string{"其他", "HK 01"}, false, false},
		{"the old name is the group, not the member (the innermost-first reading)", []string{"HK 01", "节点选择"}, false, false},
		{"a UDP change does not close a TCP row", []string{"节点选择", "HK 01"}, true, false},
		{"nested: the outer group by the inner group", []string{"A", "节点选择", "HK 01"}, false, true},
		{"nested: the outer group's own member is another", []string{"A", "节点选择", "JP 01"}, false, false},
		{"DIRECT only", []string{"DIRECT"}, false, false},
		{"empty", nil, false, false},
	} {
		if got := chainThrough(tc.chain, change, tc.udp); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	// The outer group of a nested chain is changed by the member (a group) it left.
	if !chainThrough([]string{"A", "节点选择", "HK 01"}, []choiceChange{{group: "A", from: "节点选择"}}, false) {
		t.Error("the outer group's change was not seen")
	}
	if !chainThrough([]string{"节点选择", "HK 01"}, []choiceChange{{group: "节点选择", from: "HK 01", udp: true}}, true) {
		t.Error("a UDP change did not close a UDP row")
	}
}

func TestTrafficSideReadsTheExitFromTheEndOfTheChain(t *testing.T) {
	for _, tc := range []struct {
		name         string
		chain        []string
		direct, want bool
	}{
		{"a node behind a group", []string{"节点选择", "HK 01"}, false, true},
		{"DIRECT behind a group", []string{"节点选择", "DIRECT"}, true, true},
		{"the group name last is not DIRECT (the innermost-first reading would call this one direct)", []string{"DIRECT", "节点选择"}, false, true},
		{"DIRECT alone", []string{"DIRECT"}, true, true},
		{"REJECT behind a group", []string{"拦截", "REJECT"}, false, false},
		{"REJECT-DROP", []string{"REJECT-DROP"}, false, false},
		{"no chain", nil, false, false},
	} {
		direct, ok := trafficSide(&ConnInfo{Chain: tc.chain})
		if direct != tc.direct || ok != tc.want {
			t.Errorf("%s: direct %v ok %v, want %v %v", tc.name, direct, ok, tc.direct, tc.want)
		}
	}
}

// --- the engine's behaviour on a long-lived connection (spec table, S3 row) ---

// expectEOF reads until the connection ends, without writing: bytes are not added to what the test counts.
func expectEOF(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected the connection to be closed")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("the connection was held open instead of closed")
	}
}

// rowsByPort lists the registered connections by their source port.
func rowsByPort() map[uint16]ConnInfo {
	rows, _ := theConns.Connections()
	out := map[uint16]ConnInfo{}
	for _, r := range rows {
		out[r.SrcPort] = r
	}
	return out
}

const echoBytes = 22 // what expectEcho sends, and gets back

type s3Rig struct {
	cport  int
	secret string
	echo   int
	events *collector
	// foo runs through N1 (the select group), bar through the other group, baz direct.
	foo, bar, baz net.Conn
}

func startS3Rig(t *testing.T) *s3Rig {
	t.Helper()
	echo, _ := echoServer(t)
	n1, _ := socksServer(t, echo)
	n2, _ := socksServer(t, echo)
	prof := Profile{Groups: []ProfileGroup{{Name: "R1Other", Type: "select", Members: []string{"N2"}}}}
	cport, secret := startR1Core(t, socksLink(n1, "N1")+"\n"+socksLink(n2, "N2"),
		"IN-USER,com.example.foo,"+SelectGroup+"\nIN-USER,com.example.bar,R1Other\nMATCH,DIRECT", prof)
	selectNode(t, cport, secret, SelectGroup, "N1")
	r := &s3Rig{cport: cport, secret: secret, echo: echo, events: collectEvents(t)}
	r.foo = dialFrom(t, "127.0.0.1", echo, r1Foo, 43501)
	r.bar = dialFrom(t, "127.0.0.1", echo, r1Bar, 43502)
	r.baz = dialFrom(t, "127.0.0.1", echo, Identity{Process: "baz", User: "com.example.baz"}, 43503)
	for _, c := range []net.Conn{r.foo, r.bar, r.baz} {
		expectEcho(t, c)
	}
	return r
}

func (r *s3Rig) conns() []net.Conn { return []net.Conn{r.foo, r.bar, r.baz} }

// finalEvent is the end event of a connection: its decision and the bytes the relay moved.
func (r *s3Rig) finalEvent(t *testing.T, port uint16, wantUp, wantDown int64) Event {
	t.Helper()
	evs := r.events.end(t, port)
	end := evs[len(evs)-1]
	if len(evs) != 2 || !end.HasBytes || end.Upload != wantUp || end.Download != wantDown {
		t.Errorf("port %d events %+v, want an early event and an end event with %d up and %d down", port, evs, wantUp, wantDown)
	}
	return end
}

// Sleep, a short outage and an added interface keep the connections: the same rows (ids), still carrying bytes.
func TestS3SameNetworkKeepsConnections(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	useQuickProbe(t, newProbeTarget(t, true).url)
	r := startS3Rig(t)
	before := rowsByPort()
	if len(before) != 3 {
		t.Fatalf("%d rows registered, want 3", len(before))
	}
	if got := before[43501].Chain; !slices.Equal(got, []string{SelectGroup, "N1"}) {
		t.Fatalf("foo's chain %v", got)
	}
	if got := before[43503].Chain; !slices.Equal(got, []string{"DIRECT"}) {
		t.Fatalf("baz's chain %v", got)
	}

	NetworkEvent(NetOffline, ChangeSame)
	NetworkEvent(NetAsleep, ChangeSame)
	NetworkEvent(NetOnline, ChangeSame)
	NetworkEvent(NetOnline, ChangeMinor)
	NetworkEvent(NetOnline, ChangeInterfaces) // an interface came; the sockets' addresses (loopback) are still there
	for _, c := range r.conns() {
		expectEcho(t, c)
	}
	after := rowsByPort()
	if len(after) != 3 {
		t.Fatalf("%d rows after the events, want 3", len(after))
	}
	for port, row := range before {
		if after[port].ID != row.ID {
			t.Errorf("port %d: id %s became %s", port, row.ID, after[port].ID)
		}
		if after[port].Upload != row.Upload+echoBytes || after[port].Download != row.Download+echoBytes {
			t.Errorf("port %d: bytes %d/%d, want the row to keep counting from %d/%d", port, after[port].Upload, after[port].Download, row.Upload, row.Download)
		}
	}
}

// A different network closes every connection, each with its final event and exact bytes.
func TestS3DifferentNetworkClosesEverything(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	useQuickProbe(t, newProbeTarget(t, true).url)
	r := startS3Rig(t)
	before := rowsByPort()

	NetworkEvent(NetOnline, ChangeMajor)
	for _, c := range r.conns() {
		expectEOF(t, c)
	}
	waitFor(t, func() bool { return theConns.Count() == 0 })
	for port := range before {
		if end := r.finalEvent(t, port, echoBytes, echoBytes); !end.Closed || !end.HasDecision {
			t.Errorf("port %d end event %+v", port, end)
		}
	}
	if end := r.finalEvent(t, 43501, echoBytes, echoBytes); !slices.Equal(end.Chain, []string{SelectGroup, "N1"}) || end.Rule != "InUser" {
		t.Errorf("foo's end event %+v, want InUser through the group", end)
	}
}

// The address of the connection's socket left the interfaces: the connections are closed; an interface event alone is not.
func TestS3VanishedAddressClosesTheConnections(t *testing.T) {
	shortQuietWindow(t, time.Hour)
	r := startS3Rig(t)
	old := interfaceAddrs
	t.Cleanup(func() { interfaceAddrs = old })
	rows, _ := theConns.Connections()
	for _, row := range rows {
		if !row.LocalIP.IsValid() {
			t.Fatalf("row %+v has no local address", row)
		}
	}

	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("10.255.255.1"), Mask: net.CIDRMask(24, 32)}}, nil
	}
	NetworkEvent(NetOnline, ChangeInterfaces)
	for _, c := range r.conns() {
		expectEOF(t, c)
	}
	waitFor(t, func() bool { return theConns.Count() == 0 })
	for _, port := range []uint16{43501, 43502, 43503} {
		r.finalEvent(t, port, echoBytes, echoBytes)
	}
}

// A switch of the group closes exactly the connection through the old member; the ids of the others do not change.
func TestS3GroupSwitchClosesOnlyTheOldMembersConnections(t *testing.T) {
	r := startS3Rig(t)
	before := rowsByPort()

	selectNode(t, r.cport, r.secret, SelectGroup, "N2")
	expectEOF(t, r.foo)
	expectEcho(t, r.bar)
	expectEcho(t, r.baz)
	r.finalEvent(t, 43501, echoBytes, echoBytes)
	after := rowsByPort()
	if _, ok := after[43501]; ok || len(after) != 2 {
		t.Fatalf("rows after the switch: %v", after)
	}
	for _, port := range []uint16{43502, 43503} {
		if after[port].ID != before[port].ID {
			t.Errorf("port %d: id %s became %s", port, before[port].ID, after[port].ID)
		}
	}
	fresh := dialFrom(t, "127.0.0.1", r.echo, r1Foo, 43504)
	expectEcho(t, fresh)
	if got := rowsByPort()[43504].Chain; !slices.Equal(got, []string{SelectGroup, "N2"}) {
		t.Errorf("a new connection went %v, want the new member", got)
	}
}

// Stop closes every row, and the final events and the bytes of today's traffic are all there: nothing is lost on the way out.
func TestS3StopClosesAllRowsAndKeepsTheFinalEvents(t *testing.T) {
	r := startS3Rig(t)
	udpEcho := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, udpApp1, 43510, 0)
	app.expectEcho(lo(udpEcho.port), []byte("udp bytes"))
	var udpRow ConnInfo
	for _, row := range rowsByPort() {
		if row.Network == "udp" {
			udpRow = row
		}
	}
	if udpRow.ID == "" || udpRow.Upload == 0 {
		t.Fatalf("no UDP row with bytes: %+v", rowsByPort())
	}
	if theConns.Count() != 4 {
		t.Fatalf("%d rows, want 3 TCP flows and 1 UDP association", theConns.Count())
	}
	base := traffic.today()
	_, totBefore := theConns.Connections()

	Stop()
	if n := theConns.Count(); n != 0 {
		t.Fatalf("%d rows after Stop", n)
	}
	for _, c := range r.conns() {
		expectEOF(t, c)
	}
	for _, port := range []uint16{43501, 43502, 43503} {
		r.finalEvent(t, port, echoBytes, echoBytes)
	}
	_, totAfter := theConns.Connections()
	if totAfter != totBefore {
		t.Errorf("totals moved at the close: %+v -> %+v", totBefore, totAfter)
	}
	if got := traffic.today(); got.Proxy != base.Proxy || got.Direct != base.Direct {
		t.Errorf("today's traffic moved at Stop: %+v -> %+v (everything was counted while the rows were open)", base, got)
	}
	if stored := readTrafficFile(t, testHome(t))[base.Day]; stored.Proxy != base.Proxy || stored.Direct != base.Direct {
		t.Errorf("file holds %+v, want %+v", stored, base)
	}
}
