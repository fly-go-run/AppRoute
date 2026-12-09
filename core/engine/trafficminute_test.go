package engine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

// OV3: the per-app, per-exit minute counter beside today's (trafficminute.go).

func (c *trafficCounter) currentMinuteTotals() (up, down int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.min.cur.entries {
		up += e.up
		down += e.down
	}
	return
}

func minuteSum(m *SealedMinute) (up, down int64) {
	for _, r := range m.Rows {
		up += r.Upload
		down += r.Download
	}
	return
}

// openAs opens a row with a flow identity, as the observers register it.
func (f *fakeTrackers) openAs(user, process, path string, chain ...string) *ConnInfo {
	info := f.open(chain...)
	f.mu.Lock()
	info.InUser, info.Process, info.ProcessPath = user, process, path
	f.mu.Unlock()
	return info
}

func minuteClock(sec int) *fakeClock {
	return &fakeClock{t: at("2026-10-11", 9, 0).Add(time.Duration(sec) * time.Second)}
}

// Every entry point reads the rows through the one accounting path: however the tick, the status query, the seal and the
// close interleave, a byte lands once in today and once in the minute.
func TestMinuteAndTodayCountEachByteOnceWhateverTheEntryPoint(t *testing.T) {
	clock := minuteClock(10)
	trackers := newFakeTrackers()
	c := testCounter(clock, trackers)
	row := trackers.openAs("com.example.app", "app", "/Applications/App.app/Contents/MacOS/app", "节点选择", "东京")

	var total int64
	move := func(up, down int64) {
		trackers.up(row, up)
		trackers.down(row, down)
		total += up + down
	}
	move(100, 1000)
	c.sample() // the 5 s tick
	move(5, 50)
	_ = c.today() // a status query
	move(7, 70)
	clock.set(minuteClock(61).now())
	if !c.sealDue() { // the seal samples what moved since
		t.Fatal("no seal at the boundary")
	}
	move(1, 10)
	c.sample()
	trackers.up(row, 3)
	total += 3
	trackers.leave(row) // the close
	for range 3 {
		_ = c.today()
		c.sample()
	}
	c.finish(trackers.finished(row))

	if got := c.today().Proxy; got != total {
		t.Fatalf("today %d, want %d", got, total)
	}
	sealed := c.latestMinute()
	if sealed == nil {
		t.Fatal("nothing sealed")
	}
	up, down := minuteSum(sealed)
	curUp, curDown := c.currentMinuteTotals()
	if up+down+curUp+curDown != total {
		t.Fatalf("minutes hold %d + %d, want %d together", up+down, curUp+curDown, total)
	}
	if up != 112 || down != 1120 {
		t.Fatalf("sealed minute up/down %d/%d, want 112/1120 (everything moved before the boundary)", up, down)
	}
	if curUp != 4 || curDown != 10 {
		t.Fatalf("current minute up/down %d/%d, want 4/10", curUp, curDown)
	}
}

// A connection opened and closed within the minute, never seen by a tick, is in that minute in full, under its key.
func TestMinuteCountsAConnectionThatOpenedAndClosedWithinTheMinute(t *testing.T) {
	clock := minuteClock(0)
	trackers := newFakeTrackers()
	c := testCounter(clock, trackers)
	for range 50 { // 50 curl calls
		r := trackers.openAs("curl", "curl", "/usr/bin/curl", "节点选择", "东京")
		trackers.up(r, 200)
		trackers.down(r, 3000)
		trackers.leave(r)
		c.finish(trackers.finished(r))
	}
	clock.set(minuteClock(60).now())
	c.sealDue()
	m := c.latestMinute()
	if len(m.Rows) != 1 {
		t.Fatalf("rows %+v, want one", m.Rows)
	}
	r := m.Rows[0]
	if r.InUser != "curl" || r.ProcessPath != "/usr/bin/curl" || !reflect.DeepEqual(r.Chain, []string{"节点选择", "东京"}) || r.Upload != 10000 || r.Download != 150000 {
		t.Fatalf("row %+v", r)
	}
	if m.Partial || !m.From.Equal(minuteClock(0).now()) || !m.To.Equal(minuteClock(60).now()) {
		t.Fatalf("minute %v - %v partial %v", m.From, m.To, m.Partial)
	}
}

// A long download is split by the boundaries it crosses; the close adds only the rest, to the minute it happens in.
func TestMinuteSplitsALongDownloadAndTheCloseRemainderIsCountedOnce(t *testing.T) {
	clock := &fakeClock{t: at("2026-10-11", 9, 0)}
	trackers := newFakeTrackers()
	c := testCounter(clock, trackers)
	row := trackers.openAs("com.example.dl", "dl", "/Applications/Dl.app/Contents/MacOS/dl", "节点选择", "东京")
	for minute := 1; minute <= 3; minute++ {
		trackers.down(row, 1_000_000)
		clock.set(at("2026-10-11", 9, minute))
		c.sealDue()
	}
	trackers.down(row, 250)
	trackers.leave(row)
	c.finish(trackers.finished(row))
	clock.set(at("2026-10-11", 9, 4))
	c.sealDue()
	var got []int64
	for _, m := range c.sealedMinutes() {
		_, down := minuteSum(m)
		got = append(got, down)
	}
	if !reflect.DeepEqual(got, []int64{1_000_000, 1_000_000, 1_000_000, 250}) {
		t.Fatalf("per minute %v", got)
	}
	if c.today().Proxy != 3_000_250 {
		t.Fatalf("today %d", c.today().Proxy)
	}
}

func TestMinuteCountsUDPAndIgnoresREJECT(t *testing.T) {
	clock := minuteClock(1)
	trackers := newFakeTrackers()
	c := testCounter(clock, trackers)
	udp := trackers.openAs("com.example.call", "call", "/Applications/Call.app/Contents/MacOS/call", "节点选择", "东京")
	udp.Network = "udp"
	blocked := trackers.openAs("com.example.bad", "bad", "", "REJECT")
	trackers.up(udp, 800)
	trackers.down(udp, 900)
	trackers.up(blocked, 500)
	clock.set(minuteClock(60).now())
	c.sealDue()
	m := c.latestMinute()
	if len(m.Rows) != 1 || m.Rows[0].InUser != "com.example.call" || m.Rows[0].Upload != 800 || m.Rows[0].Download != 900 {
		t.Fatalf("rows %+v", m.Rows)
	}
	if c.today().Proxy != 1700 {
		t.Fatalf("today %d (REJECT counts nothing)", c.today().Proxy)
	}
}

// A sealed minute is immutable: read before and after later boundaries, it is the same, however much moves afterwards.
func TestMinuteSealedStaysUnchanged(t *testing.T) {
	clock := minuteClock(5)
	trackers := newFakeTrackers()
	c := testCounter(clock, trackers)
	row := trackers.openAs("a", "a", "/x/A.app/Contents/MacOS/a", "G", "N")
	trackers.down(row, 100)
	clock.set(minuteClock(60).now())
	c.sealDue()
	first := c.latestMinute()
	raw, _ := json.Marshal(first)

	trackers.down(row, 999)
	_ = c.today()
	c.sample()
	again, _ := json.Marshal(c.latestMinute())
	if string(raw) != string(again) {
		t.Fatalf("changed before the next boundary: %s -> %s", raw, again)
	}
	clock.set(minuteClock(121).now())
	c.sealDue()
	if got, _ := json.Marshal(first); string(got) != string(raw) {
		t.Fatalf("changed after the next boundary: %s", got)
	}
	if latest := c.latestMinute(); latest == first || !latest.From.Equal(minuteClock(60).now()) {
		t.Fatalf("latest %+v", latest)
	}
}

// Five minutes are kept; expiring one never touches a live row's mark, so it neither recounts nor loses bytes.
func TestMinuteExpiryKeepsLiveMarks(t *testing.T) {
	clock := &fakeClock{t: at("2026-10-11", 9, 0)}
	trackers := newFakeTrackers()
	c := testCounter(clock, trackers)
	row := trackers.openAs("a", "a", "/x/A.app/Contents/MacOS/a", "G", "N")
	var total int64
	for i := 1; i <= 8; i++ {
		trackers.down(row, 10)
		total += 10
		clock.set(at("2026-10-11", 9, i))
		c.sealDue()
	}
	if n := len(c.sealedMinutes()); n != minuteKeep {
		t.Fatalf("%d minutes kept, want %d", n, minuteKeep)
	}
	if first := c.sealedMinutes()[0].From; !first.Equal(at("2026-10-11", 9, 3)) {
		t.Fatalf("oldest kept starts %v", first)
	}
	if len(c.marks) != 1 {
		t.Fatalf("%d marks", len(c.marks))
	}
	trackers.down(row, 5)
	total += 5
	if got := c.today().Proxy; got != total {
		t.Fatalf("today %d, want %d", got, total)
	}
	up, down := c.currentMinuteTotals()
	if up+down != 5 {
		t.Fatalf("current minute %d, want 5", up+down)
	}
}

// Past the bound, detail is folded (per exit first, then into one key) but the total never changes.
func TestMinuteKeyBoundKeepsTheTotal(t *testing.T) {
	clock := minuteClock(1)
	trackers := newFakeTrackers()
	c := testCounter(clock, trackers)
	var total int64
	const rows = 3000
	for i := 0; i < rows; i++ {
		r := trackers.openAs(fmt.Sprintf("app.%d", i), "p", fmt.Sprintf("/x/%d.app/Contents/MacOS/p", i), "节点选择", fmt.Sprintf("exit-%d", i%700))
		trackers.down(r, int64(i+1))
		total += int64(i + 1)
	}
	clock.set(minuteClock(60).now())
	c.sealDue()
	m := c.latestMinute()
	if len(m.Rows) > minuteMaxKeys {
		t.Fatalf("%d keys, bound %d", len(m.Rows), minuteMaxKeys)
	}
	if up, down := minuteSum(m); up+down != total {
		t.Fatalf("minute holds %d, want %d", up+down, total)
	}
	var folded, overall int
	for _, r := range m.Rows {
		if r.InUser == "" && r.ProcessPath == "" {
			folded++
			if len(r.Chain) == 0 {
				overall++
			}
		}
	}
	if folded == 0 || overall != 1 {
		t.Fatalf("%d folded keys, %d without an exit; want some per-exit keys and exactly one overall key", folded, overall)
	}
	// The next minute starts clean and the same rows file under their keys again.
	for _, r := range []*ConnInfo{trackers.rows["row-1"], trackers.rows["row-3000"]} {
		trackers.down(r, 7)
	}
	c.sample()
	if up, down := c.currentMinuteTotals(); up+down != 14 {
		t.Fatalf("next minute %d, want 14", up+down)
	}
}

// The first minute after the core started, and a boundary missed by a sleep, are marked as partial and cover their real span.
func TestMinutePartialSpans(t *testing.T) {
	clock := minuteClock(25)
	trackers := newFakeTrackers()
	c := testCounter(clock, trackers)
	row := trackers.openAs("a", "a", "", "G", "N")
	trackers.down(row, 1)
	clock.set(minuteClock(60).now())
	c.sealDue()
	m := c.latestMinute()
	if !m.Partial || !m.From.Equal(minuteClock(25).now()) || !m.To.Equal(minuteClock(60).now()) {
		t.Fatalf("first minute %v - %v partial %v", m.From, m.To, m.Partial)
	}
	trackers.down(row, 2)
	clock.set(minuteClock(60 + 7*60 + 30).now()) // woke from sleep 7.5 minutes later
	c.sealDue()
	m = c.latestMinute()
	if !m.Partial || !m.From.Equal(minuteClock(60).now()) || !m.To.Equal(minuteClock(60+7*60).now()) {
		t.Fatalf("after sleep %v - %v partial %v", m.From, m.To, m.Partial)
	}
	if _, down := minuteSum(m); down != 2 {
		t.Fatalf("down %d", down)
	}
	// Not due yet: nothing happens, also when the clock stepped back.
	if c.sealDue() {
		t.Fatal("sealed twice in one minute")
	}
	clock.set(minuteClock(0).now())
	if c.sealDue() || len(c.sealedMinutes()) != 2 {
		t.Fatal("sealed after the clock went back")
	}
	clock.set(minuteClock(60 + 8*60).now())
	if !c.sealDue() {
		t.Fatal("the bucket did not follow the clock back")
	}
}

// The timer seals at the wall-clock boundary by itself, aligned to it, and Stop ends it.
func TestMinuteTimerSealsAtTheBoundary(t *testing.T) {
	clock := minuteClock(20)
	trackers := newFakeTrackers()
	c := testCounter(clock, trackers)
	var mu sync.Mutex
	var waits []time.Duration
	c.newTimer = func(d time.Duration) *time.Timer {
		mu.Lock()
		waits = append(waits, d)
		n := len(waits)
		mu.Unlock()
		if n == 1 { // the boundary comes
			clock.set(minuteClock(60).now())
			return time.NewTimer(time.Millisecond)
		}
		return time.NewTimer(time.Hour)
	}
	row := trackers.openAs("a", "a", "", "G", "N")
	trackers.down(row, 42)
	c.start(t.TempDir())
	deadline := time.Now().Add(5 * time.Second)
	for c.latestMinute() == nil {
		if time.Now().After(deadline) {
			t.Fatal("no seal")
		}
		time.Sleep(time.Millisecond)
	}
	c.stop()
	m := c.latestMinute()
	if _, down := minuteSum(m); down != 42 || !m.To.Equal(minuteClock(60).now()) {
		t.Fatalf("minute %+v", m)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(waits) < 2 || waits[0] != 40*time.Second || waits[1] != time.Minute {
		t.Fatalf("waits %v, want 40s to the boundary then a whole minute", waits)
	}
}

// The identity reaches the minute from real flows: TCP from the flow's metadata, UDP from the association's.
func TestMinuteIdentityFromRealFlows(t *testing.T) {
	echo, _ := echoServer(t)
	startCore(t, "MATCH,DIRECT")
	udpEcho := newUDPEcho(t, "127.0.0.1")
	id := Identity{Process: "demo", ProcessPath: "/Applications/Demo.app/Contents/MacOS/demo", User: "signed:TEAM:com.example.demo"}
	conn := dialFlags(t, "127.0.0.1", echo, id, 49301, 0)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(make([]byte, 1000)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, make([]byte, 1000)); err != nil {
		t.Fatal(err)
	}
	app := func() *udpApp {
		return openUDPFlow(t, Identity{Process: "call", ProcessPath: "/usr/bin/call", User: "call"}, 52501, 0)
	}()
	app.expectEcho(lo(udpEcho.port), bytes.Repeat([]byte{1}, 600))
	_ = traffic.today()

	traffic.mu.Lock()
	defer traffic.mu.Unlock()
	var tcp, udp *minuteEntry
	for k, e := range traffic.min.cur.entries {
		switch k.user {
		case id.User:
			tcp = e
		case "call":
			udp = e
		}
	}
	if tcp == nil || tcp.key.process != "demo" || tcp.key.path != id.ProcessPath || tcp.up+tcp.down < 2000 {
		t.Errorf("tcp entry %+v", tcp)
	}
	if udp == nil || udp.key.path != "/usr/bin/call" || udp.up+udp.down < 1200 {
		t.Errorf("udp entry %+v", udp)
	}
	if !strings.HasSuffix(tcp.key.chain, "DIRECT") {
		t.Errorf("chain %q", tcp.key.chain)
	}
}

// /traffic/minute: 204 before the first seal, then the latest sealed minute, with the same bearer auth as the rest.
func TestRESTTrafficMinute(t *testing.T) {
	old := minuteSource
	t.Cleanup(func() { minuteSource = old })
	var sealed *SealedMinute
	minuteSource = func() *SealedMinute { return sealed }
	srv := restFixtureServer(t, map[string]V2X.Exit{})

	req, _ := http.NewRequest("GET", srv.URL+"/traffic/minute", nil)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no secret: %d", resp.StatusCode)
	}
	if code, body := restCall(t, srv, "GET", "/traffic/minute", ""); code != http.StatusNoContent || len(body) != 0 {
		t.Fatalf("before the first seal: %d %q", code, body)
	}

	sealed = &SealedMinute{From: minuteClock(0).now(), To: minuteClock(60).now(), Rows: []MinuteRow{}}
	code, body := restCall(t, srv, "GET", "/traffic/minute", "")
	if code != 200 || !strings.Contains(string(body), `"rows":[]`) {
		t.Fatalf("empty minute: %d %s", code, body)
	}

	sealed.Rows = []MinuteRow{{InUser: "com.example.app", Process: "app", ProcessPath: "/Applications/App.app/Contents/MacOS/app", Chain: []string{"节点选择", "东京"}, Upload: 7, Download: 9}}
	code, body = restCall(t, srv, "GET", "/traffic/minute", "")
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	var got struct {
		From, To int64
		Partial  bool
		Rows     []struct {
			InUser, Process, ProcessPath string
			Chain                        []string
			Upload, Download             int64
		}
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.From != sealed.From.UnixMilli() || got.To != sealed.To.UnixMilli() || got.To-got.From != 60_000 || got.Partial || len(got.Rows) != 1 {
		t.Fatalf("minute %+v", got)
	}
	if r := got.Rows[0]; r.InUser != "com.example.app" || r.ProcessPath != "/Applications/App.app/Contents/MacOS/app" || !reflect.DeepEqual(r.Chain, []string{"节点选择", "东京"}) || r.Upload != 7 || r.Download != 9 {
		t.Fatalf("row %+v", r)
	}
}

func TestMinuteNeverReachesTheFile(t *testing.T) {
	dir := t.TempDir()
	clock := minuteClock(1)
	trackers := newFakeTrackers()
	c := testCounter(clock, trackers)
	c.start(dir)
	row := trackers.openAs("com.secret.app", "secret", "/Applications/Secret.app/Contents/MacOS/secret", "G", "SecretNode")
	trackers.down(row, 5)
	c.stop()
	data, err := os.ReadFile(filepath.Join(dir, trafficFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"secret", "Secret", "SecretNode"} {
		if bytes.Contains(data, []byte(s)) {
			t.Errorf("file mentions %q", s)
		}
	}
}
