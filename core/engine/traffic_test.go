package engine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeTrackers is the tests' stand-in for the connection registry: a ConnSource whose rows the test moves bytes through.
type fakeTrackers struct {
	mu    sync.Mutex
	rows  map[string]*ConnInfo
	seq   int
	total ConnTotals
}

func newFakeTrackers() *fakeTrackers {
	return &fakeTrackers{rows: map[string]*ConnInfo{}}
}

// open adds a row whose chain is given outermost first, the exit (the node) last, as the registry holds it.
func (f *fakeTrackers) open(chain ...string) *ConnInfo {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seq++
	info := &ConnInfo{ID: fmt.Sprintf("row-%d", f.seq), Network: "tcp", Chain: chain}
	f.rows[info.ID] = info
	return info
}

func (f *fakeTrackers) up(info *ConnInfo, n int64) {
	f.mu.Lock()
	info.Upload += n
	f.mu.Unlock()
}

func (f *fakeTrackers) down(info *ConnInfo, n int64) {
	f.mu.Lock()
	info.Download += n
	f.mu.Unlock()
}

// leave takes the row out of the registry, as Close does before it reports the final bytes.
func (f *fakeTrackers) leave(info *ConnInfo) {
	f.mu.Lock()
	delete(f.rows, info.ID)
	f.mu.Unlock()
}

func (f *fakeTrackers) Connections() ([]ConnInfo, ConnTotals) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]ConnInfo, 0, len(f.rows))
	for _, info := range f.rows {
		out = append(out, *info)
	}
	return out, f.total
}

func (f *fakeTrackers) Count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.rows)
}

// finished is what the registry's closed hook hands the counter: the row as it was at the close.
func (f *fakeTrackers) finished(info *ConnInfo) *ConnInfo {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := *info
	return &cp
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) set(t time.Time) { c.mu.Lock(); c.t = t; c.mu.Unlock() }

func testCounter(clock *fakeClock, trackers *fakeTrackers) *trafficCounter {
	c := newTrafficCounter(clock.now)
	c.src = trackers
	return c
}

func at(day string, hour, min int) time.Time {
	d, err := time.ParseInLocation(trafficDayLayout, day, time.Local)
	if err != nil {
		panic(err)
	}
	return d.Add(time.Duration(hour)*time.Hour + time.Duration(min)*time.Minute)
}

func TestTrafficSplitsProxyAndDirect(t *testing.T) {
	clock := &fakeClock{t: at("2026-10-08", 9, 0)}
	trackers := newFakeTrackers()
	c := testCounter(clock, trackers)

	node := trackers.open("节点选择", "香港 01")
	direct := trackers.open("节点选择", "DIRECT")
	reject := trackers.open("REJECT")
	for _, info := range []*ConnInfo{node, direct, reject} {
		trackers.up(info, 100)
		trackers.down(info, 1000)
	}
	got := c.today()
	if got != (TrafficToday{Day: "2026-10-08", Proxy: 1100, Direct: 1100}) {
		t.Fatalf("today = %+v, want proxy 1100 direct 1100 (node; DIRECT; REJECT skipped)", got)
	}
}

func TestTrafficLiveConnectionsCountWhileTheyTransfer(t *testing.T) {
	clock := &fakeClock{t: at("2026-10-08", 9, 0)}
	trackers := newFakeTrackers()
	c := testCounter(clock, trackers)
	info := trackers.open("Live")

	steps := []int64{500, 4000, 0, 70000}
	var total int64
	for _, n := range steps {
		trackers.down(info, n)
		total += n
		if got := c.today().Proxy; got != total {
			t.Fatalf("while open: %d, want %d", got, total)
		}
	}
	// The close reports the bytes moved since the last look; the sample that follows must not add them again.
	trackers.up(info, 333)
	total += 333
	trackers.leave(info)
	c.finish(trackers.finished(info))
	for range 3 {
		if got := c.today().Proxy; got != total {
			t.Fatalf("after close: %d, want %d (no double count)", got, total)
		}
	}
	if len(c.marks) != 0 {
		t.Errorf("%d marks kept after the close", len(c.marks))
	}
}

// A connection that opened and closed between two looks counts in full, once.
func TestTrafficFinishIsOnceForAnUnsampledTracker(t *testing.T) {
	clock := &fakeClock{t: at("2026-10-08", 9, 0)}
	trackers := newFakeTrackers()
	c := testCounter(clock, trackers)
	short := trackers.open("DIRECT")
	trackers.up(short, 10)
	trackers.down(short, 20)
	trackers.leave(short)
	c.finish(trackers.finished(short))
	if got := c.today(); got.Direct != 30 || got.Proxy != 0 {
		t.Fatalf("today = %+v, want direct 30", got)
	}
}

func TestTrafficRollsOverAtLocalMidnight(t *testing.T) {
	clock := &fakeClock{t: at("2026-10-08", 23, 58)}
	trackers := newFakeTrackers()
	c := testCounter(clock, trackers)
	info := trackers.open("Live")
	trackers.down(info, 1000)
	if got := c.today(); got.Day != "2026-10-08" || got.Proxy != 1000 {
		t.Fatalf("before midnight: %+v", got)
	}
	// The connection spans midnight: the bytes moved after it belong to the new day.
	clock.set(at("2026-10-09", 0, 1))
	trackers.down(info, 250)
	if got := c.today(); got != (TrafficToday{Day: "2026-10-09", Proxy: 250}) {
		t.Fatalf("after midnight: %+v, want 250 on the new day", got)
	}
	if days := c.storedDays(); len(days) != 2 || days[0] != "2026-10-08" {
		t.Fatalf("days %v: yesterday must stay", days)
	}
	if c.days["2026-10-08"].Proxy != 1000 {
		t.Fatalf("yesterday = %+v", c.days["2026-10-08"])
	}
	// A quiet new day reports zeros, not nothing.
	clock.set(at("2026-10-10", 8, 0))
	trackers.leave(info)
	c.finish(trackers.finished(info))
	if got := c.today(); got != (TrafficToday{Day: "2026-10-10"}) {
		t.Fatalf("quiet day: %+v", got)
	}
}

func TestTrafficKeepsThirtyDays(t *testing.T) {
	dir := t.TempDir()
	today := at("2026-10-08", 12, 0)
	days := map[string]DayTraffic{}
	for i := 0; i <= 40; i++ {
		days[today.AddDate(0, 0, -i).Format(trafficDayLayout)] = DayTraffic{Proxy: int64(i + 1)}
	}
	writeTrafficFile(t, dir, days)
	clock := &fakeClock{t: today}
	c := testCounter(clock, newFakeTrackers())
	c.start(dir)
	defer c.stop()
	stored := c.storedDays()
	if len(stored) != trafficKeepDays+1 {
		t.Fatalf("%d days kept, want today and the previous %d", len(stored), trafficKeepDays)
	}
	if stored[0] != today.AddDate(0, 0, -trafficKeepDays).Format(trafficDayLayout) || stored[len(stored)-1] != "2026-10-08" {
		t.Fatalf("kept %s .. %s", stored[0], stored[len(stored)-1])
	}
}

func writeTrafficFile(t *testing.T, dir string, days map[string]DayTraffic) {
	t.Helper()
	data, err := json.Marshal(trafficFileContent{Version: 1, Days: days})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, trafficFile), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readTrafficFile(t *testing.T, dir string) map[string]DayTraffic {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, trafficFile))
	if err != nil {
		t.Fatal(err)
	}
	var content trafficFileContent
	if err := json.Unmarshal(data, &content); err != nil {
		t.Fatal(err)
	}
	return content.Days
}

func TestTrafficPersistsAcrossRestarts(t *testing.T) {
	dir := t.TempDir()
	clock := &fakeClock{t: at("2026-10-08", 9, 0)}
	trackers := newFakeTrackers()
	c := testCounter(clock, trackers)
	c.start(dir)
	info := trackers.open("Live")
	trackers.up(info, 700)
	d := trackers.open("DIRECT")
	trackers.down(d, 300)
	// stop writes the file even though no 30 s passed.
	trackers.leave(info)
	c.finish(trackers.finished(info))
	trackers.leave(d)
	c.finish(trackers.finished(d))
	c.stop()
	if got := readTrafficFile(t, dir)["2026-10-08"]; got != (DayTraffic{Proxy: 700, Direct: 300}) {
		t.Fatalf("file holds %+v", got)
	}

	// A new process (a new counter) picks up the day and keeps adding to it.
	clock.set(at("2026-10-08", 18, 0))
	again := testCounter(clock, newFakeTrackers())
	again.start(dir)
	if got := again.today(); got != (TrafficToday{Day: "2026-10-08", Proxy: 700, Direct: 300}) {
		t.Fatalf("after restart: %+v", got)
	}
	// Stop and start of the same counter (the core restarting) loses nothing either.
	again.stop()
	again.start(dir)
	if got := again.today(); got.Proxy != 700 || got.Direct != 300 {
		t.Fatalf("after a core restart: %+v", got)
	}
	again.stop()
}

func TestTrafficFlushesAtMostEveryThirtySeconds(t *testing.T) {
	dir := t.TempDir()
	clock := &fakeClock{t: at("2026-10-08", 9, 0)}
	trackers := newFakeTrackers()
	c := testCounter(clock, trackers)
	c.start(dir)
	defer c.stop()
	info := trackers.open("Live")
	trackers.down(info, 42)

	clock.set(at("2026-10-08", 9, 0).Add(10 * time.Second))
	c.tick()
	if _, err := os.Stat(filepath.Join(dir, trafficFile)); err == nil {
		t.Fatal("written after 10 s")
	}
	clock.set(at("2026-10-08", 9, 0).Add(31 * time.Second))
	c.tick()
	if got := readTrafficFile(t, dir)["2026-10-08"]; got.Proxy != 42 {
		t.Fatalf("file after 31 s: %+v", got)
	}
	// Nothing new: no rewrite (the file's time stays).
	before, _ := os.Stat(filepath.Join(dir, trafficFile))
	clock.set(at("2026-10-08", 9, 0).Add(70 * time.Second))
	c.tick()
	after, _ := os.Stat(filepath.Join(dir, trafficFile))
	if !after.ModTime().Equal(before.ModTime()) {
		t.Error("rewritten without a change")
	}
}

func TestTrafficCorruptFileStartsEmpty(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, trafficFile), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	clock := &fakeClock{t: at("2026-10-08", 9, 0)}
	c := testCounter(clock, newFakeTrackers())
	c.start(dir)
	defer c.stop()
	if got := c.today(); got != (TrafficToday{Day: "2026-10-08"}) {
		t.Fatalf("today = %+v", got)
	}
	// A negative or malformed day is not trusted either.
	writeTrafficFile(t, dir, map[string]DayTraffic{"2026-10-08": {Proxy: -5}, "tomorrow": {Proxy: 9}})
	c.start(dir)
	if got := c.today(); got.Proxy != 0 {
		t.Fatalf("invalid entries kept: %+v", got)
	}
}

func TestTrafficNeverLogsOrStoresWhatTheFlowWas(t *testing.T) {
	dir := t.TempDir()
	clock := &fakeClock{t: at("2026-10-08", 9, 0)}
	trackers := newFakeTrackers()
	c := testCounter(clock, trackers)
	c.start(dir)
	info := trackers.open("私人节点 secret-host.example.com")
	trackers.down(info, 5)
	info.Host = "secret-host.example.com"
	c.stop()
	data, err := os.ReadFile(filepath.Join(dir, trafficFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"secret", "私人", "SecretApp"} {
		if strings.Contains(string(data), s) {
			t.Errorf("file mentions %q: %s", s, data)
		}
	}
}

// End to end through the real core: a node connection and a DIRECT one, counted while open and once after close, and
// reported by Status.
func TestTrafficThroughTheCore(t *testing.T) {
	echo, _ := echoServer(t)
	live, _ := socksServer(t, echo)
	rules := policyBlock(
		"IN-USER,com.example.proxy,"+SelectGroup,
		"IN-USER,com.example.direct,DIRECT",
	) + "MATCH,DIRECT"
	port, secret := startCoreWithLinks(t, socksLink(live, "Live"), rules)
	// Not left to the default: an earlier test may have stored another choice for the group.
	selectNode(t, port, secret, SelectGroup, "Live")
	events := collectEvents(t)
	base := traffic.today()

	roundTrip := func(user string, port uint16, size int) net.Conn {
		conn := dialFlags(t, "127.0.0.1", echo, Identity{Process: "p", User: user}, port, 0)
		payload := make([]byte, size)
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(conn, make([]byte, size)); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	proxyConn := roundTrip("com.example.proxy", 49101, 4000)
	directConn := roundTrip("com.example.direct", 49102, 1500)

	// Still open: both already counted.
	now := traffic.today()
	if now.Proxy-base.Proxy != 8000 || now.Direct-base.Direct != 3000 {
		t.Fatalf("while open: proxy +%d direct +%d, want +8000 and +3000", now.Proxy-base.Proxy, now.Direct-base.Direct)
	}
	_ = proxyConn.Close()
	_ = directConn.Close()
	events.endWithin(t, 49101, 3*time.Second)
	events.endWithin(t, 49102, 3*time.Second)
	final := traffic.today()
	if final.Proxy != now.Proxy || final.Direct != now.Direct {
		t.Fatalf("after close: proxy +%d direct +%d, want no change", final.Proxy-now.Proxy, final.Direct-now.Direct)
	}

	var status struct {
		Traffic *TrafficToday `json:"traffic"`
	}
	if err := json.Unmarshal([]byte(Status()), &status); err != nil || status.Traffic == nil {
		t.Fatalf("status has no traffic: %v %s", err, Status())
	}
	if *status.Traffic != final {
		t.Fatalf("status traffic %+v, want %+v", *status.Traffic, final)
	}

	// Stop writes the file; a restart of the core starts from it.
	Stop()
	stored := readTrafficFile(t, homeDir)[final.Day]
	if stored.Proxy != final.Proxy || stored.Direct != final.Direct {
		t.Fatalf("file %+v, want %+v", stored, final)
	}
	if strings.Contains(Status(), `"traffic"`) {
		t.Error("a stopped core reports traffic")
	}
}

// UDP associations are rows of the registry too: counted while the flow is open, and the stop of the core (which closes them) still
// lands in the file.
func TestTrafficCountsUDPAndSurvivesCoreStop(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	echo := newUDPEcho(t, "127.0.0.1")
	app := openUDPFlow(t, udpApp1, 52401, 0)
	base := traffic.today()
	payload := bytes.Repeat([]byte{3}, 1200)
	app.expectEcho(lo(echo.port), payload)
	app.expectEcho(lo(echo.port), payload)
	if got := traffic.today(); got.Direct-base.Direct != 4800 || got.Proxy != base.Proxy {
		t.Fatalf("open flow: direct +%d proxy +%d, want +4800 and +0", got.Direct-base.Direct, got.Proxy-base.Proxy)
	}
	Stop()
	if got := traffic.today(); got.Direct-base.Direct != 4800 {
		t.Fatalf("after stop: direct +%d, want +4800 (no double count at the close)", got.Direct-base.Direct)
	}
	if stored := readTrafficFile(t, homeDir)[base.Day]; stored.Direct != base.Direct+4800 {
		t.Fatalf("file holds %+v, want direct %d", stored, base.Direct+4800)
	}
}

// A closing row leaves the registry before it reports its final bytes: a pass in between must not make the report count
// the whole connection again.
func TestTrafficSampleBetweenLeaveAndFinishDoesNotDoubleCount(t *testing.T) {
	clock := &fakeClock{t: at("2026-10-08", 9, 0)}
	trackers := newFakeTrackers()
	c := testCounter(clock, trackers)
	info := trackers.open("Live")
	trackers.down(info, 100_000_000)
	if got := c.today().Proxy; got != 100_000_000 {
		t.Fatalf("while open: %d", got)
	}
	trackers.up(info, 5)
	trackers.leave(info)
	for range 3 { // several passes (ticks and status queries) before the close report arrives
		if got := c.today().Proxy; got != 100_000_000 {
			t.Fatalf("between leave and finish: %d", got)
		}
	}
	c.finish(trackers.finished(info))
	if got := c.today().Proxy; got != 100_000_005 {
		t.Fatalf("after finish: %d, want 100000005 exactly once", got)
	}
	if len(c.marks) != 0 {
		t.Errorf("%d marks left", len(c.marks))
	}
}

// A row that leaves and never reports is forgotten after a while, so marks do not pile up; what it moved was counted.
func TestTrafficMarkOfATrackerThatNeverFinishesIsCollected(t *testing.T) {
	clock := &fakeClock{t: at("2026-10-08", 9, 0)}
	trackers := newFakeTrackers()
	c := testCounter(clock, trackers)
	gone := trackers.open("Live")
	trackers.down(gone, 10)
	c.sample()
	trackers.leave(gone)
	c.sample()
	if len(c.marks) != 1 {
		t.Fatalf("mark dropped at the first miss (%d marks)", len(c.marks))
	}
	clock.set(clock.now().Add(trafficMarkTTL - time.Second))
	c.sample()
	if len(c.marks) != 1 {
		t.Fatalf("mark dropped before the time to live (%d marks)", len(c.marks))
	}
	clock.set(clock.now().Add(2 * time.Second))
	c.sample()
	if len(c.marks) != 0 {
		t.Fatalf("%d marks kept after the time to live", len(c.marks))
	}
	if got := c.today().Proxy; got != 10 {
		t.Fatalf("today %d, want 10", got)
	}
}

// BenchmarkTrafficTick is one 5 s pass over many live rows, a tenth of which moved bytes since the last look. The per-chunk
// path (AddUp / AddDown on the row's atomics) is not part of it and is untouched by the counters; this is the only place
// a counter can cost anything.
func BenchmarkTrafficTick(b *testing.B) {
	for _, rows := range []int{1000, 10000} {
		b.Run(fmt.Sprintf("rows=%d", rows), func(b *testing.B) {
			clock := &fakeClock{t: at("2026-10-08", 9, 0)}
			trackers := newFakeTrackers()
			c := testCounter(clock, trackers)
			infos := make([]*ConnInfo, rows)
			for i := range infos {
				infos[i] = trackers.openAs(fmt.Sprintf("com.example.app%d", i%40), "app", fmt.Sprintf("/Applications/App%d.app/Contents/MacOS/app", i%40), "节点选择", fmt.Sprintf("节点 %d", i%12))
			}
			c.sample()
			b.ReportAllocs()
			b.ResetTimer()
			for n := 0; n < b.N; n++ {
				b.StopTimer()
				for i := n % 10; i < rows; i += 10 {
					trackers.down(infos[i], 1500)
					trackers.up(infos[i], 100)
				}
				b.StartTimer()
				c.sample()
			}
		})
	}
}
