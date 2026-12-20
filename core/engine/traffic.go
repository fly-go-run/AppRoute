package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Today's traffic (OV1b): bytes through the core per local calendar day, split into 代理 (the connection ends at a node) and
// 直连 (it ends at DIRECT inside the core: an app set to 直连 or the local network never reaches the core at all, so they
// are not part of it). Only two integers per day are kept; no host, app or address ever reaches the file or the status.
//
// The counter lives in the engine and not in the extension because only here the connection's chain (its exit) is known
// together with its byte counters. It reads the registry's rows instead of wrapping connections: a tick walks the rows and
// adds what each moved since the last look (so a long download counts while it runs), and a row's close, where the
// registry reports the final counters, adds the rest. Both paths run under one lock against one per-row "already counted"
// mark, so a byte is never counted twice or dropped at the close. Only application connections are rows (the hop to a
// chained node's entry, the engine's own downloads and the DNS the core answers are not), so nothing is counted twice.
// The per-app, per-exit minute counter of 概览 (trafficminute.go) takes the same delta from the same place.

const (
	trafficFile     = "traffic.json"
	trafficKeepDays = 30 // days before today that stay in the file (a month view comes later)
	trafficMarkTTL  = 30 * time.Second // how long a row may be missing before its mark is forgotten
	trafficDayLayout = "2006-01-02"
)

var (
	trafficSampleEvery = 5 * time.Second
	trafficFlushEvery  = 30 * time.Second
)

// DayTraffic is one day's bytes.
type DayTraffic struct {
	Proxy  int64 `json:"proxy"`
	Direct int64 `json:"direct"`
}

// TrafficToday is what Status reports: the local day and its totals so far.
type TrafficToday struct {
	Day    string `json:"day"`
	Proxy  int64  `json:"proxy"`
	Direct int64  `json:"direct"`
}

type trafficFileContent struct {
	Version int                   `json:"version"`
	Days    map[string]DayTraffic `json:"days"`
}

// trafficMark is what a row has already been counted for, and which side it counts on.
type trafficMark struct {
	up, down int64
	direct   bool
	// key is what the minute counter files the row under, fixed when the mark is made (the identity and the chain do not
	// change); entry is the row's place in the minute being counted, valid while gen is that minute's.
	key   minuteKey
	entry *minuteEntry
	gen   uint64
	// unseenSince: when a pass first missed the row (zero while it is in the registry). A closing row leaves the registry
	// before it reports its final bytes, so one miss means nothing; finish settles and removes the mark.
	unseenSince time.Time
}

type trafficCounter struct {
	now func() time.Time
	src ConnSource // the live connections; replaced by tests
	// newTimer starts the wait for the next minute boundary; tests replace it.
	newTimer func(time.Duration) *time.Timer

	mu        sync.Mutex
	path      string // "" until start: nothing is read or written
	days      map[string]DayTraffic
	marks     map[string]*trafficMark
	min       minuteState
	dirty     bool
	lastFlush time.Time
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

func newTrafficCounter(now func() time.Time) *trafficCounter {
	c := &trafficCounter{
		now:      now,
		src:      theConns,
		newTimer: time.NewTimer,
		days:     map[string]DayTraffic{},
		marks:    map[string]*trafficMark{},
	}
	c.min.reset(now())
	return c
}

// traffic is the process's counter, started and stopped with the core.
var traffic = newTrafficCounter(time.Now)

// start reads the file in dir (a missing or unreadable file starts empty) and begins sampling. A running counter is
// stopped first, so a restart of the core keeps what was counted.
func (c *trafficCounter) start(dir string) {
	c.stop()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.path = filepath.Join(dir, trafficFile)
	c.days = map[string]DayTraffic{}
	c.marks = map[string]*trafficMark{}
	if data, err := os.ReadFile(c.path); err == nil {
		var content trafficFileContent
		if json.Unmarshal(data, &content) == nil {
			for day, v := range content.Days {
				if _, err := time.Parse(trafficDayLayout, day); err == nil && v.Proxy >= 0 && v.Direct >= 0 {
					c.days[day] = v
				}
			}
		}
	}
	c.pruneLocked()
	c.lastFlush = c.now()
	c.min.reset(c.now())
	ctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	if !mobileMaintenance {
		c.wg.Add(1)
		go c.run(ctx, &c.wg)
	}
	c.wg.Add(1)
	go c.runMinutes(ctx, &c.wg)
}

// stop ends the sampling and writes the file. The connections have been closed by then (their close counted the rest).
func (c *trafficCounter) stop() {
	c.mu.Lock()
	cancel := c.cancel
	c.cancel = nil
	c.mu.Unlock()
	if cancel != nil {
		cancel()
		c.wg.Wait()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sampleLocked()
	c.flushLocked()
}

func (c *trafficCounter) run(ctx context.Context, wg *sync.WaitGroup) {
	defer wg.Done()
	ticker := time.NewTicker(trafficSampleEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.tick()
		}
	}
}

// tick is one sampling pass; it also writes the file when the last write is old enough.
func (c *trafficCounter) tick() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sampleLocked()
	c.flushIfDueLocked()
}

func (c *trafficCounter) flushIfDueLocked() {
	if c.dirty && c.now().Sub(c.lastFlush) >= trafficFlushEvery {
		c.flushLocked()
	}
}

// sample adds what the live connections moved since the last look.
func (c *trafficCounter) sample() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sampleLocked()
}

func (c *trafficCounter) sampleLocked() {
	now := c.now()
	day := now.Format(trafficDayLayout)
	live := make(map[string]struct{}, len(c.marks))
	if iter, ok := c.src.(interface{ ForEach(func(*ConnInfo)) }); ok {
		iter.ForEach(func(info *ConnInfo) {
			live[info.ID] = struct{}{}
			c.accountWithDayLocked(info, day)
		})
	} else {
		rows, _ := c.src.Connections()
		for i := range rows {
			live[rows[i].ID] = struct{}{}
			c.accountWithDayLocked(&rows[i], day)
		}
	}
	// A row that left without a close report (none of ours) is forgotten after a while, not carried for ever. Not at the first miss: the close report is still on its way and needs the mark to count only the rest.
	for id, mark := range c.marks {
		if _, ok := live[id]; ok {
			continue
		}
		if mark.unseenSince.IsZero() {
			mark.unseenSince = now
			c.marks[id] = mark
		} else if now.Sub(mark.unseenSince) >= trafficMarkTTL {
			delete(c.marks, id)
		}
	}
}

// finish adds the rest of a row that is closing and forgets it. Called with the row already out of the registry.
func (c *trafficCounter) finish(info *ConnInfo) {
	if info == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.accountWithDayLocked(info, "")
	delete(c.marks, info.ID)
}

// accountWithDayLocked is the one place a row's counters become a delta: it moves the row's mark and adds the delta to today and to
// the minute being counted. Every entry point comes through here.
func (c *trafficCounter) accountWithDayLocked(info *ConnInfo, day string) {
	id := info.ID
	mark := c.marks[id]
	if mark == nil {
		direct, ok := trafficSide(info)
		if !ok {
			return
		}
		mark = &trafficMark{direct: direct, key: minuteKeyOf(info)}
		c.marks[id] = mark
	}
	up, down := info.Upload-mark.up, info.Download-mark.down
	mark.up, mark.down = info.Upload, info.Download
	mark.unseenSince = time.Time{}
	if up < 0 {
		up = 0
	}
	if down < 0 {
		down = 0
	}
	if up+down == 0 {
		return
	}
	if day == "" {
		day = c.now().Format(trafficDayLayout)
	}
	v := c.days[day]
	if mark.direct {
		v.Direct += up + down
	} else {
		v.Proxy += up + down
	}
	c.days[day] = v
	c.dirty = true
	c.min.add(mark, up, down)
}

// trafficSide says which side a row's bytes belong to; ok is false for a connection that has no exit to name (and for
// REJECT, which moves nothing). The chain is outermost first, so its last element is the exit: the landing node of a chained
// node, whose entry hop is not a row.
func trafficSide(info *ConnInfo) (direct, ok bool) {
	if len(info.Chain) == 0 {
		return false, false
	}
	switch exit := info.Chain[len(info.Chain)-1]; exit {
	case "REJECT", "REJECT-DROP":
		return false, false
	case "DIRECT":
		return true, true
	default:
		return isDirectExit(exit), true
	}
}

// today is the local day's totals so far, with the live connections included.
func (c *trafficCounter) today() TrafficToday {
	return c.todaySnapshot(true)
}

func (c *trafficCounter) todaySnapshot(sample bool) TrafficToday {
	c.mu.Lock()
	defer c.mu.Unlock()
	if sample {
		c.sampleLocked()
	}
	day := c.now().Format(trafficDayLayout)
	v := c.days[day]
	return TrafficToday{Day: day, Proxy: v.Proxy, Direct: v.Direct}
}

// pruneLocked drops the days older than today minus trafficKeepDays.
func (c *trafficCounter) pruneLocked() {
	cutoff := c.now().AddDate(0, 0, -trafficKeepDays).Format(trafficDayLayout)
	for day := range c.days {
		if day < cutoff {
			delete(c.days, day)
			c.dirty = true
		}
	}
}

// flushLocked writes the file atomically (temp file, rename) so a crash leaves the old or the new one. A failed write
// keeps the counter dirty for the next tick; nothing is logged (the path is the only thing it could say).
func (c *trafficCounter) flushLocked() {
	if c.path == "" || !c.dirty {
		return
	}
	c.pruneLocked()
	data, err := json.Marshal(trafficFileContent{Version: 1, Days: c.days})
	if err != nil {
		return
	}
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	if err := os.Rename(tmp, c.path); err != nil {
		_ = os.Remove(tmp)
		return
	}
	c.dirty = false
	c.lastFlush = c.now()
}

// storedDays lists the days held, oldest first (for the later month view and the tests).
func (c *trafficCounter) storedDays() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, 0, len(c.days))
	for day := range c.days {
		out = append(out, day)
	}
	sort.Strings(out)
	return out
}

// trafficTodayStatus is the "traffic" object of Status.
func trafficTodayStatus() TrafficToday { return traffic.today() }
