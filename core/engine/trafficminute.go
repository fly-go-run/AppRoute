package engine

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"
)

// Bytes per app and exit per clock minute (OV3, docs/specs/OV3-core-minute-traffic.md). 概览 shows the last completed minute;
// the app cannot count it itself without missing every connection that opens and closes between two of its polls, and without
// restarting from zero whenever the page is left. The core sees every byte, so it counts them here.
//
// There is no second counter walking the rows: the minute is the other half of trafficCounter.accountLocked, the one place
// that turns a row's counters into a delta. That delta is added to today's totals and to the current minute and the row's
// mark moves once, so a byte cannot be counted in one and missed (or counted twice) in the other, whichever entry point
// (the 5 s tick, a status query, the minute seal, a close, a stop) read the row.
//
// A minute is sealed at each wall-clock minute boundary by its own timer. The seal samples the rows first (so the boundary's
// bytes belong to the minute they close), then freezes the bucket: a sealed minute never changes and is only replaced by
// newer ones, five are kept. Nothing here is written to disk or to the log (metadata only: no host, no address, no payload);
// the identity is what the extension sent for the flow.

const (
	minuteKeep       = 5   // sealed minutes held in memory
	minuteMaxKeys    = 512 // keys of one minute, fallback keys included
	minuteFallbackAt = minuteMaxKeys - 64
)

// minuteKey is what one row of a minute is about: the flow's identity as the extension sent it and the chain it ended on.
type minuteKey struct {
	user, process, path string
	chain               string // chain as reported (outermost first, the exit last), joined by chainSep
}

const chainSep = "\x1f"

func minuteKeyOf(info *ConnInfo) minuteKey {
	return minuteKey{user: info.InUser, process: info.Process, path: info.ProcessPath, chain: strings.Join(info.Chain, chainSep)}
}

type minuteEntry struct {
	key      minuteKey
	up, down int64
}

// minuteBucket is the minute being counted.
type minuteBucket struct {
	from    time.Time // when counting began: the minute's boundary, or the start of the core
	entries map[minuteKey]*minuteEntry
	// gen identifies the bucket, so a mark can keep a pointer to its entry here and know when it is stale.
	gen uint64
}

// MinuteRow is one key of a sealed minute.
type MinuteRow struct {
	InUser      string   `json:"inUser"`
	Process     string   `json:"process"`
	ProcessPath string   `json:"processPath"`
	Chain       []string `json:"chain"`
	Upload      int64    `json:"upload"`
	Download    int64    `json:"download"`
}

// SealedMinute is a finished minute: immutable once built. From and To are the span that was really counted; Partial is set
// when it is not exactly one clock minute (the first minute after the core started, or a boundary missed by a sleep, which is
// not reconstructed: the next seal covers the whole span).
type SealedMinute struct {
	From, To time.Time
	Partial  bool
	Rows     []MinuteRow
}

// minuteState is the counter's minute side; trafficCounter.mu guards it.
type minuteState struct {
	cur    minuteBucket
	gen    uint64
	sealed []*SealedMinute // oldest first
}

func (m *minuteState) reset(now time.Time) {
	m.gen++
	m.cur = minuteBucket{from: now, entries: map[minuteKey]*minuteEntry{}, gen: m.gen}
	m.sealed = nil
}

// add counts a delta of a row marked with mark into the current minute. A key beyond the bound is folded into a fallback
// key of its exit (identity dropped), and past the fallback bound into one key without an exit, so detail may be lost but a
// byte never is.
func (m *minuteState) add(mark *trafficMark, up, down int64) {
	e := mark.entry
	if e == nil || mark.gen != m.cur.gen {
		e = m.entry(mark.key)
		mark.entry, mark.gen = e, m.cur.gen
	}
	e.up += up
	e.down += down
}

func (m *minuteState) entry(k minuteKey) *minuteEntry {
	entries := m.cur.entries
	if e := entries[k]; e != nil {
		return e
	}
	if len(entries) >= minuteFallbackAt {
		exit := k.chain
		if i := strings.LastIndex(exit, chainSep); i >= 0 {
			exit = exit[i+len(chainSep):]
		}
		k = minuteKey{chain: exit}
		if e := entries[k]; e != nil {
			return e
		}
		if len(entries) >= minuteMaxKeys-1 {
			k = minuteKey{}
			if e := entries[k]; e != nil {
				return e
			}
		}
	}
	e := &minuteEntry{key: k}
	entries[k] = e
	return e
}

// seal freezes the current bucket as the minute [from, to) and starts the next at to.
func (m *minuteState) seal(to time.Time) {
	b := m.cur
	rows := make([]MinuteRow, 0, len(b.entries))
	for _, e := range b.entries {
		if e.up == 0 && e.down == 0 {
			continue
		}
		chain := []string{} // never nil: the rows are shared with the readers, who encode them as they are
		if e.key.chain != "" {
			chain = strings.Split(e.key.chain, chainSep)
		}
		rows = append(rows, MinuteRow{InUser: e.key.user, Process: e.key.process, ProcessPath: e.key.path, Chain: chain, Upload: e.up, Download: e.down})
	}
	// Largest first, ties by identity, so the same bytes always give the same answer.
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if at, bt := a.Upload+a.Download, b.Upload+b.Download; at != bt {
			return at > bt
		}
		if a.InUser != b.InUser {
			return a.InUser < b.InUser
		}
		if a.ProcessPath != b.ProcessPath {
			return a.ProcessPath < b.ProcessPath
		}
		return strings.Join(a.Chain, chainSep) < strings.Join(b.Chain, chainSep)
	})
	m.sealed = append(m.sealed, &SealedMinute{From: b.from, To: to, Partial: !b.from.Equal(to.Add(-time.Minute)), Rows: rows})
	if len(m.sealed) > minuteKeep {
		m.sealed = append([]*SealedMinute(nil), m.sealed[len(m.sealed)-minuteKeep:]...)
	}
	m.gen++
	m.cur = minuteBucket{from: to, entries: make(map[minuteKey]*minuteEntry, len(b.entries)), gen: m.gen}
}

// sealDue seals the current minute when a clock minute boundary has passed since it began, and reports whether it did.
// The rows are sampled first so the boundary's bytes land in the minute they close. When the clock went back past the
// minute's start the bucket is simply re-anchored (it is then partial), not left waiting for the old time to come round.
func (c *trafficCounter) sealDue() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	boundary := c.now().Truncate(time.Minute)
	started := c.min.cur.from.Truncate(time.Minute)
	switch {
	case boundary.Before(started):
		c.min.cur.from = boundary
		return false
	case !boundary.After(started):
		return false
	}
	c.sampleLocked()
	c.min.seal(boundary)
	if mobileMaintenance {
		c.flushIfDueLocked()
	}
	return true
}

// latestMinute is the newest sealed minute, nil before the first seal. The value is immutable.
func (c *trafficCounter) latestMinute() *SealedMinute {
	c.mu.Lock()
	defer c.mu.Unlock()
	if n := len(c.min.sealed); n > 0 {
		return c.min.sealed[n-1]
	}
	return nil
}

// sealedMinutes are the minutes held, oldest first (for the tests).
func (c *trafficCounter) sealedMinutes() []*SealedMinute {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*SealedMinute(nil), c.min.sealed...)
}

// runMinutes seals at each wall-clock minute boundary, on its own timer so a slow 5 s pass cannot hold the boundary back.
// The timer counts monotonic time, which stands still while the Mac sleeps, so it may fire late; sealDue goes by the wall
// clock and covers the whole span. An early wake-up just waits again.
func (c *trafficCounter) runMinutes(ctx context.Context, wg *sync.WaitGroup) {
	defer wg.Done()
	lastSave := c.now().Truncate(time.Minute)
	for {
		now := c.now()
		timer := c.newTimer(max(now.Truncate(time.Minute).Add(time.Minute).Sub(now), time.Millisecond))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			c.sealDue()
			if mobileMaintenance {
				// Share this wake-up with Fake-IP persistence. Do disk I/O
				// outside the traffic lock, including on a wall-clock jump.
				now := c.now().Truncate(time.Minute)
				if now.Before(lastSave) || now.Sub(lastSave) >= fakeStateInterval {
					saveChangedFakePool()
					lastSave = now
				}
			}
		}
	}
}

// minuteSource is where /traffic/minute reads from; tests replace it.
var minuteSource = func() *SealedMinute { return traffic.latestMinute() }
