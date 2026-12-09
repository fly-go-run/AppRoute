package engine

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	V2R "github.com/fly-go-run/AppRoute/V2/rule"
	V2S "github.com/fly-go-run/AppRoute/V2/ruleset"
)

type ruleSetData struct {
	set     V2S.Set
	updated time.Time
}

// ruleSet is a stable handle retained by the matcher. Only a fully parsed and
// durably saved replacement becomes visible to new matches.
type ruleSet struct {
	def      ruleSetDef
	data     atomic.Pointer[ruleSetData]
	fetcher  *nativeFetcher[V2S.Set]
	start    sync.Once
	commitMu sync.Mutex
	ctx      context.Context
	cancel   context.CancelFunc
	pending  []byte // accessed only by this fetcher's single update
	// failures counts the updates that failed since the last one that worked, whoever asked (the timer, a manual
	// retry, a network catch-up), so the timer's backoff restarts after any success.
	failures atomic.Int32
}

var ruleSetLoadOptions V2S.Options

// The list preprocessor removes unsupported lines before the matcher is built.
// Include those in the status count as well as entries rejected by the matcher.
type reportedRuleSet struct {
	V2S.Set
	skipped int
}

func (s reportedRuleSet) Skipped() int { return s.skipped }
func loadRuleSetBytes(buf []byte, d ruleSetDef) (V2S.Set, error) {
	s, err := V2S.Load(buf, V2S.Behavior(d.Behavior), V2S.Format(d.Format), ruleSetLoadOptions)
	if err == nil && d.Format == formatList {
		r := AnalyzeList(string(buf))
		s = reportedRuleSet{s, s.Skipped() + r.Unsupported + r.NotMeaningful}
	}
	return s, err
}

// parsedFiles holds the sets that the checks of a start or apply parsed, by content: the provider built on the same bytes
// takes the parsed set instead of parsing the file again (a start checks every cache file twice before it builds the
// provider, and a parse of the default sets takes about 55 ms). The owner of a start or apply drops it when it is done.
var parsedFiles struct {
	sync.Mutex
	m map[parsedKey]V2S.Set
}

type parsedKey struct {
	behavior, format string
	sum              [sha256.Size]byte
}

func loadRuleSetFileBytes(buf []byte, d ruleSetDef) (V2S.Set, error) {
	k := parsedKey{d.Behavior, d.Format, sha256.Sum256(buf)}
	parsedFiles.Lock()
	set, ok := parsedFiles.m[k]
	parsedFiles.Unlock()
	if ok {
		return set, nil
	}
	set, err := loadRuleSetBytes(buf, d)
	if err != nil {
		return nil, err
	}
	parsedFiles.Lock()
	if parsedFiles.m == nil {
		parsedFiles.m = map[parsedKey]V2S.Set{}
	}
	parsedFiles.m[k] = set
	parsedFiles.Unlock()
	return set, nil
}

func dropParsedRuleSets() {
	parsedFiles.Lock()
	parsedFiles.m = nil
	parsedFiles.Unlock()
}

func newRuleSet(d ruleSetDef) (*ruleSet, error) {
	buf, err := os.ReadFile(d.path)
	if err != nil {
		return nil, ErrNoRuleSetData
	}
	set, err := loadRuleSetFileBytes(buf, d)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(d.path)
	if err != nil {
		return nil, ErrNoRuleSetData
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &ruleSet{def: d, ctx: ctx, cancel: cancel}
	s.data.Store(&ruleSetData{set: set, updated: info.ModTime()})
	s.fetcher = newNativeFetcher(func(ctx context.Context) ([]byte, error) {
		return downloadBytes(ctx, d.URL, downloadProxy(), ruleSetSizeLimit, nil)
	}, func(buf []byte) (V2S.Set, error) {
		v, e := loadRuleSetBytes(buf, d)
		if e == nil {
			s.pending = buf
		}
		return v, e
	}, func(v V2S.Set) error {
		s.commitMu.Lock()
		defer s.commitMu.Unlock()
		defer func() { s.pending = nil }()
		if s.ctx.Err() != nil {
			return context.Canceled
		}
		if err := writeFileAtomic(d.path, s.pending, 0o600); err != nil {
			return errors.New("the rule set could not be saved")
		}
		s.pending = nil
		s.data.Store(&ruleSetData{set: v, updated: time.Now()})
		return nil
	})
	s.fetcher.sameCommit = func() error {
		s.commitMu.Lock()
		defer s.commitMu.Unlock()
		if s.ctx.Err() != nil {
			return context.Canceled
		}
		old := s.data.Load()
		now := time.Now()
		if err := os.Chtimes(s.def.path, now, now); err != nil {
			return errors.New("the rule set could not be saved")
		}
		s.data.Store(&ruleSetData{set: old.set, updated: now})
		return nil
	}
	return s, nil
}
func (s *ruleSet) Match(m *V2R.Meta) bool { return s.data.Load().set.Match(m) }
func (s *ruleSet) Count() int             { return s.data.Load().set.Count() }
func (s *ruleSet) Skipped() int           { return s.data.Load().set.Skipped() }
func (s *ruleSet) UpdatedAt() time.Time   { return s.data.Load().updated }
func (s *ruleSet) LastErrorKind() string {
	kind := s.fetcher.LastErrorKind()
	if kind == "validate" {
		return "cache"
	}
	return kind
}
func (s *ruleSet) Update() error {
	_, _, err := s.fetcher.Update()
	if err != nil {
		s.failures.Add(1)
	} else {
		s.failures.Store(0)
	}
	return err
}

// retryDelay is the wait before the timer's next attempt after an update failed.
func (s *ruleSet) retryDelay(interval time.Duration) time.Duration {
	return ruleSetRetryDelay(int(s.failures.Load()), interval)
}

// ruleSetRetryDelay is the wait after the failures-th failed update in a row: a minute, doubling, never longer than the
// set's own interval or six hours, so a dead URL is not hit every minute for ever.
func ruleSetRetryDelay(failures int, interval time.Duration) time.Duration {
	limit := min(interval, 6*time.Hour)
	delay := time.Minute
	for i := 1; i < failures && delay < limit; i++ {
		delay *= 2
	}
	return min(delay, limit)
}
func (s *ruleSet) Start() {
	s.start.Do(func() {
		go func() {
			interval := time.Duration(s.def.Interval) * time.Second
			if interval <= 0 {
				interval = time.Duration(defaultSetInterval) * time.Second
			}
			delay := max(time.Duration(0), interval-wallSince(s.UpdatedAt()))
			for {
				timer := time.NewTimer(delay)
				select {
				case <-s.ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				if s.Update() != nil {
					delay = s.retryDelay(interval)
				} else {
					delay = interval
				}
			}
		}()
	})
}
func (s *ruleSet) Close() error {
	s.cancel()
	_ = s.fetcher.Close()
	s.commitMu.Lock()
	s.commitMu.Unlock()
	return nil
}
func nativeRuleSets(defs []ruleSetDef, reuse map[string]*liveRuleSet) (map[string]*ruleSet, error) {
	out := map[string]*ruleSet{}
	for _, d := range defs {
		if l := reuse[d.Name]; l != nil {
			out[d.Name] = l.provider
			continue
		}
		p, err := newRuleSet(d)
		if err != nil {
			for n, s := range out {
				if reuse[n] == nil {
					_ = s.Close()
				}
			}
			return nil, err
		}
		out[d.Name] = p
	}
	return out, nil
}
func currentRuleSets() map[string]*ruleSet {
	if s := cur.Load(); s != nil {
		return s.sets
	}
	return nil
}
func ruleBehaviorName(s string) string {
	if s == "ipcidr" {
		return "IPCIDR"
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
