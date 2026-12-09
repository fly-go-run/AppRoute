package engine

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ruleUpdateGroup is the hidden fallback group the rule-set downloads go through: the node selection first, DIRECT when
// it is down. The probe is the same Apple page as the policy fallback groups (see fallbackProbeURL). The downloads are
// the core's own maintenance traffic; the extension's pid guard keeps them out of the flow capture.
const ruleUpdateGroup = "规则更新 · 内置"

const (
	ruleSetDir         = "rulesets"
	ruleSetSizeLimit   = 64 << 20 // bytes; the biggest default set is about 540 KB
	snapshotManifest   = "manifest.txt"
	maxSnapshotFileLen = 64 << 20
)

// ruleSetDef is one rule set as the core runs it: the profile's definition plus where its cache file lives. It is
// comparable on purpose: a live provider is reused by Apply only when the whole definition is equal.
type ruleSetDef struct {
	Name     string
	URL      string
	Behavior string
	Format   string
	Interval int
	path     string // absolute cache file
}

// ruleSetDefs lists the profile's sets. The cache file name carries a hash of url, behavior and format, so a set whose
// source changed never loads the old source's data (it has its own, empty, cache and is seeded from the snapshot or
// refused, see ensureLocalData).
//
// A `secret:<id>` URL is read from secrets (the provider configuration's secretURLs); one that is not there stays as it is,
// which no download accepts, so the set has no data and the candidate is refused naming the set (never the URL).
func ruleSetDefs(p *Profile, homeDir string, secrets map[string]string) []ruleSetDef {
	if p == nil {
		return nil
	}
	defs := make([]ruleSetDef, 0, len(p.RuleSets))
	for _, s := range p.RuleSets {
		d := ruleSetDef{Name: s.Name, URL: s.URL, Behavior: s.Behavior, Format: s.Format, Interval: s.Interval}
		if id, ok := secretRef(s.URL); ok {
			if real, found := secrets[id]; found {
				d.URL = real
			}
		}
		if d.Interval == 0 {
			d.Interval = defaultSetInterval
		}
		d.path = cachePath(homeDir, d)
		defs = append(defs, d)
	}
	return defs
}

func cachePath(homeDir string, d ruleSetDef) string {
	sum := sha256.Sum256([]byte(d.URL + "\x00" + d.Behavior + "\x00" + d.Format))
	ext := "mrs"
	switch d.Format {
	case formatText:
		ext = "txt"
	case formatYAML:
		ext = "yaml"
	case formatList:
		ext = "list"
	}
	safe := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			return r
		}
		return '_'
	}, d.Name)
	return filepath.Join(homeDir, ruleSetDir, fmt.Sprintf("%s-%s.%s", safe, hex.EncodeToString(sum[:8]), ext))
}

// checkRuleSetFile validates a cache or bundled snapshot with the production loader.
func checkRuleSetFile(path string, d ruleSetDef) error {
	buf, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	_, err = loadRuleSetFileBytes(buf, d)
	return err
}

func checkRuleSetBytes(buf []byte, d ruleSetDef) error {
	_, err := countRuleSetBytes(buf, d)
	return err
}

// countRuleSetBytes is checkRuleSetBytes that also returns the number of entries.
func countRuleSetBytes(buf []byte, d ruleSetDef) (int, error) {
	set, err := loadRuleSetBytes(buf, d)
	if err != nil {
		return 0, err
	}
	return set.Count(), nil
}

// ErrNoRuleSetData: a rule set has neither a usable cache file nor a bundled snapshot. Downloading it is not this
// package's job at apply time: mihomo would block the apply for up to 20 s per set and then run with an empty set.
var ErrNoRuleSetData = errors.New("a rule set has no usable local data")

// loadManifest reads the snapshot manifest (`<file> <url>` lines, # comments) into a map from the exact source URL to
// the file in dir. A missing or unreadable manifest is an empty map: nothing is built in then.
func loadManifest(dir string) map[string]string {
	out := map[string]string{}
	if dir == "" {
		return out
	}
	f, err := os.Open(filepath.Join(dir, snapshotManifest))
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if fields := strings.Fields(line); len(fields) == 2 && filepath.Base(fields[0]) == fields[0] {
			out[fields[1]] = fields[0]
		}
	}
	return out
}

// ensureLocalData makes sure the set's cache file parses before a provider is started on it. A usable cache file stays
// as it is. A missing or unparsable one is replaced from the bundled snapshot when the set is built in (matched by its
// exact source URL, not by its name), the copy checked with the same loader first; the cache file gets the snapshot
// file's modification time, so a snapshot older than the set's interval is refreshed right after start. Anything else
// returns ErrNoRuleSetData.
func ensureLocalData(d ruleSetDef, snapshotDir string, manifest map[string]string) error {
	if _, err := os.Stat(d.path); err == nil && checkRuleSetFile(d.path, d) == nil {
		return nil
	}
	file, ok := manifest[d.URL]
	if !ok {
		return ErrNoRuleSetData
	}
	src := filepath.Join(snapshotDir, file)
	if err := checkRuleSetFile(src, d); err != nil {
		return ErrNoRuleSetData
	}
	if err := copyAtomic(src, d.path); err != nil {
		return fmt.Errorf("seed rule set from the bundled snapshot: %w", err)
	}
	return nil
}

// copyAtomic copies src to dst through a temp file and a rename, and gives dst the modification time of src.
func copyAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), filepath.Base(dst)+".tmp*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	_, err = io.Copy(tmp, io.LimitReader(in, maxSnapshotFileLen))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmpPath, 0o644)
	}
	if err == nil {
		err = os.Chtimes(tmpPath, info.ModTime(), info.ModTime())
	}
	if err == nil {
		err = os.Rename(tmpPath, dst)
	}
	if err != nil {
		_ = os.Remove(tmpPath)
	}
	return err
}

// prepareRuleSets runs ensureLocalData for the sets in defs that need it (everything for which reuse has no live
// provider) and removes temp files a crashed write left in the cache directory. The error is redacted: it names the
// set, never its URL.
func prepareRuleSets(defs []ruleSetDef, reuse map[string]*liveRuleSet, o Options) error {
	if len(defs) == 0 {
		return nil
	}
	manifest := loadManifest(o.SnapshotDir)
	for _, d := range defs {
		if _, reused := reuse[d.Name]; reused {
			continue
		}
		if err := ensureLocalData(d, o.SnapshotDir, manifest); err != nil {
			if errors.Is(err, ErrNoRuleSetData) {
				return fmt.Errorf("rule set %q: %w", d.Name, err)
			}
			return fmt.Errorf("rule set %q: %v", d.Name, err)
		}
	}
	if entries, err := os.ReadDir(filepath.Join(o.HomeDir, ruleSetDir)); err == nil {
		for _, e := range entries {
			if strings.Contains(e.Name(), ".tmp") {
				_ = os.Remove(filepath.Join(o.HomeDir, ruleSetDir, e.Name()))
			}
		}
	}
	return nil
}

// liveRuleSet is a running rule-set provider and the definition it was built from.
type liveRuleSet struct {
	def      ruleSetDef
	provider *ruleSet
}

// RuleSetStatus is what the app shows per rule set: never the URL.
type RuleSetStatus struct {
	Name      string `json:"name"`
	Entries   int    `json:"entries"`
	Skipped   int    `json:"skipped,omitempty"`
	UpdatedAt int64  `json:"updatedAt,omitempty"` // unix milliseconds of the last successful load or refresh
	Error     string `json:"error,omitempty"`     // kind of the last failure: "download", "parse", or "cache"
}

func ruleSetStatuses(live map[string]*liveRuleSet, order []ruleSetDef) []RuleSetStatus {
	out := make([]RuleSetStatus, 0, len(order))
	for _, d := range order {
		l := live[d.Name]
		if l == nil {
			continue
		}
		st := RuleSetStatus{Name: d.Name, Entries: l.provider.Count(), Skipped: l.provider.Skipped()}
		if u, ok := any(l.provider).(interface{ UpdatedAt() time.Time }); ok && !u.UpdatedAt().IsZero() {
			st.UpdatedAt = u.UpdatedAt().UnixMilli()
		}
		if k, ok := any(l.provider).(interface{ LastErrorKind() string }); ok {
			st.Error = k.LastErrorKind()
		}
		out = append(out, st)
	}
	return out
}

// prefetchRuleSets downloads, before Apply takes the engine's mutex, the rule sets of the candidate profile that have no
// usable local data (no cache file, and no bundled snapshot for their exact URL): the first import of a Clash file brings
// sets nobody has fetched yet, and Apply itself never downloads (ErrNoRuleSetData). A body is written to the set's cache
// file only after the same loader that will run it accepted it. A set that cannot be fetched or parsed refuses the candidate
// with a content-free reason that names the set (never its URL); the first one in profile order is reported. At most four
// downloads run at once.
func prefetchRuleSets(profileJSON string, secrets map[string]string) error {
	prof, err := ParseProfile(profileJSON)
	if err != nil || prof == nil || len(prof.RuleSets) == 0 {
		return nil // Apply reports the profile error itself
	}
	mu.RLock()
	if !running.Load() {
		mu.RUnlock()
		return nil
	}
	if secrets == nil {
		secrets = current.SecretURLs
	}
	o := current
	live := map[string]ruleSetDef{}
	for name, l := range liveSets {
		live[name] = l.def
	}
	mu.RUnlock()

	manifest := loadManifest(o.SnapshotDir)
	var need []ruleSetDef
	for _, d := range ruleSetDefs(prof, o.HomeDir, secrets) {
		if l, ok := live[d.Name]; ok && l == d {
			continue
		}
		if err := ensureLocalData(d, o.SnapshotDir, manifest); errors.Is(err, ErrNoRuleSetData) {
			need = append(need, d)
		}
	}
	return downloadRuleSets(need, downloadProxy())
}

// prefetchStartSets does the same for a start: a set an import brought whose cache is missing (the first import on a core
// that was not running, or a cache file that is gone) is fetched before the start refuses it. There is no core yet, so the
// download is direct. Failures are not reported here: prepareRuleSets then refuses the start naming the set, as before.
func prefetchStartSets(defs []ruleSetDef, o Options) {
	prefetchStartSetsCtx(context.Background(), defs, o)
}

func prefetchStartSetsCtx(parent context.Context, defs []ruleSetDef, o Options) {
	manifest := loadManifest(o.SnapshotDir)
	var need []ruleSetDef
	for _, d := range defs {
		if err := ensureLocalData(d, o.SnapshotDir, manifest); errors.Is(err, ErrNoRuleSetData) {
			need = append(need, d)
		}
	}
	_ = downloadRuleSetsCtx(parent, need, "")
}

// downloadRuleSets fetches the sets in need (at most four at a time) through proxy ("" = direct) and writes each to its cache
// file once the loader accepted it. The first failure in order is returned as `rule set "name": reason`.
func downloadRuleSets(need []ruleSetDef, proxy string) error {
	return downloadRuleSetsCtx(context.Background(), need, proxy)
}

func downloadRuleSetsCtx(parent context.Context, need []ruleSetDef, proxy string) error {
	if parent == nil {
		parent = context.Background()
	}
	var (
		wg      sync.WaitGroup
		slots   = make(chan struct{}, 4)
		failed  sync.Map // set name -> reason
		timeout = downloadTimeout
	)
	for _, d := range need {
		if parent.Err() != nil {
			break
		}
		if !strings.HasPrefix(d.URL, "http://") && !strings.HasPrefix(d.URL, "https://") {
			continue // an unresolved secret reference: Apply names the set
		}
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			ctx, cancel := context.WithTimeout(parent, timeout+5*time.Second)
			defer cancel()
			buf, err := downloadBytes(ctx, d.URL, proxy, ruleSetSizeLimit, nil)
			if err != nil {
				failed.Store(d.Name, downloadReason(err))
				return
			}
			if checkRuleSetBytes(buf, d) != nil {
				failed.Store(d.Name, "the rule set could not be parsed")
				return
			}
			if writeFileAtomic(d.path, buf, 0o600) != nil {
				failed.Store(d.Name, "the rule set could not be saved")
			}
		}()
	}
	wg.Wait()
	for _, d := range need {
		if reason, ok := failed.Load(d.Name); ok {
			return fmt.Errorf("rule set %q: %s", d.Name, reason)
		}
	}
	return nil
}

// catchUpDownloads retries downloads after the network is ready again (N3): the subscriptions and rule sets whose last
// attempt failed and, in full mode (a wake, another network, a moved route), those past their interval by wall clock. The
// providers' own timers count monotonic time, which stops while the Mac sleeps.
func catchUpDownloads(mode catchUpMode) {
	if mode == catchUpNone || !running.Load() {
		return
	}
	full := mode == catchUpFull
	wakeSubscriptions(full)
	catchUpRuleSets(full)
}

// catchUpRuleSets updates the rule sets that are due. Fetcher.Update shares one download between concurrent callers, so a
// timer tick or a manual refresh at the same moment does not download twice. At most four run at once; the engine mutex is
// not held while they download.
func catchUpRuleSets(full bool) {
	mu.RLock()
	sets := make([]*liveRuleSet, 0, len(liveSets))
	for _, l := range liveSets {
		sets = append(sets, l)
	}
	mu.RUnlock()
	slots := make(chan struct{}, 4)
	for _, l := range sets {
		failed := false
		if k, ok := any(l.provider).(interface{ LastErrorKind() string }); ok {
			failed = k.LastErrorKind() != ""
		}
		due := true
		if u, ok := any(l.provider).(interface{ UpdatedAt() time.Time }); ok && !u.UpdatedAt().IsZero() {
			due = wallSince(u.UpdatedAt()) >= time.Duration(l.def.Interval)*time.Second
		}
		if !failed && !(full && due) {
			continue
		}
		slots <- struct{}{}
		go func() {
			defer func() { <-slots }()
			_ = l.provider.Update()
		}()
	}
}
