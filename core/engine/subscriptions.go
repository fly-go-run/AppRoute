package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	V2N "github.com/fly-go-run/AppRoute/V2/node"
)

// SUB1: subscriptions are node sources the engine owns. A subscription is not a live mihomo proxy-provider (its nodes
// could not be addressed by name, its filter is not regex-safe on the health-check path, and its parse paths log whole
// links): the engine downloads the body with its native fetcher, parses it into plain node definitions, and
// merges them with the local share-link nodes into one candidate that goes through the same one-step Apply as any other
// change.
//
//   - A source's nodes are named `<original name> · <id>`; local nodes keep their names. Duplicate names inside one source
//     are dropped (later ones) and reported, never numbered, so a name does not depend on the order of the list.
//   - A refresh is a full candidate: download, parse, Apply (commit check of the fetcher), and only then the cache file
//     is written. A failure at any step keeps the running nodes and the previous cache.
//   - The URL is a secret (provider configuration `secretURLs`, keyed by the subscription id); it is never in the
//     profile, a status, an error or a log.

const (
	defaultSubInterval  = 43200 // seconds
	subIntervalManual   = -1    // SUB2: never refreshed on its own, only by 更新 and when the address changes
	subCacheDir         = "subscriptions"
	subSizeLimit        = 16 << 20
	subUserAgent        = "mihomo/1.19.32" // panels pick the format by UA: "clash.meta" got a Clash template with ss stand-ins for anytls nodes (2026-10-08)
	subNameSep          = " · "
	subBackoffFirst     = 10 * time.Second
	subEmptyRetryCap    = 5 * time.Minute   // retry cap for a source that has no nodes at all
	subNoTimer          = time.Duration(-1) // a delay: the loop waits for a wake or its context only
	subMaxNameLen       = 200
	subErrDownload      = "download"
	subErrParse         = "parse"
	subErrApply         = "apply"
	subErrCache         = "cache"  // the cache file could not be written; the candidate was refused
	subErrNoURL         = "no-url" // the source has no URL (its id is missing from secretURLs): it fetches nothing
	subErrDuplicateName = "duplicate-name"
)

// minSubInterval is the shortest refresh interval (seconds) a subscription may ask for; a variable so tests can use
// short ones.
var minSubInterval atomic.Int64

func init() { minSubInterval.Store(300) }

// ProfileSubscription is a subscription as the profile names it: no URL (see secretURLs).
type ProfileSubscription struct {
	ID       string `json:"id"`
	Name     string `json:"name"`     // display only: renaming never changes a reference
	Interval int    `json:"interval"` // seconds, 0 = 43200, -1 = never refreshed automatically
}

var subIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

func (p *Profile) validateSubscriptions() error {
	ids := map[string]bool{}
	for i, s := range p.Subscriptions {
		if !subIDPattern.MatchString(s.ID) {
			return profileErr("subscription %d has an invalid id", i+1)
		}
		if ids[s.ID] {
			return profileErr("duplicate subscription id %q", s.ID)
		}
		ids[s.ID] = true
		if strings.TrimSpace(s.Name) == "" || len(s.Name) > subMaxNameLen {
			return profileErr("subscription %q has an empty or too long name", s.ID)
		}
		if s.Interval < 0 && s.Interval != subIntervalManual {
			return profileErr("subscription %q has a negative interval", s.ID)
		}
	}
	return nil
}

// ParseSecretURLs reads the provider configuration's `secretURLs` (a JSON object, id -> URL). The error never quotes
// the input.
func ParseSecretURLs(text string) (map[string]string, error) {
	out := map[string]string{}
	if strings.TrimSpace(text) == "" {
		return out, nil
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		return nil, errors.New("secretURLs is not a JSON object of strings")
	}
	if out == nil {
		out = map[string]string{}
	}
	return out, nil
}

func checkSubscriptionURL(id, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("subscription %s has an invalid URL", id)
	}
	return nil
}

// --- parsing ---

// subContent is a parsed body: the nodes as they would be published (internal names in Def.Name, each accepted by the
// native node reader) and what was left out.
type subContent struct {
	raw        []byte // the body as downloaded: what the cache file holds once the candidate is accepted
	nodes      []V2N.Def
	skipped    int // entries that are no usable node: not a mapping, no name or type, direct / reject, a dialer-proxy, rejected by mihomo
	duplicates int // later entries with a name an earlier one has
}

// subParseError is a parse failure whose text is ours and carries nothing of the content (see resource.SafeToLog).
type subParseError struct{ msg string }

func (e *subParseError) Error() string   { return e.msg }
func (e *subParseError) SafeToLog() bool { return true }

// subCacheError: the cache file could not be written (a full disk, an unwritable folder). The candidate is refused, so the
// nodes the cache would not hold are never running. The text names no path.
type subCacheError struct{}

func (subCacheError) Error() string   { return "the subscription cache could not be written" }
func (subCacheError) SafeToLog() bool { return true }

// subApplyError is a refusal of the candidate; its text comes from Apply, which never quotes configuration.
type subApplyError struct{ err error }

func (e *subApplyError) Error() string   { return "the new nodes could not be applied: " + e.err.Error() }
func (e *subApplyError) Unwrap() error   { return e.err }
func (e *subApplyError) SafeToLog() bool { return true }

// parseSubscription parses a downloaded body: a Clash configuration with `proxies:`, or share links (plain or base64,
// mihomo's converter). A configuration that has only `proxy-providers` is refused with a note (IMP1 imports those).
// Every error is a *subParseError: the text of yaml.v3 and of mihomo's parsers can quote the content.
func parseSubscription(id string, buf []byte) (*subContent, error) {
	r, err := V2N.ParseSubscription(buf)
	if err != nil {
		return nil, &subParseError{err.Error()}
	}
	content := &subContent{skipped: r.Skipped, raw: append([]byte(nil), buf...)}
	seen := map[string]bool{}
	for _, d := range r.Nodes {
		if seen[d.Name] {
			content.duplicates++
			continue
		}
		seen[d.Name] = true
		d.Name += subNameSep + id // the source's own name stays in d.Fields
		content.nodes = append(content.nodes, d)
	}
	return content, nil
}

// originalName is the name a subscription node had in its source.
func originalName(internal, id string) string { return strings.TrimSuffix(internal, subNameSep+id) }

// --- source ---

// SubscriptionStatus is what the app shows per subscription. Never the URL.
type SubscriptionStatus struct {
	ID         string `json:"id"`
	Nodes      int    `json:"nodes"`
	Used       int64  `json:"used,omitempty"`      // bytes (subscription-userinfo upload + download)
	Total      int64  `json:"total,omitempty"`     // bytes
	Expire     int64  `json:"expire,omitempty"`    // unix seconds
	UpdatedAt  int64  `json:"updatedAt,omitempty"` // unix milliseconds of the last successful refresh (or of the cache file)
	Error      string `json:"error,omitempty"`     // "download", "parse", "apply" or "duplicate-name"
	Reason     string `json:"reason,omitempty"`    // a short, content-free explanation of Error
	Duplicates int    `json:"duplicates,omitempty"`
	Skipped    int    `json:"skipped,omitempty"`
	// NodeList is every node the source publishes by its original name, protocol and server (host:port), for the app to list
	// while the core is off. Never a credential or the URL.
	NodeList []SubscriptionNode `json:"nodeList,omitempty"`
	// Renames are the nodes that changed name in an update and kept their server (R1), original names, for the app to move what
	// points at the old name. Kept until the next restart of the core; the app only moves a reference to a name no node has.
	Renames []NodeRename `json:"renames,omitempty"`
}

// SubscriptionNode is a node's name in its source (not the internal one), its protocol type, its server as host:port and a few
// non-secret facts of how it connects (NI1), each left out when empty.
type SubscriptionNode struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Server    string `json:"server,omitempty"`
	Transport string `json:"transport,omitempty"` // tcp, ws, xhttp, grpc, h2, ... or quic; only for protocols that have one
	Security  string `json:"security,omitempty"`  // none, tls or reality
	SNI       string `json:"sni,omitempty"`
	Flow      string `json:"flow,omitempty"`
}

// listedNode is the node as the status lists it (name in its source, protocol, server and connection facts).
func listedNode(name string, n V2N.Def) SubscriptionNode {
	transport, security, sni, flow := nodeFacts(n.Type, n.Fields)
	return SubscriptionNode{Name: name, Type: n.Type, Server: hostPort(n.Fields), Transport: transport, Security: security, SNI: sni, Flow: flow}
}

// nodeFacts reads the few non-secret facts of how a node connects from its Clash-vocabulary fields: the transport (only for
// protocols that have one, tcp when the node names none), the security (none, tls or reality), the server name it sends and its
// flow. Nothing else of the definition is read: no id, password, key, short id, path or header ever reaches the status.
func nodeFacts(typ string, fields map[string]any) (transport, security, sni, flow string) {
	get := func(key string) any {
		for k, v := range fields {
			if strings.ReplaceAll(strings.ToLower(k), "_", "-") == key {
				return v
			}
		}
		return nil
	}
	text := func(key string) string {
		v, _ := get(key).(string)
		return strings.TrimSpace(v)
	}
	on := func(key string) bool {
		switch v := get(key).(type) {
		case bool:
			return v
		case string:
			return v == "true" || v == "1"
		case int:
			return v != 0
		case int64:
			return v != 0
		case float64:
			return v != 0
		}
		return false
	}
	reality := false
	switch v := get("reality-opts").(type) {
	case map[string]any:
		reality = len(v) > 0
	case map[any]any:
		reality = len(v) > 0
	}
	switch typ {
	case V2N.TypeVLess, V2N.TypeVMess, V2N.TypeTrojan:
		transport = strings.ToLower(text("network"))
		if transport == "" {
			transport = "tcp"
		}
		switch {
		case reality:
			security = "reality"
		case on("tls") || typ == V2N.TypeTrojan:
			security = "tls"
		default:
			security = "none"
		}
	case V2N.TypeHysteria2, V2N.TypeTUIC:
		transport, security = "quic", "tls"
	case V2N.TypeAnyTLS:
		security = "tls"
	case V2N.TypeSocks5, V2N.TypeHTTP:
		security = "none"
		if on("tls") {
			security = "tls"
		}
	default:
		security = "none"
	}
	if security != "none" {
		if sni = text("servername"); sni == "" {
			sni = text("sni")
		}
	}
	if typ == V2N.TypeVLess {
		flow = text("flow")
	}
	return
}

// hostPort is the node's `server` and `port` as `host:port` (IPv6 in brackets), or "" when either is missing. Nothing else of
// the definition is read.
func hostPort(n map[string]any) string {
	host, _ := n["server"].(string)
	var port string
	switch p := n["port"].(type) {
	case int:
		port = strconv.Itoa(p)
	case int64:
		port = strconv.FormatInt(p, 10)
	case uint64:
		port = strconv.FormatUint(p, 10)
	case float64:
		port = strconv.Itoa(int(p))
	case string:
		port = p
	}
	if host == "" || port == "" {
		return host
	}
	return net.JoinHostPort(host, port)
}

// SubscriptionError is a failed refresh or first fetch, with the kind the status reports.
type SubscriptionError struct {
	ID, Kind, Msg string
}

func (e *SubscriptionError) Error() string { return "subscription " + e.ID + ": " + e.Msg }

// subSource is one subscription. The fields under "guarded by mu" are the engine's mutex's; the rest is fixed or has
// its own lock.
type subSource struct {
	id      string
	path    string
	fetcher *nativeFetcher[*subContent]
	cancel  context.CancelFunc // stops the refresh loop
	started bool

	urlMu sync.Mutex
	url   string // a secret

	// The usage the status shows (userinfo) and the header of a download that is not yet accepted (pending): a download
	// that fails later in parse / Apply / the cache write leaves what was shown (and stored) as it was.
	infoMu     sync.Mutex
	userinfo   *subscriptionUsage
	pending    *subscriptionUsage
	pendingSet bool

	refreshMu sync.Mutex // one refresh at a time

	// wake asks the refresh loop to look at the wall clock now (N3): the loop's timer counts monotonic time, which stops
	// while the Mac sleeps. One wake can be pending; wakeFull says some trigger wanted sources that are only past their
	// interval, not just the failed ones.
	wake     chan struct{}
	wakeFull atomic.Bool
	// rescheduled says the wake is a changed interval (commit): the loop schedules afresh from the last update, like a full wake.
	rescheduled atomic.Bool

	intervalMu sync.Mutex
	interval   int

	// The first fetch inside an Apply: the fetcher's commit check only keeps the content (the enclosing Apply validates,
	// writes the cache and publishes); used before the source is shared.
	accept bool
	first  *subContent

	// guarded by mu
	nodes      []V2N.Def // what is published
	updatedAt  time.Time
	errKind    string
	errReason  string
	parseDup   int // duplicates and skipped entries of the content the nodes came from
	parseSkip  int
	groupDrops int               // nodes the candidate dropped because their name is a group's
	renames    map[string]string // internal names: a node that left in an update -> its successor (R1), see foldRenames
}

func newSubSource(id string, interval int, rawURL, home string) *subSource {
	s := &subSource{id: id, url: rawURL, interval: interval, path: filepath.Join(home, subCacheDir, id+".yaml"), wake: make(chan struct{}, 1)}
	s.fetcher = newNativeFetcher(func(ctx context.Context) ([]byte, error) {
		raw := s.currentURL()
		if raw == "" {
			return nil, errors.New("no URL")
		}
		return downloadBytes(ctx, raw, downloadProxy(), subSizeLimit, func(h http.Header) { s.setUserinfo(h.Get("Subscription-Userinfo")) })
	}, func(buf []byte) (*subContent, error) { return parseSubscription(id, buf) }, s.commitCheck)
	return s
}

func (s *subSource) currentURL() string {
	s.urlMu.Lock()
	defer s.urlMu.Unlock()
	return s.url
}

func (s *subSource) setURL(u string) {
	s.urlMu.Lock()
	s.url = u
	s.urlMu.Unlock()
}

func (s *subSource) setInterval(v int) {
	s.intervalMu.Lock()
	s.interval = v
	s.intervalMu.Unlock()
}

func (s *subSource) intervalValue() int {
	s.intervalMu.Lock()
	defer s.intervalMu.Unlock()
	return s.interval
}

// manual: the source is refreshed only by the user (SUB2). Every scheduling path checks it first, so a duration is never made
// from -1.
func (s *subSource) manual() bool { return s.intervalValue() == subIntervalManual }

// effectiveInterval is the refresh interval in force: the default for 0, never below minSubInterval. Not for a manual source.
func (s *subSource) effectiveInterval() time.Duration {
	v := s.intervalValue()
	if v <= 0 {
		v = defaultSubInterval
	}
	if min := int(minSubInterval.Load()); v < min {
		v = min
	}
	return time.Duration(v) * time.Second
}

// downloadProxy is where a download goes: the hidden 规则更新 · 内置 group when the running core has it (it does once a
// profile has a rule set or a subscription), else DIRECT. A special proxy name mihomo does not know does not fall back, it
// ends the connection; the only time the group is missing is the first subscription of a core that had neither, and
// that one has no node of its own to go through yet.
func downloadProxy() string {
	if _, ok := exitNamed(ruleUpdateGroup); ok {
		return ruleUpdateGroup
	}
	return "DIRECT"
}

// setUserinfo records the header of a 2xx download as pending; commitUsage makes it the shown and stored usage once the
// download was accepted. No header means the provider stopped reporting usage: that clears it.
func (s *subSource) setUserinfo(header string) {
	s.infoMu.Lock()
	defer s.infoMu.Unlock()
	s.pending, s.pendingSet = nil, true
	if strings.TrimSpace(header) != "" {
		s.pending = parseSubscriptionUsage(header)
	}
}

// discardUsage drops the header of a download that was not accepted.
func (s *subSource) discardUsage() {
	s.infoMu.Lock()
	s.pending, s.pendingSet = nil, false
	s.infoMu.Unlock()
}

// subUsage is the usage file next to the cache: the three numbers only, never the URL, the token or the header text.
type subUsage struct {
	Used   int64 `json:"used"`
	Total  int64 `json:"total"`
	Expire int64 `json:"expire"`
}

// usagePath is where the usage of a subscription is stored: <id>.usage.json in the cache folder.
func usagePath(dir, id string) string { return filepath.Join(dir, id+".usage.json") }

// commitUsage makes the accepted download's header the usage and stores it (or removes the stored one when the header is
// gone). Call it under the engine's mutex for a source that is still the running one, like the cache write. A failed
// write is not an error of the refresh: the row shows the usage until the next start.
func (s *subSource) commitUsage() {
	s.infoMu.Lock()
	defer s.infoMu.Unlock()
	if s.pendingSet {
		s.userinfo, s.pending, s.pendingSet = s.pending, nil, false
	}
	path := usagePath(filepath.Dir(s.path), s.id)
	if s.userinfo == nil {
		_ = os.Remove(path)
		return
	}
	data, err := json.Marshal(subUsage{Used: s.userinfo.Upload + s.userinfo.Download, Total: s.userinfo.Total, Expire: s.userinfo.Expire})
	if err == nil {
		_ = writeFileAtomic(path, data, 0o600)
	}
}

// loadUsage restores the stored usage when the source starts from its cache. A missing or unreadable file means none.
func (s *subSource) loadUsage() {
	data, err := os.ReadFile(usagePath(filepath.Dir(s.path), s.id))
	if err != nil {
		return
	}
	var u subUsage
	if json.Unmarshal(data, &u) != nil {
		return
	}
	s.infoMu.Lock()
	s.userinfo = &subscriptionUsage{Download: u.Used, Total: u.Total, Expire: u.Expire}
	s.infoMu.Unlock()
}

// writeFileAtomic writes a temp file next to path and renames it over: a crash never leaves a half-written cache.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	_, err = tmp.Write(data)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmpPath, mode)
	}
	if err == nil {
		err = os.Rename(tmpPath, path)
	}
	if err != nil {
		_ = os.Remove(tmpPath)
	}
	return err
}

// loadCache reads the cache file at start (no network). A cache that does not parse leaves the source empty and says so;
// the next refresh replaces it.
func (s *subSource) loadCache() {
	buf, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	content, perr := parseSubscription(s.id, buf)
	if perr != nil {
		s.errKind, s.errReason = subErrParse, perr.Error()
		return
	}
	s.nodes, s.parseDup, s.parseSkip = content.nodes, content.duplicates, content.skipped
	s.loadUsage()
	if st, err := os.Stat(s.path); err == nil {
		s.updatedAt = st.ModTime()
	}
}

// firstFetch downloads and parses the first candidate of a source that is new to the running core. Nothing is written to
// disk and the source is not started; the caller publishes it or discards it.
func (s *subSource) firstFetch() error {
	s.accept = true
	_, _, err := s.fetcher.Update()
	s.accept = false
	if err != nil {
		return s.userError(err)
	}
	if s.first == nil {
		return &SubscriptionError{ID: s.id, Kind: subErrDownload, Msg: "the server returned nothing"}
	}
	return nil
}

// commitCheck is the fetcher's gate: a refreshed body is published through Apply before the cache file is written.
func (s *subSource) commitCheck(c *subContent) error {
	if s.accept {
		s.first = c
		return nil
	}
	mu.Lock()
	defer mu.Unlock()
	if !running.Load() || subs[s.id] != s {
		return &subParseError{"the subscription is no longer part of the running configuration"}
	}
	missingBefore := append([]string(nil), lastMissing...)
	_, err := applyInputLocked(applyInput{
		shareLinks: current.ShareLinks, rules: current.Rules, profile: current.Profile,
		refresh: &subRefresh{src: s, content: c},
	})
	if err != nil {
		return &subApplyError{err}
	}
	// Nobody asked for this publish: the extension, which decides some flows itself from the missing targets it was told
	// at start, learns the new set (a node that arrived unblocks the app that names it, one that left blocks it).
	if !slices.Equal(missingBefore, lastMissing) {
		emit(Event{At: time.Now(), MissingTargetsChanged: true, MissingTargets: append([]string(nil), lastMissing...)})
	}
	return nil
}

// userError turns a fetcher error into the error and the kind the status reports.
func (s *subSource) userError(err error) *SubscriptionError {
	kind := s.fetcher.LastErrorKind()
	var failed *fetchError
	if errors.As(err, &failed) {
		kind = failed.kind
	}
	switch kind {
	case "parse":
		return &SubscriptionError{ID: s.id, Kind: subErrParse, Msg: err.Error()}
	case "validate":
		var cache subCacheError
		if errors.As(err, &cache) {
			return &SubscriptionError{ID: s.id, Kind: subErrCache, Msg: cache.Error()}
		}
		return &SubscriptionError{ID: s.id, Kind: subErrApply, Msg: err.Error()}
	}
	return &SubscriptionError{ID: s.id, Kind: subErrDownload, Msg: downloadReason(err)}
}

// downloadReason says why a download failed without the text of a network error, which names the host and address.
func downloadReason(err error) string {
	msg := err.Error()
	var status downloadStatus
	if errors.As(err, &status) {
		return status.Error()
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "the download timed out"
	case errors.Is(err, context.Canceled):
		return "the download was cancelled"
	case errors.Is(err, errDownloadSize):
		return "the download is larger than the size limit"
	case msg == "no URL":
		return "the subscription has no URL"

	}
	return "the download failed"
}

// refresh downloads the subscription and publishes the result (fetcher -> parse -> commit check = Apply -> cache write).
// It returns a *SubscriptionError and records it in the status. Refreshes of one source never overlap.
func (s *subSource) refresh() error {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	if s.currentURL() == "" {
		// Removed from secretURLs: nothing is requested, with whatever credentials it had before.
		mu.Lock()
		defer mu.Unlock()
		if subs[s.id] == s {
			s.errKind, s.errReason = subErrNoURL, "the subscription has no URL"
		}
		return &SubscriptionError{ID: s.id, Kind: subErrNoURL, Msg: "the subscription has no URL"}
	}
	_, same, err := s.fetcher.Update()
	mu.Lock()
	defer mu.Unlock()
	if subs[s.id] != s {
		return &SubscriptionError{ID: s.id, Kind: subErrApply, Msg: "the subscription is no longer part of the running configuration"}
	}
	if err != nil {
		s.discardUsage()
		se := s.userError(err)
		s.errKind, s.errReason = se.Kind, se.Msg
		return se
	}
	s.commitUsage()
	if same {
		s.markSuccess(time.Now())
	}
	return nil
}

// markSuccess records a successful refresh (guarded by mu).
func (s *subSource) markSuccess(now time.Time) {
	s.updatedAt = now
	s.errKind, s.errReason = "", ""
}

// run is the refresh loop: the first refresh when the cache is missing or older than the interval, then every interval;
// a failure retries after a growing delay (never later than the interval, and 5 minutes for a source with no nodes). A manual
// source (SUB2) has no timer at all: it waits for ctx and for a wake that changes the interval.
// subDormantRecheck is how often a source looks at whether the 仅 Tailscale mode has ended.
var subDormantRecheck = 30 * time.Second

func (s *subSource) run(ctx context.Context) {
	failures := 0
	delay := s.firstDelay()
	for {
		var timer *time.Timer
		var tick <-chan time.Time
		if delay != subNoTimer {
			timer = time.NewTimer(delay)
			tick = timer.C
		}
		select {
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return
		case <-tick:
			if s.manual() { // switched to manual while the timer was firing
				delay = subNoTimer
				continue
			}
		case <-s.wake:
			if timer != nil {
				timer.Stop()
			}
			full := s.wakeFull.Swap(false)
			if s.rescheduled.Swap(false) {
				full = true
				failures = 0
			}
			if s.manual() {
				delay = subNoTimer
				continue
			}
			if d := s.catchUpDelay(full); d != 0 {
				delay = d
				continue
			}
		}
		if subscriptionsDormant.Load() { // 仅 Tailscale: nothing is downloaded; looked at again shortly
			delay = subDormantRecheck
			continue
		}
		if err := s.refresh(); err != nil {
			failures++
			delay = s.retryDelay(failures)
		} else {
			failures = 0
			delay = s.effectiveInterval()
		}
		if s.manual() { // switched to manual during the download
			delay = subNoTimer
		}
	}
}

// catchUpDelay decides, from the wall clock, what a wake means: 0 = refresh now (the last attempt failed, there is no data,
// or full and the interval has passed), else the time left until the source is due. The loop's own timer is dropped by a
// wake, so a source that is only slightly early still gets a short timer, never a second download right behind this one.
func (s *subSource) catchUpDelay(full bool) time.Duration {
	if s.manual() {
		return subNoTimer
	}
	mu.Lock()
	empty, updated, failed := len(s.nodes) == 0, s.updatedAt, s.errKind != ""
	mu.Unlock()
	if empty || updated.IsZero() || failed {
		return 0
	}
	left := s.effectiveInterval() - wallSince(updated)
	switch {
	case left <= 0 && full:
		return 0
	case left < time.Second:
		return time.Second
	}
	return left
}

// wakeSubscriptions asks every source to look at the wall clock (see catchUpDelay). A manual source has nothing to catch up.
func wakeSubscriptions(full bool) {
	mu.Lock()
	list := append([]*subSource(nil), subList...)
	mu.Unlock()
	for _, s := range list {
		if s.manual() {
			continue
		}
		if full {
			s.wakeFull.Store(true)
		}
		select {
		case s.wake <- struct{}{}:
		default: // one wake is already pending
		}
	}
}

// firstDelay is the wait before the first refresh of a started loop; a manual source does not download at a start, whatever its
// cache holds.
func (s *subSource) firstDelay() time.Duration {
	if s.manual() {
		return subNoTimer
	}
	mu.Lock()
	empty, updated := len(s.nodes) == 0, s.updatedAt
	mu.Unlock()
	if empty || updated.IsZero() {
		return 0
	}
	if d := s.effectiveInterval() - wallSince(updated); d > 0 {
		return d
	}
	return 0
}

func (s *subSource) retryDelay(failures int) time.Duration {
	if s.manual() {
		return subNoTimer
	}
	limit := s.effectiveInterval()
	mu.Lock()
	empty := len(s.nodes) == 0
	mu.Unlock()
	if empty && limit > subEmptyRetryCap {
		limit = subEmptyRetryCap
	}
	d := subBackoffFirst
	for i := 1; i < failures && d < limit; i++ {
		d *= 2
	}
	if d > limit {
		d = limit
	}
	return d
}

// start begins the refresh loop (guarded by mu, called once the source is part of the published configuration).
func (s *subSource) start() {
	if s.started {
		return
	}
	s.started = true
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	go s.run(ctx)
}

// stop ends the loop and aborts a download in flight; a refresh waiting for mu finds the source gone and gives up.
func (s *subSource) stop() {
	if s.cancel != nil {
		s.cancel()
	}
	_ = s.fetcher.Close()
}

func (s *subSource) status() SubscriptionStatus {
	st := SubscriptionStatus{ID: s.id, Nodes: len(s.nodes) - s.groupDrops, Error: s.errKind, Reason: s.errReason, Skipped: s.parseSkip}
	st.Duplicates = s.parseDup + s.groupDrops
	for _, n := range s.nodes {
		st.NodeList = append(st.NodeList, listedNode(originalName(n.Name, s.id), n))
	}
	st.Renames = renameList(s.id, s.renames)
	if !s.updatedAt.IsZero() {
		st.UpdatedAt = s.updatedAt.UnixMilli()
	}
	if st.Error == "" && st.Duplicates > 0 {
		st.Error, st.Reason = subErrDuplicateName, "nodes with a repeated name were left out"
	}
	s.infoMu.Lock()
	if s.userinfo != nil {
		st.Used, st.Total, st.Expire = s.userinfo.Upload+s.userinfo.Download, s.userinfo.Total, s.userinfo.Expire
	}
	s.infoMu.Unlock()
	return st
}

// --- the engine's sources ---

// subs are the running core's subscriptions by id, subList the same in profile order (guarded by mu).
var (
	subs    = map[string]*subSource{}
	subList []*subSource
)

// subNodes is one subscription's contribution to a candidate.
type subNodes struct {
	id    string
	nodes []V2N.Def
}

// subRefresh is a refreshed body offered to Apply as the candidate nodes of one source.
type subRefresh struct {
	src     *subSource
	content *subContent
}

// loadSubscriptions creates the sources of a profile for a start: caches are read (no network), nothing runs yet.
func loadSubscriptions(o Options) []*subSource {
	prof, err := ParseProfile(o.Profile)
	if err != nil || prof == nil {
		return nil // buildFull reports the profile error
	}
	var out []*subSource
	for _, ps := range prof.Subscriptions {
		s := newSubSource(ps.ID, ps.Interval, o.SecretURLs[ps.ID], o.HomeDir)
		s.loadCache()
		out = append(out, s)
	}
	return out
}

func subNodesOf(list []*subSource) []subNodes {
	out := make([]subNodes, 0, len(list))
	for _, s := range list {
		out = append(out, subNodes{id: s.id, nodes: s.nodes})
	}
	return out
}

// installSubscriptions makes list the running sources and starts their loops (guarded by mu, after a successful start).
// Caches of subscriptions that are no longer in the profile are removed.
func installSubscriptions(list []*subSource, home string) {
	subs, subList = map[string]*subSource{}, list
	keep := map[string]bool{}
	for _, s := range list {
		subs[s.id] = s
		keep[s.id+".yaml"] = true
		keep[s.id+".usage.json"] = true
		s.start()
	}
	if entries, err := os.ReadDir(filepath.Join(home, subCacheDir)); err == nil {
		for _, e := range entries {
			if !keep[e.Name()] {
				_ = os.Remove(filepath.Join(home, subCacheDir, e.Name()))
			}
		}
	}
}

// stopSubscriptions ends every source's loop (guarded by mu).
func stopSubscriptions() {
	for _, s := range subList {
		s.stop()
	}
	subs, subList = map[string]*subSource{}, nil
}

// subPlan is what one candidate does to the sources.
type subPlan struct {
	ordered  []*subSource
	nodes    map[*subSource][]V2N.Def
	contents map[*subSource]*subContent // new content of a created or refreshed source
	created  []*subSource               // new to the core: first content fetched, not started
	retired  []*subSource               // no longer in the profile
	changed  []*subSource               // an existing source whose URL differs now
	refresh  *subSource
	moves    map[string]string // R1: the refreshed source's vanished nodes -> their successors (internal names)
	interval map[*subSource]int
	urls     map[*subSource]string
	spare    []*subSource // prefetched sources the candidate did not use
}

func (pl *subPlan) discard() {
	for _, s := range pl.created {
		s.stop()
	}
	for _, s := range pl.spare {
		s.stop()
	}
}

// planSubscriptions reconciles the profile's subscriptions with the running sources (guarded by mu). A subscription new
// to the core takes its prefetched source, or is fetched here when there is none; a fetch that fails rejects the whole
// candidate, so adding a subscription never half-applies.
func planSubscriptions(prof *Profile, o Options, refresh *subRefresh, prefetched map[string]*subSource) (*subPlan, error) {
	pl := &subPlan{nodes: map[*subSource][]V2N.Def{}, contents: map[*subSource]*subContent{}, interval: map[*subSource]int{}, urls: map[*subSource]string{}}
	want := map[string]bool{}
	var list []ProfileSubscription
	if prof != nil {
		list = prof.Subscriptions
	}
	used := map[*subSource]bool{}
	for _, ps := range list {
		want[ps.ID] = true
		raw, hasURL := o.SecretURLs[ps.ID]
		if hasURL {
			if err := checkSubscriptionURL(ps.ID, raw); err != nil {
				pl.discard()
				return nil, err
			}
		}
		src := subs[ps.ID]
		if src == nil {
			if !hasURL {
				pl.discard()
				return nil, fmt.Errorf("subscription %s has no URL", ps.ID)
			}
			src = prefetched[ps.ID]
			if src == nil || src.currentURL() != raw {
				src = newSubSource(ps.ID, ps.Interval, raw, o.HomeDir)
				if err := src.firstFetch(); err != nil {
					src.stop()
					pl.discard()
					return nil, err
				}
			}
			used[src] = true
			pl.created = append(pl.created, src)
			pl.contents[src] = src.first
			pl.nodes[src] = src.first.nodes
		} else {
			pl.nodes[src] = src.nodes
			if hasURL && raw != src.currentURL() {
				pl.changed = append(pl.changed, src)
			}
		}
		pl.urls[src] = raw // a missing key is no URL: the source stops fetching and says so
		pl.interval[src] = ps.Interval
		if refresh != nil && refresh.src == src {
			pl.moves = matchRenames(src.id, src.nodes, refresh.content.nodes)
			pl.nodes[src], pl.contents[src], pl.refresh = refresh.content.nodes, refresh.content, src
		}
		pl.ordered = append(pl.ordered, src)
	}
	for id, s := range subs {
		if !want[id] {
			pl.retired = append(pl.retired, s)
		}
	}
	for _, s := range prefetched {
		if !used[s] {
			pl.spare = append(pl.spare, s)
		}
	}
	return pl, nil
}

// writeCaches writes the cache file of every source whose content this candidate accepted (a new source's first body, a
// refreshed source's new body): atomically, under the engine's mutex, as the last step before the publish, so a failure
// refuses the candidate with the running version, the previous cache and the fetcher's hash untouched. The caches of new
// sources written so far are removed again.
func (pl *subPlan) writeCaches() error {
	var written []*subSource
	for s, c := range pl.contents {
		if c == nil || c.raw == nil {
			continue
		}
		if err := writeFileAtomic(s.path, c.raw, 0o600); err != nil {
			for _, w := range written {
				for _, created := range pl.created {
					if created == w {
						_ = os.Remove(w.path)
						_ = os.Remove(usagePath(filepath.Dir(w.path), w.id))
					}
				}
			}
			return subCacheError{}
		}
		written = append(written, s)
	}
	// The usage goes with the cache it belongs to, in the same critical section: a Stop between this and the refresh's
	// own commit would otherwise leave the new cache with the old usage. Idempotent, so refresh() committing again is fine.
	for _, s := range written {
		s.commitUsage() // after the last step that can refuse the candidate
	}
	return nil
}

// effectiveMoves are the renames in force after this candidate: what every source has accumulated, with the refreshed source's
// new ones folded in. Names are unique per source (they carry its id), so the sources' maps never clash.
func (pl *subPlan) effectiveMoves() map[string]string {
	out := map[string]string{}
	for _, s := range pl.ordered {
		moves := map[string]string(nil)
		if s == pl.refresh {
			moves = pl.moves
		}
		present := make(map[string]bool, len(pl.nodes[s]))
		for _, n := range pl.nodes[s] {
			present[n.Name] = true
		}
		for from, to := range foldRenames(s.renames, moves, present) {
			out[from] = to
		}
	}
	return out
}

func (pl *subPlan) subNodes() []subNodes {
	out := make([]subNodes, 0, len(pl.ordered))
	for _, s := range pl.ordered {
		out = append(out, subNodes{id: s.id, nodes: pl.nodes[s]})
	}
	return out
}

// commit makes the plan the running state (guarded by mu, after the candidate was published). dropped counts, per id, the
// nodes the candidate left out because their name is a group's.
func (pl *subPlan) commit(home string, dropped map[string]int) {
	now := time.Now()
	for _, s := range pl.ordered {
		if s == pl.refresh {
			present := map[string]bool{}
			for _, n := range pl.nodes[s] {
				present[n.Name] = true
			}
			s.renames = foldRenames(s.renames, pl.moves, present)
		}
		s.nodes = pl.nodes[s]
		s.groupDrops = dropped[s.id]
		if c := pl.contents[s]; c != nil {
			s.parseDup, s.parseSkip = c.duplicates, c.skipped
		}
		s.setURL(pl.urls[s]) // every source takes the final map: an id that is missing has no URL
		if old := s.intervalValue(); old != pl.interval[s] {
			s.setInterval(pl.interval[s])
			if s.started {
				s.rescheduled.Store(true) // the loop's pending timer was made for the old interval
				select {
				case s.wake <- struct{}{}:
				default:
				}
			}
		}
	}
	for _, s := range pl.created {
		s.markSuccess(now)
	}
	if pl.refresh != nil {
		pl.refresh.markSuccess(now)
	}
	for _, s := range pl.ordered {
		if pl.urls[s] == "" {
			s.errKind, s.errReason = subErrNoURL, "the subscription has no URL"
		}
	}
	for _, s := range pl.retired {
		s.stop()
		_ = os.Remove(s.path)
		_ = os.Remove(usagePath(filepath.Dir(s.path), s.id))
		delete(subs, s.id)
	}
	for _, s := range pl.created {
		subs[s.id] = s
	}
	subList = pl.ordered
	for _, s := range pl.ordered {
		s.start()
	}
	for _, s := range pl.spare {
		s.stop()
	}
	// A new URL for a running source is tried at once; it may be a corrected one.
	for _, s := range pl.changed {
		go func() { _ = s.refresh() }()
	}
}

// subscriptionStatuses reports the running sources in profile order (guarded by mu).
func subscriptionStatuses() []SubscriptionStatus {
	out := make([]SubscriptionStatus, 0, len(subList)+len(currentNode.localStates))
	for _, s := range subList {
		out = append(out, s.status())
	}
	return append(out, currentNode.localStates...)
}

// prefetchSubscriptions downloads the first candidate of every subscription of the profile that the running core does
// not have yet, before Apply takes the engine's mutex (a download takes up to 20 s and must not hold up Status or Stop).
// A failure is returned as it is: the add is rejected with the reason. Sources not used by the candidate are stopped.
func prefetchSubscriptions(profileJSON string, secrets map[string]string) (map[string]*subSource, error) {
	prof, err := ParseProfile(profileJSON)
	if err != nil || prof == nil || len(prof.Subscriptions) == 0 {
		return nil, nil // Apply reports the profile error itself
	}
	mu.Lock()
	if !running.Load() {
		mu.Unlock()
		return nil, nil
	}
	if secrets == nil {
		secrets = current.SecretURLs
	}
	home := current.HomeDir
	var fresh []ProfileSubscription
	for _, ps := range prof.Subscriptions {
		if subs[ps.ID] == nil {
			fresh = append(fresh, ps)
		}
	}
	mu.Unlock()

	out := map[string]*subSource{}
	for _, ps := range fresh {
		raw, ok := secrets[ps.ID]
		if !ok || checkSubscriptionURL(ps.ID, raw) != nil {
			continue // the plan reports it
		}
		s := newSubSource(ps.ID, ps.Interval, raw, home)
		if err := s.firstFetch(); err != nil {
			s.stop()
			for _, p := range out {
				p.stop()
			}
			return nil, err
		}
		out[ps.ID] = s
	}
	return out, nil
}

// RefreshSubscription refreshes one subscription now: download, parse, publish as a full candidate, write the cache. It
// blocks for the download (20 s at most). On failure the running nodes and the cache stay, the status says why, and the
// error carries the same content-free reason.
func RefreshSubscription(id string) error {
	mu.Lock()
	s := subs[id]
	ok := running.Load()
	mu.Unlock()
	if !ok {
		return errors.New("core is not running")
	}
	if s == nil {
		return fmt.Errorf("unknown subscription %s", id)
	}
	return s.refresh()
}

// Subscription-Userinfo is a semicolon-separated list of non-negative counters.
type subscriptionUsage struct{ Upload, Download, Total, Expire int64 }

// Providers vary: keys come in any case, values as plain integers, `107374182400.0` or `1.07e11`.
func parseSubscriptionUsage(header string) *subscriptionUsage {
	u := &subscriptionUsage{}
	for _, part := range strings.Split(header, ";") {
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		n, ok := parseUsageNumber(strings.TrimSpace(value))
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "upload":
			u.Upload = n
		case "download":
			u.Download = n
		case "total":
			u.Total = n
		case "expire":
			u.Expire = n
		}
	}
	return u
}

// parseUsageNumber accepts a non-negative integer or a finite float (rounded down); anything beyond 1e18 is not a byte
// count or a timestamp.
func parseUsageNumber(v string) (int64, bool) {
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		return n, n >= 0
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || math.IsNaN(f) || f < 0 || f > 1e18 {
		return 0, false
	}
	return int64(math.Floor(f)), true
}
