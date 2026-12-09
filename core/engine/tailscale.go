//go:build !approute_no_tailscale

package engine

// Built-in Tailscale (docs/specs/TS-tailscale.md, TS1a; the node since V2-R7, docs/specs/V2-R7-tailscale.md): apps on this
// Mac reach tailnet devices by their 100.x address through the Tailscale outbound, a tsnet node of V2's own
// (V2/outbound/tailscale, wired in by this file).
//
// The outbound is reserved: it is a rule target of the built-in block below only, never a member of a group (so no
// automatic group picks it and no fallback group ends in DIRECT after it), never a policy target, and its name belongs
// to no imported node. Tailnet traffic therefore never leaves through anything but the tailnet: a node that is not
// logged in fails the dial.

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/fly-go-run/AppRoute/core/internal/corelog"

	V2N "github.com/fly-go-run/AppRoute/V2/node"
	V2O "github.com/fly-go-run/AppRoute/V2/outbound"
	V2T "github.com/fly-go-run/AppRoute/V2/outbound/tailscale"
)

type tailscaleForward = V2T.Forward

const (
	// TailscaleName is the outbound's name: reserved, and the name rules and the 连接 inspector show.
	TailscaleName = "Tailscale"
	// TailscaleHeader and TailscaleFooter mark the built-in block in the generated rules text
	// (App/Logic/BuiltinDirect.swift, BuiltinDirect.tailscaleHeader: keep both identical).
	TailscaleHeader = "# Tailscale（由 AppRoute 内置）"
	TailscaleFooter = "# Tailscale 结束"

	tailscaleStateDirName  = "tailscale"
	defaultTailscaleHost   = "approute"
	tailscaleActionTimeout = 15 * time.Second
	maxTailscalePeers      = 500
)

// tailscaleRules are the two tailnet ranges, above every other rule (the app-policy block included), which is what lets
// 代理 and 跟随规则 apps reach the tailnet. no-resolve: a domain never triggers a lookup for them.
var tailscaleRules = []string{
	"IP-CIDR,100.64.0.0/10," + TailscaleName + ",no-resolve",
	"IP-CIDR6,fd7a:115c:a1e0::/48," + TailscaleName + ",no-resolve",
}

// tailscaleRanges are the tailnet address ranges the rules above and the sniffer exclusion share.
var tailscaleRanges = []string{"100.64.0.0/10", "fd7a:115c:a1e0::/48"}

// ProfileTailscale is the profile's tailscale section: absent means off.
type ProfileTailscale struct {
	Enabled bool `json:"enabled"`
	// Hostname is how the device appears in the tailnet; empty means "approute".
	Hostname string `json:"hostname"`
	// Only is the 仅 Tailscale mode (docs/specs/TS5-tailscale-only.md): the core keeps the tailnet node and its forwards and
	// nothing else. Whatever else the profile holds, the share links and the rules are ignored (ParseProfile drops the rest, the
	// node set takes no nodes, the rules are MATCH,DIRECT), so no node, group, subscription or rule set is ever opened or
	// downloaded, and only flows to the tailnet reach the core.
	Only bool `json:"only,omitempty"`
	// KeepWhenOff is the app's setting behind Only (turning AppRoute off keeps the node online). The core does not read it.
	KeepWhenOff bool `json:"keepWhenOff,omitempty"`
	// Forwards are the inbound port forwards (docs/specs/TS4-inbound-forward.md); empty means this Mac accepts nothing from the
	// tailnet. They work only while the node does.
	Forwards []ProfileForward `json:"forwards,omitempty"`
}

// ProfileForward is one inbound forward: tailnet TCP port -> a loopback address of this Mac.
type ProfileForward struct {
	Port int `json:"port"`
	// Target is "127.0.0.1:7656" or "[::1]:7656": a loopback address only.
	Target string `json:"target"`
	// Allow limits who may use the forward: "tag:name" or an address / prefix of the peer. Empty: the tailnet policy alone.
	Allow []string `json:"allow,omitempty"`
}

func (f ProfileForward) forward() (V2T.Forward, error) {
	if f.Port < 1 || f.Port > 65535 {
		return V2T.Forward{}, profileErr("a forward's tailnet port is out of range")
	}
	target, err := netip.ParseAddrPort(f.Target)
	if err != nil {
		return V2T.Forward{}, profileErr("a forward's target is not an address and a port")
	}
	out := V2T.Forward{Port: uint16(f.Port), Target: target, Allow: append([]string(nil), f.Allow...)}
	if err := out.Validate(); err != nil {
		return V2T.Forward{}, profileErr("a forward is not valid")
	}
	return out, nil
}

// forwards converts and checks the section's forwards.
func (t *ProfileTailscale) forwards() ([]V2T.Forward, error) {
	out := make([]V2T.Forward, 0, len(t.Forwards))
	for _, f := range t.Forwards {
		v, err := f.forward()
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	if err := V2T.ValidateForwards(out); err != nil {
		return nil, profileErr("the forwards are not valid")
	}
	return out, nil
}

var tailscaleHostnamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func (t *ProfileTailscale) validate() error {
	if t.Hostname != "" && !tailscaleHostnamePattern.MatchString(t.Hostname) {
		return profileErr("the tailscale hostname is not a valid device name")
	}
	_, err := t.forwards()
	return err
}

func (t *ProfileTailscale) hostname() string {
	if t.Hostname == "" {
		return defaultTailscaleHost
	}
	return t.Hostname
}

// tailscaleConfig is what the built-in node is made from: its device name and its state directory (the node key lives
// only there, mode 0700, files 0600: never in the provider configuration, the Keychain or a log). No auth key and no
// control URL: an interactive login against Tailscale's own control server. Not ephemeral: the device keeps its identity
// across restarts. Subnet routes are TS3.
type tailscaleConfig struct {
	Hostname, StateDir string
}

// tailscaleOpen starts the tsnet outbound for a configuration; a variable so a test can swap in an outbound that needs no
// tailnet, or point the real one at a control server of its own.
var tailscaleOpen = func(c V2T.Config) (V2O.Outbound, error) { return V2T.New(c) }

// newTailscaleNode builds the exit named TailscaleName. A state directory that is not the core's own is refused.
func newTailscaleNode(cfg tailscaleConfig) (*nodeExit, error) {
	if !filepath.IsAbs(cfg.StateDir) || filepath.Base(cfg.StateDir) != tailscaleStateDirName {
		return nil, errors.New("invalid tailscale state directory")
	}
	ob, err := tailscaleOpen(V2T.Config{Dir: cfg.StateDir, Hostname: cfg.Hostname,
		UserLog:      func(line string) { log.Infoln("[Tailscale] %s", line) },
		DebugLog:     func(line string) { log.Debugln("[Tailscale] %s", line) },
		DebugEnabled: func() bool { return log.Level() == log.DEBUG },
		ForwardLog:   logForward,
		Resolve: func(ctx context.Context, h string) ([]netip.Addr, error) {
			return resolveNodeServer(ctx, h, dnsAny)
		}})
	if err != nil {
		return nil, err
	}
	return &nodeExit{def: V2N.Def{Name: TailscaleName, Type: "tailscale", UDP: true}, tailscale: &cfg, ob: ob}, nil
}

// tailscaleOnly reports whether the profile asks for the 仅 Tailscale mode (it needs the node on).
func tailscaleOnly(prof *Profile) bool {
	ts := tailscaleActive(prof)
	return ts != nil && ts.Only
}

// tailscaleOnlyOptions gives the options the core runs in the 仅 Tailscale mode: no share links and no secrets, the rules
// MATCH,DIRECT (the built-in blocks still go on top: the tailnet to the node, the rest DIRECT).
func tailscaleOnlyOptions(o Options, prof *Profile) Options {
	if tailscaleOnly(prof) {
		o.ShareLinks, o.Rules = "", "MATCH,DIRECT"
	}
	return o
}

// onlyTailscaleProfile is the profile the core runs in the 仅 Tailscale mode: the Tailscale section, and the subscriptions and
// local sources only as names, so their caches and usage files are kept for the way back (they build no node, group or download
// while the mode is on: `subscriptionsDormant`). Groups, rule sets and chains are dropped.
func onlyTailscaleProfile(p *Profile) *Profile {
	return &Profile{Version: p.Version, Tailscale: p.Tailscale, Subscriptions: p.Subscriptions, LocalSources: p.LocalSources}
}

// subscriptionsDormant: the core is in the 仅 Tailscale mode, so the subscription sources neither download nor are asked to.
var subscriptionsDormant atomic.Bool

// tailscaleActive reports whether the profile asks for the node.
func tailscaleActive(prof *Profile) *ProfileTailscale {
	if prof != nil && prof.Tailscale != nil && prof.Tailscale.Enabled {
		return prof.Tailscale
	}
	return nil
}

// withTailscaleBlock puts the built-in rules at the very top of the parsed rules.
func (p parsedRules) withTailscaleBlock() parsedRules {
	p.rules = append(append([]string(nil), tailscaleRules...), p.rules...)
	p.lines = append(make([]int, len(tailscaleRules)), p.lines...) // 0: not a line the user wrote
	return p
}

// prepareTailscaleDir creates the state directory with owner-only access before the node starts (tsnet would create it
// 0700 as well; this also tightens one left with another mode).
func prepareTailscaleDir(homeDir string) error {
	dir := filepath.Join(homeDir, tailscaleStateDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// tailscaleNode is what the engine needs from the node; a test supplies a fake.
type tailscaleNode interface {
	Start() error
	Snapshot(ctx context.Context, withPeers bool) V2T.Raw
	Login(ctx context.Context) error
	Logout(ctx context.Context) error
	Reconnect(ctx context.Context) error
	Close() error
}

// tailscaleNodeLookup finds the running core's Tailscale node, nil when there is none.
var tailscaleNodeLookup = func() tailscaleNode {
	if x, ok := exitNamed(TailscaleName); ok {
		if n, ok := x.(*nodeExit); ok {
			if t, ok := n.ob.(*V2T.Node); ok {
				return t
			}
		}
	}
	return nil
}

func liveTailscale() tailscaleNode {
	if !running.Load() {
		return nil
	}
	return tailscaleNodeLookup()
}

// startTailscale starts the node in the background as soon as the core has one (so a login can happen before any flow).
// Starting twice is harmless; a node that is up stays as it is (an Apply keeps it), one that failed tries again.
func startTailscale(homeDir string) {
	node := tailscaleNodeLookup()
	if node == nil {
		return
	}
	if err := prepareTailscaleDir(homeDir); err != nil {
		return // tsnet reports its own failure; the status says the node did not start
	}
	go func() {
		if err := node.Start(); err != nil {
			log.Warnln("[Tailscale] start failed: %s", V2T.Redact(err.Error(), ""))
		}
	}()
}

// logForward writes the content-free line of one inbound connection: who, which port, how it ended, how long, how many bytes.
func logForward(e V2T.ForwardEvent) {
	who := e.Peer
	if who == "" {
		who = "?"
	}
	log.Infoln("[Tailscale] inbound :%d from %s (%s) %s %s in %d out %d", e.Port, who, e.Remote, e.Result,
		e.Duration.Round(10*time.Millisecond), e.FromPeer, e.ToPeer)
}

// forwarding is the part of the node the inbound forwards use; a test fake may leave it out.
type forwarding interface {
	SetForwards([]V2T.Forward) error
	SuspendForwards()
	ResumeForwards()
	ForwardStates() []V2T.ForwardState
	ForwardsSuspended() bool
}

func liveForwarding() forwarding {
	if node := liveTailscale(); node != nil {
		if f, ok := node.(forwarding); ok {
			return f
		}
	}
	return nil
}

// applyTailscaleForwards gives the running node the profile's forwards. Called after an apply
// has committed and after a start, like startTailscale. A forward whose port cannot be opened is logged; the others open.
func applyTailscaleForwards(forwards []V2T.Forward) {
	node := tailscaleNodeLookup()
	f, ok := node.(forwarding)
	if !ok {
		return
	}
	if err := f.SetForwards(forwards); err != nil {
		log.Warnln("[Tailscale] %s", V2T.Redact(err.Error(), ""))
	}
	if networkAsleep() {
		f.SuspendForwards()
	}
}

// tailscaleNetworkEvent follows the Mac's sleep: the forwards close their connections when it goes to sleep, so a peer learns
// at once that this device is gone, and open again when it is awake. Before the network bookkeeping, so the cut is the first
// thing a sleep does.
func tailscaleNetworkEvent(state NetworkState) {
	f := liveForwarding()
	if f == nil {
		return
	}
	if state == NetAsleep {
		f.SuspendForwards()
	} else {
		f.ResumeForwards()
	}
}

// closeTailscale shuts the node down with the core (its identity stays in the state directory). Without it the next
// start would run a second node on the same directory.
func closeTailscale() {
	invalidateTailscaleDNSCache()
	if node := tailscaleNodeLookup(); node != nil {
		_ = node.Close()
	}
}

// Tailscale states the app shows.
const (
	TailscaleStopped       = "stopped"
	TailscaleNeedsLogin    = "needs-login"
	TailscaleNeedsApproval = "needs-approval"
	TailscaleStarting      = "starting"
	TailscaleRunning       = "running"
	TailscaleExpired       = "expired"
)

// TailscaleStatusInfo is the JSON AppRouteCoreTailscaleStatus returns. AuthURL is a one-time login link: it is set only
// while the node waits for a login, and only this call carries it (the core status summary never does).
type TailscaleStatusInfo struct {
	// Enabled: the running core has the node (the profile switch is on and the core runs).
	Enabled  bool   `json:"enabled"`
	State    string `json:"state"`
	Tailnet  string `json:"tailnet,omitempty"`
	Suffix   string `json:"suffix,omitempty"`
	Hostname string `json:"hostname,omitempty"`
	// IPs are this device's tailnet addresses, IPv4 first.
	IPs   []string        `json:"ips,omitempty"`
	Peers []TailscalePeer `json:"peers,omitempty"`
	// Problem is a fixed word, never a message: "start-failed".
	Problem string `json:"problem,omitempty"`
	// Forwards are the configured inbound forwards and whether each is open; Sleeping: they are suspended for the Mac's sleep.
	Forwards []TailscaleForward `json:"forwards,omitempty"`
	Sleeping bool               `json:"sleeping,omitempty"`
	AuthURL  string             `json:"authURL,omitempty"`
}

// TailscaleForward is the state of one inbound forward.
type TailscaleForward struct {
	Port      int  `json:"port"`
	Listening bool `json:"listening"`
}

// TailscalePeer is one device of the tailnet.
type TailscalePeer struct {
	Name   string   `json:"name"`
	IPs    []string `json:"ips"`
	Online bool     `json:"online"`
	OS     string   `json:"os,omitempty"`
}

// mapTailscale turns the outbound's raw snapshot into the app's view. Pure, so tests drive it with a fake source.
func mapTailscale(raw V2T.Raw, withPeers bool) TailscaleStatusInfo {
	info := TailscaleStatusInfo{Enabled: true}
	switch {
	case raw.Failed:
		info.State, info.Problem = TailscaleStopped, "start-failed"
	case !raw.Started:
		info.State = TailscaleStarting
	default:
		switch raw.BackendState {
		case "Running":
			info.State = TailscaleRunning
		case "NeedsMachineAuth":
			info.State = TailscaleNeedsApproval
		case "NeedsLogin":
			info.State = TailscaleNeedsLogin
			if raw.SelfExpired {
				info.State = TailscaleExpired
			}
		case "Stopped":
			info.State = TailscaleStopped
		default: // NoState, Starting, InUseOtherUser
			info.State = TailscaleStarting
		}
	}
	if info.State == TailscaleNeedsLogin || info.State == TailscaleExpired {
		info.AuthURL = raw.AuthURL
	}
	if info.State == TailscaleRunning || info.State == TailscaleNeedsApproval {
		info.Tailnet, info.Suffix, info.Hostname, info.IPs = raw.Tailnet, raw.MagicDNSSuffix, raw.HostName, orderIPs(raw.IPs)
	}
	if withPeers && info.State == TailscaleRunning {
		for _, p := range raw.Peers {
			ips := orderIPs(p.IPs)
			if len(ips) == 0 {
				continue
			}
			info.Peers = append(info.Peers, TailscalePeer{Name: peerName(p), IPs: ips, Online: p.Online, OS: p.OS})
		}
		sort.SliceStable(info.Peers, func(i, j int) bool {
			return strings.ToLower(info.Peers[i].Name) < strings.ToLower(info.Peers[j].Name)
		})
		if len(info.Peers) > maxTailscalePeers {
			info.Peers = info.Peers[:maxTailscalePeers]
		}
	}
	return info
}

// peerName is the short device name: the first label of its MagicDNS name, else its host name.
func peerName(p V2T.PeerRaw) string {
	if label, _, _ := strings.Cut(strings.TrimSuffix(p.DNSName, "."), "."); label != "" {
		return label
	}
	return p.HostName
}

// orderIPs puts IPv4 addresses first.
func orderIPs(ips []string) []string {
	var v4, v6 []string
	for _, ip := range ips {
		if strings.Contains(ip, ":") {
			v6 = append(v6, ip)
		} else {
			v4 = append(v4, ip)
		}
	}
	return append(v4, v6...)
}

func tailscaleInfo(withPeers bool) TailscaleStatusInfo {
	node := liveTailscale()
	if node == nil {
		return TailscaleStatusInfo{State: TailscaleStopped}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	info := mapTailscale(node.Snapshot(ctx, withPeers), withPeers)
	if f, ok := node.(forwarding); ok {
		for _, st := range f.ForwardStates() {
			info.Forwards = append(info.Forwards, TailscaleForward{Port: int(st.Port), Listening: st.Listening})
		}
		info.Sleeping = len(info.Forwards) > 0 && f.ForwardsSuspended()
	}
	return info
}

// TailscaleStatus is the full status as JSON: state, tailnet, this device and its peers, and the login URL while one is
// pending. The one call that can return the URL; nothing logs it.
func TailscaleStatus() string {
	data, _ := json.Marshal(tailscaleInfo(true))
	return string(data)
}

// tailscaleSummary is the part of the core status the periodic poll carries: no peers and never the login URL.
func tailscaleSummary() *TailscaleStatusInfo {
	if liveTailscale() == nil {
		return nil
	}
	info := tailscaleInfo(false)
	info.AuthURL = ""
	return &info
}

// ErrTailscaleOff: the core has no Tailscale node (the switch is off, or the core is not running).
var ErrTailscaleOff = errors.New("tailscale is off")

func tailscaleAction(do func(tailscaleNode, context.Context) error) error {
	node := liveTailscale()
	if node == nil {
		return ErrTailscaleOff
	}
	ctx, cancel := context.WithTimeout(context.Background(), tailscaleActionTimeout)
	defer cancel()
	return do(node, ctx)
}

// TailscaleLogin starts an interactive login; the link arrives in the status (state needs-login, authURL).
func TailscaleLogin() error {
	return tailscaleAction(func(n tailscaleNode, ctx context.Context) error { return n.Login(ctx) })
}

// TailscaleLogout logs the device out of the tailnet.
func TailscaleLogout() error {
	return tailscaleAction(func(n tailscaleNode, ctx context.Context) error { return n.Logout(ctx) })
}

// TailscaleReconnect makes the node reconnect to its control server.
func TailscaleReconnect() error {
	return tailscaleAction(func(n tailscaleNode, ctx context.Context) error { return n.Reconnect(ctx) })
}

// tailscaleInfoHook allows unit tests to supply a synthetic Tailscale snapshot for MagicDNS verification.
var tailscaleInfoHook atomic.Pointer[func() TailscaleStatusInfo]

type tsDNSSnapshot struct {
	running bool
	suffix  string
	byLabel map[string][]netip.Addr
	until   int64 // unix nanos
}

var (
	tsDNSCache      atomic.Pointer[tsDNSSnapshot]
	tsDNSRefresh    sync.Mutex
	tsDNSRefreshing atomic.Bool
)

func invalidateTailscaleDNSCache() {
	tsDNSCache.Store(nil)
}

func buildTailscaleDNSSnapshot(info TailscaleStatusInfo, ttl time.Duration) *tsDNSSnapshot {
	snap := &tsDNSSnapshot{
		running: info.Enabled && info.State == TailscaleRunning,
		suffix:  strings.ToLower(strings.Trim(strings.TrimSpace(info.Suffix), ".")),
		until:   time.Now().Add(ttl).UnixNano(),
	}
	if !snap.running {
		return snap
	}
	parseIPs := func(raw []string) []netip.Addr {
		out := make([]netip.Addr, 0, len(raw))
		for _, s := range raw {
			if ip, err := netip.ParseAddr(s); err == nil {
				out = append(out, ip.Unmap())
			}
		}
		return out
	}
	snap.byLabel = make(map[string][]netip.Addr, len(info.Peers)+1)
	if selfName := strings.ToLower(strings.TrimSpace(info.Hostname)); selfName != "" {
		if addrs := parseIPs(info.IPs); len(addrs) > 0 {
			snap.byLabel[selfName] = addrs
		}
	}
	for _, p := range info.Peers {
		if label := strings.ToLower(strings.TrimSpace(p.Name)); label != "" {
			if addrs := parseIPs(p.IPs); len(addrs) > 0 {
				snap.byLabel[label] = addrs
			}
		}
	}
	return snap
}

func currentTailscaleDNSSnapshot() *tsDNSSnapshot {
	if hook := tailscaleInfoHook.Load(); hook != nil {
		return buildTailscaleDNSSnapshot((*hook)(), time.Second)
	}
	if liveTailscale() == nil {
		return nil
	}
	now := time.Now().UnixNano()
	snap := tsDNSCache.Load()
	if snap != nil && now < snap.until {
		return snap
	}
	// Stale-while-revalidate: never block concurrent DNS queries behind a 3-5s LocalAPI status call.
	// Return the existing snapshot immediately and trigger one background refresh.
	if tsDNSRefreshing.CompareAndSwap(false, true) {
		go func() {
			defer tsDNSRefreshing.Store(false)
			tsDNSRefresh.Lock()
			defer tsDNSRefresh.Unlock()
			if liveTailscale() == nil {
				return
			}
			info := tailscaleInfo(true)
			ttl := 15 * time.Second
			if !info.Enabled || info.State != TailscaleRunning {
				ttl = 5 * time.Second
			}
			tsDNSCache.Store(buildTailscaleDNSSnapshot(info, ttl))
		}()
	}
	return snap
}

// lookupTailscaleDNS resolves a query name against a cached snapshot of the built-in Tailscale node's MagicDNS
// suffix and peer table (never invoking LocalAPI per DNS query). Returns (ips, true, inSuffix) on a match, or
// (nil, false, true) when the name falls under the active tailnet's MagicDNS suffix but matches no peer.
func lookupTailscaleDNS(name string) (ips []netip.Addr, matched bool, inTailnetSuffix bool) {
	snap := currentTailscaleDNSSnapshot()
	if snap == nil || !snap.running {
		return nil, false, false
	}
	q := strings.ToLower(strings.Trim(strings.TrimSpace(name), "."))
	if q == "" {
		return nil, false, false
	}
	label := ""
	if snap.suffix != "" && strings.HasSuffix(q, "."+snap.suffix) {
		inTailnetSuffix = true
		label = strings.TrimSuffix(q, "."+snap.suffix)
		if strings.Contains(label, ".") {
			// Subdomain under a peer; not a direct peer record.
			return nil, false, true
		}
	} else if !strings.Contains(q, ".") {
		// Short peer hostname (e.g. "nas" or "macbook").
		label = q
	} else {
		return nil, false, false
	}
	if addrs := snap.byLabel[label]; len(addrs) > 0 {
		return addrs, true, inTailnetSuffix
	}
	return nil, false, inTailnetSuffix
}
