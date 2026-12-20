// Package engine connects AppRoute’s native kernel to the Network Extension and controller.
package engine

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	V2N "github.com/fly-go-run/AppRoute/V2/node"
)

const (
	SelectGroup = "节点选择"
	AutoGroup   = "自动选择"
	probeURL    = "https://www.gstatic.com/generate_204"
	// fallbackProbeStatus is what the fallback groups' probe must answer (see fallbackProbeURL).
	fallbackProbeStatus = "200"
)

// FallbackSuffix marks a policy-rule target whose app may fall back to DIRECT when the base target is down
// (a non-strict 代理 policy; Shared/AppPolicy.swift, RoutingRules.fallbackSuffix: keep both identical). For each
// distinct "<base><FallbackSuffix>" target in the policy block the core builds a hidden `fallback` group named exactly
// that, with members [<base>, 自动选择, DIRECT] ([自动选择, DIRECT] when the base is 自动选择 itself; owner decision
// 2026-10-07), so a dead base falls to the best healthy node and, failing that, to DIRECT within one health-check interval.
const FallbackSuffix = " · 可回退"

// 自动选择's own health check; variables so tests can point it at a local server and shorten the interval.
var (
	autoTestURL       = probeURL
	autoCheckInterval = 300 // seconds
)

// The fallback groups' health check; variables so tests can shorten the interval and avoid the internet.
//
// Why this probe: a fallback group picks the first member that passed the last check, and when no member passed it picks
// the FIRST member, i.e. the (dead) base target. Every member (the base, 自动选择, and DIRECT) is
// tested with the same URL, so the URL must be reachable both through a proxy and directly on a mainland network:
// gstatic (what 自动选择 uses) is not reachable directly there, so DIRECT would be judged dead and a dead base would
// never fall back. Apple's own connectivity page is served from a CDN that answers on both paths (HTTPS, a plain 200
// with no redirect; the check sends HEAD and does not follow redirects). With it, "everything failed" only happens when
// the network itself is down (or behind a captive portal), where nothing could be routed anyway and the next check,
// at most one interval later, recovers by itself. 自动选择 keeps gstatic and 204: that group only compares nodes.
var (
	fallbackProbeURL      = "https://www.apple.com/library/test/success.html"
	fallbackCheckInterval = 30 // seconds
)

// Options are the values the extension hands over from the NE provider configuration.
type Options struct {
	// InstallDocument atomically renames a prepared file at successful startup.
	// Called once under the engine lock. It must not call back into the engine.
	InstallDocument func() error
	geoMigrations []GEOMigration
	HomeDir       string
	ShareLinks    string
	Rules         string
	// Profile is the RoutingProfile JSON (see Profile); empty means no profile: only 节点选择 and 自动选择.
	Profile string
	// SnapshotDir is the read-only folder with the bundled rule-set snapshot (manifest.txt and the rule-set files it lists).
	SnapshotDir string
	// SecretURLs are the URLs the profile refers to by id (a subscription's URL is SecretURLs[its id]). They can carry
	// a token or credentials: never logged, never reported, never part of an error.
	SecretURLs       map[string]string
	ControllerPort   int
	ControllerSecret string
	// ControllerAddr overrides the default 127.0.0.1:<ControllerPort> listen address (used by approuted on routers).
	ControllerAddr string
	// DirectDNS overrides the default domestic UDP DNS servers (e.g. ["192.168.1.1:53", "119.29.29.29:53"]).
	DirectDNS []string
	// RemoteDoH overrides the DoH servers used for proxy/strict DNS queries (e.g. ["https://1.1.1.1/dns-query"]).
	RemoteDoH []string
	// DisableSystemDNS prevents the direct resolver from reading /etc/resolv.conf (avoids dnsmasq loops on routers).
	DisableSystemDNS bool
	// DeferController keeps Start from binding the REST controller immediately; the caller must call StartController
	// once its own data-plane listeners (e.g. router DNS, REDIRECT, TPROXY) are ready.
	DeferController bool
}

// BuildInfo reports what the share-link import produced. It never contains the links themselves:
// invalid lines are reported only as counts and 1-based line numbers.
type BuildInfo struct {
	Nodes        int
	Skipped      int
	InvalidLines []int
	// MissingTargets are the targets of app-policy rules (see PolicyHeader) that name no group or node; those rules
	// were rewritten to REJECT. Sorted, unique.
	MissingTargets []string
	// GroupIssues lists the profile groups that ended up without members or with a filter that did nothing.
	GroupIssues    []GroupIssue
	ruleLines      []int    // source line of each rule the matcher compiles, to report errors without quoting them
	ruleTexts      []string // the rules the matcher compiles, in order, the added MATCH included
	fallbackGroups []string // names of the fallback groups the policy block needs (see FallbackSuffix), sorted
}

var reservedNames = map[string]bool{
	"DIRECT": true, "REJECT": true, "REJECT-DROP": true, "PASS": true, "COMPATIBLE": true,
	"GLOBAL": true, SelectGroup: true, AutoGroup: true,
	// The built-in Tailscale outbound's name: no node or group takes it (both spellings: the lookups also try the upper case).
	TailscaleName: true, "TAILSCALE": true,
}

// nodeSet is what the share-link import produced: the nodes plus the groups built over them. It is kept by the
// running core so a rules reload does not touch nodes or groups. The nodes are read-only once the set is published.
type nodeSet struct {
	nodes []V2N.Def
	// groups are 节点选择, 自动选择, the profile's groups (dependency order), the rule-update group when the profile has
	// rule sets; the policy fallback groups are derived from the rules and added at render time.
	groups []groupSpec
	// profileGroups are the profile's groups as expanded over the nodes (the choices to restore live here).
	profileGroups []renderedGroup
	// sets are the profile's rule sets and dnsDomains its system-DNS domains.
	sets       []ruleSetDef
	dnsDomains []string
	// targets are the names a rule may point at.
	targets map[string]bool
	info    BuildInfo
	// chains is the status of the profile's chains (C1), in profile order.
	chains []ChainStatus
	// subDropped counts, per subscription id, the nodes left out because their name is a profile group's.
	subDropped map[string]int
	// localStates is the status of the profile's local YAML sources (IMP1), reported with the subscriptions'.
	localStates []SubscriptionStatus
	// tailscale is the built-in Tailscale node, nil when it is off: the node plan holds its outbound (it is in no group)
	// and the rules start with its block (tailscale.go).
	tailscale *tailscaleConfig
	// tailscaleForwards are the profile's inbound forwards (tailscale.go), applied to the node after the apply committed.
	tailscaleForwards []tailscaleForward
	// intranet are the profile's own intranet suffixes (normalised); the built-in 内网域名 block lists them after the built-in ones.
	intranet []string
}

// importNodes builds the node set. subs are the nodes of the subscriptions and of the local YAML sources, in that order;
// secrets are the provider configuration's secretURLs (rule sets that refer to `secret:<id>`).
func importNodes(shareLinks string, prof *Profile, homeDir string, subs []subNodes, secrets map[string]string) (nodeSet, error) {
	if ts := tailscaleActive(prof); ts != nil && ts.Only {
		// 仅 Tailscale: the node and its forwards, no proxy node and none of the standard groups, so nothing here can touch the
		// stored group choices (the way back finds them as they were).
		fwd, _ := ts.forwards()
		return nodeSet{
			targets:           map[string]bool{"DIRECT": true, "REJECT": true, "REJECT-DROP": true},
			tailscale:         &tailscaleConfig{Hostname: ts.hostname(), StateDir: filepath.Join(homeDir, tailscaleStateDirName)},
			tailscaleForwards: fwd,
		}, nil
	}
	nodes, info := importShareLinks(shareLinks)
	hasSubscriptions := prof != nil && len(prof.Subscriptions) > 0
	// A profile with subscriptions may start with none of its nodes yet (a subscription without a cache is filled by its
	// first fetch): its groups are hollow, so what points at them is blocked until then. A local source counts the same.
	hasSources := hasSubscriptions || (prof != nil && len(prof.LocalSources) > 0)
	if len(nodes) == 0 && !hasSources {
		return nodeSet{info: info}, fmt.Errorf("no valid proxy nodes in the share links (%d invalid lines: %s)", info.Skipped, describeLines(info.InvalidLines))
	}
	// A node never takes the name of a profile group (or of the rule-update group): it is renamed like a duplicate.
	taken := map[string]bool{ruleUpdateGroup: true}
	if prof != nil {
		for _, g := range prof.Groups {
			taken[g.Name] = true
		}
		// A node never takes the name of a landing node's hidden entry group either.
		for _, c := range prof.Chains {
			taken[c.Node+EntrySuffix] = true
		}
	}
	// Subscription nodes keep their names (a policy, a rule or a chain refers to them): only one that takes a group's
	// name is dropped, and a local node that takes one of theirs is the one renamed.
	subDefs, subNames, labels, origins, dropped := mergeSubscriptionNodes(subs, taken)
	for _, n := range subNames {
		taken[n] = true
	}
	names := fixNames(nodes, taken)
	names = append(names, subNames...)
	nodes = append(nodes, subDefs...)

	// A landing node (C1) is used only when chosen explicitly: it stays in 节点选择 (and is a valid rule and policy target),
	// but 自动选择 and the profile's automatic groups never pick it.
	chained := chainedNodes(prof, names)
	if chained == nil {
		chained = map[string]bool{}
	}
	for _, d := range nodes {
		if !d.Supported() {
			chained[d.Name] = true
		}
	}
	autoNames := make([]string, 0, len(names))
	for _, n := range names {
		if !chained[n] {
			autoNames = append(autoNames, n)
		}
	}

	groupMembers := append([]string{AutoGroup}, names...)
	groupMembers = append(groupMembers, "DIRECT")
	auto := groupSpec{
		Name: AutoGroup, Kind: kindURLTest, Members: autoNames, URL: autoTestURL, Interval: autoCheckInterval,
		// A new fastest node must be 100 ms faster before it replaces the current one (stable egress IP, no flapping);
		// 204 is what the probe answers (not a captive portal's 200 page); 3 failed dials in a row trigger a re-check.
		Tolerance: 100, Expected: "204", MaxFailed: 3,
	}
	if len(autoNames) == 0 {
		auto.Members, auto.Empty = nil, true // only landing nodes were imported: a hollow group blocks instead of picking one
	}
	groups := []groupSpec{{Name: SelectGroup, Kind: kindSelect, Members: groupMembers}, auto}
	targets := map[string]bool{"DIRECT": true, "REJECT": true, "REJECT-DROP": true, SelectGroup: true, AutoGroup: true}
	for _, n := range names {
		targets[n] = true
	}
	ns := nodeSet{nodes: nodes, targets: targets, info: info, subDropped: dropped}
	if prof != nil {
		rendered, issues := expandGroups(prof, names, chained, labels, origins)
		ns.profileGroups = rendered
		ns.info.GroupIssues = issues
		for _, g := range rendered {
			groups = append(groups, g.spec)
			targets[g.name] = true // a hollow group stays a valid target: a rule pointing at it blocks instead of failing the parse
		}
		entryGroups, chains := applyChains(prof, nodes, names, rendered, groups)
		groups = append(groups, entryGroups...) // hidden, not rule targets
		ns.chains = chains
		ns.sets = ruleSetDefs(prof, homeDir, secrets)
		if len(ns.sets) > 0 || hasSubscriptions { // the downloads of rule sets and subscriptions go through it
			groups = append(groups, ruleUpdateGroupConfig())
		}
		ns.dnsDomains = append([]string(nil), prof.SystemDNSDomains...)
		ns.intranet = append([]string(nil), prof.IntranetDomains...)
	}
	ns.groups = groups
	if ts := tailscaleActive(prof); ts != nil {
		// Not among the nodes: the outbound is in no group (and not in 自动选择's members, which came from `names`).
		ns.tailscale = &tailscaleConfig{Hostname: ts.hostname(), StateDir: filepath.Join(homeDir, tailscaleStateDirName)}
		ns.tailscaleForwards, _ = ts.forwards() // checked when the profile was read
	}
	return ns, nil
}

// ruleUpdateGroupConfig is the hidden group rule-set downloads use: the node selection, then DIRECT.
func ruleUpdateGroupConfig() groupSpec {
	return groupSpec{
		Name: ruleUpdateGroup, Kind: kindFallback, Members: []string{SelectGroup, "DIRECT"},
		URL: fallbackProbeURL, Expected: fallbackProbeStatus, Interval: fallbackCheckInterval, MaxFailed: 2, Hidden: true,
	}
}

func buildNodeSet(o Options, subs []subNodes) (nodeSet, BuildInfo, error) {
	if o.ControllerAddr != "" {
		_, portStr, err := net.SplitHostPort(o.ControllerAddr)
		if err != nil {
			return nodeSet{}, BuildInfo{}, fmt.Errorf("invalid controller addr %q: %w", o.ControllerAddr, err)
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p <= 0 || p > 65535 {
			return nodeSet{}, BuildInfo{}, fmt.Errorf("invalid controller port %q", portStr)
		}
	} else {
		if o.ControllerPort <= 0 || o.ControllerPort > 65535 {
			return nodeSet{}, BuildInfo{}, fmt.Errorf("invalid controller port %d", o.ControllerPort)
		}
		if o.ControllerSecret == "" {
			return nodeSet{}, BuildInfo{}, errors.New("controller secret is empty")
		}
	}
	prof, err := ParseProfile(o.Profile)
	if err != nil {
		return nodeSet{}, BuildInfo{}, err
	}
	o, prof, err = migrateRawGEO(o, prof)
	if err != nil {
		return nodeSet{}, BuildInfo{}, err
	}
	o = tailscaleOnlyOptions(o, prof)
	local := parseLocalSources(prof, o.SecretURLs)
	ns, err := importNodes(o.ShareLinks, prof, o.HomeDir, append(append([]subNodes(nil), subs...), localSubNodes(local)...), o.SecretURLs)
	if err != nil {
		return ns, ns.info, err
	}
	ns.localStates = localStatuses(local, ns.subDropped)
	return ns, candidateRules(o, ns), nil
}

func normalizeLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	var out []string
	for _, l := range strings.Split(s, "\n") {
		out = append(out, strings.TrimSpace(l))
	}
	return out
}

// PolicyHeader and PolicyFooter are the comment lines the app writes around the rules generated from per-app
// policies (Shared/AppPolicy.swift, RoutingRules.policyHeader / policyFooter: keep both pairs identical).
// Only the IN-USER / PROCESS-PATH / PROCESS-PATH-WILDCARD lines between the two markers are policy rules: one whose target names no group
// or node is rewritten to REJECT (fail closed, never DIRECT) and reported, instead of failing the whole configuration.
// Without a complete marker pair there is no policy block. Rules outside it are left to the rule compiler, which
// rejects an unknown target.
const (
	PolicyHeader = "# 应用策略（由 AppRoute 生成）"
	PolicyFooter = "# 应用策略结束"
)

// ModeHeader and ModeFooter are the comment lines around the outbound mode's rule (docs/specs/UX8-outbound-mode-and-home.md,
// Shared/AppPolicy.swift OutboundMode.blockHeader / blockFooter: keep both pairs identical). In 全局 or 直连 the app replaces
// the whole user rules area with this block, so it holds the text's only MATCH: `MATCH,节点选择` (global) or `MATCH,DIRECT`
// (direct). It sits below the policy and built-in blocks, so none of them is bypassed.
// The engine reads the mode from the applied text (ModeOfRules), and a decision that hit this MATCH carries it.
const (
	ModeHeader = "# 出站模式（由 AppRoute 生成）"
	ModeFooter = "# 出站模式结束"
)

// Outbound modes as the wire field of an event carries them; rule is never sent.
const (
	ModeGlobal = "global"
	ModeDirect = "direct"
)

// ModeOfRules returns ModeGlobal or ModeDirect when the rules text holds the mode block with exactly the one expected
// MATCH inside, else "" (the stored rules decide: 规则).
func ModeOfRules(rules string) string {
	lines := normalizeLines(rules)
	for i, l := range lines {
		if l != ModeHeader {
			continue
		}
		var body []string
		for _, b := range lines[i+1:] {
			if b == ModeFooter {
				if len(body) == 1 {
					switch body[0] {
					case "MATCH," + SelectGroup:
						return ModeGlobal
					case "MATCH,DIRECT":
						return ModeDirect
					}
				}
				return ""
			}
			if b != "" && !strings.HasPrefix(b, "#") {
				body = append(body, b)
			}
		}
		return ""
	}
	return ""
}

// The core's built-in captive-portal rules: DIRECT for the hosts operating systems probe to detect a login page, so
// the system's login assistant and the OS connectivity checks work on a hotspot even when the default route is a
// proxy. They sit right after the policy block (an app's own policy still wins, a strict app stays strict) and before
// the user's rules, between their own begin/end markers; a block already in the text is replaced, never duplicated.
// Only the lines between the policy markers are policy rules, so these are never rewritten.
const (
	CaptiveHeader = "# 登录页检测（由 AppRoute 内置）"
	CaptiveFooter = "# 登录页检测结束"
)

var captiveHosts = []string{
	"captive.apple.com",
	"www.apple.com", // /library/test/success.html, the page macOS and iOS fetch
	"connectivitycheck.gstatic.com",
	"www.msftconnecttest.com",
	"detectportal.firefox.com",
	"nmcheck.gnome.org",
}

// The core's built-in system-services rules: DIRECT for the services macOS needs to work whatever the proxy state
// (push, time sync, software update, location). They sit right after the captive block, so after the app policies (an
// app's own policy, strict mode included, still wins: this is no exemption above them) and before the user's rules,
// between their own begin/end markers; a block already in the text is replaced, never duplicated.
const (
	SystemHeader = "# 系统服务（由 AppRoute 内置）"
	SystemFooter = "# 系统服务结束"
)

var systemRules = []string{
	"DOMAIN-SUFFIX,push.apple.com,DIRECT",
	"DOMAIN-SUFFIX,time.apple.com,DIRECT",
	"DOMAIN-SUFFIX,time-ios.apple.com,DIRECT",
	"DOMAIN-SUFFIX,time-macos.apple.com,DIRECT",
	"DOMAIN-SUFFIX,swscan.apple.com,DIRECT",
	"DOMAIN-SUFFIX,swdist.apple.com,DIRECT",
	"DOMAIN-SUFFIX,swcdn.apple.com,DIRECT",
	"DOMAIN-SUFFIX,updates.cdn-apple.com,DIRECT",
	"DOMAIN-SUFFIX,gs-loc.apple.com,DIRECT",
	"PROCESS-PATH,/usr/libexec/apsd,DIRECT",
	"PROCESS-PATH,/usr/libexec/locationd,DIRECT",
}

// The core's built-in local-network rules (LAN1, docs/specs/LAN1-local-network-direct.md): every destination on the local
// network goes DIRECT, for strict apps too (the DIRECT exit exempts such an IP literal from the strict refusal, direct.go).
// The block is the very first thing the rules hold (right after the Tailscale block when that is on), above the app
// policies, so no policy or user rule overrides it. Port 53 is left out: a DNS query to the router in plaintext would hand a
// strict or 代理 app the local resolver's answers, so those keep following the rules (DNS1 answers them in the core). The
// ranges are V2X.LocalNetworkRanges (a test compares them); the unique-local range leaves out the tailnet's own /48, which keeps its rules.
const (
	LocalNetworkHeader = "# 本地网络（由 AppRoute 内置）"
	LocalNetworkFooter = "# 本地网络结束"
)

var localNetworkRules = []string{
	"AND,((IP-CIDR,10.0.0.0/8,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
	"AND,((IP-CIDR,172.16.0.0/12,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
	"AND,((IP-CIDR,192.168.0.0/16,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
	"AND,((IP-CIDR,169.254.0.0/16,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
	"AND,((IP-CIDR,224.0.0.0/4,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
	"AND,((IP-CIDR,255.255.255.255/32,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
	"AND,((IP-CIDR6,fe80::/10,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
	"AND,((IP-CIDR6,fc00::/7,no-resolve),(NOT,((IP-CIDR6,fd7a:115c:a1e0::/48,no-resolve))),(NOT,((DST-PORT,53)))),DIRECT",
	"AND,((IP-CIDR6,ff00::/8,no-resolve),(NOT,((DST-PORT,53)))),DIRECT",
}

// withBuiltinBlocks drops any captive, system-services, local-network and intranet block already in lines and inserts the
// built-in ones: the local-network block at the very top with the intranet block (IN1, intranet.go; the built-in suffixes and
// the user's) right after it, the captive block after the policy block (at the top when there is none), the system block
// after the captive block. src carries each line's 1-based source line (0 for inserted lines), so errors keep naming the
// line the user wrote.
func withBuiltinBlocks(lines []string, intranet []string) (out []string, src []int) {
	src = make([]int, len(lines))
	for i := range lines {
		src[i] = i + 1
	}
	captive := []string{CaptiveHeader}
	for _, h := range captiveHosts {
		captive = append(captive, "DOMAIN,"+h+",DIRECT")
	}
	captive = append(captive, CaptiveFooter)
	out, src = replaceBlock(lines, src, captive, PolicyHeader, PolicyFooter)

	system := append(append([]string{SystemHeader}, systemRules...), SystemFooter)
	out, src = replaceBlock(out, src, system, CaptiveHeader, CaptiveFooter)
	// Last, so that "the very top" is above the captive block when there is no policy block to anchor it.
	// The intranet block goes in first (the top), then the local-network block goes above it: so the order is local network,
	// intranet, and the Tailscale block (prepended later) above both.
	names := append(append([]string{IntranetHeader}, intranetRules(intranet)...), IntranetFooter)
	out, src = replaceBlock(out, src, names, "", "")
	local := append(append([]string{LocalNetworkHeader}, localNetworkRules...), LocalNetworkFooter)
	return replaceBlock(out, src, local, "", "")
}

// replaceBlock removes the block that starts at block[0] and ends at the last element of block, if lines has one, and
// inserts block after the anchor block (anchorHeader .. anchorFooter), or at the top when there is no complete anchor
// (an empty anchorHeader means always the top).
func replaceBlock(lines []string, src []int, block []string, anchorHeader, anchorFooter string) ([]string, []int) {
	header, footer := block[0], block[len(block)-1]
	begin, end := -1, -1
	for i, l := range lines {
		if l == header && begin < 0 {
			begin = i
		} else if l == footer && begin >= 0 {
			end = i
			break
		}
	}
	var kept []string
	var keptSrc []int
	for i, l := range lines {
		if end >= 0 && i >= begin && i <= end {
			continue
		}
		kept = append(kept, l)
		keptSrc = append(keptSrc, src[i])
	}
	at := 0
	anchorBegin := -1
	for i, l := range kept {
		if anchorHeader == "" { // no anchor: the very top
			break
		}
		if l == anchorHeader && anchorBegin < 0 {
			anchorBegin = i
		} else if l == anchorFooter && anchorBegin >= 0 {
			at = i + 1
			break
		}
	}
	out := append(append(append([]string(nil), kept[:at]...), block...), kept[at:]...)
	outSrc := append(append(append([]int(nil), keptSrc[:at]...), make([]int, len(block))...), keptSrc[at:]...)
	return out, outSrc
}

type parsedRules struct {
	rules     []string
	lines     []int // 1-based source line of each entry in rules
	hasMatch  bool
	missing   []string // unknown targets of policy rules (base names for fallback targets), sorted and unique
	fallbacks []string // fallback group names the policy rules point at, sorted and unique
}

// builtinTargets are the base targets that never get a fallback group: DIRECT needs none, and a fallback from REJECT /
// PASS to DIRECT would turn a block into a leak, so those rules keep the plain target.
var builtinTargets = map[string]bool{"DIRECT": true, "REJECT": true, "REJECT-DROP": true, "PASS": true}

// fallbackGroupConfigs renders the groups for the given fallback names (each "<base>"+FallbackSuffix). targets are the
// names a rule may point at: a base that is none of them (a node that left its subscription, R1) is left out of the
// members, so the app falls back to 自动选择 and then DIRECT as the owner decided for a non-strict 代理 app.
func fallbackGroupConfigs(names []string, targets map[string]bool) []groupSpec {
	var groups []groupSpec
	for _, name := range names {
		base := strings.TrimSuffix(name, FallbackSuffix)
		members := []string{base, AutoGroup, "DIRECT"}
		if base == AutoGroup || !targets[base] {
			members = []string{AutoGroup, "DIRECT"}
		}
		groups = append(groups, groupSpec{
			Name: name, Kind: kindFallback, Members: members,
			URL: fallbackProbeURL, Expected: fallbackProbeStatus, Interval: fallbackCheckInterval,
			// Two failed connections mark the member down (the group default is 5); K2's fast failover is the full fix.
			MaxFailed: 2,
			// Not a user group: the app hides it from the group lists (it also filters by FallbackSuffix).
			Hidden: true,
		})
	}
	return groups
}

// parseRules returns the rule lines without blanks and comments. targets is the set of valid rule targets.
func parseRules(text string, targets map[string]bool, intranet []string) parsedRules {
	lines, src := withBuiltinBlocks(normalizeLines(text), intranet)
	begin, end := -1, -1
	for i, l := range lines {
		if l == PolicyHeader && begin < 0 {
			begin = i
		} else if l == PolicyFooter && begin >= 0 {
			end = i
			break
		}
	}
	var out parsedRules
	seen := map[string]bool{}
	fallbacks := map[string]bool{}
	for i, l := range lines {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if end >= 0 && i > begin && i < end {
			if parts := strings.Split(l, ","); (parts[0] == "IN-USER" || parts[0] == "PROCESS-PATH" || parts[0] == "PROCESS-PATH-WILDCARD") && len(parts) >= 3 {
				target := strings.TrimSpace(parts[2])
				base, wrapped := target, false
				if !targets[target] && strings.HasSuffix(target, FallbackSuffix) && len(target) > len(FallbackSuffix) {
					base, wrapped = strings.TrimSuffix(target, FallbackSuffix), true
				}
				switch {
				case wrapped && builtinTargets[base]:
					parts[2] = base
					l = strings.Join(parts, ",")
				case targets[base]:
					if wrapped {
						fallbacks[target] = true
					}
				default:
					if !seen[base] {
						seen[base] = true
						out.missing = append(out.missing, base)
					}
					if wrapped && !strings.HasSuffix(base, FallbackSuffix) {
						// A non-strict app (R1): the target is reported missing, but the rule keeps the app's hidden fallback
						// group, which is built without it (自动选择, then DIRECT). A strict policy has no suffix: REJECT below.
						fallbacks[target] = true
					} else {
						parts[2] = "REJECT"
						l = strings.Join(parts, ",")
					}
				}
			}
		}
		if strings.HasPrefix(strings.ToUpper(l), "MATCH,") {
			out.hasMatch = true
		}
		out.rules = append(out.rules, l)
		out.lines = append(out.lines, src[i])
	}
	sort.Strings(out.missing)
	for name := range fallbacks {
		out.fallbacks = append(out.fallbacks, name)
	}
	sort.Strings(out.fallbacks)
	return out
}

// RuleError reports an invalid rule by its line number in the rules text only. A parser error may quote the whole rule
// line, which could hold a pasted credential, so it is never passed on.
type RuleError struct{ Line int }

func (e *RuleError) Error() string { return fmt.Sprintf("rule on line %d is invalid", e.Line) }

// fixNames makes node names usable as group members: non-empty, unique, and not clashing with built-in names or with
// the names in taken (profile groups): a clash gets a numeric suffix.
func fixNames(nodes []V2N.Def, taken map[string]bool) []string {
	used := map[string]bool{}
	for n := range taken {
		used[n] = true
	}
	names := make([]string, 0, len(nodes))
	for i := range nodes {
		name := strings.TrimSpace(nodes[i].Name)
		if name == "" || reservedNames[strings.ToUpper(name)] || reservedNames[name] {
			name = fmt.Sprintf("节点-%d", i+1)
		}
		base := name
		for n := 2; used[name]; n++ {
			name = fmt.Sprintf("%s-%d", base, n)
		}
		used[name] = true
		nodes[i].Name = name
		names = append(names, name)
	}
	return names
}

// importShareLinks uses the native parser; each node keeps its source fields for local import storage. This is the only
// place the share links are read: everything after it carries the parsed definitions.
func importShareLinks(text string) ([]V2N.Def, BuildInfo) {
	r := V2N.ParseLinks(text)
	return r.Nodes, BuildInfo{Nodes: len(r.Nodes), Skipped: r.Skipped, InvalidLines: r.InvalidLines}
}

// mergeSubscriptionNodes lists the nodes of the subscriptions in order, as copies (a candidate sets the entry of its
// landing nodes and must not touch the source's own definitions). blocked are names a node may not take; those
// dropped are counted per source. labels maps each internal name to the name a group filter is matched against, origins to the
// id of the source it came from.
func mergeSubscriptionNodes(subs []subNodes, blocked map[string]bool) (defs []V2N.Def, names []string, labels, origins map[string]string, dropped map[string]int) {
	labels, origins, dropped = map[string]string{}, map[string]string{}, map[string]int{}
	seen := map[string]bool{}
	for _, sn := range subs {
		for _, def := range sn.nodes {
			name := def.Name
			if name == "" || blocked[name] || reservedNames[strings.ToUpper(name)] || reservedNames[name] || seen[name] {
				dropped[sn.id]++
				continue
			}
			seen[name] = true
			defs = append(defs, def)
			names = append(names, name)
			labels[name] = originalName(name, sn.id)
			origins[name] = sn.id
		}
	}
	return defs, names, labels, origins, dropped
}

func describeLines(lines []int) string {
	if len(lines) == 0 {
		return "none"
	}
	const maxShown = 10
	parts := make([]string, 0, maxShown)
	for i, n := range lines {
		if i == maxShown {
			parts = append(parts, "...")
			break
		}
		parts = append(parts, fmt.Sprintf("line %d", n))
	}
	return strings.Join(parts, ", ")
}
