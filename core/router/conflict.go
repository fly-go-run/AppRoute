package router

import (
	"context"
	"fmt"
	"log"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	conflictDefaultInterval     = 30 * time.Second
	conflictRemindInterval      = 5 * time.Minute
	conflictLocalSurgeThreshold = 64
	conflictEmergencyLocalCap   = 16
)

// ConflictStatus describes any competing transparent proxy rules or processes detected on the router.
// Detection is strictly read-only: approuted never kills external processes or edits other plugins' nft tables.
type ConflictStatus struct {
	ProbeFailed      bool     `json:"probeFailed,omitempty"`
	Severity         string   `json:"severity"` // "none", "warning", "critical"
	ActiveTables     []string `json:"activeTables,omitempty"`
	Processes        []string `json:"processes,omitempty"`
	ProtectionActive bool     `json:"protectionActive,omitempty"`
	Summary          string   `json:"summary,omitempty"`
	CheckedAt        int64    `json:"checkedAt,omitempty"`
}

var competingNFTTableNames = map[string]struct{}{
	"passwall":     {},
	"passwall2":    {},
	"openclash":    {},
	"homeproxy":    {},
	"nikki":        {},
	"mihomo":       {},
	"clash":        {},
	"shellclash":   {},
	"shellcrash":   {},
	"dae":          {},
	"daed":         {},
	"shadowsocksr": {},
	"ssrplus":      {},
	"vssr":         {},
}

// parseConflictingNFTTables extracts "<family> <name>" entries from `nft list tables` output
// that belong to known competing transparent-proxy plugins (excluding approuted and system tables).
func parseConflictingNFTTables(out string) []string {
	seen := make(map[string]struct{})
	var tables []string
	for _, raw := range strings.Split(out, "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 3 || fields[0] != "table" {
			continue
		}
		family := strings.ToLower(fields[1])
		name := fields[2]
		lower := strings.ToLower(name)
		if lower == "approuted" || lower == "fw4" || lower == "psw2_antidirect" {
			continue
		}
		if _, ok := competingNFTTableNames[lower]; !ok {
			continue
		}
		entry := family + " " + name
		if _, dup := seen[entry]; dup {
			continue
		}
		seen[entry] = struct{}{}
		tables = append(tables, entry)
	}
	sort.Strings(tables)
	return tables
}

// nftTableHasActiveProxyRules reports whether an `nft list table ...` dump contains at least one
// active transparent-proxy interception rule inside a chain block (ignoring set definitions and
// empty flushed chains).
func nftTableHasActiveProxyRules(dump string) bool {
	inChain := false
	braceDepth := 0
	for _, raw := range strings.Split(dump, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !inChain {
			if strings.HasPrefix(line, "chain ") && strings.Contains(line, "{") {
				inChain = true
				braceDepth = strings.Count(line, "{") - strings.Count(line, "}")
				if braceDepth <= 0 {
					inChain = false
				}
			}
			continue
		}
		// Inside a chain block: look for active interception directives before closing brace.
		if !strings.HasPrefix(line, "type ") {
			if strings.Contains(line, "tproxy ") ||
				strings.Contains(line, "redirect to :") ||
				strings.Contains(line, "meta mark set") ||
				strings.Contains(line, " mark set ") {
				return true
			}
		}
		braceDepth += strings.Count(line, "{") - strings.Count(line, "}")
		if braceDepth <= 0 {
			inChain = false
			braceDepth = 0
		}
	}
	return false
}

// classifyProxyProcess checks a process command line (argv joined by NUL or spaces) and returns
// a friendly label if it belongs to a competing router proxy plugin or core binary.
func classifyProxyProcess(cmdline string) (string, bool) {
	trimmed := strings.TrimSpace(strings.ReplaceAll(cmdline, "\x00", " "))
	if trimmed == "" {
		return "", false
	}
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "approuted") || strings.Contains(lower, "tailscaled") {
		return "", false
	}
	switch {
	case strings.Contains(lower, "/passwall2/") || strings.Contains(lower, "passwall2"):
		return "PassWall2", true
	case strings.Contains(lower, "/passwall/") || strings.Contains(lower, "passwall"):
		return "PassWall", true
	case strings.Contains(lower, "/openclash/") || strings.Contains(lower, "openclash"):
		return "OpenClash", true
	case strings.Contains(lower, "/homeproxy/") || strings.Contains(lower, "homeproxy"):
		return "HomeProxy", true
	case strings.Contains(lower, "/nikki/") || strings.Contains(lower, "nikki"):
		return "Nikki", true
	case strings.Contains(lower, "/shellcrash/") || strings.Contains(lower, "/shellclash/"):
		return "ShellCrash", true
	}

	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return "", false
	}
	base := strings.ToLower(filepath.Base(fields[0]))
	switch base {
	case "sing-box", "mihomo", "clash", "clash-meta", "xray", "v2ray", "dae", "daed":
		return base, true
	}
	return "", false
}

// evaluateConflicts computes the 3-tier conflict status and whether emergency local UDP capping
// should be engaged. Returns (status, emergencyLocalCap) where 0 means restore default cap.
func evaluateConflicts(activeTables, processes []string, localActive int, recentDrops bool, now time.Time) (ConflictStatus, int) {
	st := ConflictStatus{
		Severity:     "none",
		ActiveTables: activeTables,
		Processes:    processes,
		CheckedAt:    now.Unix(),
	}
	if len(activeTables) > 0 {
		st.Severity = "critical"
		st.Summary = fmt.Sprintf("检测到冲突的透明代理防火墙规则（%s），请停用其他代理插件以避免回环或端口耗尽", strings.Join(activeTables, "、"))
		if localActive >= conflictLocalSurgeThreshold || recentDrops {
			st.ProtectionActive = true
			st.Summary += fmt.Sprintf("；检测到本机 UDP 异常活跃，已临时收紧本机 UDP 会话上限至 %d", conflictEmergencyLocalCap)
			return st, conflictEmergencyLocalCap
		}
		return st, 0
	}
	if len(processes) > 0 {
		st.Severity = "warning"
		st.Summary = fmt.Sprintf("检测到其他代理进程正在运行（%s），请确认未同时启用透明代理", strings.Join(processes, "、"))
		return st, 0
	}
	return st, 0
}

type conflictProbeFn func(ctx context.Context) (activeTables []string, processes []string, err error)

// ConflictMonitor periodically inspects the router (read-only) for competing transparent proxy
// rules or processes, publishes status for /metrics + Web UI alerts, and engages emergency local
// UDP session throttling when a critical rule conflict coincides with local UDP surge.
type ConflictMonitor struct {
	interval   time.Duration
	udpStats   func() TProxyUDPStatsSnapshot
	onLocalCap func(int)
	probe      conflictProbeFn
	now        func() time.Time
	logger     *log.Logger

	mu          sync.Mutex
	ctx         context.Context
	cancel      context.CancelFunc
	status      ConflictStatus
	lastCap     int
	lastLogAt   time.Time
	previousUDP TProxyUDPStatsSnapshot
	sampled     bool
}

func NewConflictMonitor(interval time.Duration, udpStats func() TProxyUDPStatsSnapshot, onLocalCap func(int), logger *log.Logger) *ConflictMonitor {
	if interval <= 0 {
		interval = conflictDefaultInterval
	}
	if logger == nil {
		logger = log.Default()
	}
	return &ConflictMonitor{
		interval:   interval,
		udpStats:   udpStats,
		onLocalCap: onLocalCap,
		probe:      probeSystemConflicts,
		now:        time.Now,
		logger:     logger,
		status:     ConflictStatus{Severity: "none"},
	}
}

func (m *ConflictMonitor) Start() {
	m.mu.Lock()
	if m.cancel != nil {
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.ctx, m.cancel = ctx, cancel
	m.sampled = false
	m.mu.Unlock()

	go m.loop(ctx)
}

func (m *ConflictMonitor) Close() {
	m.mu.Lock()
	cancel := m.cancel
	m.cancel = nil
	prevCap := m.lastCap
	m.lastCap = 0
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if prevCap != 0 && m.onLocalCap != nil {
		m.onLocalCap(0)
	}
}

func (m *ConflictMonitor) Status() ConflictStatus {
	m.mu.Lock()
	st := m.status
	if len(st.ActiveTables) > 0 {
		st.ActiveTables = append([]string(nil), st.ActiveTables...)
	}
	if len(st.Processes) > 0 {
		st.Processes = append([]string(nil), st.Processes...)
	}
	m.mu.Unlock()
	return st
}

func (m *ConflictMonitor) loop(ctx context.Context) {
	m.checkOnce(ctx)
	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.checkOnce(ctx)
		}
	}
}

func (m *ConflictMonitor) checkOnce(ctx context.Context) {
	tables, procs, err := m.probe(ctx)
	var udp TProxyUDPStatsSnapshot
	if m.udpStats != nil {
		udp = m.udpStats()
	}
	now := m.now()

	var (
		capChanged bool
		logMsg     string
	)
	m.mu.Lock()
	if ctx.Err() != nil {
		m.mu.Unlock()
		return
	}
	prev := m.status
	// Compare successive samples, including clean intervals. Never treat
	// counters from before startup or an earlier conflict as a fresh surge.
	recent := m.sampled && (udp.RejectedLocal > m.previousUDP.RejectedLocal || udp.LoopbackDropped > m.previousUDP.LoopbackDropped)
	m.previousUDP, m.sampled = udp, true
	if err != nil {
		// A failed nft query cannot prove that the previous rules went away.
		tables = prev.ActiveTables
	}
	next, wantCap := evaluateConflicts(tables, procs, udp.LocalActive, recent, now)
	if err != nil {
		next.ProbeFailed = true
		if prev.ProtectionActive {
			next.ProtectionActive, wantCap = true, m.lastCap
		}
		if next.Severity == "none" {
			next.Severity = "warning"
		}
		next.Summary = "无法检查 nftables，防火墙冲突状态待确认。"
		if next.ProtectionActive {
			next.Summary += "本机 UDP 会话保护仍在生效。"
		}
	}
	m.status = next
	if wantCap != m.lastCap {
		m.lastCap = wantCap
		capChanged = true
	}
	changed := prev.ProbeFailed != next.ProbeFailed || prev.Severity != next.Severity ||
		!slices.Equal(prev.ActiveTables, next.ActiveTables) ||
		!slices.Equal(prev.Processes, next.Processes) ||
		prev.ProtectionActive != next.ProtectionActive

	switch {
	case next.Severity == "none" && prev.Severity != "none":
		logMsg = "[conflict] competing proxy conflict cleared"
		m.lastLogAt = now
	case next.Severity != "none" && (changed || (next.Severity == "critical" && now.Sub(m.lastLogAt) >= conflictRemindInterval)):
		logMsg = fmt.Sprintf("[conflict] severity=%s tables=%v processes=%v protection=%v nftError=%v",
			next.Severity, next.ActiveTables, next.Processes, next.ProtectionActive, err)
		m.lastLogAt = now
	}
	m.mu.Unlock()

	if capChanged && m.onLocalCap != nil {
		m.onLocalCap(wantCap)
	}
	if logMsg != "" && m.logger != nil {
		m.logger.Println(logMsg)
	}
}
