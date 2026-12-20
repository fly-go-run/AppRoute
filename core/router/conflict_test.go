package router

import (
	"bytes"
	"context"
	"log"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseConflictingNFTTables(t *testing.T) {
	out := strings.Join([]string{
		"table inet fw4",
		"table ip filter",
		"table ip nat",
		"table ip mangle",
		"table inet passwall2",
		"table inet psw2_antidirect",
		"table inet approuted",
		"table inet openclash",
	}, "\n")

	got := parseConflictingNFTTables(out)
	want := []string{"inet openclash", "inet passwall2"}
	if !slices.Equal(got, want) {
		t.Fatalf("parseConflictingNFTTables = %v, want %v", got, want)
	}
}

func TestNFTTableHasActiveProxyRules(t *testing.T) {
	// Stopped PassWall2 leaves sets and empty chains — must NOT trigger critical conflict.
	flushed := `table inet passwall2 {
	set psw2_rulenode_CN {
		type ipv4_addr
		elements = { 1.1.8.0/24 }
	}
	chain dstnat {
		type nat hook prerouting priority dstnat - 1; policy accept;
	}
	chain mangle_output {
		type route hook output priority mangle - 1; policy accept;
	}
}`
	if nftTableHasActiveProxyRules(flushed) {
		t.Fatal("flushed table with only sets and empty chains must not be treated as active")
	}

	activeTProxy := `table inet passwall2 {
	chain mangle_prerouting {
		type filter hook prerouting priority mangle - 1; policy accept;
		ip protocol udp meta mark 0x50005732 tproxy ip to :2001
	}
}`
	if !nftTableHasActiveProxyRules(activeTProxy) {
		t.Fatal("active tproxy chain must be detected")
	}

	activeRedirect := `table inet openclash {
	chain dstnat {
		type nat hook prerouting priority dstnat; policy accept;
		ip protocol tcp redirect to :7892
	}
}`
	if !nftTableHasActiveProxyRules(activeRedirect) {
		t.Fatal("active redirect chain must be detected")
	}

	activeMark := `table inet passwall2 {
	chain PSW2_RULE {
		meta l4proto udp ct state { related, new } meta mark set 0x50005732
	}
}`
	if !nftTableHasActiveProxyRules(activeMark) {
		t.Fatal("active mark-rewriting chain must be detected")
	}
}

func TestClassifyProxyProcess(t *testing.T) {
	cases := []struct {
		cmd  string
		want string
		ok   bool
	}{
		{"/usr/bin/approuted\x00-config\x00/etc/approuted/config.yaml", "", false},
		{"/bin/sh\x00/usr/share/approuted/approuted-run.sh", "", false},
		{"/usr/sbin/tailscaled\x00--port\x0041641", "", false},
		{"/usr/sbin/dnsmasq\x00-C\x00/var/etc/dnsmasq.conf.cfg01411c", "", false},
		{"/tmp/etc/passwall2/bin/sing-box\x00run\x00-c\x00/tmp/etc/passwall2/acl/acl_default.json", "PassWall2", true},
		{"/bin/sh\x00/usr/share/passwall2/monitor.sh", "PassWall2", true},
		{"/etc/openclash/core/clash_meta\x00-d\x00/etc/openclash", "OpenClash", true},
		{"/usr/bin/sing-box\x00run\x00-c\x00/etc/sing-box/config.json", "sing-box", true},
		{"/usr/bin/mihomo\x00-d\x00/etc/mihomo", "mihomo", true},
	}
	for _, tc := range cases {
		got, ok := classifyProxyProcess(tc.cmd)
		if ok != tc.ok || got != tc.want {
			t.Errorf("classifyProxyProcess(%q) = (%q, %v), want (%q, %v)", tc.cmd, got, ok, tc.want, tc.ok)
		}
	}
}

func TestConflictMonitorThreeTierAndEmergencyCap(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var (
		tables   []string
		procs    []string
		udpStats TProxyUDPStatsSnapshot
		capCalls []int
		logBuf   bytes.Buffer
	)

	mon := NewConflictMonitor(
		time.Minute,
		func() TProxyUDPStatsSnapshot { return udpStats },
		func(limit int) { capCalls = append(capCalls, limit) },
		log.New(&logBuf, "", 0),
	)
	mon.now = func() time.Time { return now }
	mon.probe = func(context.Context) ([]string, []string, error) { return tables, procs, nil }

	// 1. Healthy baseline.
	mon.checkOnce(context.Background())
	if st := mon.Status(); st.Severity != "none" || st.ProtectionActive {
		t.Fatalf("baseline = %+v, want none", st)
	}
	if len(capCalls) != 0 {
		t.Fatalf("unexpected cap change on clean baseline: %v", capCalls)
	}

	// 2. Tier 1: Competing process only -> warning, no emergency cap.
	procs = []string{"PassWall2"}
	mon.checkOnce(context.Background())
	if st := mon.Status(); st.Severity != "warning" || st.ProtectionActive {
		t.Fatalf("process-only = %+v, want warning without protection", st)
	}
	if len(capCalls) != 0 {
		t.Fatalf("process-only must not engage emergency cap: %v", capCalls)
	}

	// 3. Tier 2: Active nftables rules without local UDP surge -> critical alert, normal cap.
	tables = []string{"inet passwall2"}
	udpStats = TProxyUDPStatsSnapshot{LocalActive: 4}
	mon.checkOnce(context.Background())
	if st := mon.Status(); st.Severity != "critical" || st.ProtectionActive {
		t.Fatalf("critical without surge = %+v, want critical without protection", st)
	}
	if len(capCalls) != 0 {
		t.Fatalf("critical without surge must not tighten cap yet: %v", capCalls)
	}

	// 4. Tier 3: Active nftables rules + local UDP surge -> emergency cap engaged.
	udpStats = TProxyUDPStatsSnapshot{LocalActive: conflictLocalSurgeThreshold}
	mon.checkOnce(context.Background())
	if st := mon.Status(); st.Severity != "critical" || !st.ProtectionActive {
		t.Fatalf("critical with surge = %+v, want protection active", st)
	}
	if !slices.Equal(capCalls, []int{conflictEmergencyLocalCap}) {
		t.Fatalf("capCalls = %v, want [%d]", capCalls, conflictEmergencyLocalCap)
	}

	// 5. Conflict resolved -> severity returns to none and emergency cap is released (0).
	tables, procs = nil, nil
	mon.checkOnce(context.Background())
	if st := mon.Status(); st.Severity != "none" || st.ProtectionActive {
		t.Fatalf("resolved = %+v, want none", st)
	}
	if !slices.Equal(capCalls, []int{conflictEmergencyLocalCap, 0}) {
		t.Fatalf("capCalls after clear = %v, want [%d, 0]", capCalls, conflictEmergencyLocalCap)
	}
	if !strings.Contains(logBuf.String(), "competing proxy conflict cleared") {
		t.Fatalf("expected clear log line, got: %q", logBuf.String())
	}
}

func TestConflictCounterWindowAndFailedProbe(t *testing.T) {
	udp := TProxyUDPStatsSnapshot{LocalActive: 2, LoopbackDropped: 10, RejectedLocal: 5}
	limit := 0
	mon := NewConflictMonitor(0, func() TProxyUDPStatsSnapshot { return udp }, func(n int) { limit = n }, log.New(&bytes.Buffer{}, "", 0))
	var err error
	tables := []string{"inet passwall2"}
	mon.probe = func(context.Context) ([]string, []string, error) { return tables, nil, err }
	check := func(severity string, cap int) {
		t.Helper()
		mon.checkOnce(context.Background())
		s := mon.Status()
		if s.Severity != severity || s.ProbeFailed != (err != nil) || limit != cap || s.ProtectionActive != (cap > 0) {
			t.Fatalf("status=%+v limit=%d", s, limit)
		}
	}
	check("critical", 0)
	udp.LoopbackDropped++
	check("critical", 16)
	tables = nil
	err = context.DeadlineExceeded
	check("critical", 16)
	check("critical", 16)
	err = nil
	tables = []string{"inet passwall2"}
	check("critical", 0)
	udp.RejectedLocal++
	check("critical", 16)
	tables = nil
	check("none", 0)
	err = context.DeadlineExceeded
	check("warning", 0)
	err = nil
	check("none", 0)
}
