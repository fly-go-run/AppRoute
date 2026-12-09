package engine

import (
	"encoding/json"
	"fmt"
	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2N "github.com/fly-go-run/AppRoute/V2/node"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The capability summary has the right counts, and nothing of the nodes' names, servers, credentials or settings.

// summaryNodes is a mixed set: each protocol V2 has, with some nodes served and some unavailable due to named options. Every
// value that identifies a node is in secretWords.
func summaryNodes() []map[string]any {
	name := func(m map[string]any, n string) map[string]any { m["name"] = n; return m }
	return []map[string]any{
		name(vlessMapping(nil), "Secret-V1"),
		name(vlessMapping(map[string]any{"network": "ws", "reality-opts": nil, "ws-opts": map[string]any{"path": "/secret-path"}}), "Secret-V2"),
		name(vlessMapping(map[string]any{"network": "grpc", "grpc-opts": map[string]any{"grpc-service-name": "secret-grpc"}}), "Secret-V3"),
		name(vlessMapping(map[string]any{"ech-opts": map[string]any{"enable": true}}), "Secret-V4"),
		name(hy2Mapping(nil), "Secret-H1"),
		name(hy2Mapping(map[string]any{"cwnd": 32, "udp-mtu": 1300}), "Secret-H2"),
		name(tuicMapping(nil), "Secret-T1"),
		name(tuicMapping(map[string]any{"congestion-controller": "new_reno"}), "Secret-T2"),
		name(anytlsMapping(nil), "Secret-A1"),
		name(anytlsMapping(map[string]any{"ech-opts": map[string]any{"enable": true}}), "Secret-A2"),
		name(proxyNodeMapping("socks5", nil), "Secret-S1"),
		name(proxyNodeMapping("http", nil), "Secret-P1"),
		name(proxyNodeMapping("http", map[string]any{"name-cert-verify": "secret-verify.example.com"}), "Secret-P2"),
		name(ssMapping(nil), "Secret-SS1"),
		name(trojanMapping(nil), "Secret-TR1"),
		name(vmessMapping(nil), "Secret-VM1"),
	}
}

var secretWords = []string{
	"Secret-", "secret-", "example.com", "b831381d-6324-4d53-ad4f-8cda48b30811", tuicTestUUID, "fKPnbtIiqMqqs2UQ0BZqAzP6mKSvG3ZZ2s1iMWwLDgM",
	"abcd1234", "://", "443", "1080", "8388",
}

// summaryDefs reads the mappings the way a node source does.
func summaryDefs(t *testing.T, maps []map[string]any) []V2N.Def {
	t.Helper()
	var defs []V2N.Def
	for _, m := range maps {
		defs = append(defs, defOf(t, m))
	}
	return defs
}

func parseSummaryNodes(t *testing.T, defs []V2N.Def) map[string]V2X.Exit {
	proxies := map[string]V2X.Exit{}
	for _, def := range defs {
		n, err := newNativeNode(def)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close() })
		proxies[n.Name()] = n
	}
	return proxies
}

func TestV2SummaryCountsNodesAndOptionsAndLeaksNothing(t *testing.T) {
	defs := summaryDefs(t, summaryNodes())
	r := buildV2Report("apply", defs, parseSummaryNodes(t, defs))
	line := r.String()
	t.Log(line)

	want := "[V2] summary (apply) nodes: " +
		"anytls v2=1 unavailable=1 [ech-opts=1]; " +
		"http v2=1 unavailable=1 [name-cert-verify=1]; " +
		"hysteria2 v2=1 unavailable=1 [cwnd=1 udp-mtu=1]; " +
		"socks5 v2=1 unavailable=0; " +
		"ss v2=1 unavailable=0; " +
		"trojan v2=1 unavailable=0; " +
		"tuic v2=1 unavailable=1 [congestion-controller=1]; " +
		// ws is V2's since R8b; a ws node with a Vision flow is unavailable.
		"vless v2=1 unavailable=3 [ech-opts=1 flow=1 network=1]; " +
		"vmess v2=1 unavailable=0 | groups: none | fakeip=off"
	if !strings.HasPrefix(line, want) {
		t.Fatalf("summary\n got: %s\nwant: %s...", line, want)
	}
	if strings.Contains(line, "\n") {
		t.Fatalf("the summary is one line: %q", line)
	}
	for _, w := range secretWords {
		if strings.Contains(line, w) {
			t.Errorf("the summary holds %q", w)
		}
	}
}

// A node V2 declines without naming an option (a value it cannot take) is counted as "other", and a type that is not in the
// closed list is "other" too, whatever the subscription called it.
func TestV2SummaryUnnamedFallbacksAndUnknownTypes(t *testing.T) {
	bad := proxyNodeMapping("socks5", nil)
	bad["name"] = "Secret-Bad"
	good := proxyNodeMapping("socks5", nil)
	good["name"] = "Secret-Good"
	// V2 serves only what it reads; a valid definition absent from the live table is unavailable. (A definition the reader
	// refused never reaches the summary: a type outside the closed list is "other" with no option to name.)
	goodDef, badDef := defOf(t, good), defOf(t, bad)
	proxies := parseSummaryNodes(t, []V2N.Def{goodDef})
	r := buildV2Report("start", []V2N.Def{goodDef, badDef, {Name: "Secret-X", Type: "secret-protocol://token"}}, proxies)
	line := r.String()
	for _, want := range []string{"other v2=0 unavailable=1 [other=1]", "socks5 v2=1 unavailable=1 [other=1]"} {
		if !strings.Contains(line, want) {
			t.Errorf("missing %q in %s", want, line)
		}
	}
	for _, w := range []string{"Secret", "token", "://"} {
		if strings.Contains(line, w) {
			t.Errorf("the summary holds %q: %s", w, line)
		}
	}
	wg := defOf(t, map[string]any{"name": "Secret-WG", "type": "wireguard", "server": "wg.example.com", "port": 51820})
	if got := buildV2Report("start", []V2N.Def{wg}, nil).String(); !strings.Contains(got, "wireguard v2=0 unavailable=1 [type=1]") {
		t.Errorf("a type with no V2 outbound: %s", got)
	}
}

// A real start and an apply publish the line: nodes, groups and the file next to the crash log.
func TestV2SummaryIsLoggedAfterStartAndApply(t *testing.T) {
	lastSummary.Store(nil)
	prof := Profile{Groups: []ProfileGroup{
		{Name: "R9Pick", Type: "select", Members: []string{"A", "DIRECT"}},
		{Name: "R9Auto", Type: "url-test", Members: []string{"A"}, Interval: 3600},
	}}
	startR1Core(t, socksLink(freePort(t), "A"), "MATCH,R9Pick", prof)
	home := testHome(t)

	start := lastSummaryText(t)
	// 节点选择 and R9Pick; 自动选择 and R9Auto. GLOBAL is the controller's list and is not counted.
	for _, want := range []string{
		"summary (start)", "socks5 v2=1 unavailable=0",
		"select v2=2 unavailable=0", "url-test v2=2 unavailable=0",
	} {
		if !strings.Contains(start, want) {
			t.Errorf("start summary lacks %q: %s", want, start)
		}
	}
	if strings.Contains(start, "GLOBAL") || strings.Contains(start, "R9") || strings.Contains(start, "127.0.0.1") {
		t.Errorf("start summary holds a name or an address: %s", start)
	}
	data, err := os.ReadFile(filepath.Join(home, v2SummaryFile))
	if err != nil || strings.TrimSpace(string(data)) != start {
		t.Errorf("summary file = %q (%v), want the logged line", data, err)
	}

	lastSummary.Store(nil)
	if _, err := UpdateNodes(socksLink(freePort(t), "A")); err != nil {
		t.Fatalf("update nodes: %v", err)
	}
	if got := lastSummaryText(t); !strings.Contains(got, "summary (apply)") || !strings.Contains(got, "socks5 v2=1 unavailable=0") {
		t.Errorf("update-nodes summary: %s", got)
	}
	lastSummary.Store(nil)
	if _, err := Reload("MATCH,DIRECT"); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := lastSummaryText(t); !strings.Contains(got, "summary (apply)") {
		t.Errorf("reload summary: %s", got)
	}
}

func lastSummaryText(t *testing.T) string {
	t.Helper()
	p := lastSummary.Load()
	if p == nil {
		t.Fatal("no summary was logged")
	}
	return *p
}

// The extension's status query carries the line of the last start or apply, as the one field "v2", and only while running.
func TestStatusCarriesTheV2SummaryAndLeaksNothing(t *testing.T) {
	nodePort := freePort(t)
	startR1Core(t, socksLink(nodePort, "Secret-Status-Node"), "MATCH,DIRECT", Profile{})
	status := func() map[string]any {
		var out map[string]any
		if err := json.Unmarshal([]byte(Status()), &out); err != nil {
			t.Fatalf("status is not JSON: %v", err)
		}
		return out
	}

	line, _ := status()["v2"].(string)
	if !strings.Contains(line, "summary (start)") || !strings.Contains(line, "socks5 v2=1 unavailable=0") {
		t.Fatalf("status v2 after Start: %q", line)
	}
	if line != lastSummaryText(t) {
		t.Errorf("status v2 = %q, want the logged line %q", line, lastSummaryText(t))
	}
	for _, w := range []string{"Secret", "Status-Node", "127.0.0.1", "://", fmt.Sprint(nodePort), "test-secret"} {
		if strings.Contains(line, w) {
			t.Errorf("status v2 holds %q: %s", w, line)
		}
	}

	if _, err := UpdateNodes(socksLink(nodePort, "Secret-Status-Node")); err != nil {
		t.Fatalf("update nodes: %v", err)
	}
	if got, _ := status()["v2"].(string); !strings.Contains(got, "summary (apply)") {
		t.Errorf("status v2 after an apply: %q", got)
	}

	Stop()
	if _, ok := status()["v2"]; ok {
		t.Errorf("a stopped core reports a summary: %s", Status())
	}
}
