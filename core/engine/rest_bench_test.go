package engine

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"testing"
	"time"
)

// A rough check of how fast the controller answers /proxies and /connections: fixed rounds, one
// keep-alive client, 50 nodes and 2000 connections in the registry. Off unless APPROUTE_REST_BENCH=1.
func TestRESTRough(t *testing.T) {
	if os.Getenv("APPROUTE_REST_BENCH") == "" {
		t.Skip("set APPROUTE_REST_BENCH=1")
	}
	var links []string
	var members []string
	for i := 0; i < 50; i++ {
		name := fmt.Sprintf("node-%02d", i)
		links = append(links, socksLink(freePort(t), name))
		members = append(members, name)
	}
	prof := Profile{Groups: []ProfileGroup{
		{Name: "Pick", Type: "select", Members: append([]string{"DIRECT"}, members...)},
		{Name: "Quick", Type: "url-test", Members: members, Interval: 3600},
		{Name: "Spare", Type: "fallback", Members: members, Interval: 3600},
	}}
	port, secret := startProfile(t, Options{ShareLinks: strings.Join(links, "\n"), Rules: "MATCH,Pick", Profile: profileJSON(t, prof)})
	var trackers []interface{ Close() error }
	for i := 0; i < 2000; i++ {
		tr := theConns.Join(ConnInfo{
			Network: "tcp", Start: time.Now(), SrcPort: uint16(20000 + i), Host: fmt.Sprintf("host-%d.example.com", i), DstPort: 443,
			Rule: "DomainSuffix", RulePayload: "example.com", Chain: []string{"Pick", "node-01"},
		}, func() net.Addr { return nil }, func() {})
		tr.AddUp(1000)
		tr.AddDown(50000)
		trackers = append(trackers, tr)
	}
	t.Cleanup(func() {
		for _, tr := range trackers {
			_ = tr.Close()
		}
	})
	client := &http.Client{Timeout: 10 * time.Second}
	measure := func(path string, rounds int) {
		var times []time.Duration
		size := 0
		for i := 0; i < rounds+10; i++ {
			req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d%s", port, path), nil)
			req.Header.Set("Authorization", "Bearer "+secret)
			start := time.Now()
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Fatalf("%s: %d", path, resp.StatusCode)
			}
			if i >= 10 { // warm-up
				times = append(times, time.Since(start))
			}
			size = len(body)
		}
		sort.Slice(times, func(a, b int) bool { return times[a] < times[b] })
		t.Logf("%-14s %6d bytes  p50 %-10v p95 %-10v min %v", path, size, times[len(times)/2], times[len(times)*95/100], times[0])
	}
	for round := 0; round < 3; round++ {
		measure("/proxies", 200)
		measure("/connections", 100)
	}
}
