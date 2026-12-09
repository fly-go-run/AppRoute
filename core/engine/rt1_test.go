package engine

import (
	"sync"
	"sync/atomic"
	"testing"
)

// RT1 (docs/specs/RT1-route-preview.md): the preview says what a real flow's event would say about the outbound mode, a strict
// flow cut at DIRECT, and UDP/443 closed so the client falls back to TCP.
func TestPreviewModeStrictDirectAndQUIC(t *testing.T) {
	live, _ := socksServer(t, 0)
	rules := policyBlock("IN-USER,com.example.app,"+SelectGroup) + modeBlock("MATCH,"+SelectGroup)
	port, secret := startCoreWithLinks(t, socksLink(live, "Live"), rules)
	selectNode(t, port, secret, SelectGroup, "Live")

	// 全局: an app without a policy hits the mode's MATCH and the preview carries the mode; a policy hit does not.
	free, err := PreviewRoute("github.com", 443, "tcp", Identity{User: "com.example.free"}, 0)
	if err != nil || free.Rule != "Match" || free.Mode != ModeGlobal || free.Outcome != "proxy" || free.CandidateChain[0] != SelectGroup {
		t.Errorf("free flow: %+v %v, want the mode's MATCH through 节点选择", free, err)
	}
	pol, err := PreviewRoute("github.com", 443, "tcp", Identity{User: "com.example.app"}, 0)
	if err != nil || pol.Rule != "InUser" || pol.Mode != "" {
		t.Errorf("policy flow: %+v %v, want no mode", pol, err)
	}

	// QUIC: UDP/443 whose final policy is a proxy is closed; another port is carried; TCP/443 is not QUIC.
	if q, _ := PreviewRoute("github.com", 443, "udp", Identity{User: "com.example.free"}, 0); q.Outcome != "quic-blocked" {
		t.Errorf("udp/443: %+v, want quic-blocked", q)
	}
	if q, _ := PreviewRoute("github.com", 443, "tcp", Identity{User: "com.example.free"}, 0); q.Outcome != "proxy" {
		t.Errorf("tcp/443: %+v, want proxy", q)
	}

	// 节点选择 set to DIRECT by hand: a strict flow is refused, a non-strict one goes direct, and the local network is exempt.
	selectNode(t, port, secret, SelectGroup, "DIRECT")
	s, err := PreviewRoute("github.com", 443, "tcp", Identity{User: "com.example.app"}, FlagStrict)
	if err != nil || s.Outcome != "strict-direct" || s.Rule != "InUser" {
		t.Errorf("strict: %+v %v, want strict-direct", s, err)
	}
	if n, _ := PreviewRoute("github.com", 443, "tcp", Identity{User: "com.example.app"}, 0); n.Outcome != "direct" {
		t.Errorf("non-strict: %+v, want direct", n)
	}
	if l, _ := PreviewRoute("192.168.1.1", 443, "tcp", Identity{User: "com.example.app"}, FlagStrict); l.Outcome != "direct" || l.Rule != "AND" {
		t.Errorf("local network: %+v, want direct via the built-in block", l)
	}
}

// An empty identity (the preview's 其他应用) is matched by no per-app rule, whatever the rules say.
func TestPreviewWithoutIdentityMatchesNoPerAppRule(t *testing.T) {
	rules := "PROCESS-PATH-WILDCARD,/usr/local/bin/*,REJECT\nPROCESS-NAME,tool,REJECT\nIN-USER,com.approute.preview.other,REJECT\nMATCH,DIRECT"
	startCore(t, rules)
	p, err := PreviewRoute("github.com", 443, "tcp", Identity{}, 0)
	if err != nil || p.Rule != "Match" || p.Outcome != "direct" {
		t.Errorf("empty identity: %+v %v, want the final MATCH", p, err)
	}
	// The same rules do match a real tool, so the test would notice a rule that stopped working.
	q, err := PreviewRoute("github.com", 443, "tcp", Identity{Process: "tool", ProcessPath: "/usr/local/bin/tool"}, 0)
	if err != nil || q.Outcome != "reject" {
		t.Errorf("tool: %+v %v, want reject", q, err)
	}
}

// A preview in the extension's background queue can overlap a core restart or an apply: it must either answer or fail, never read
// the tables a start replaces while it replaces them (run with -race).
func TestPreviewDuringRestartAndReload(t *testing.T) {
	rules := "DOMAIN-SUFFIX,example.test,DIRECT\nMATCH,DIRECT"
	port, secret := freePort(t), "test-secret"
	opts := Options{HomeDir: homeDir, ShareLinks: testLinks, Rules: rules, ControllerPort: port, ControllerSecret: secret}
	if _, err := Start(opts); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(Stop)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var answered, refused atomic.Int32
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := PreviewRoute("a.example.test", 443, "tcp", Identity{User: "com.example.app"}, 0); err != nil {
					refused.Add(1)
				} else {
					answered.Add(1)
				}
			}
		}()
	}
	for i := 0; i < 3; i++ {
		if _, err := Reload(rules); err != nil {
			t.Error(err)
		}
		Stop()
		opts.ControllerPort = freePort(t)
		if _, err := Start(opts); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
	if answered.Load() == 0 {
		t.Errorf("no preview was answered (%d refused)", refused.Load())
	}
	// Idle again: a preview works.
	if p, err := PreviewRoute("a.example.test", 443, "tcp", Identity{}, 0); err != nil || p.Outcome != "direct" {
		t.Errorf("after the restarts: %+v %v", p, err)
	}
}
