package engine

import (
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// DG1 (docs/specs/DG1-diagnose.md): the diagnosis walks the route of an app and names the step that failed, never falls back to
// DIRECT, dials nothing when the policy closes the flow, and leaves no event, tracker or count behind.

// headServer answers every request with status and counts the connections it accepted.
func headServer(t *testing.T, status int, tlsServer bool) (port int, accepted *atomic.Int32, methods *atomic.Value) {
	t.Helper()
	accepted, methods = new(atomic.Int32), new(atomic.Value)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods.Store(r.Method + " " + r.Host)
		w.WriteHeader(status)
	})
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			accepted.Add(1)
		}
	}
	if tlsServer {
		srv.StartTLS()
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		old := diagRootCAs
		diagRootCAs = pool
		t.Cleanup(func() { diagRootCAs = old })
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	_, p, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ = strconv.Atoi(p)
	return port, accepted, methods
}

// shortDiag shortens the timeouts and restores them at the end.
func shortDiag(t *testing.T) {
	t.Helper()
	oldStep, oldWait := diagStepTimeout, diagSilenceWait
	diagStepTimeout, diagSilenceWait = 600*time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { diagStepTimeout, diagSilenceWait = oldStep, oldWait })
}

// diagnoseTCP: one diagnosis as the extension asks it.
func diagnoseTCP(t *testing.T, host string, port int, id Identity, flags Flags) Diagnosis {
	t.Helper()
	d, err := Diagnose(host, uint16(port), id, flags, 0)
	if err != nil {
		t.Fatalf("Diagnose(%s:%d): %v", host, port, err)
	}
	return d
}

func stepsOf(d Diagnosis) string {
	parts := make([]string, len(d.Steps))
	for i, s := range d.Steps {
		parts[i] = s.Step + ":" + s.Outcome
	}
	return strings.Join(parts, " ")
}

func TestDiagnoseDirectTargetAnswers(t *testing.T) {
	shortDiag(t)
	startCore(t, "MATCH,DIRECT")
	port, accepted, methods := headServer(t, http.StatusForbidden, false)
	oldPlain := diagPlainPort
	diagPlainPort = uint16(port)
	t.Cleanup(func() { diagPlainPort = oldPlain })

	// Any HTTP answer counts, a 403 included; the status is the detail. An IP literal needs no lookup.
	d := diagnoseTCP(t, "127.0.0.1", port, Identity{}, 0)
	if got := stepsOf(d); got != "target:ok" || d.Steps[0].Detail != "403" || d.Steps[0].Ms < 1 {
		t.Fatalf("steps %s %+v, want target:ok with 403", got, d.Steps)
	}
	if d.Outcome != "direct" || d.Rule != "Match" {
		t.Errorf("route %+v, want the final MATCH to DIRECT", d.RoutePreview)
	}
	if m, _ := methods.Load().(string); !strings.HasPrefix(m, "HEAD ") || accepted.Load() != 1 {
		t.Errorf("server saw %q over %d connections, want one HEAD", m, accepted.Load())
	}

	// A name is looked up first, with the resolver direct dials use.
	d = diagnoseTCP(t, "localhost", port, Identity{}, 0)
	if len(d.Steps) < 1 || d.Steps[0].Step != DiagStepDNS || d.Steps[0].Outcome != DiagOK || d.Steps[0].Ms < 1 {
		t.Errorf("steps %s, want a dns step first", stepsOf(d))
	}
}

func TestDiagnoseServerError(t *testing.T) {
	shortDiag(t)
	startCore(t, "MATCH,DIRECT")
	port, _, _ := headServer(t, http.StatusServiceUnavailable, false)
	diagPlainPort = uint16(port)
	t.Cleanup(func() { diagPlainPort = 80 })
	d := diagnoseTCP(t, "127.0.0.1", port, Identity{}, 0)
	if got := stepsOf(d); got != "target:http5xx" || d.Steps[0].Detail != "503" {
		t.Errorf("steps %s %+v, want target:http5xx 503", got, d.Steps)
	}
}

func TestDiagnoseTLSHandshakeAndName(t *testing.T) {
	shortDiag(t)
	startCore(t, "MATCH,DIRECT")
	port, _, methods := headServer(t, http.StatusOK, true)
	diagTLSPort = uint16(port)
	t.Cleanup(func() { diagTLSPort = 443 })

	// httptest's certificate is valid for example.com and for 127.0.0.1.
	d := diagnoseTCP(t, "127.0.0.1", port, Identity{}, 0)
	if got := stepsOf(d); got != "target:ok" || d.Steps[0].Detail != "200" {
		t.Errorf("steps %s %+v, want target:ok", got, d.Steps)
	}
	if m, _ := methods.Load().(string); !strings.HasPrefix(m, "HEAD ") {
		t.Errorf("server saw %q, want a HEAD", m)
	}

	// An untrusted certificate is a TLS failure, not an answer.
	diagRootCAs = nil
	d = diagnoseTCP(t, "127.0.0.1", port, Identity{}, 0)
	if got := stepsOf(d); got != "target:tls" {
		t.Errorf("steps %s, want target:tls for an unknown certificate", got)
	}
}

func TestDiagnoseDirectFailures(t *testing.T) {
	shortDiag(t)
	startCore(t, "MATCH,DIRECT")
	// A port nobody listens on.
	closed := freePort(t)
	d := diagnoseTCP(t, "127.0.0.1", closed, Identity{}, 0)
	if got := stepsOf(d); got != "target:refused" {
		t.Errorf("closed port: steps %s, want target:refused", got)
	}
	// A name that does not exist (RFC 6761 reserves .invalid): the lookup is the answer and nothing is dialled after it.
	d = diagnoseTCP(t, "no-such-host.invalid", 443, Identity{}, 0)
	if got := stepsOf(d); got != "dns:failed" {
		t.Errorf("unknown name: steps %s, want dns:failed", got)
	}
}

func TestDiagnoseNotTheWebPort(t *testing.T) {
	shortDiag(t)
	startCore(t, "MATCH,DIRECT")
	echo, accepted := echoServer(t)
	// A port the probe does not speak: the connection is the whole check.
	d := diagnoseTCP(t, "127.0.0.1", echo, Identity{}, 0)
	if got := stepsOf(d); got != "target:ok" || d.Steps[0].Detail != "" {
		t.Errorf("steps %s, want target:ok", got)
	}
	waitFor(t, func() bool { return accepted.Load() == 1 })
}

func TestDiagnoseThroughNode(t *testing.T) {
	shortDiag(t)
	port, accepted, _ := headServer(t, http.StatusForbidden, false)
	diagPlainPort = uint16(port)
	t.Cleanup(func() { diagPlainPort = 80 })
	live, relayed := socksServer(t, port)
	rules := policyBlock("IN-USER,com.example.app,"+SelectGroup) + "MATCH,DIRECT"
	cport, secret := startCoreWithLinks(t, socksLink(live, "Live"), rules)
	selectNode(t, cport, secret, SelectGroup, "Live")
	events := collectEvents(t)

	d := diagnoseTCP(t, "127.0.0.1", port, Identity{User: "com.example.app"}, 0)
	if got := stepsOf(d); got != "dns:by-node node:ok target:ok" {
		t.Fatalf("steps %s, want dns:by-node node:ok target:ok", got)
	}
	if d.Steps[1].Ms < 1 || d.Steps[2].Detail != "403" || d.Steps[0].Ms != 0 {
		t.Errorf("steps %+v: want times on the node and target, none on the lookup the node does", d.Steps)
	}
	if d.Rule != "InUser" || d.Outcome != "proxy" || len(d.CandidateChain) != 2 || d.CandidateChain[1] != "Live" {
		t.Errorf("route %+v, want InUser through Live", d.RoutePreview)
	}
	if relayed.Load() != 1 || accepted.Load() != 1 {
		t.Errorf("relayed %d accepted %d, want the probe to go through the node once", relayed.Load(), accepted.Load())
	}

	// The probe is not a flow: no event, no tracker for today's traffic.
	time.Sleep(100 * time.Millisecond)
	if n := len(events.events); n != 0 {
		t.Errorf("%d events, want none for a probe", n)
	}
	if n := theConns.Count(); n != 0 {
		t.Errorf("%d tracked connections after a probe, want none", n)
	}

	// A closed target port: the node answered, the target refused.
	d = diagnoseTCP(t, "127.0.0.1", freePort(t), Identity{User: "com.example.app"}, 0)
	if got := stepsOf(d); got != "dns:by-node node:ok target:refused" {
		t.Errorf("closed target: steps %s, want node:ok target:refused", got)
	}
}

// A node that cannot be reached is the answer: the target is never contacted, not even directly, strict or not.
func TestDiagnoseDeadNodeNeverFallsBackToDirect(t *testing.T) {
	shortDiag(t)
	port, accepted, _ := headServer(t, http.StatusOK, false)
	diagPlainPort = uint16(port)
	t.Cleanup(func() { diagPlainPort = 80 })
	// The final MATCH is DIRECT: a fall back would succeed, which is what must not happen.
	dead := freePort(t)
	rules := policyBlock("IN-USER,com.example.app,"+SelectGroup) + "MATCH,DIRECT"
	cport, secret := startCoreWithLinks(t, socksLink(dead, "Dead"), rules)
	selectNode(t, cport, secret, SelectGroup, "Dead")

	for _, flags := range []Flags{0, FlagStrict} {
		d := diagnoseTCP(t, "127.0.0.1", port, Identity{User: "com.example.app"}, flags)
		if got := stepsOf(d); got != "dns:by-node node:unreachable" {
			t.Errorf("flags %d: steps %s, want the dead node as the answer", flags, got)
		}
	}
	if accepted.Load() != 0 {
		t.Fatalf("the target accepted %d connections, want none: a failed node must not be bypassed", accepted.Load())
	}
}

func TestDiagnoseSilentNodeTimesOut(t *testing.T) {
	shortDiag(t)
	port, accepted, _ := headServer(t, http.StatusOK, false)
	mute := new(atomic.Bool)
	mute.Store(true)
	front := gate(t, 1, mute, 0)
	rules := policyBlock("IN-USER,com.example.app,"+SelectGroup) + "MATCH,DIRECT"
	cport, secret := startCoreWithLinks(t, socksLink(front, "Silent"), rules)
	selectNode(t, cport, secret, SelectGroup, "Silent")
	d := diagnoseTCP(t, "127.0.0.1", port, Identity{User: "com.example.app"}, 0)
	if got := stepsOf(d); got != "dns:by-node node:timeout" {
		t.Errorf("steps %s, want node:timeout", got)
	}
	if accepted.Load() != 0 {
		t.Errorf("the target accepted %d connections, want none", accepted.Load())
	}
}

// The policy closes the flow before anything is dialled: 拦截, and a strict app whose group was switched to DIRECT by hand.
func TestDiagnoseClosedByPolicyDialsNothing(t *testing.T) {
	shortDiag(t)
	port, accepted, _ := headServer(t, http.StatusOK, false)
	live, relayed := socksServer(t, port)
	rules := policyBlock("IN-USER,com.example.blocked,REJECT", "IN-USER,com.example.strict,"+SelectGroup) + "MATCH,DIRECT"
	cport, secret := startCoreWithLinks(t, socksLink(live, "Live"), rules)
	selectNode(t, cport, secret, SelectGroup, "DIRECT")

	d := diagnoseTCP(t, "127.0.0.1", port, Identity{User: "com.example.blocked"}, 0)
	if d.Outcome != "reject" || len(d.Steps) != 0 {
		t.Errorf("blocked app: %s %+v, want reject without steps", d.Outcome, d.Steps)
	}
	d = diagnoseTCP(t, "127.0.0.1", port, Identity{User: "com.example.strict"}, FlagStrict)
	if d.Outcome != "strict-direct" || len(d.Steps) != 0 {
		t.Errorf("strict app on DIRECT: %s %+v, want strict-direct without steps", d.Outcome, d.Steps)
	}
	// The same app without the strict flag does go direct: the flag is what the diagnosis must carry.
	d = diagnoseTCP(t, "127.0.0.1", port, Identity{User: "com.example.strict"}, 0)
	if d.Outcome != "direct" || len(d.Steps) == 0 {
		t.Errorf("non-strict on DIRECT: %s %+v, want a direct probe", d.Outcome, d.Steps)
	}
	waitFor(t, func() bool { return accepted.Load() == 1 })
	if relayed.Load() != 0 {
		t.Errorf("relayed %d, want the non-strict probe to go direct", relayed.Load())
	}
}

// A strict flow whose group is switched to DIRECT between the match and the dial is refused by the dial itself.
func TestDiagnoseStrictRefusedAtDial(t *testing.T) {
	shortDiag(t)
	port, accepted, _ := headServer(t, http.StatusOK, false)
	live, _ := socksServer(t, port)
	rules := policyBlock("IN-USER,com.example.strict,"+SelectGroup) + "MATCH,DIRECT"
	cport, secret := startCoreWithLinks(t, socksLink(live, "Live"), rules)
	selectNode(t, cport, secret, SelectGroup, "Live")
	m, err := previewMatch("127.0.0.1", uint16(port), "tcp", Identity{User: "com.example.strict"}, FlagStrict)
	if err != nil {
		t.Fatal(err)
	}
	selectNode(t, cport, secret, SelectGroup, "DIRECT")
	d := Diagnosis{RoutePreview: m.preview, Steps: []DiagStep{}}
	d.run(t.Context(), m)
	if d.Outcome != "strict-direct" || len(d.Steps) != 0 || accepted.Load() != 0 {
		t.Errorf("%s %+v accepted %d, want the dial to refuse a strict flow at DIRECT", d.Outcome, d.Steps, accepted.Load())
	}
}

func TestDiagnoseWithoutCore(t *testing.T) {
	if _, err := Diagnose("example.com", 443, Identity{}, 0, 0); err == nil {
		t.Error("a diagnosis without a running core succeeded")
	}
	startCore(t, "MATCH,DIRECT")
	if _, err := Diagnose("", 443, Identity{}, 0, 0); err == nil {
		t.Error("a diagnosis without a destination succeeded")
	}
	if _, err := Diagnose("example.com", 443, Identity{}, FlagStrict|FlagDirect, 0); err == nil {
		t.Error("a strict direct diagnosis succeeded")
	}
}

// The 直连 app of the extension asks with the direct flag: the rules are not consulted and the probe leaves DIRECT.
func TestDiagnoseDirectFlag(t *testing.T) {
	shortDiag(t)
	port, accepted, _ := headServer(t, http.StatusOK, false)
	diagPlainPort = uint16(port)
	t.Cleanup(func() { diagPlainPort = 80 })
	live, relayed := socksServer(t, port)
	rules := policyBlock("IN-USER,com.example.app,"+SelectGroup) + "MATCH,DIRECT"
	cport, secret := startCoreWithLinks(t, socksLink(live, "Live"), rules)
	selectNode(t, cport, secret, SelectGroup, "Live")
	d := diagnoseTCP(t, "127.0.0.1", port, Identity{User: "com.example.app"}, FlagDirect)
	if d.Outcome != "direct" || stepsOf(d) != "target:ok" || accepted.Load() != 1 || relayed.Load() != 0 {
		t.Errorf("%s steps %s accepted %d relayed %d, want a direct probe", d.Outcome, stepsOf(d), accepted.Load(), relayed.Load())
	}
}

// A chained node is dialled through its entry like a real flow; a dead entry is the node step's answer, strict or not, and the
// landing server and the target are never touched.
func TestDiagnoseThroughChain(t *testing.T) {
	shortDiag(t)
	e := newChainEnv(t)
	startProfile(t, chainOpts(t, e.links("EntryA", "Landing"), chainRules("Landing"),
		Profile{Chains: []ProfileChain{{Node: "Landing", Via: "EntryA"}}}))
	settle()
	entry0, relay0 := e.entryAAccepted.Load(), e.landingRelayed.Load()
	d := diagnoseTCP(t, "127.0.0.1", e.echo, Identity{Process: "p", User: chainApp}, FlagStrict)
	if got := stepsOf(d); got != "dns:by-node node:ok target:ok" {
		t.Fatalf("steps %s, want dns:by-node node:ok target:ok", got)
	}
	if e.entryAAccepted.Load()-entry0 != 1 || e.landingRelayed.Load()-relay0 != 1 {
		t.Errorf("entry accepted %d, landing relayed %d, want the probe through both", e.entryAAccepted.Load()-entry0, e.landingRelayed.Load()-relay0)
	}
}

func TestDiagnoseDeadEntryOfAChain(t *testing.T) {
	shortDiag(t)
	e := newChainEnv(t)
	dead := freePort(t)
	startProfile(t, chainOpts(t, socksLink(dead, "Dead")+"\n"+e.links("Landing"), chainRules("Landing"),
		Profile{Chains: []ProfileChain{{Node: "Landing", Via: "Dead"}}}))
	settle()
	land0, echo0 := e.landingAccepted.Load(), e.echoAccepted.Load()
	for _, flags := range []Flags{0, FlagStrict} {
		d := diagnoseTCP(t, "127.0.0.1", e.echo, Identity{Process: "p", User: chainApp}, flags)
		if got := stepsOf(d); got != "dns:by-node node:unreachable" {
			t.Errorf("flags %d: steps %s, want the entry's failure as the node step", flags, got)
		}
	}
	if e.landingAccepted.Load() != land0 || e.echoAccepted.Load() != echo0 {
		t.Errorf("landing +%d, target +%d connections, want none", e.landingAccepted.Load()-land0, e.echoAccepted.Load()-echo0)
	}
}

// A non-strict app's route goes through a hidden fallback group whose last member is DIRECT. A real flow would end up there when the
// node is dead; the diagnosis dials only the node the route selects, so the answer is the node's failure and the target is never
// reached, directly or otherwise.
func TestDiagnoseThroughAFallbackGroupNeverReachesDirect(t *testing.T) {
	env := failoverNodes(t, false, policyBlock("IN-USER,com.example.fb,Flaky"+FallbackSuffix)+"MATCH,DIRECT")
	shortDiag(t)
	env.mute.Store(true) // the node is up and silent: a real flow falls through 自动选择 to DIRECT
	d := diagnoseTCP(t, "127.0.0.1", env.echo, Identity{User: "com.example.fb"}, 0)
	if d.Outcome != "proxy" || len(d.CandidateChain) < 2 || d.CandidateChain[0] != "Flaky"+FallbackSuffix {
		t.Fatalf("route %+v, want the fallback group first", d.RoutePreview)
	}
	if got := stepsOf(d); got != "dns:by-node node:timeout" {
		t.Errorf("steps %s, want the silent node as the answer", got)
	}
	time.Sleep(100 * time.Millisecond)
	if env.accepted.Load() != 0 || env.flakyRelayed.Load() != 0 {
		t.Fatalf("target accepted %d connections: the fallback reached DIRECT", env.accepted.Load())
	}
}

// A node that takes the TCP connection and never speaks (a WebSocket upgrade that waits for the first write) ends at the step's
// deadline, and the whole call at the budget it was given.
func TestDiagnoseSilentEarlyDataNodeEndsAtTheDeadline(t *testing.T) {
	shortDiag(t)
	silent := new(atomic.Bool)
	silent.Store(true)
	wsPort, _ := tap(t, 1, silent)
	link := "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:" + strconv.Itoa(wsPort) + "?security=none&type=ws&path=/&host=x&encryption=none&ed=2048#WS"
	rules := policyBlock("IN-USER,com.example.app,"+SelectGroup) + "MATCH,DIRECT"
	cport, secret := startCoreWithLinks(t, link, rules)
	selectNode(t, cport, secret, SelectGroup, "WS")
	began := time.Now()
	d := diagnoseTCP(t, "127.0.0.1", freePort(t), Identity{User: "com.example.app"}, 0)
	if got := stepsOf(d); got != "dns:by-node node:timeout" {
		t.Errorf("steps %s, want node:timeout", got)
	}
	if took := time.Since(began); took > 3*time.Second {
		t.Errorf("took %v, the step's deadline is %v", took, diagStepTimeout)
	}
	// The one budget covers matching and every step: a short total ends the node step early.
	diagStepTimeout = 10 * time.Second
	began = time.Now()
	d, err := Diagnose("127.0.0.1", uint16(freePort(t)), Identity{User: "com.example.app"}, 0, 400*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(began); took > 2*time.Second || stepsOf(d) != "dns:by-node node:timeout" {
		t.Errorf("took %v steps %s, want the total budget to end the node step", took, stepsOf(d))
	}
}

// A link-local literal keeps its interface for the dial, as OpenTCP keeps it.
func TestPreviewMatchKeepsTheZone(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	m, err := previewMatch("fe80::1%lo0", 80, "tcp", Identity{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if m.meta.Zone != "lo0" || m.meta.IP.String() != "fe80::1" {
		t.Errorf("dst %v zone %q, want fe80::1 on lo0", m.meta.IP, m.meta.Zone)
	}
	m, err = previewMatch("2001:db8::1%lo0", 80, "tcp", Identity{}, 0)
	if err != nil || m.meta.Zone != "" {
		t.Errorf("a global address keeps no zone: %v %q", err, m.meta.Zone)
	}
}

func TestDiagnosisJSON(t *testing.T) {
	data, err := json.Marshal(Diagnosis{RoutePreview: RoutePreview{Rule: "Match", Outcome: "reject"}, Steps: []DiagStep{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"rule":"Match"`, `"outcome":"reject"`, `"steps":[]`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("%s lacks %s", data, want)
		}
	}
	data, _ = json.Marshal(DiagStep{Step: "target", Outcome: "ok", Ms: 12, Detail: "403"})
	if string(data) != `{"step":"target","outcome":"ok","ms":12,"detail":"403"}` {
		t.Errorf("step JSON %s", data)
	}
}
