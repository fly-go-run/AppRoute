package engine

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The controller's JSON as the app decodes it (App/Logic/ControllerModels.swift, LiveConnections.swift). The fixtures in
// testdata/rest are the answers of mihomo's own controller for the scenario below, captured before V2-R9 S2a replaced it
// (APPROUTE_UPDATE_REST_FIXTURES=1 writes them from whatever controller runs); the test compares the fields the app reads and
// nothing else, so a field the app never uses can differ, and a field it uses cannot.

const restFixtureDir = "testdata/rest"

// restScenario starts the core the fixtures were captured from: two nodes (one answers, one never does), one group of each
// kind, a rule set, and one open connection through the select group.
func restScenario(t *testing.T) (port int, secret string, echoPort int) {
	t.Helper()
	srv := newSetServer(t)
	srv.set("/l.list", []byte("DOMAIN-SUFFIX,ads.example\nDOMAIN,exact.example\nIP-CIDR,203.0.113.0/24,no-resolve\n"))
	live, _ := socksServer(t, 0)
	dead := freePort(t)
	prof := Profile{Groups: []ProfileGroup{
		{Name: "Pick", Type: "select", Members: []string{"Live", "Dead", "DIRECT"}},
		{Name: "Quick", Type: "url-test", Members: []string{"Live", "Dead"}, Interval: 3600},
		{Name: "Spare", Type: "fallback", Members: []string{"Live", "Dead", "DIRECT"}, Interval: 3600},
	}, RuleSets: []ProfileRuleSet{{Name: "ads", URL: secretPrefix + "rs-abc12345", Behavior: "classical", Format: "list", Interval: 3600}}}
	links := socksLink(live, "Live") + "\n" + socksLink(dead, "Dead")
	secrets := map[string]string{"rs-abc12345": srv.URL + "/l.list?token=" + ruleSetKey}
	port, secret = startProfile(t, Options{ShareLinks: links, Rules: "MATCH," + SelectGroup, Profile: profileJSON(t, Profile{})})
	if _, err := ApplyWithSecrets(links, "RULE-SET,ads,DIRECT\nMATCH,Pick", profileJSON(t, prof), secrets); err != nil {
		t.Fatal(err)
	}
	// The saved selector cache is shared by the test process; set the fixture's documented choice explicitly.
	selectNode(t, port, secret, SelectGroup, AutoGroup)
	selectNode(t, port, secret, "Pick", "DIRECT")
	echoPort, _ = echoServer(t)
	conn := dialFrom(t, "127.0.0.1", echoPort, fooApp, 41001)
	expectEcho(t, conn)
	return port, secret, echoPort
}

func restGet(t *testing.T, port int, secret, path string) []byte {
	t.Helper()
	code, body := controllerDo(t, port, secret, http.MethodGet, path, "")
	if code != 200 {
		t.Fatalf("GET %s: %d %s", path, code, body)
	}
	return body
}

// contractProxy is what the app reads of one /proxies entry.
type contractProxy struct {
	Name   string
	Type   string // lower case
	Now    string
	All    []string
	Hidden bool
	UDP    bool
}

// contractProxies reduces a /proxies body to the app's view. The automatic groups' choice and UDP flag come from health checks
// that run at their own pace, so they are left out of the comparison (their presence is not).
func contractProxies(t *testing.T, body []byte) map[string]contractProxy {
	t.Helper()
	var raw struct {
		Proxies map[string]struct {
			Name    string           `json:"name"`
			Type    string           `json:"type"`
			Now     *string          `json:"now"`
			All     []string         `json:"all"`
			Hidden  bool             `json:"hidden"`
			UDP     bool             `json:"udp"`
			History []map[string]any `json:"history"`
		} `json:"proxies"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatal(err)
	}
	out := map[string]contractProxy{}
	for name, p := range raw.Proxies {
		c := contractProxy{Name: p.Name, Type: strings.ToLower(p.Type), All: p.All, Hidden: p.Hidden, UDP: p.UDP}
		if p.Now != nil {
			c.Now = *p.Now
		}
		if c.Type == "urltest" || c.Type == "fallback" {
			c.Now, c.UDP = "", false
			if p.Now == nil {
				c.Now = "<missing>"
			}
		}
		for _, h := range p.History { // the samples are whatever has been measured; their shape is the app's
			if len(h) != 2 || h["delay"] == nil || h["time"] == nil {
				t.Errorf("%q: history sample %v", name, h)
			}
		}
		out[name] = c
	}
	return out
}

// contractConn is what the app reads of one /connections entry; the echo server's port is the one thing that differs between runs.
type contractConn struct {
	SourcePort, DestinationIP, DestinationPort, Host string
	Chains                                           []string
	Rule, RulePayload                                string
	Counted                                          bool // bytes moved both ways
	HasID, StartParses                               bool
}

func contractConnections(t *testing.T, body []byte, echoPort int) (conns []contractConn, totalsMoved bool) {
	t.Helper()
	var raw struct {
		Connections []struct {
			ID       string `json:"id"`
			Metadata struct {
				SourcePort      any    `json:"sourcePort"`
				DestinationIP   string `json:"destinationIP"`
				DestinationPort any    `json:"destinationPort"`
				Host            string `json:"host"`
			} `json:"metadata"`
			Upload      int64    `json:"upload"`
			Download    int64    `json:"download"`
			Start       string   `json:"start"`
			Chains      []string `json:"chains"`
			Rule        string   `json:"rule"`
			RulePayload string   `json:"rulePayload"`
		} `json:"connections"`
		UploadTotal   int64 `json:"uploadTotal"`
		DownloadTotal int64 `json:"downloadTotal"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatal(err)
	}
	text := func(v any) string { // the app takes a string or a number
		switch x := v.(type) {
		case string:
			return x
		case float64:
			return fmt.Sprint(int64(x))
		}
		return ""
	}
	for _, c := range raw.Connections {
		_, perr := time.Parse(time.RFC3339Nano, c.Start)
		dst := text(c.Metadata.DestinationPort)
		if dst == fmt.Sprint(echoPort) {
			dst = "ECHO"
		}
		conns = append(conns, contractConn{
			SourcePort: text(c.Metadata.SourcePort), DestinationIP: c.Metadata.DestinationIP, DestinationPort: dst,
			Host: c.Metadata.Host, Chains: c.Chains, Rule: c.Rule, RulePayload: c.RulePayload,
			Counted: c.Upload > 0 && c.Download > 0, HasID: c.ID != "", StartParses: perr == nil,
		})
	}
	return conns, raw.UploadTotal > 0 && raw.DownloadTotal > 0
}

func contractProviders(t *testing.T, body []byte) map[string][2]any {
	t.Helper()
	var raw struct {
		Providers map[string]struct {
			Name      string `json:"name"`
			RuleCount int    `json:"ruleCount"`
			UpdatedAt string `json:"updatedAt"`
		} `json:"providers"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatal(err)
	}
	out := map[string][2]any{}
	for name, p := range raw.Providers {
		_, err := time.Parse(time.RFC3339Nano, p.UpdatedAt)
		out[name] = [2]any{p.RuleCount, err == nil && !strings.HasPrefix(p.UpdatedAt, "0001-")}
		if p.Name != name {
			t.Errorf("provider %q is named %q", name, p.Name)
		}
	}
	return out
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(restFixtureDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeFixture(t *testing.T, name string, body []byte) {
	t.Helper()
	var indented json.RawMessage = body
	pretty, err := json.MarshalIndent(indented, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(restFixtureDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restFixtureDir, name), append(pretty, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The controller's answers carry what the app decodes, as mihomo's carried it.
func TestRESTAnswersMatchTheRecordedMihomoControllerForTheAppsFields(t *testing.T) {
	port, secret, echoPort := restScenario(t)
	proxies, conns := restGet(t, port, secret, "/proxies"), restGet(t, port, secret, "/connections")
	providers, version := restGet(t, port, secret, "/providers/rules"), restGet(t, port, secret, "/version")
	if os.Getenv("APPROUTE_UPDATE_REST_FIXTURES") != "" {
		writeFixture(t, "proxies.json", proxies)
		writeFixture(t, "connections.json", conns)
		writeFixture(t, "providers_rules.json", providers)
		writeFixture(t, "version.json", version)
		writeFixture(t, "scenario.json", []byte(fmt.Sprintf(`{"echoPort":%d}`, echoPort)))
		t.Skip("fixtures written")
	}
	var scenario struct{ EchoPort int }
	if err := json.Unmarshal(readFixture(t, "scenario.json"), &scenario); err != nil {
		t.Fatal(err)
	}

	got, want := contractProxies(t, proxies), contractProxies(t, readFixture(t, "proxies.json"))
	// S8 retires these legacy-only builtins; all product node/group fields
	// still match the original fixture below.
	for _, name := range []string{"PASS", "PASS-RULE", "COMPATIBLE"} {
		delete(want, name)
		if _, exists := got[name]; exists {
			t.Errorf("retired builtin %s was published", name)
		}
	}
	if !reflect.DeepEqual(got, want) {
		for name := range want {
			if !reflect.DeepEqual(got[name], want[name]) {
				t.Errorf("/proxies %q:\n got  %+v\n want %+v", name, got[name], want[name])
			}
		}
		for name := range got {
			if _, ok := want[name]; !ok {
				t.Errorf("/proxies has the extra entry %q", name)
			}
		}
	}
	for name, p := range got {
		if p.Type != strings.ToLower(p.Type) {
			t.Errorf("%q: type %q is not lower case", name, p.Type)
		}
	}
	if g := got["GLOBAL"]; len(g.All) == 0 {
		t.Error("GLOBAL lists no members")
	}

	gotConns, gotMoved := contractConnections(t, conns, echoPort)
	wantConns, wantMoved := contractConnections(t, readFixture(t, "connections.json"), scenario.EchoPort)
	if !reflect.DeepEqual(gotConns, wantConns) || gotMoved != wantMoved {
		t.Errorf("/connections:\n got  %+v %v\n want %+v %v", gotConns, gotMoved, wantConns, wantMoved)
	}
	if len(gotConns) != 1 || gotConns[0].SourcePort != "41001" {
		t.Errorf("/connections rows: %+v", gotConns)
	}

	if g, w := contractProviders(t, providers), contractProviders(t, readFixture(t, "providers_rules.json")); !reflect.DeepEqual(g, w) {
		t.Errorf("/providers/rules:\n got  %v\n want %v", g, w)
	}

	var gv, wv struct{ Version string }
	if err := json.Unmarshal(version, &gv); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(readFixture(t, "version.json"), &wv); err != nil || gv.Version != Version {
		t.Errorf("/version %q, recorded %q (%v)", gv.Version, wv.Version, err)
	}
}
