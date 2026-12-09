package engine

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// NF2: the controller the app polls lists no node of a subscription that an apply took out, neither as an entry nor as a
// member of any group (built-in or the profile's own), so a stale tile can only come from the app.
func TestControllerListsNoNodeOfARemovedSubscription(t *testing.T) {
	echo, _ := echoServer(t)
	node, _ := socksServer(t, echo)
	srv := newSubServer(t, clashBody(socksYAML("HK 01", node), socksYAML("JP 01", node)))
	home := testHome(t)
	_ = os.RemoveAll(home)
	withGroup := func(p Profile) string {
		p.Groups = []ProfileGroup{{Name: "HK", Type: "url-test", Filter: "HK"}, {Name: "All", Type: "select"}}
		return profileJSON(t, p)
	}
	startSubCore(t, Options{HomeDir: home, ShareLinks: socksLink(node, "Live"), Rules: "MATCH," + SelectGroup, Profile: withGroup(Profile{})})
	links, rules := currentLinks(), currentRules()
	if _, err := ApplyWithSecrets(links, rules, withGroup(oneSub("s1", 3600)), map[string]string{"s1": srv.url()}); err != nil {
		t.Fatalf("add: %v", err)
	}
	waitUntil(t, 10*time.Second, "the nodes", func() bool { return subStatusOf(t, "s1").Nodes == 2 })

	mu.Lock()
	port, secret := current.ControllerPort, current.ControllerSecret
	mu.Unlock()
	listed := func() map[string][]string {
		code, body := controllerDo(t, port, secret, http.MethodGet, "/proxies", "")
		if code != 200 {
			t.Fatalf("GET /proxies: %d", code)
		}
		var v struct {
			Proxies map[string]struct {
				All []string `json:"all"`
			} `json:"proxies"`
		}
		if err := json.Unmarshal(body, &v); err != nil {
			t.Fatal(err)
		}
		out := map[string][]string{}
		for name, p := range v.Proxies {
			out[name] = p.All
		}
		return out
	}
	mentions := func(all map[string][]string) (found []string) {
		for name, members := range all {
			if strings.HasSuffix(name, " · s1") {
				found = append(found, name)
			}
			for _, m := range members {
				if strings.HasSuffix(m, " · s1") {
					found = append(found, name+" -> "+m)
				}
			}
		}
		return found
	}
	if len(mentions(listed())) == 0 {
		t.Fatal("the subscription's nodes are not listed before the removal; the check below would prove nothing")
	}

	if _, err := Apply(links, rules, withGroup(Profile{})); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if found := mentions(listed()); len(found) != 0 {
		t.Errorf("the controller still lists the removed subscription: %v", found)
	}
	if members := listed()[SelectGroup]; !hasMemberNamed(members, "Live") {
		t.Errorf("the manual node left with the subscription: %v", members)
	}
}
