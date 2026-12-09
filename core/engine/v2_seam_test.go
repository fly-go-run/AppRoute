package engine

import "testing"

func TestNativeMatcherPublication(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	first := cur.Load()
	if _, err := Reload("DOMAIN,after.test,REJECT\nMATCH,DIRECT"); err != nil {
		t.Fatal(err)
	}
	if cur.Load() == first || cur.Load().matcher == nil {
		t.Fatal("matcher not published")
	}
	rule, _, target := matchRoute(t, "after.test", nil)
	if rule != "Domain" || target != "REJECT" {
		t.Fatal(rule, target)
	}
	good := cur.Load()
	for _, text := range []string{"DSCP,46,DIRECT", "RULE-SET,missing,DIRECT", "DOMAIN,secret.test,missing", "NOT-A-RULE"} {
		if _, err := Reload(text); err == nil {
			t.Fatal("invalid rule accepted")
		}
		if cur.Load() != good {
			t.Fatal("failed reload replaced snapshot")
		}
	}
	for _, text := range []string{"DOMAIN,one.test,DIRECT", ""} {
		if _, err := Reload(text); err != nil {
			t.Fatal(err)
		}
		s := cur.Load()
		r := s.rules[len(s.rules)-1]
		if r.Type != "Match" || r.Policy != SelectGroup {
			t.Fatal(r)
		}
	}
}
