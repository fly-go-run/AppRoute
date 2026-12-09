package engine

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRawGEOMigrationPreservesOrderAndReportsChangedData(t *testing.T) {
	in := Options{Rules: "# user rules\nGEOSITE,CN,DIRECT\nDOMAIN,other.example,REJECT\nGEOIP,LAN,REJECT,no-resolve\nMATCH,DIRECT"}
	out, prof, err := migrateRawGEO(in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.Rules != "# user rules\nRULE-SET,geosite-cn,DIRECT\nDOMAIN,other.example,REJECT\nRULE-SET,geoip-private,REJECT,no-resolve\nMATCH,DIRECT" {
		t.Fatal(out.Rules)
	}
	if len(prof.RuleSets) != 2 || len(out.geoMigrations) != 2 {
		t.Fatal("missing generated sets or report")
	}
	for _, r := range out.geoMigrations {
		if !r.DataChanged || !r.PolicySensitive {
			t.Fatal("migration silently claimed unchanged semantics")
		}
	}
	if out.geoMigrations[0].Line != 2 || out.geoMigrations[1].Line != 4 {
		t.Fatal(out.geoMigrations)
	}
	// The exact same catalogue mapping is used by Clash import.
	set, ok := catalogGEOSet("GEOIP", "LAN", []string{"no-resolve"})
	if !ok || !reflect.DeepEqual(set, prof.RuleSets[1]) {
		t.Fatal(set)
	}
}
func TestRawGEORejectsUnsupportedLinesWithOriginalPosition(t *testing.T) {
	for _, line := range []string{"GEOSITE,missing-secret-category,DIRECT", "GEOSITE,CN@ads,DIRECT", "GEOIP,CN,DIRECT,src", "AND,((GEOSITE,CN),(NETWORK,TCP)),DIRECT"} {
		_, _, err := migrateRawGEO(Options{Rules: "# heading\nDOMAIN,ok.example,DIRECT\n" + line}, nil)
		var re *RuleError
		if !errors.As(err, &re) || re.Line != 3 {
			t.Fatalf("%q: %v", line, err)
		}
		if strings.Contains(err.Error(), "secret") {
			t.Fatal("error reveals payload")
		}
	}
	set, _ := catalogGEOSet("GEOSITE", "CN", nil)
	set.URL = "http://secret.invalid/set"
	_, _, err := migrateRawGEO(Options{Rules: "GEOSITE,CN,DIRECT"}, &Profile{Version: 1, RuleSets: []ProfileRuleSet{set}})
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatal("collision was accepted or disclosed")
	}
}
func TestRawGEOStartApplyAndFailedApply(t *testing.T) {
	home := testHome(t)
	set, _ := catalogGEOSet("GEOSITE", "CN", nil)
	prof := &Profile{Version: 1, RuleSets: []ProfileRuleSet{set}}
	defs := ruleSetDefs(prof, home, nil)
	if err := os.MkdirAll(filepath.Dir(defs[0].path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(defs[0].path, []byte("migration.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	links := socksLink(freePort(t), "A")
	_, err := Start(Options{HomeDir: home, ShareLinks: links, Rules: "GEOSITE,CN,REJECT\nMATCH,DIRECT", ControllerPort: freePort(t), ControllerSecret: "s"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(Stop)
	if !strings.Contains(Status(), `"dataChanged":true`) {
		t.Fatal("migration report absent")
	}
	original := cur.Load()
	if _, err := Reload("GEOSITE,missing,DIRECT"); err == nil {
		t.Fatal("invalid update accepted")
	}
	if cur.Load() != original {
		t.Fatal("failed migration replaced live snapshot")
	}
	if _, err := Reload("GEOSITE,CN,DIRECT\nMATCH,REJECT"); err != nil {
		t.Fatal(err)
	}
	if cur.Load().sets[set.Name] != original.sets[set.Name] {
		t.Fatal("unchanged set was not reused")
	}
}
