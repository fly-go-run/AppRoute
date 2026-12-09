package engine

import (
	"os"
	"path/filepath"
	"testing"
)

// The checks of a start and the provider built afterwards parse a cache file once; the saved parse goes away with the
// start, and a file whose bytes changed is parsed again.
func TestProviderReusesTheParseOfTheCheck(t *testing.T) {
	t.Cleanup(dropParsedRuleSets)
	dir := t.TempDir()
	path := filepath.Join(dir, "set.txt")
	d := ruleSetDef{Name: "reuse", Behavior: "domain", Format: "text", path: path}
	write := func(body string) {
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("+.one.example\n")
	if err := checkRuleSetFile(path, d); err != nil {
		t.Fatal(err)
	}
	parsedFiles.Lock()
	checked := len(parsedFiles.m)
	var first any
	for _, v := range parsedFiles.m {
		first = v
	}
	parsedFiles.Unlock()
	if checked != 1 {
		t.Fatalf("%d parses held after one check", checked)
	}
	p, err := newRuleSet(d)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if p.data.Load().set != first {
		t.Error("the provider parsed the file again")
	}
	if p.Count() != 1 {
		t.Errorf("provider holds %d entries", p.Count())
	}
	// Other bytes are another parse.
	write("+.one.example\n+.two.example\n")
	p2, err := newRuleSet(d)
	if err != nil {
		t.Fatal(err)
	}
	defer p2.Close()
	if p2.Count() != 2 {
		t.Errorf("changed file: %d entries, want 2", p2.Count())
	}
	dropParsedRuleSets()
	parsedFiles.Lock()
	left := len(parsedFiles.m)
	parsedFiles.Unlock()
	if left != 0 {
		t.Errorf("%d parses kept after the drop", left)
	}
}
