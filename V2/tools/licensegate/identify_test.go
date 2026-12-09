package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readTestdata(t *testing.T, parts ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{"testdata"}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestClassifyAllowsMIT(t *testing.T) {
	ids, problem := classify(map[string]string{"LICENSE": readTestdata(t, "deps", "mit", "LICENSE")})
	if problem != "" || len(ids) != 1 || ids[0] != "MIT" {
		t.Fatalf("got %v, %q; want [MIT]", ids, problem)
	}
}

func TestClassifyRejectsGPL(t *testing.T) {
	_, problem := classify(map[string]string{"LICENSE": readTestdata(t, "deps", "gpl", "LICENSE")})
	if !strings.Contains(problem, "GPL-3.0") || !strings.Contains(problem, "not allowed") {
		t.Fatalf("problem = %q", problem)
	}
}

func TestClassifyRejectsMissingAndUnknown(t *testing.T) {
	if _, problem := classify(nil); problem != "no license file found" {
		t.Fatalf("missing: %q", problem)
	}
	if _, problem := classify(map[string]string{"LICENSE": "Do whatever you like, but pay me on Fridays."}); !strings.Contains(problem, "not recognised") {
		t.Fatalf("unknown: %q", problem)
	}
}

// Every file must pass: an allowed file next to a GPL one does not rescue the module.
func TestClassifyChecksEveryFile(t *testing.T) {
	_, problem := classify(map[string]string{
		"LICENSE":     readTestdata(t, "deps", "mit", "LICENSE"),
		"LICENSE.gpl": readTestdata(t, "deps", "gpl", "LICENSE"),
	})
	if !strings.Contains(problem, "LICENSE.gpl") {
		t.Fatalf("problem = %q", problem)
	}
}

func TestLicenseFileNames(t *testing.T) {
	for _, n := range []string{"LICENSE", "LICENSE.md", "LICENSE-MIT", "COPYING", "UNLICENSE", "LICENCE.txt", "license"} {
		if !isLicenseFile(n) {
			t.Errorf("%s should be a license file", n)
		}
	}
	for _, n := range []string{"PATENTS", "NOTICE", "licenser.go", "license.go", "README.md"} {
		if isLicenseFile(n) {
			t.Errorf("%s should not be a license file", n)
		}
	}
}

func TestBannedPath(t *testing.T) {
	cases := map[string]bool{
		"github.com/metacubex/mihomo": true,
		"github.com/MetaCubeX/foo":    true, // GitHub paths are case-insensitive
		"github.com/sagernet/sing":    true,
		"github.com/Dreamacro/clash":  true,
		"github.com/sagernetfoo/x":    false,
		"github.com/apernet/hysteria": false,
		"golang.org/x/crypto":         false,
	}
	for path, want := range cases {
		if got := bannedPath(path) != ""; got != want {
			t.Errorf("bannedPath(%q) = %v, want %v", path, got, want)
		}
	}
	if bannedPath("github.com/example/fork", "github.com/sagernet/fork") == "" {
		t.Error("a replacement under a banned path must be caught")
	}
}

func TestParseListSkipsStandardAndMain(t *testing.T) {
	data := `{"ImportPath":"fmt","Standard":true}
{"ImportPath":"example.com/main/pkg","Module":{"Path":"example.com/main","Main":true,"Dir":"/m"}}
{"ImportPath":"example.com/dep/x","Module":{"Path":"example.com/dep","Version":"v1.2.3","Dir":"/d"}}
{"ImportPath":"example.com/rep","Module":{"Path":"example.com/rep","Version":"v1.0.0","Dir":"/local","Replace":{"Path":"../rep","Dir":"/local"}}}
`
	mods, err := parseList([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(mods) != 2 || mods["example.com/dep"].Version != "v1.2.3" {
		t.Fatalf("mods = %+v", mods)
	}
	if r := mods["example.com/rep"]; r.Dir != "/local" || r.ReplacedBy != "../rep" {
		t.Fatalf("replaced module = %+v", r)
	}
}

// A recognised license text with an extra clause the matcher does not know
// must not pass: the clause is where a GPL subdirectory or a field-of-use
// restriction would be declared.
func TestClassifyRejectsExtraTerms(t *testing.T) {
	mit := readTestdata(t, "deps", "mit", "LICENSE")
	for name, extra := range map[string]string{
		"gpl line":        "The files in codec/ are licensed exclusively under GPL-3.0-only.",
		"agpl":            "Server code is AGPL.",
		"non-commercial":  "Not for commercial use.",
		"noncommercial":   "Noncommercial projects only.",
		"commons clause":  "Commons Clause License Condition v1.0 applies to sale.",
		"business source": "Licensed under the Business Source License.",
		"sspl":            "SSPL applies to hosting.",
	} {
		_, problem := classify(map[string]string{"LICENSE": mit + "\n" + extra + "\n"})
		if !strings.Contains(problem, "extra terms") {
			t.Errorf("%s: problem = %q, want extra terms", name, problem)
		}
	}
}

// yaml.v3's LICENSE is MIT plus Apache-2.0 with a paragraph of prose saying
// which files fall under which; that prose is harmless.
func TestClassifyAllowsMITAndApacheWithProse(t *testing.T) {
	ids, problem := classify(map[string]string{"LICENSE": readTestdata(t, "files", "mit-and-apache-prose.txt")})
	if problem != "" {
		t.Fatalf("problem = %q", problem)
	}
	if strings.Join(ids, ",") != "Apache-2.0,MIT" {
		t.Fatalf("ids = %v", ids)
	}
}

func TestCheckTreeWalksParentDirectories(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mit := readTestdata(t, "deps", "mit", "LICENSE")
	gpl := readTestdata(t, "deps", "gpl", "LICENSE")
	write("LICENSE", mit)
	write("clean/sub/pkg/x.go", "package pkg")
	write("mid/LICENSE", gpl) // between the module root and the package
	write("mid/sub/pkg/x.go", "package pkg")

	if problem := checkTree(root, filepath.Join(root, "clean/sub/pkg"), map[string]bool{}); problem != "" {
		t.Fatalf("clean tree: %q", problem)
	}
	problem := checkTree(root, filepath.Join(root, "mid/sub/pkg"), map[string]bool{})
	if !strings.Contains(problem, "GPL-3.0") || !strings.Contains(problem, "mid/LICENSE") {
		t.Fatalf("GPL in a parent directory: %q", problem)
	}
	if problem := checkTree(root, t.TempDir(), map[string]bool{}); !strings.Contains(problem, "outside the module") {
		t.Fatalf("directory outside the module: %q", problem)
	}
	// The root license is required.
	empty := t.TempDir()
	if err := os.MkdirAll(filepath.Join(empty, "p"), 0o755); err != nil {
		t.Fatal(err)
	}
	if problem := checkTree(empty, filepath.Join(empty, "p"), map[string]bool{}); problem != "no license file found" {
		t.Fatalf("missing root license: %q", problem)
	}
}

// A non-zero exit of go list is an error even when it printed valid JSON.
func TestListResultFailsOnAnyNonZeroExit(t *testing.T) {
	json := `{"ImportPath":"example.com/dep/x","Module":{"Path":"example.com/dep","Version":"v1.0.0","Dir":"/d"}}`
	if _, err := listResult([]byte(json), "boom", errors.New("exit status 1")); err == nil {
		t.Fatal("non-zero exit with valid output must be an error")
	}
	mods, err := listResult([]byte(json), "", nil)
	if err != nil || len(mods) != 1 {
		t.Fatalf("clean run: %v, %v", mods, err)
	}
}

func TestLoadClosureRefusesVendorMode(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "vendor"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "vendor", "modules.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadClosure(dir, "", "darwin"); err == nil || !strings.Contains(err.Error(), "vendor mode is not supported") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseListKeepsPackageDirectories(t *testing.T) {
	data := `{"ImportPath":"example.com/dep","Dir":"/d","Module":{"Path":"example.com/dep","Version":"v1.0.0","Dir":"/d"}}
{"ImportPath":"example.com/dep/codec","Dir":"/d/codec","Module":{"Path":"example.com/dep","Version":"v1.0.0","Dir":"/d"}}
{"ImportPath":"example.com/dep/codec [example.com/dep/codec.test]","Dir":"/d/codec","Module":{"Path":"example.com/dep","Version":"v1.0.0","Dir":"/d"}}
`
	mods, err := parseList([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if got := mods["example.com/dep"].Packages; len(got) != 2 || got[1].ImportPath != "example.com/dep/codec" {
		t.Fatalf("packages = %+v", got)
	}
}
