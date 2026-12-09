// Command licensegate fails when the module in -dir ships (or tests with) a
// dependency whose license is not on the allow list. It is a build-time
// check run by scripts/license-gate.sh and never part of a shipped binary.
//
// It uses github.com/google/licensecheck (BSD-3-Clause) rather than
// google/go-licenses: go-licenses resolves standard-library packages through
// golang.org/x/tools internals that lag new Go releases, while licensecheck
// only reads text, so the closure comes from plain `go list`.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func main() {
	dir := flag.String("dir", ".", "directory of the Go module to check")
	tags := flag.String("tags", "", "comma separated build tags of the shipped build")
	goos := flag.String("goos", "darwin", "target GOOS for the build closure (e.g. darwin, ios)")
	firstParty := flag.String("first-party-dir", "", "local first-party module directory (its dependencies are still checked)")
	flag.Parse()

	closure, err := loadClosure(*dir, *tags, *goos)
	if err != nil {
		fmt.Fprintf(os.Stderr, "license gate: %v\n", err)
		os.Exit(2)
	}

	var problems []string
	for _, m := range closure {
		if *firstParty != "" && isFirstParty(m, *firstParty) {
			continue
		}
		problems = append(problems, checkModule(m)...)
	}
	sort.Strings(problems)
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintln(os.Stderr, p)
		}
		fmt.Fprintf(os.Stderr, "license gate: FAILED, %d of %d modules in %s\n", len(problems), len(closure), *dir)
		os.Exit(1)
	}
	testOnly := 0
	for _, m := range closure {
		if m.TestOnly {
			testOnly++
		}
	}
	fmt.Printf("license gate: ok, %d modules (%d test-only) in %s\n", len(closure), testOnly, *dir)
}

// checkModule returns one line per problem; none means the module passes.
func checkModule(m module) []string {
	label := m.Path + " " + m.Version
	if m.TestOnly {
		label += " (test only)"
	}
	if prefix := bannedPath(m.Path, m.ReplacedBy); prefix != "" {
		return []string{fmt.Sprintf("%s: module path under %s is not allowed", label, prefix)}
	}
	if m.Dir == "" {
		return []string{fmt.Sprintf("%s: source not found (run go mod download)", label)}
	}
	if _, problem := identifyDir(m.Dir); problem != "" {
		return []string{fmt.Sprintf("%s: %s", label, problem)}
	}
	// A package's directory (or one between it and the module root) may carry
	// its own license; check those for every package that is built.
	var problems []string
	seen := map[string]bool{m.Dir: true}
	for _, p := range m.Packages {
		if problem := checkTree(m.Dir, p.Dir, seen); problem != "" {
			problems = append(problems, fmt.Sprintf("%s: package %s: %s", label, p.ImportPath, problem))
		}
	}
	return problems
}

// Module path prefixes that are rejected whatever their license reads as:
// mihomo and its sing forks (GPL, or GPL-derived) must not enter V2.
var bannedPrefixes = []string{
	"github.com/metacubex/",
	"github.com/sagernet/",
	"github.com/dreamacro/",
}

// bannedPath checks the module path and, for replaced modules, the path it
// was replaced by. GitHub paths are case-insensitive, so compare lower case.
func bannedPath(paths ...string) string {
	for _, p := range paths {
		lower := strings.ToLower(p) + "/"
		for _, prefix := range bannedPrefixes {
			if strings.HasPrefix(lower, prefix) {
				return prefix
			}
		}
	}
	return ""
}

// Only the exact local module directory can be first-party; published or
// replaced third-party modules and their transitive dependencies remain checked.
func isFirstParty(m module, dir string) bool {
	if m.Version != "v0.0.0" || m.Path != "github.com/fly-go-run/AppRoute/V2" {
		return false
	}
	expected, e := filepath.EvalSymlinks(dir)
	if e != nil {
		return false
	}
	actual, e := filepath.EvalSymlinks(m.Dir)
	return e == nil && actual == expected
}
