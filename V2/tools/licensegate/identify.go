package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/google/licensecheck"
)

// SPDX identifiers the product may depend on (docs/specs/V2-R0-skeleton-and-license-gate.md).
var allowed = map[string]bool{
	"MIT":          true,
	"BSD-2-Clause": true,
	"BSD-3-Clause": true,
	"Apache-2.0":   true,
	"ISC":          true,
	"MPL-2.0":      true,
	"CC0-1.0":      true,
	"Unlicense":    true,
}

// minCoverage is the share of a license file that must be recognised license
// text. Dual-license files that explain which files fall under which license
// (yaml.v3: MIT plus Apache-2.0, 85%) must pass; a file that is mostly
// custom terms (well under half recognised) must not.
const minCoverage = 75.0

// licenseFile matches the names modules use for license texts at their root
// (LICENSE, LICENSE.md, LICENSE-MIT, COPYING, UNLICENSE, LICENCE.txt).
var licenseFile = regexp.MustCompile(`(?i)^(licen[cs]e|copying|unlicen[cs]e)([-_.].*)?$`)

// sourceExt marks files such as license.go (licensecheck's own scanner) that
// share a license file's name but are code.
var sourceExt = map[string]bool{".go": true, ".c": true, ".h": true, ".s": true, ".py": true, ".js": true, ".sh": true, ".json": true, ".yml": true, ".yaml": true}

func isLicenseFile(name string) bool {
	return licenseFile.MatchString(name) && !sourceExt[strings.ToLower(filepath.Ext(name))]
}

// readLicenseTexts returns the license files directly inside dir, keyed by
// name; prefix (a path relative to the module root, or "") is put in front of
// the key so problems say where the file is.
func readLicenseTexts(dir, prefix string) (map[string]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %v", dir, err)
	}
	texts := map[string]string{}
	for _, e := range entries {
		if e.IsDir() || !isLicenseFile(e.Name()) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("cannot read %s: %v", e.Name(), err)
		}
		texts[prefix+e.Name()] = string(b)
	}
	return texts, nil
}

// identifyDir reads every license file at the root of dir. All of them must be
// recognised and allowed; a module with two files (MIT plus Apache) passes
// only when both do. It returns the SPDX ids found, or a one-line problem.
func identifyDir(dir string) ([]string, string) {
	texts, err := readLicenseTexts(dir, "")
	if err != nil {
		return nil, err.Error()
	}
	return classify(texts)
}

// checkTree checks the license files in dir and in every directory between
// dir and root (inclusive). The root must have a license file; the others
// are optional, but one that exists must be recognised and allowed (a module
// can be MIT at its root and GPL in a codec/ subdirectory). A problem names
// the file with its path relative to root.
func checkTree(root, dir string, seen map[string]bool) string {
	rel, err := filepath.Rel(root, dir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Sprintf("package directory %s is outside the module", dir)
	}
	for d := dir; ; d = filepath.Dir(d) {
		if !seen[d] {
			seen[d] = true
			prefix := ""
			if r, _ := filepath.Rel(root, d); r != "." {
				prefix = r + "/"
			}
			texts, err := readLicenseTexts(d, prefix)
			if err != nil {
				return err.Error()
			}
			if len(texts) > 0 || d == root {
				if _, problem := classify(texts); problem != "" {
					return problem
				}
			}
		}
		if d == root {
			return ""
		}
	}
}

// classify judges license file contents by file name.
func classify(texts map[string]string) ([]string, string) {
	if len(texts) == 0 {
		return nil, "no license file found"
	}
	names := make([]string, 0, len(texts))
	for n := range texts {
		names = append(names, n)
	}
	sort.Strings(names)

	var ids []string
	for _, name := range names {
		cov := licensecheck.Scan([]byte(texts[name]))
		if !hasTextMatch(cov) || cov.Percent < minCoverage {
			return nil, fmt.Sprintf("license not recognised in %s (%.0f%% of the text matched)", name, cov.Percent)
		}
		for _, m := range cov.Match {
			if !allowed[m.ID] {
				return nil, fmt.Sprintf("license %s in %s is not allowed", m.ID, name)
			}
			ids = append(ids, m.ID)
		}
		if term := restrictedTerm(uncovered(texts[name], cov)); term != "" {
			return nil, fmt.Sprintf("%s has extra terms (%q) next to an allowed license", name, term)
		}
	}
	return unique(ids), ""
}

func unique(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// hasTextMatch is false for a file whose only "match" is a license URL: a
// pointer to a license is not the license text.
func hasTextMatch(cov licensecheck.Coverage) bool {
	for _, m := range cov.Match {
		if !m.IsURL {
			return true
		}
	}
	return false
}

// uncovered returns the text outside the matches: the part of a license file
// that licensecheck did not recognise as a license, where a short extra
// clause ("the files in codec/ are GPL-3.0-only") would hide.
func uncovered(text string, cov licensecheck.Coverage) string {
	var b strings.Builder
	pos := 0
	for _, m := range cov.Match {
		if m.Start > pos {
			b.WriteString(text[pos:m.Start])
			b.WriteByte('\n')
		}
		if m.End > pos {
			pos = m.End
		}
	}
	if pos < len(text) {
		b.WriteString(text[pos:])
	}
	return b.String()
}

// restrictedTerms are words that make leftover text in a license file
// suspect: copyleft names, non-commercial and source-available licenses.
var restrictedTerms = regexp.MustCompile(`(?i)\b(?:[la]?gpl|sspl|busl)|general public license|non-?commercial|commercial use|commons clause|business source`)

// restrictedTerm returns the first restricted term in text, or "".
func restrictedTerm(text string) string {
	return restrictedTerms.FindString(text)
}
