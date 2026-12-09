package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
)

// module is one third-party module in the build closure.
type module struct {
	Path       string
	Version    string
	Dir        string // directory holding the module's source, the replacement's for a replaced module
	ReplacedBy string // module path of the replacement, if any
	TestOnly   bool   // reached only from tests
	Packages   []pkg  // packages of this module in the build, to check their directories' licenses
}

// pkg is one compiled package of a module.
type pkg struct {
	ImportPath string
	Dir        string
}

type listModule struct {
	Path    string
	Version string
	Dir     string
	Main    bool
	Replace *struct {
		Path    string
		Version string
		Dir     string
	}
}

type listPackage struct {
	ImportPath string
	Dir        string
	Standard   bool
	Module     *listModule
	Error      *struct{ Err string }
}

// loadClosure returns the third-party modules the shipped build links
// (darwin/arm64 with cgo, like the extension's c-archive) plus, marked
// TestOnly, the ones only the tests of the module's packages reach.
func loadClosure(dir, tags, goos string) ([]module, error) {
	if goos == "" {
		goos = "darwin"
	}
	// With a vendor/ directory the build compiles the vendored copies, which
	// can differ from the module cache this gate reads: refuse rather than guess.
	if _, err := os.Stat(filepath.Join(dir, "vendor", "modules.txt")); err == nil {
		return nil, fmt.Errorf("%s has vendor/modules.txt; vendor mode is not supported (the gate cannot tell the vendored code from the module cache)", dir)
	}
	prod, err := goList(dir, tags, goos, false)
	if err != nil {
		return nil, err
	}
	all, err := goList(dir, tags, goos, true)
	if err != nil {
		return nil, err
	}
	var out []module
	for key, m := range all {
		_, shipped := prod[key]
		m.TestOnly = !shipped
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func goList(dir, tags, goos string, withTests bool) (map[string]module, error) {
	args := []string{"list", "-e", "-deps", "-json"}
	if withTests {
		args = append(args, "-test")
	}
	if tags != "" {
		args = append(args, "-tags", tags)
	}
	args = append(args, "./...")
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	// GOWORK=off: in a workspace every used module counts as a main module and
	// would be skipped, so a GPL module in go.work would pass.
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=arm64", "CGO_ENABLED=1", "GOWORK=off")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.Output()
	return listResult(stdout, stderr.String(), err)
}

// listResult turns the outcome of one `go list` run into the module map. Any
// failure of the command is an error even when it printed some JSON: a
// partial closure must never read as a clean one.
func listResult(stdout []byte, stderr string, runErr error) (map[string]module, error) {
	if runErr != nil {
		return nil, fmt.Errorf("go list: %v\n%s", runErr, stderr)
	}
	return parseList(stdout)
}

// parseList reads the concatenated JSON objects of `go list -json`.
func parseList(data []byte) (map[string]module, error) {
	mods := map[string]module{}
	dec := json.NewDecoder(bytes.NewReader(data))
	for {
		var p listPackage
		if err := dec.Decode(&p); err == io.EOF {
			break
		} else if err != nil {
			return nil, fmt.Errorf("reading go list output: %v", err)
		}
		if p.Error != nil {
			return nil, fmt.Errorf("package %s: %s", p.ImportPath, p.Error.Err)
		}
		if p.Standard || p.Module == nil || p.Module.Main {
			continue
		}
		m := mods[p.Module.Path]
		m.Path, m.Version, m.Dir = p.Module.Path, p.Module.Version, p.Module.Dir
		if r := p.Module.Replace; r != nil {
			m.ReplacedBy = r.Path
			if r.Version != "" {
				m.Version = r.Version
			}
			if r.Dir != "" {
				m.Dir = r.Dir
			}
		}
		if m.Version == "" {
			m.Version = "(local)"
		}
		if p.Dir != "" && !hasDir(m.Packages, p.Dir) {
			m.Packages = append(m.Packages, pkg{ImportPath: p.ImportPath, Dir: p.Dir})
		}
		mods[m.Path] = m
	}
	return mods, nil
}

func hasDir(pkgs []pkg, dir string) bool {
	for _, p := range pkgs {
		if p.Dir == dir {
			return true
		}
	}
	return false
}
