package main

import "testing"

func TestFirstPartyOnlyExactLocalV2(t *testing.T) {
	dir := t.TempDir()
	good := module{Path: "github.com/fly-go-run/AppRoute/V2", Version: "v0.0.0", Dir: dir}
	if !isFirstParty(good, dir) {
		t.Fatal("local first-party module not recognized")
	}
	for _, bad := range []module{{Path: "github.com/metacubex/mihomo", Version: "v0.0.0", Dir: dir}, {Path: good.Path, Version: "v1.0.0", Dir: dir}, {Path: good.Path, Version: good.Version, Dir: t.TempDir()}} {
		if isFirstParty(bad, dir) {
			t.Fatal("third party bypassed license gate")
		}
	}
}
