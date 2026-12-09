package rule

import "testing"

// TestPathPatternAP3 pins the cases the app's path pattern policies (docs/specs/AP3-path-pattern-policies.md) depend on: the
// extension decides with Swift's PathPattern.matches, the core with PROCESS-PATH-WILDCARD, and both must pick the same
// processes. The table is the same as Tests/PathPatternTests.swift (PathPatternTests.cases); change both together.
func TestPathPatternAP3(t *testing.T) {
	cases := []struct {
		pattern, path string
		want          bool
	}{
		{"/private/tmp/.devTools/*", "/private/tmp/.devTools/HelperDaemon/0.3.5/HelperDaemon", true},
		{"/private/tmp/.devTools/*", "/private/tmp/.devTools/", true},
		{"/private/tmp/.devTools/*", "/private/tmp/.devTools", false},
		{"/private/tmp/.devTools/*", "/private/tmp/.devTools2/x", false},
		{"/private/tmp/onefile_*/Security_release_mac.bin", "/private/tmp/onefile_1_2_3/Security_release_mac.bin", true},
		{"/private/tmp/onefile_*/Security_release_mac.bin", "/private/tmp/onefile_/Security_release_mac.bin", true},
		{"/private/tmp/onefile_*/Security_release_mac.bin", "/private/tmp/onefile_1_2_3/other.bin", false},
		{"/private/tmp/onefile_*/Security_release_mac.bin", "/private/tmp/onefile_1/x/Security_release_mac.bin", true},
		{"/Private/TMP/.DEVTools/*", "/private/tmp/.devtools/Host", true},
		{"/opt/*/bin", "/opt/a/b/c/bin", true},
		{"/opt/a?c", "/opt/abc", true},
		{"/opt/a?c", "/opt/ac", false},
		{"/opt/a?c", "/opt/abbc", false},
		{"/opt/a?c", "/opt/a/c", true},
		{"/opt/a*", "/opt/a", true},
		{"/usr/bin/curl", "/usr/bin/curl", true},
		{"/usr/bin/curl", "/usr/bin/curl2", false},
		{"/opt/?", "/opt/é", false}, // ? is one byte
		{"/opt/??", "/opt/é", true},
		{"/opt/é*", "/opt/ÉX", true},
		// Simple case mapping per character, no context: Σ is always σ (never the final ς), İ is i.
		{"/opt/ΑΣ", "/opt/ασ", true},
		{"/opt/ΑΣ", "/opt/ας", false},
		{"/opt/İ", "/opt/i", true},
		{"/opt/i", "/opt/İ", true},
	}
	for _, c := range cases {
		m := compile(t, "PROCESS-PATH-WILDCARD,"+c.pattern+",T\nMATCH,Z", nil)
		meta := Meta{ProcessPath: c.path}
		want := 1
		if c.want {
			want = 0
		}
		if got := first(m, &meta); got != want {
			t.Errorf("PROCESS-PATH-WILDCARD,%s vs %s: rule %d, want %d", c.pattern, c.path, got, want)
		}
	}
}
