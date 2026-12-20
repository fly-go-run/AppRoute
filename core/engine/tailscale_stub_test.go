//go:build approute_no_tailscale

package engine

import "testing"

const testHasTailscale = false

func TestRouterBuildRejectsEmbeddedTailscale(t *testing.T) {
	if _, err := ParseProfile(tsProfile(t, "approute-mac")); err == nil {
		t.Fatal("accepted embedded Tailscale without support")
	}
}
