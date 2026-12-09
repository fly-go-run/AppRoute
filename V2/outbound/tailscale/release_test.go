//go:build ts_omit_logtail && ts_omit_useproxy

package tailscale

import (
	"testing"

	"tailscale.com/feature/buildfeatures"
)

// The release tags really switch off what the spec forbids: log upload and proxy settings. (The tests of this file
// run only with the release tags; scripts/tailscale-tags.sh prints them.)
func TestReleaseBuildHasNoLogUploadAndNoProxySettings(t *testing.T) {
	if buildfeatures.HasLogTail {
		t.Error("logtail is compiled in: the node would upload its logs")
	}
	if buildfeatures.HasUseProxy {
		t.Error("useproxy is compiled in: Tailscale's proxy-settings code is in the build")
	}
	// tsnet does not start its log machinery in a test process (testenv.InTest), so the two flags above are what a test
	// can see; the measured run of the shipped tags is cmd/measure, a plain program.
}
