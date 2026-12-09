//go:build approute_no_tailscale

package engine

import (
	"encoding/json"
	"errors"
	"net/netip"
	"sync/atomic"
)

const (
	TailscaleName         = "Tailscale"
	TailscaleHeader       = "# Tailscale（由 AppRoute 内置）"
	TailscaleFooter       = "# Tailscale 结束"
	tailscaleStateDirName = "tailscale"
)

var tailscaleRules = []string{
	"IP-CIDR,100.64.0.0/10," + TailscaleName + ",no-resolve",
	"IP-CIDR6,fd7a:115c:a1e0::/48," + TailscaleName + ",no-resolve",
}

var tailscaleRanges = []string{"100.64.0.0/10", "fd7a:115c:a1e0::/48"}

type tailscaleForward struct{}

type ProfileTailscale struct {
	Enabled     bool             `json:"enabled"`
	Hostname    string           `json:"hostname"`
	Only        bool             `json:"only,omitempty"`
	KeepWhenOff bool             `json:"keepWhenOff,omitempty"`
	Forwards    []ProfileForward `json:"forwards,omitempty"`
}

type ProfileForward struct {
	Port   int      `json:"port"`
	Target string   `json:"target"`
	Allow  []string `json:"allow,omitempty"`
}

func (t *ProfileTailscale) validate() error {
	if t != nil && t.Enabled {
		return profileErr("built-in tailscale is disabled in this build")
	}
	return nil
}

func (t *ProfileTailscale) hostname() string { return "" }

func (t *ProfileTailscale) forwards() ([]tailscaleForward, error) { return nil, nil }

type tailscaleConfig struct {
	Hostname, StateDir string
}

var subscriptionsDormant atomic.Bool

func newTailscaleNode(tailscaleConfig) (*nodeExit, error) {
	return nil, errors.New("built-in tailscale is disabled in this build")
}

func tailscaleOnly(*Profile) bool                  { return false }
func tailscaleOnlyOptions(o Options, _ *Profile) Options { return o }
func onlyTailscaleProfile(p *Profile) *Profile     { return p }
func tailscaleActive(*Profile) *ProfileTailscale   { return nil }
func (p parsedRules) withTailscaleBlock() parsedRules { return p }
func startTailscale(string)                        {}
func applyTailscaleForwards([]tailscaleForward)    {}
func tailscaleNetworkEvent(NetworkState)           {}
func closeTailscale()                              {}

type TailscaleStatusInfo struct {
	Enabled bool   `json:"enabled"`
	State   string `json:"state"`
}

func tailscaleSummary() *TailscaleStatusInfo { return nil }

func TailscaleStatus() string {
	b, _ := json.Marshal(TailscaleStatusInfo{Enabled: false, State: "stopped"})
	return string(b)
}

var ErrTailscaleOff = errors.New("tailscale is off")

func TailscaleLogin() error     { return ErrTailscaleOff }
func TailscaleLogout() error    { return ErrTailscaleOff }
func TailscaleReconnect() error { return ErrTailscaleOff }

func lookupTailscaleDNS(string) ([]netip.Addr, bool, bool) { return nil, false, false }
