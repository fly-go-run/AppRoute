//go:build !approute_no_tailscale

package engine

import (
	"net/netip"
	"strings"
	"sync"
	"testing"

	V2T "github.com/fly-go-run/AppRoute/V2/outbound/tailscale"
)

// fakeForwarding is a node that records what the engine tells its inbound forwards.
type fakeForwarding struct {
	fakeTailscale
	fmu       sync.Mutex
	forwards  []V2T.Forward
	suspended bool
	calls     []string
}

func (f *fakeForwarding) SetForwards(fs []V2T.Forward) error {
	f.fmu.Lock()
	defer f.fmu.Unlock()
	f.forwards = append([]V2T.Forward(nil), fs...)
	f.calls = append(f.calls, "set")
	return nil
}
func (f *fakeForwarding) SuspendForwards() {
	f.fmu.Lock()
	defer f.fmu.Unlock()
	f.suspended = true
	f.calls = append(f.calls, "suspend")
}
func (f *fakeForwarding) ResumeForwards() {
	f.fmu.Lock()
	defer f.fmu.Unlock()
	f.suspended = false
	f.calls = append(f.calls, "resume")
}
func (f *fakeForwarding) ForwardsSuspended() bool {
	f.fmu.Lock()
	defer f.fmu.Unlock()
	return f.suspended
}
func (f *fakeForwarding) ForwardStates() []V2T.ForwardState {
	f.fmu.Lock()
	defer f.fmu.Unlock()
	var out []V2T.ForwardState
	for _, x := range f.forwards {
		out = append(out, V2T.ForwardState{Port: x.Port, Listening: true})
	}
	return out
}
func (f *fakeForwarding) state() (fs []V2T.Forward, suspended bool) {
	f.fmu.Lock()
	defer f.fmu.Unlock()
	return append([]V2T.Forward(nil), f.forwards...), f.suspended
}

func tsForwardProfile(t testing.TB, forwards ...ProfileForward) string {
	return profileJSON(t, Profile{Tailscale: &ProfileTailscale{Enabled: true, Hostname: "approute-mac", Forwards: forwards}})
}

func TestProfileForwards(t *testing.T) {
	good := ProfileForward{Port: 7656, Target: "127.0.0.1:7656", Allow: []string{"tag:relay"}}
	p, err := ParseProfile(tsForwardProfile(t, good, ProfileForward{Port: 7657, Target: "[::1]:7657"}))
	if err != nil || len(p.Tailscale.Forwards) != 2 {
		t.Fatalf("good forwards: %v %v", p, err)
	}
	for name, f := range map[string]ProfileForward{
		"another host":      {Port: 7656, Target: "192.168.1.10:7656"},
		"a tailnet host":    {Port: 7656, Target: "100.64.0.9:7656"},
		"a name":            {Port: 7656, Target: "localhost:7656"},
		"no port in target": {Port: 7656, Target: "127.0.0.1"},
		"port 0":            {Port: 0, Target: "127.0.0.1:1"},
		"port too big":      {Port: 70000, Target: "127.0.0.1:1"},
		"bad allow":         {Port: 7656, Target: "127.0.0.1:1", Allow: []string{"relay"}},
	} {
		if _, err := ParseProfile(tsForwardProfile(t, f)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := ParseProfile(tsForwardProfile(t, good, good)); err == nil {
		t.Error("the same tailnet port twice was accepted")
	}
	// Absent: nothing is forwarded.
	p, err = ParseProfile(tsProfile(t, "approute-mac"))
	if err != nil || len(p.Tailscale.Forwards) != 0 {
		t.Errorf("default forwards: %v %v", p, err)
	}
}

// The node gets the profile's forwards after the start and after every apply; the switch off leaves none; sleep suspends them
// and the wake resumes; a status reports them.
func TestTailscaleForwardsFollowTheProfileAndTheSleep(t *testing.T) {
	socks, _ := socksServer(t, 0)
	fake := &fakeForwarding{fakeTailscale: fakeTailscale{raw: V2T.Raw{Started: true, BackendState: "Running"}}}
	oldLookup := tailscaleNodeLookup
	t.Cleanup(func() { tailscaleNodeLookup = oldLookup })
	tsStandIn(t, socks, nil)
	tailscaleNodeLookup = func() tailscaleNode { return fake }

	cport := freePort(t)
	o := Options{HomeDir: t.TempDir(), ShareLinks: testLinks, Rules: "MATCH,DIRECT", ControllerPort: cport, ControllerSecret: "s",
		Profile: tsForwardProfile(t, ProfileForward{Port: 7656, Target: "127.0.0.1:7656", Allow: []string{"tag:relay"}})}
	if _, err := Start(o); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(Stop)
	fs, suspended := fake.state()
	want := V2T.Forward{Port: 7656, Target: netip.MustParseAddrPort("127.0.0.1:7656"), Allow: []string{"tag:relay"}}
	if len(fs) != 1 || fs[0].Port != want.Port || fs[0].Target != want.Target || fs[0].Allow[0] != "tag:relay" || suspended {
		t.Fatalf("after start: %+v suspended=%v", fs, suspended)
	}
	if got := TailscaleStatus(); !strings.Contains(got, `"forwards":[{"port":7656,"listening":true}]`) {
		t.Errorf("status %s", got)
	}

	// Sleep and wake.
	NetworkEvent(NetAsleep, ChangeSame)
	if _, s := fake.state(); !s {
		t.Error("the forwards stayed open when the Mac went to sleep")
	}
	if got := TailscaleStatus(); !strings.Contains(got, `"sleeping":true`) {
		t.Errorf("status while asleep %s", got)
	}
	NetworkEvent(NetOnline, ChangeSame)
	if _, s := fake.state(); s {
		t.Error("the forwards stayed closed after the wake")
	}

	// An apply with a changed profile reaches the node; one while asleep keeps them suspended.
	NetworkEvent(NetAsleep, ChangeSame)
	if _, err := Apply(testLinks, "MATCH,DIRECT", tsForwardProfile(t, ProfileForward{Port: 7700, Target: "[::1]:7700"})); err != nil {
		t.Fatal(err)
	}
	fs, suspended = fake.state()
	if len(fs) != 1 || fs[0].Port != 7700 || !suspended {
		t.Errorf("after an apply while asleep: %+v suspended=%v", fs, suspended)
	}
	NetworkEvent(NetOnline, ChangeSame)

	// Switch off: no forwards.
	if _, err := Apply(testLinks, "MATCH,DIRECT", profileJSON(t, Profile{Tailscale: &ProfileTailscale{Enabled: false}})); err != nil {
		t.Fatal(err)
	}
	if fs, _ := fake.state(); len(fs) != 0 {
		t.Errorf("forwards left with the switch off: %+v", fs)
	}
}
