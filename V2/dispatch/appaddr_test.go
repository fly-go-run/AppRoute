package dispatch

import (
	"context"
	"crypto/tls"
	"net/netip"
	"testing"

	"github.com/fly-go-run/AppRoute/V2/exit"
	"github.com/fly-go-run/AppRoute/V2/group"
	"github.com/fly-go-run/AppRoute/V2/rule"
)

// SN1: a name sniffed from a flow the app opened by address keeps that address for DIRECT (Dest.AppAddr).

// destExit records the Dest of every attempt and connects to an echo destination.
func destExit(t *testing.T, name string, direct bool) (*fakeExit, <-chan Dest) {
	seen := make(chan Dest, 4)
	x := &fakeExit{name: name, direct: direct, dial: func(ctx context.Context, d *Dial) (DialResult, error) {
		seen <- d.Dest
		return DialResult{Conn: echoConn(t), Chain: []string{name}}, nil
	}}
	return x, seen
}

// serveOnce runs one flow through o, writes a TLS hello for sni (when set) and returns the Dest the exit was given.
func serveOnce(t *testing.T, o rigOptions, sni string, seen <-chan Dest) Dest {
	t.Helper()
	r := newRig(t, o)
	if sni != "" {
		hello := clientHello(t, sni, tls.VersionTLS13)
		_, _ = r.app.Write(hello)
		readN(t, r.app, len(hello))
	} else {
		<-r.obs.estCh
	}
	r.app.Close()
	r.wait()
	select {
	case d := <-seen:
		return d
	default:
		t.Fatal("the exit was not dialled")
		return Dest{}
	}
}

func TestSniffedByAddressFlowCarriesTheAppAddress(t *testing.T) {
	x, seen := destExit(t, "DIRECT", true)
	d := serveOnce(t, rigOptions{exit: x, meta: ipMeta("116.131.226.9", 443), sniff: true}, "img.example.com", seen)
	if d.Host != "img.example.com" || d.AppAddr != netip.MustParseAddr("116.131.226.9") || d.IP.IsValid() {
		t.Errorf("exit saw %+v", d)
	}
}

// An IP rule's lookup of the sniffed name changes Dest.IP; the app's address stays what the app opened.
func TestRuleLookupLeavesTheAppAddress(t *testing.T) {
	x, seen := destExit(t, "DIRECT", true)
	res := &fakeResolver{ips: map[string]netip.Addr{"img.example.com": netip.MustParseAddr("109.244.227.1")}}
	rules := []fakeRule{{info: RuleInfo{Type: "GeoIP", Policy: "DIRECT"}, match: func(m *rule.Meta) bool { m.ResolveIP(); return m.DstIP.IsValid() }}}
	d := serveOnce(t, rigOptions{meta: ipMeta("116.131.226.9", 443), sniff: true, resolve: res, rules: rules, exits: map[string]Exit{"DIRECT": x}}, "img.example.com", seen)
	if res.calls.Load() != 1 || d.IP != netip.MustParseAddr("109.244.227.1") || d.AppAddr != netip.MustParseAddr("116.131.226.9") {
		t.Errorf("lookups=%d, exit saw %+v", res.calls.Load(), d)
	}
}

func TestAppAddressOnlyForSniffedByAddressFlows(t *testing.T) {
	mapped := &fakeNames{mapping: true, byIP: map[netip.Addr]string{netip.MustParseAddr("203.0.113.5"): "mapped.example.com"}}
	hosts := &fakeNames{addr: map[string]netip.Addr{"img.example.com": netip.MustParseAddr("10.1.2.3")}}
	cases := []struct {
		name     string
		meta     Meta
		names    Names
		sniff    bool
		sni      string
		wantHost string
		wantIP   string
	}{
		{"opened by name", defaultMeta("named.example.com", 443), nil, true, "", "named.example.com", ""},
		{"plain address", ipMeta("93.184.216.34", 443), nil, false, "", "", "93.184.216.34"},
		{"mapped name", ipMeta("203.0.113.5", 443), mapped, true, "", "mapped.example.com", "203.0.113.5"},
		{"hosts table answers the sniffed name", ipMeta("93.184.216.34", 443), hosts, true, "img.example.com", "", "10.1.2.3"},
		{"unmapped fake IP", ipMeta("198.18.0.99", 443), fakeNamesFor("other", "198.18.0.1"), true, "img.example.com", "img.example.com", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			x, seen := destExit(t, "DIRECT", true)
			d := serveOnce(t, rigOptions{exit: x, meta: c.meta, names: c.names, sniff: c.sniff}, c.sni, seen)
			if d.AppAddr.IsValid() || d.Host != c.wantHost || (c.wantIP == "") != !d.IP.IsValid() || (c.wantIP != "" && d.IP.String() != c.wantIP) {
				t.Errorf("exit saw %+v", d)
			}
		})
	}
}

// A select group that ends at DIRECT passes DIRECT the dispatcher's Dest, the app's address included.
func TestSelectGroupHandsDirectTheAppAddress(t *testing.T) {
	x, seen := destExit(t, "DIRECT", true)
	g, err := group.NewSelect("节点选择", []exit.Exit{x}, group.SelectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	rules := []fakeRule{{info: RuleInfo{Policy: "节点选择"}, match: func(*rule.Meta) bool { return true }}}
	d := serveOnce(t, rigOptions{meta: ipMeta("116.131.226.9", 443), sniff: true, rules: rules, exits: map[string]Exit{"节点选择": g}}, "img.example.com", seen)
	if d.Host != "img.example.com" || d.AppAddr != netip.MustParseAddr("116.131.226.9") {
		t.Errorf("DIRECT saw %+v", d)
	}
}
