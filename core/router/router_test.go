package router

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"

	D "github.com/miekg/dns"

	"github.com/fly-go-run/AppRoute/core/engine"
	"github.com/fly-go-run/AppRoute/core/router/ui"
)

func TestCompileDeviceTable(t *testing.T) {
	tbl, rules, err := CompileDeviceTable([]DevicePolicy{
		{CIDR: "192.168.100.50", Name: "AppleTV", Policy: "节点选择", Strict: true},
		{CIDR: "192.168.100.60/32", Name: "NAS", Policy: "DIRECT", Direct: true},
	})
	if err != nil {
		t.Fatalf("CompileDeviceTable: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("expected 2 rules, got %d: %v", len(rules), rules)
	}
	if rules[0] != "SRC-IP-CIDR,192.168.100.50/32,节点选择" {
		t.Fatalf("unexpected rule[0]: %s", rules[0])
	}

	id, flags := tbl.Lookup(netip.MustParseAddr("192.168.100.50"))
	if id.Process != "AppleTV" || flags&engine.FlagStrict == 0 || flags&engine.FlagDirect != 0 {
		t.Fatalf("unexpected lookup for AppleTV: id=%+v flags=%v", id, flags)
	}

	id2, flags2 := tbl.Lookup(netip.MustParseAddr("192.168.100.60"))
	if id2.Process != "NAS" || flags2&engine.FlagDirect == 0 || flags2&engine.FlagStrict != 0 {
		t.Fatalf("unexpected lookup for NAS: id=%+v flags=%v", id2, flags2)
	}

	id3, flags3 := tbl.Lookup(netip.MustParseAddr("192.168.100.99"))
	if id3.Process != "192.168.100.99" || flags3 != 0 {
		t.Fatalf("unexpected fallback lookup: id=%+v flags=%v", id3, flags3)
	}
}

func TestCompilePolicyTableStrictDestinations(t *testing.T) {
	tbl, rules, err := CompilePolicyTable(
		[]DevicePolicy{
			{CIDR: "192.168.100.60/32", Name: "NAS", Policy: "DIRECT", Direct: true},
		},
		StrictDestinations{
			Target:  "AI",
			Domains: []string{"anthropic.com", ".claude.ai."},
			CIDRs:   []string{"160.79.104.0/23"},
		},
	)
	if err != nil {
		t.Fatalf("CompilePolicyTable: %v", err)
	}
	joined := strings.Join(rules, "\n")
	for _, want := range []string{
		"IP-CIDR,160.79.104.0/23,AI,no-resolve",
		"DOMAIN-SUFFIX,anthropic.com,AI",
		"DOMAIN-SUFFIX,claude.ai,AI",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing expected rule %q in:\n%s", want, joined)
		}
	}

	// Normal LAN client hitting strict CIDR or domain gets FlagStrict.
	_, flags := tbl.LookupFlow(netip.MustParseAddr("192.168.100.20"), "", netip.MustParseAddr("160.79.104.10"))
	if flags&engine.FlagStrict == 0 {
		t.Fatalf("expected FlagStrict for 160.79.104.10, got %v", flags)
	}
	_, flags = tbl.LookupFlow(netip.MustParseAddr("192.168.100.20"), "api.anthropic.com", netip.Addr{})
	if flags&engine.FlagStrict == 0 {
		t.Fatalf("expected FlagStrict for api.anthropic.com, got %v", flags)
	}
	_, flags = tbl.LookupFlow(netip.MustParseAddr("192.168.100.20"), "example.com", netip.MustParseAddr("93.184.216.34"))
	if flags != 0 {
		t.Fatalf("expected 0 flags for normal destination, got %v", flags)
	}

	// Explicit Direct device is not marked strict (cannot combine FlagStrict|FlagDirect).
	_, flags = tbl.LookupFlow(netip.MustParseAddr("192.168.100.60"), "api.anthropic.com", netip.MustParseAddr("160.79.104.10"))
	if flags&engine.FlagDirect == 0 || flags&engine.FlagStrict != 0 {
		t.Fatalf("direct device must not get FlagStrict, got %v", flags)
	}
}

func TestCompileDeviceTableRejectsStrictDirect(t *testing.T) {
	_, _, err := CompileDeviceTable([]DevicePolicy{
		{CIDR: "192.168.100.50/32", Strict: true, Direct: true},
	})
	if err == nil {
		t.Fatal("expected error when strict and direct are both true")
	}
}

func TestEmbeddedUIHandler(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	ui.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("unexpected content-type: %q", ct)
	}
	if !strings.Contains(rec.Body.String(), "<title>AppRoute</title>") {
		t.Fatalf("embedded HTML missing title")
	}
}

func TestDeviceNames(t *testing.T) {
	dir := t.TempDir()
	leases := dir + "/dhcp.leases"
	if err := os.WriteFile(leases, []byte(strings.Join([]string{
		"1796700000 aa:bb:cc:dd:ee:01 192.168.100.235 macbook-m1 01:aa:bb:cc:dd:ee:01",
		"1796700000 aa:bb:cc:dd:ee:02 192.168.100.153 * 01:aa:bb:cc:dd:ee:02",
		"1796700000 aa:bb:cc:dd:ee:03 192.168.100.220 MiAiSoundbox-OH2P *",
		"1796700000 aa:bb:cc:dd:ee:04 fd00::5 v6-host *",
		"garbage",
	}, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	got := DeviceNames(leases, []DevicePolicy{{CIDR: "192.168.100.220/32", Name: "小爱音箱"}, {CIDR: "192.168.100.0/24", Name: "整个网段"}})
	want := map[string]string{"192.168.100.235": "macbook-m1", "192.168.100.220": "小爱音箱"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q", k, got[k], v)
		}
	}
	if n := DeviceNames(dir+"/missing", nil); len(n) != 0 {
		t.Errorf("missing lease file: got %v", n)
	}
}

func TestDNSUDPSizeAndEDNSClientSubnet(t *testing.T) {
	// Without EDNS0, UDP limit is 512 bytes.
	plainReq := new(D.Msg)
	plainReq.SetQuestion("big.example.com.", D.TypeTXT)
	if got := dnsUDPSize(plainReq); got != 512 {
		t.Fatalf("plain dnsUDPSize = %d, want 512", got)
	}

	// With EDNS0, clamped to [512, 1232].
	ednsReq := new(D.Msg)
	ednsReq.SetQuestion("big.example.com.", D.TypeTXT)
	ednsReq.SetEdns0(4096, false)
	if got := dnsUDPSize(ednsReq); got != 1232 {
		t.Fatalf("large edns dnsUDPSize = %d, want 1232", got)
	}
	smallEdns := new(D.Msg)
	smallEdns.SetQuestion("big.example.com.", D.TypeTXT)
	smallEdns.SetEdns0(256, false)
	if got := dnsUDPSize(smallEdns); got != 512 {
		t.Fatalf("small edns dnsUDPSize = %d, want 512", got)
	}

	// Oversized UDP reply gets truncated to 512 with TC=1.
	bigResp := new(D.Msg)
	bigResp.SetReply(plainReq)
	for i := 0; i < 12; i++ {
		bigResp.Answer = append(bigResp.Answer, &D.TXT{
			Hdr: D.RR_Header{Name: "big.example.com.", Rrtype: D.TypeTXT, Class: D.ClassINET, Ttl: 60},
			Txt: []string{strings.Repeat("a", 80)},
		})
	}
	bigResp.Truncate(dnsUDPSize(plainReq))
	if !bigResp.Truncated {
		t.Fatal("expected oversized UDP reply to be marked Truncated")
	}
	packed, err := bigResp.Pack()
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	if len(packed) > 512 {
		t.Fatalf("truncated reply packed to %d bytes, want <= 512", len(packed))
	}

	// EDNS Client Subnet recovery for dnsmasq-forwarded loopback queries.
	ecsReq := new(D.Msg)
	ecsReq.SetQuestion("example.com.", D.TypeA)
	opt := &D.OPT{
		Hdr: D.RR_Header{Name: ".", Rrtype: D.TypeOPT, Class: 1232},
		Option: []D.EDNS0{&D.EDNS0_SUBNET{
			Code:          D.EDNS0SUBNET,
			Family:        1,
			SourceNetmask: 32,
			Address:       net.ParseIP("192.168.100.50").To4(),
		}},
	}
	ecsReq.Extra = append(ecsReq.Extra, opt)
	gotIP, ok := ednsClientSubnetIP(ecsReq)
	if !ok || gotIP != netip.MustParseAddr("192.168.100.50") {
		t.Fatalf("ednsClientSubnetIP = %v, %v; want 192.168.100.50, true", gotIP, ok)
	}
}
