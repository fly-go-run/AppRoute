package outbound_test

import (
	"reflect"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

func TestParseBandwidth(t *testing.T) {
	for in, want := range map[string]uint64{
		"": 0, "100": 12_500_000, "100 Mbps": 12_500_000, "100Mbps": 12_500_000, "1 Gbps": 125_000_000,
		"10 MBps": 10_000_000, "512 Kbps": 64_000, "800 Bps": 800, "2 Tbps": 250_000_000_000,
	} {
		got, err := outbound.ParseBandwidth(in)
		if err != nil || got != want {
			t.Errorf("%q = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"fast", "100 mbps", "1.5 Gbps", "-1", "10 Mb"} {
		if _, err := outbound.ParseBandwidth(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestParsePortList(t *testing.T) {
	got, err := outbound.ParsePortList("20000-20002,443/30000, 443")
	want := []uint16{443, 20000, 20001, 20002, 30000}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v %v", got, err)
	}
	for _, in := range []string{"", "*"} {
		if got, err := outbound.ParsePortList(in); got != nil || err != nil {
			t.Errorf("%q = %v %v", in, got, err)
		}
	}
	for _, in := range []string{"0", "70000", "a-b", "1-2-3", "20000-"} {
		if _, err := outbound.ParsePortList(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
	if got, _ := outbound.ParsePortList("5-3"); !reflect.DeepEqual(got, []uint16{3, 4, 5}) {
		t.Errorf("reversed range = %v", got)
	}
}

func TestParseHopInterval(t *testing.T) {
	for in, want := range map[string][2]time.Duration{
		"": {0, 0}, "30": {30 * time.Second, 30 * time.Second}, "10-30": {10 * time.Second, 30 * time.Second}, "30-10": {10 * time.Second, 30 * time.Second},
	} {
		lo, hi, err := outbound.ParseHopInterval(in)
		if err != nil || lo != want[0] || hi != want[1] {
			t.Errorf("%q = %v %v %v", in, lo, hi, err)
		}
	}
	if _, _, err := outbound.ParseHopInterval("x"); err == nil {
		t.Error("x accepted")
	}
}
