package lineprobe

import (
	"net/netip"
	"testing"
	"time"
)

// pathOf builds a path from "ttl address rtt-ms" triples; the last hop is the server when reached.
func pathOf(server string, reached bool, hops ...hopSpec) Path {
	p := Path{Server: netip.MustParseAddr(server), Reached: reached}
	for _, h := range hops {
		p.Hops = append(p.Hops, Hop{TTL: h.ttl, Addr: netip.MustParseAddr(h.addr), RTT: time.Duration(h.ms * float64(time.Millisecond))})
	}
	return p
}

type hopSpec struct {
	ttl  int
	addr string
	ms   float64
}

// The two real traces of 2026-11-08 (home, 电信).
func trace154() Path {
	return pathOf("198.51.100.28", true,
		hopSpec{1, "192.168.100.1", 5.2}, hopSpec{2, "192.168.1.1", 5.1}, hopSpec{3, "100.84.0.1", 8.4},
		hopSpec{7, "59.43.46.82", 30.7}, hopSpec{8, "59.43.130.206", 30.7}, hopSpec{10, "59.43.246.118", 160.0},
		hopSpec{11, "59.43.88.88", 170.1}, hopSpec{14, "198.51.100.28", 159.3})
}

func trace34() Path {
	return pathOf("203.0.113.209", true,
		hopSpec{1, "192.168.100.1", 3.7}, hopSpec{2, "192.168.1.1", 6.0}, hopSpec{3, "100.84.0.1", 8.2},
		hopSpec{6, "202.97.61.222", 14.4}, hopSpec{8, "202.97.89.146", 179.9}, hopSpec{9, "4.15.125.53", 173.0},
		hopSpec{10, "4.69.219.206", 180.3}, hopSpec{12, "203.0.113.209", 194.2})
}

type stationWant struct {
	name   string
	server bool
	ms     float64
	hops   []string
}

func checkStations(t *testing.T, got []Station, want []stationWant) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("stations = %+v, want %d", got, len(want))
	}
	for i, w := range want {
		g := got[i]
		if g.Name != w.name || g.Server != w.server || g.RTT != time.Duration(w.ms*float64(time.Millisecond)) || len(g.Hops) != len(w.hops) {
			t.Fatalf("station %d = %+v, want %+v", i, g, w)
		}
		for j, h := range w.hops {
			if g.Hops[j] != netip.MustParseAddr(h) {
				t.Fatalf("station %d hop %d = %v, want %s", i, j, g.Hops[j], h)
			}
		}
	}
}

func TestClassifyRealCN2GIA(t *testing.T) {
	l := Classify(trace154(), false)
	if l.Name != LineCN2GIA || l.ISP != "电信" || l.RTT != 159300*time.Microsecond {
		t.Fatalf("line = %+v", l)
	}
	checkStations(t, l.Stations, []stationWant{
		{StationLocal, false, 8.4, []string{"192.168.100.1", "192.168.1.1", "100.84.0.1"}},
		{"电信 CN2", false, 170.1, []string{"59.43.46.82", "59.43.130.206", "59.43.246.118", "59.43.88.88"}},
		{"", true, 159.3, []string{"198.51.100.28"}},
	})
}

func TestClassifyReal163(t *testing.T) {
	l := Classify(trace34(), false)
	if l.Name != Line163 || l.ISP != "电信" || l.RTT != 194200*time.Microsecond {
		t.Fatalf("line = %+v", l)
	}
	checkStations(t, l.Stations, []stationWant{
		{StationLocal, false, 8.2, []string{"192.168.100.1", "192.168.1.1", "100.84.0.1"}},
		{"电信 163", false, 179.9, []string{"202.97.61.222", "202.97.89.146"}},
		{StationAbroad, false, 180.3, []string{"4.15.125.53", "4.69.219.206"}},
		{"", true, 194.2, []string{"203.0.113.209"}},
	})
}

// The live trace of 2026-11-08 to 198.51.100.28 when the Beijing 163 router before CN2 answered (2 runs of 8): still GIA.
func TestClassifyGIAWithOne163AccessHop(t *testing.T) {
	p := pathOf("198.51.100.28", true,
		hopSpec{1, "192.168.100.1", 5}, hopSpec{3, "100.84.0.1", 8}, hopSpec{4, "202.97.117.134", 9},
		hopSpec{7, "59.43.46.82", 34}, hopSpec{8, "59.43.130.206", 30}, hopSpec{10, "59.43.246.118", 161},
		hopSpec{11, "59.43.88.88", 165}, hopSpec{14, "198.51.100.28", 158})
	if l := Classify(p, false); l.Name != LineCN2GIA {
		t.Fatalf("line = %+v", l)
	}
	gt := pathOf("8.8.8.8", true,
		hopSpec{1, "192.168.1.1", 2}, hopSpec{4, "202.97.1.1", 10}, hopSpec{5, "202.97.2.1", 25}, hopSpec{6, "202.97.3.1", 30},
		hopSpec{7, "59.43.1.1", 32}, hopSpec{9, "8.8.8.8", 150})
	if l := Classify(gt, false); l.Name != LineCN2GT {
		t.Fatalf("163 domestic, CN2 at the border: line = %+v", l)
	}
}

func TestClassifyCN2GT(t *testing.T) {
	p := pathOf("8.8.8.8", true,
		hopSpec{1, "192.168.1.1", 2}, hopSpec{4, "202.97.1.1", 10}, hopSpec{5, "59.43.1.1", 20}, hopSpec{9, "8.8.8.8", 150})
	l := Classify(p, false)
	if l.Name != LineCN2GT {
		t.Fatalf("line = %+v", l)
	}
	checkStations(t, l.Stations, []stationWant{
		{StationLocal, false, 2, []string{"192.168.1.1"}},
		{"电信 163", false, 10, []string{"202.97.1.1"}},
		{"电信 CN2", false, 20, []string{"59.43.1.1"}},
		{"", true, 150, []string{"8.8.8.8"}},
	})
}

func TestClassifyRelayInChina(t *testing.T) {
	p := pathOf("111.1.1.1", true, hopSpec{1, "192.168.1.1", 2}, hopSpec{4, "202.97.1.1", 10}, hopSpec{6, "111.1.1.1", 30})
	if l := Classify(p, true); l.Name != LineRelay || l.ISP != "电信" {
		t.Fatalf("line = %+v", l)
	}
}

func TestClassifyUnicomAndMobile(t *testing.T) {
	cases := []struct {
		addrs []string
		name  string
		isp   string
	}{
		{[]string{"219.158.1.1"}, Line4837, "联通"},
		{[]string{"219.158.1.1", "218.105.1.1"}, Line9929, "联通"},
		{[]string{"210.51.1.1"}, Line9929, "联通"},
		{[]string{"221.183.1.1"}, LineCMNET, "移动"},
		{[]string{"221.183.1.1", "223.120.1.1"}, LineCMI, "移动"},
	}
	for _, c := range cases {
		var hops []hopSpec
		for i, a := range c.addrs {
			hops = append(hops, hopSpec{i + 2, a, float64(10 * (i + 1))})
		}
		hops = append(hops, hopSpec{9, "8.8.4.4", 100})
		if l := Classify(pathOf("8.8.4.4", true, hops...), false); l.Name != c.name || l.ISP != c.isp {
			t.Errorf("%v: line = %+v, want %s %s", c.addrs, l, c.name, c.isp)
		}
	}
}

func TestClassifyUnknown(t *testing.T) {
	p := pathOf("1.2.3.4", true, hopSpec{1, "192.168.1.1", 2}, hopSpec{5, "5.5.5.5", 40}, hopSpec{8, "1.2.3.4", 80})
	l := Classify(p, false)
	if l.Name != LineUnknown || l.ISP != "" {
		t.Fatalf("line = %+v", l)
	}
	// A public hop in no table is no station of its own; the server is still there.
	checkStations(t, l.Stations, []stationWant{{StationLocal, false, 2, []string{"192.168.1.1"}}, {"", true, 80, []string{"1.2.3.4"}}})
}

func TestClassifyServerNeverAnswered(t *testing.T) {
	p := pathOf("1.2.3.4", false, hopSpec{1, "192.168.1.1", 2}, hopSpec{5, "59.43.1.1", 40})
	l := Classify(p, false)
	if l.Name != LineCN2GIA || l.RTT != 0 {
		t.Fatalf("line = %+v", l)
	}
	checkStations(t, l.Stations, []stationWant{
		{StationLocal, false, 2, []string{"192.168.1.1"}}, {"电信 CN2", false, 40, []string{"59.43.1.1"}}, {"", true, 0, []string{"1.2.3.4"}}})
}

func TestClassifyNoHops(t *testing.T) {
	l := Classify(Path{Server: netip.MustParseAddr("1.2.3.4")}, false)
	if l.Name != LineUnknown || len(l.Stations) != 1 || !l.Stations[0].Server {
		t.Fatalf("line = %+v", l)
	}
}

// A private hop inside the backbone neither ends the run nor becomes a station.
func TestClassifyPrivateHopInsideBackbone(t *testing.T) {
	p := pathOf("1.2.3.4", true, hopSpec{1, "192.168.1.1", 2}, hopSpec{4, "59.43.1.1", 20}, hopSpec{5, "10.0.0.1", 21}, hopSpec{6, "59.43.2.2", 22}, hopSpec{9, "1.2.3.4", 90})
	checkStations(t, Classify(p, false).Stations, []stationWant{
		{StationLocal, false, 2, []string{"192.168.1.1"}}, {"电信 CN2", false, 22, []string{"59.43.1.1", "59.43.2.2"}}, {"", true, 90, []string{"1.2.3.4"}}})
}

func TestTakeover(t *testing.T) {
	ms := time.Millisecond
	for _, c := range []struct {
		rtt, connect time.Duration
		want         bool
	}{
		{157 * ms, 4 * ms, true},
		{157 * ms, 160 * ms, false},
		{157 * ms, 39 * ms, true},  // under a quarter of 157 ms
		{157 * ms, 40 * ms, false}, // over it
		{30 * ms, 1 * ms, false},   // a near server: too short a round trip to judge
		{157 * ms, 0, false},       // no connect measured
		{40 * ms, 9 * ms, true},    // exactly the minimum round trip
		{39 * ms, 1 * ms, false},   // just under it
	} {
		if got := Takeover(c.rtt, c.connect); got != c.want {
			t.Errorf("Takeover(%v, %v) = %v, want %v", c.rtt, c.connect, got, c.want)
		}
	}
}

func TestTakenKeepsStations(t *testing.T) {
	l := Classify(trace154(), false).Taken()
	if l.Name != LineTakeover || len(l.Stations) != 3 || l.ISP != "电信" {
		t.Fatalf("line = %+v", l)
	}
}
