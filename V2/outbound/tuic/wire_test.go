package tuic

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
)

func TestAddressWireForms(t *testing.T) {
	// The bytes the specification gives: ATYP, then the address, then the port big endian.
	for _, tc := range []struct {
		host string
		port uint16
		want []byte
	}{
		{"example.com", 443, append(append([]byte{0, 11}, "example.com"...), 0x01, 0xbb)},
		{"192.0.2.7", 80, []byte{1, 192, 0, 2, 7, 0, 80}},
		{"2001:db8::1", 8080, append(append([]byte{2}, netip.MustParseAddr("2001:db8::1").AsSlice()...), 0x1f, 0x90)},
		{"::ffff:192.0.2.7", 80, []byte{1, 192, 0, 2, 7, 0, 80}}, // a mapped address goes as IPv4
	} {
		a, err := newAddress(tc.host, tc.port)
		if err != nil {
			t.Fatal(err)
		}
		got := a.append(nil)
		if !bytes.Equal(got, tc.want) || a.size() != len(got) {
			t.Errorf("%s: %x, want %x (size %d)", tc.host, got, tc.want, a.size())
		}
		back, rest, err := parseAddress(append(got, 0xaa))
		if err != nil || len(rest) != 1 || back.port != tc.port {
			t.Errorf("%s: parse back %+v %v", tc.host, back, err)
		}
	}
	if none := (address{kind: atypNone}); !bytes.Equal(none.append(nil), []byte{0xff}) || none.size() != 1 {
		t.Error("the empty address is one byte 0xff")
	}
	for _, bad := range []string{"", string(make([]byte, 256))} {
		if _, err := newAddress(bad, 1); err == nil {
			t.Errorf("name of %d bytes accepted", len(bad))
		}
	}
	for name, b := range map[string][]byte{"empty": nil, "unknown type": {9, 1, 2}, "short domain": {0, 5, 'a', 'b'}, "short v4": {1, 1, 2}, "short v6": {2, 1}} {
		if _, _, err := parseAddress(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCommandLayouts(t *testing.T) {
	dst, _ := newAddress("192.0.2.7", 53)
	p := packet{assoc: 0x0102, id: 0x0304, total: 1, fragID: 0, addr: dst, data: []byte("hi")}
	want := []byte{5, 2, 1, 2, 3, 4, 1, 0, 0, 2, 1, 192, 0, 2, 7, 0, 53, 'h', 'i'}
	if got := p.append(nil); !bytes.Equal(got, want) {
		t.Fatalf("Packet %x, want %x", got, want)
	}
	back, err := parsePacket(want)
	if err != nil || back.assoc != 0x0102 || back.id != 0x0304 || back.total != 1 || string(back.data) != "hi" || back.addr.port != 53 {
		t.Fatalf("parse: %+v %v", back, err)
	}
	// The same message read from a stream, after its version and type.
	viaStream, err := readPacket(bytes.NewReader(want[2:]))
	if err != nil || viaStream.assoc != back.assoc || string(viaStream.data) != "hi" || viaStream.addr != back.addr {
		t.Fatalf("stream: %+v %v", viaStream, err)
	}
	// A domain source (a server may report one).
	dom, _ := newAddress("a.example", 9)
	viaStream, err = readPacket(bytes.NewReader(packet{assoc: 7, id: 1, total: 1, addr: dom, data: []byte("x")}.append(nil)[2:]))
	if err != nil || viaStream.addr.host != "a.example" || string(viaStream.data) != "x" {
		t.Fatalf("stream with a name: %+v %v", viaStream, err)
	}
	for name, b := range map[string][]byte{
		"short": want[:9], "wrong version": append([]byte{4}, want[1:]...), "wrong type": append([]byte{5, 3}, want[2:]...),
		"data cut": want[:len(want)-1], "zero fragments": {5, 2, 0, 1, 0, 1, 0, 0, 0, 0, 0xff},
	} {
		if _, err := parsePacket(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := readPacket(bytes.NewReader(want[2 : len(want)-1])); err == nil {
		t.Error("a stream cut in the data was accepted")
	}
}

// newAssoc makes an association with no session: enough to drive reassembly.
func newAssoc() *assoc {
	return &assoc{rx: make(chan datagram, 64), done: make(chan struct{}), wake: make(chan struct{}, 1)}
}

func frag(id uint16, total, i uint8, data string) packet {
	addr := address{kind: atypNone}
	if i == 0 {
		addr, _ = newAddress("192.0.2.1", 53)
	}
	return packet{assoc: 1, id: id, total: total, fragID: i, addr: addr, data: []byte(data)}
}

func TestReassembly(t *testing.T) {
	a := newAssoc()
	read := func() (string, net.Addr) {
		select {
		case d := <-a.rx:
			return string(d.data), d.from
		default:
			return "", nil
		}
	}
	// In order, out of order, with a duplicate.
	for _, order := range [][]uint8{{0, 1, 2}, {2, 0, 1}, {1, 1, 2, 0}} {
		for _, i := range order {
			a.receive(frag(5, 3, i, []string{"aa", "bb", "cc"}[i]))
		}
		got, from := read()
		if got != "aabbcc" || from.String() != "192.0.2.1:53" {
			t.Errorf("order %v: %q from %v", order, got, from)
		}
		if extra, _ := read(); extra != "" {
			t.Errorf("order %v: delivered twice", order)
		}
	}
	// A fragment out of range, an incomplete packet and a whole one in between do not disturb each other.
	a.receive(frag(6, 2, 5, "bad"))
	a.receive(frag(7, 2, 0, "x"))
	a.receive(frag(8, 1, 0, "whole"))
	if got, _ := read(); got != "whole" {
		t.Errorf("whole packet: %q", got)
	}
	a.receive(frag(7, 2, 1, "y"))
	if got, _ := read(); got != "xy" {
		t.Errorf("late fragment: %q", got)
	}
	// Incomplete packets are bounded and expire.
	for id := uint16(100); id < 100+2*maxBags; id++ {
		a.receive(frag(id, 2, 0, "half"))
	}
	if len(a.bags) > maxBags {
		t.Errorf("%d incomplete packets kept", len(a.bags))
	}
	// With the table full, a new packet is still reassembled (the oldest incomplete one makes room).
	a.receive(frag(5000, 2, 0, "ne"))
	a.receive(frag(5000, 2, 1, "w"))
	if got, _ := read(); got != "new" {
		t.Errorf("packet after a full table: %q", got)
	}
	if len(a.bags) > maxBags {
		t.Errorf("%d incomplete packets kept after eviction", len(a.bags))
	}
	if _, kept := a.bags[100]; kept {
		t.Error("the oldest incomplete packet was kept over a newer one")
	}
	for _, b := range a.bags {
		b.first = time.Now().Add(-2 * bagLifetime)
	}
	a.receive(frag(900, 2, 0, "new"))
	if len(a.bags) != 1 {
		t.Errorf("%d incomplete packets after expiry", len(a.bags))
	}
	// A source the server gave as a name.
	a.receive(packet{assoc: 1, id: 1, total: 1, addr: address{kind: atypDomain, host: "h.example", port: 7}, data: []byte("n")})
	if got, from := read(); got != "n" || from.(*outbound.HostAddr).Host != "h.example" {
		t.Errorf("named source: %q %v", got, from)
	}
	// A full queue drops the newest.
	for i := 0; i < 100; i++ {
		a.receive(packet{assoc: 1, id: uint16(i), total: 1, addr: address{kind: atypIPv4, ip: netip.MustParseAddr("192.0.2.1")}, data: []byte("q")})
	}
	if len(a.rx) != cap(a.rx) {
		t.Errorf("queue holds %d of %d", len(a.rx), cap(a.rx))
	}
}
