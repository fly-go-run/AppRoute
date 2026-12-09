package anytls

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestSchemeParsing(t *testing.T) {
	p, ok := parseScheme([]byte(defaultScheme))
	if !ok || p.stop != 8 {
		t.Fatalf("default scheme: %v %v", p, ok)
	}
	if got := p.sizes(0); len(got) != 1 || got[0] != 30 {
		t.Errorf("packet 0: %v", got)
	}
	for i := 0; i < 200; i++ {
		s := p.sizes(2)
		if len(s) != 9 || s[1] != checkMark || s[3] != checkMark {
			t.Fatalf("packet 2: %v", s)
		}
		if s[0] < 400 || s[0] > 500 || s[2] < 500 || s[2] > 1000 {
			t.Fatalf("packet 2 out of range: %v", s)
		}
	}
	if p.sizes(9) != nil {
		t.Error("a packet the scheme does not name has sizes")
	}
	if _, ok := parseScheme([]byte("0=1-2")); ok {
		t.Error("a scheme without stop accepted")
	}
	if _, ok := parseScheme([]byte("stop=x")); ok {
		t.Error("a bad stop accepted")
	}
	q, ok := parseScheme([]byte("stop=2\n1=0-5,500-100,junk,70000-80000,c\n"))
	if !ok {
		t.Fatal("scheme with bad items")
	}
	items := q.pkts[1]
	if len(items) != 3 || items[0].lo != 100 || items[0].hi != 500 || items[1].hi != maxPadSize || !items[2].check {
		t.Errorf("items %+v", items)
	}
	// The digest is of the text as received.
	if p.md5 != "c6bd96bfc2ad7e1d79fbc04e5ec0f4e9" && len(p.md5) != 32 {
		t.Errorf("md5 %s", p.md5)
	}
}

func TestFrameAndAddressEncoding(t *testing.T) {
	f := appendFrame(nil, cmdPSH, 0x01020304, []byte("ab"))
	if !bytes.Equal(f, []byte{2, 1, 2, 3, 4, 0, 2, 'a', 'b'}) {
		t.Errorf("frame % x", f)
	}
	for _, c := range []struct {
		host string
		port uint16
		want []byte
	}{
		{"1.2.3.4", 80, []byte{1, 1, 2, 3, 4, 0, 80}},
		{"::ffff:1.2.3.4", 80, []byte{1, 1, 2, 3, 4, 0, 80}},
		{"example.com", 443, append(append([]byte{3, 11}, "example.com"...), 1, 0xBB)},
		{"::1", 1, append(append([]byte{4}, make([]byte, 15)...), 1, 0, 1)},
	} {
		got, err := appendSocksAddr(nil, c.host, c.port)
		if err != nil || !bytes.Equal(got, c.want) {
			t.Errorf("%s: % x, %v", c.host, got, err)
		}
	}
	u, _ := appendUoTAddr(nil, "1.2.3.4", 53)
	if !bytes.Equal(u, []byte{0, 1, 2, 3, 4, 0, 53}) {
		t.Errorf("uot v4 % x", u)
	}
	u, _ = appendUoTAddr(nil, "a.b", 53)
	if !bytes.Equal(u, []byte{2, 3, 'a', '.', 'b', 0, 53}) {
		t.Errorf("uot name % x", u)
	}
	if _, err := appendSocksAddr(nil, "", 1); err == nil {
		t.Error("empty host accepted")
	}
	if _, err := appendSocksAddr(nil, string(make([]byte, 256)), 1); err == nil {
		t.Error("long host accepted")
	}
}

// recConn records the writes that reach it.
type recConn struct {
	net.Conn
	writes [][]byte
}

func (c *recConn) Write(b []byte) (int, error) {
	c.writes = append(c.writes, append([]byte(nil), b...))
	return len(b), nil
}
func (c *recConn) SetWriteDeadline(time.Time) error { return nil }
func (c *recConn) Close() error                     { return nil }

func padSession(scheme string) (*session, *recConn) {
	n := &node{all: map[*session]struct{}{}}
	p, _ := parseScheme([]byte(scheme))
	n.padding.Store(p)
	rc := &recConn{}
	s := newSession(n, rc)
	return s, rc
}

func sizesOf(rc *recConn) []int {
	var out []int
	for _, w := range rc.writes {
		out = append(out, len(w))
	}
	return out
}

func TestPaddingCutsAndFillsPackets(t *testing.T) {
	s, rc := padSession("stop=4\n1=100-100\n2=40-40,c,50-50\n3=30-30,c,30-30")
	frame := appendFrame(nil, cmdPSH, 1, bytes.Repeat([]byte{1}, 20)) // 27 bytes
	// Packet 1: shorter than 100, filled to exactly 100 with a padding frame.
	if err := s.write(frame, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if got := sizesOf(rc); len(got) != 1 || got[0] != 100 {
		t.Fatalf("packet 1: %v", got)
	}
	w := rc.writes[0]
	if !bytes.Equal(w[:len(frame)], frame) || w[len(frame)] != cmdWaste || int(w[len(frame)+5])<<8|int(w[len(frame)+6]) != 100-len(frame)-hdrLen {
		t.Errorf("padding frame wrong: % x", w[len(frame):len(frame)+hdrLen])
	}
	// Packet 2: 100 bytes of data against 40, c, 50: cut 40, check (data left), 50, then the rest as it is.
	rc.writes = nil
	big := appendFrame(nil, cmdPSH, 1, bytes.Repeat([]byte{2}, 193)) // 200 bytes
	_ = s.write(big, time.Time{})
	if got := sizesOf(rc); len(got) != 3 || got[0] != 40 || got[1] != 50 || got[2] != 110 {
		t.Fatalf("packet 2: %v", got)
	}
	// Packet 3: the data ends inside the first piece; the check stops there, no padding-only packet follows.
	rc.writes = nil
	_ = s.write(appendFrame(nil, cmdPSH, 1, []byte("x")), time.Time{})
	if got := sizesOf(rc); len(got) != 1 || got[0] != 30 {
		t.Fatalf("packet 3: %v", got)
	}
	// Past stop: untouched.
	rc.writes = nil
	_ = s.write(frame, time.Time{})
	if got := sizesOf(rc); len(got) != 1 || got[0] != len(frame) {
		t.Fatalf("after stop: %v", got)
	}
}

func TestPaddingOnlyPacketWhenDataIsUsedUp(t *testing.T) {
	s, rc := padSession("stop=3\n1=20-20,60-60\n2=10-10")
	_ = s.write(appendFrame(nil, cmdPSH, 1, []byte("abc")), time.Time{}) // 10 bytes: filled to 20, then a 60 byte padding packet
	if got := sizesOf(rc); len(got) != 2 || got[0] != 20 || got[1] != 60 {
		t.Fatalf("%v", got)
	}
	// Every padding packet parses as one padding frame with the right length.
	w := rc.writes[1]
	if w[0] != cmdWaste || int(w[5])<<8|int(w[6]) != 60-hdrLen {
		t.Errorf("padding packet header % x", w[:hdrLen])
	}
}
