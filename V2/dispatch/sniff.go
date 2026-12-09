package dispatch

import (
	"bytes"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// The sniffer reads the destination name out of the first bytes of a stream: the server_name of a TLS ClientHello
// (RFC 8446 section 4.1.2, RFC 6066 section 3) and the Host of an HTTP/1 request (RFC 9112 sections 3.2 and 7.2). It
// runs only for a flow that arrived with an address and no name, so a rule and a remote resolver see the name the app
// meant rather than an address it resolved itself (possibly poisoned). Plain-text HTTP/2 is not sniffed.

type sniffProto uint8

const (
	protoNone sniffProto = iota
	protoTLS
	protoHTTP
)

// sniffProtoFor picks the protocol a destination port is sniffed as: 443 and 8443 are TLS, 80 and 8080 to 8880 HTTP.
func sniffProtoFor(port uint16) sniffProto {
	switch {
	case port == 443 || port == 8443:
		return protoTLS
	case port == 80 || (port >= 8080 && port <= 8880):
		return protoHTTP
	}
	return protoNone
}

// sniffResult is what one parse of the bytes read so far concludes.
type sniffResult uint8

const (
	sniffMore  sniffResult = iota // not enough bytes yet; need says how many
	sniffFound                    // the name is in host
	sniffNo                       // not this protocol, or no name in it
)

const (
	tlsRecordHeader = 5
	tlsMaxRecord    = 1 << 14
	tlsHandshake    = 0x16
	tlsClientHello  = 0x01
)

// sniffTLS parses the start of a TLS stream. need is the total number of bytes it wants when it answers sniffMore.
// A ClientHello split over several records is read across them.
func sniffTLS(b []byte) (host string, need int, res sniffResult) {
	var hello []byte // the handshake message so far, when it spans records
	wire := 0        // offset of the record being read
	for {
		if len(b)-wire < tlsRecordHeader {
			return "", wire + tlsRecordHeader, sniffMore
		}
		h := b[wire : wire+tlsRecordHeader]
		if h[0] != tlsHandshake || h[1] != 3 {
			return "", 0, sniffNo
		}
		n := int(h[3])<<8 | int(h[4])
		if n == 0 || n > tlsMaxRecord {
			return "", 0, sniffNo
		}
		start, end := wire+tlsRecordHeader, wire+tlsRecordHeader+n
		avail := min(len(b), end)
		var part []byte
		if avail > start {
			part = b[start:avail:avail] // capped: appending below must never write into b
		}
		if wire == 0 {
			hello = part
		} else {
			hello = append(hello, part...)
		}
		name, missing, r := clientHelloName(hello)
		switch r {
		case sniffFound:
			return name, 0, sniffFound
		case sniffNo:
			return "", 0, sniffNo
		}
		// The hello is incomplete. If this record is complete too, the rest is in the next one.
		if avail < end {
			return "", avail + min(missing, end-avail), sniffMore
		}
		wire = end
	}
}

// clientHelloName reads the server name from a handshake message prefix. missing is how many more bytes of the message
// are needed when it answers sniffMore.
func clientHelloName(m []byte) (host string, missing int, res sniffResult) {
	if len(m) < 4 {
		return "", 4 - len(m), sniffMore
	}
	if m[0] != tlsClientHello {
		return "", 0, sniffNo
	}
	size := 4 + (int(m[1])<<16 | int(m[2])<<8 | int(m[3]))
	// Waiting for more only makes sense up to the declared size; a field that points past it is not a hello.
	more := func(total int) (string, int, sniffResult) {
		if total > size {
			return "", 0, sniffNo
		}
		return "", total - len(m), sniffMore
	}
	// A reader of a prefix must not trust a length it cannot check yet; everything past size is another message.
	if len(m) > size {
		m = m[:size]
	}
	// need reports whether m holds n bytes; within the declared size a shortfall is only a matter of waiting.
	have := func(n int) bool { return n <= len(m) }
	p := 4 + 2 + 32 // handshake header, legacy_version, random
	if !have(p + 1) {
		return more(p + 1)
	}
	p += 1 + int(m[p]) // session_id
	if !have(p + 2) {
		return more(p + 2)
	}
	p += 2 + (int(m[p])<<8 | int(m[p+1])) // cipher_suites
	if !have(p + 1) {
		return more(p + 1)
	}
	p += 1 + int(m[p]) // compression_methods
	if p > size {
		return "", 0, sniffNo
	}
	if p == size {
		return "", 0, sniffNo // a hello without extensions has no name
	}
	if !have(p + 2) {
		return more(p + 2)
	}
	extEnd := p + 2 + (int(m[p])<<8 | int(m[p+1]))
	p += 2
	if extEnd > size {
		return "", 0, sniffNo
	}
	for p+4 <= extEnd {
		if !have(p + 4) {
			return more(p + 4)
		}
		typ, n := int(m[p])<<8|int(m[p+1]), int(m[p+2])<<8|int(m[p+3])
		p += 4
		if p+n > extEnd {
			return "", 0, sniffNo
		}
		if typ != 0 { // not server_name
			p += n
			continue
		}
		// server_name: a list of (type, length, name); the first host_name (type 0) is the name.
		if !have(p + n) {
			return more(p + n)
		}
		list := m[p : p+n]
		if len(list) < 2 || (int(list[0])<<8|int(list[1])) != len(list)-2 {
			return "", 0, sniffNo
		}
		list = list[2:]
		for len(list) >= 3 {
			nt, nl := list[0], int(list[1])<<8|int(list[2])
			if 3+nl > len(list) {
				return "", 0, sniffNo
			}
			if nt == 0 {
				if nl == 0 {
					return "", 0, sniffNo
				}
				return string(list[3 : 3+nl]), 0, sniffFound
			}
			list = list[3+nl:]
		}
		return "", 0, sniffNo
	}
	return "", 0, sniffNo
}

var httpMethods = [...]string{"GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "CONNECT", "PATCH", "TRACE"}

// sniffHTTP parses the start of an HTTP/1 request: the host of an absolute-form target, else the Host header.
func sniffHTTP(b []byte) (host string, need int, res sniffResult) {
	sp := bytes.IndexByte(b, ' ')
	if sp < 0 {
		// Still a prefix of a method?
		for _, m := range httpMethods {
			if len(b) <= len(m) && m[:len(b)] == string(b) {
				return "", len(b) + 1, sniffMore
			}
		}
		return "", 0, sniffNo
	}
	method := string(b[:sp])
	known := false
	for _, m := range httpMethods {
		if m == method {
			known = true
			break
		}
	}
	if !known {
		return "", 0, sniffNo
	}
	line, rest, ok := bytes.Cut(b, []byte("\r\n"))
	if !ok {
		return "", len(b) + 1, sniffMore
	}
	// request-target: between the first and the second space of the request line.
	target, _, ok := bytes.Cut(line[sp+1:], []byte(" "))
	if !ok || len(target) == 0 {
		return "", 0, sniffNo
	}
	switch {
	case target[0] == '/' || target[0] == '*':
		// origin-form: the host is in the headers
	default:
		// absolute-form ("http://host/path") or authority-form (CONNECT host:port): the host is in the target.
		t := target
		if i := bytes.Index(t, []byte("://")); i >= 0 {
			t = t[i+3:]
		}
		if i := bytes.IndexAny(t, "/?#"); i >= 0 {
			t = t[:i]
		}
		if i := bytes.LastIndexByte(t, '@'); i >= 0 {
			t = t[i+1:]
		}
		if h, ok := cleanHost(string(t)); ok {
			return h, 0, sniffFound
		}
	}
	for {
		var hl []byte
		hl, rest, ok = bytes.Cut(rest, []byte("\r\n"))
		if !ok {
			return "", len(b) + 1, sniffMore
		}
		if len(hl) == 0 {
			return "", 0, sniffNo // the header section ended without a Host
		}
		name, val, found := bytes.Cut(hl, []byte(":"))
		if !found || !strings.EqualFold(string(name), "host") {
			continue
		}
		if h, ok := cleanHost(string(bytes.TrimSpace(val))); ok {
			return h, 0, sniffFound
		}
		return "", 0, sniffNo
	}
}

// cleanHost turns a host[:port] or [v6]:port into a lower-case domain name, or reports that it is not one (an
// address, an empty or malformed value).
func cleanHost(s string) (string, bool) {
	if strings.HasPrefix(s, "[") { // an IPv6 literal
		return "", false
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	return validName(s)
}

// validName lower-cases a name and checks it is a domain name a rule could judge: letters, digits, hyphen, underscore
// and dots, labels of 1 to 63 bytes, 253 in all, not an IP address, no trailing dot.
func validName(s string) (string, bool) {
	if s == "" || len(s) > 253 || s[len(s)-1] == '.' {
		return "", false
	}
	label := 0
	lower := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			label++
		case c >= 'A' && c <= 'Z':
			label++
			lower = true
		case c == '.':
			if label == 0 {
				return "", false
			}
			label = 0
			continue
		default:
			return "", false
		}
		if label > 63 {
			return "", false
		}
	}
	if label == 0 {
		return "", false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", false
	}
	if lower {
		s = strings.ToLower(s)
	}
	return s, true
}

// sniffSkips remembers destinations whose first bytes were not a protocol the sniffer knows (a server that speaks
// first on port 443, say): after a few failures such a destination is not waited for any more, for a while. The sniff
// of a destination that never answers costs the flow a second each time.
type sniffSkips struct {
	mu sync.Mutex
	m  map[netip.AddrPort]skipEntry
}

type skipEntry struct {
	n    uint8
	last time.Time
}

const (
	skipAfter   = 5
	skipFor     = 10 * time.Minute
	skipEntries = 128
)

func (s *sniffSkips) skipped(dst netip.AddrPort, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[dst]
	if !ok {
		return false
	}
	if now.Sub(e.last) > skipFor {
		delete(s.m, dst)
		return false
	}
	return e.n > skipAfter
}

func (s *sniffSkips) failed(dst netip.AddrPort, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = make(map[netip.AddrPort]skipEntry)
	}
	e := s.m[dst]
	if now.Sub(e.last) > skipFor {
		e.n = 0
	}
	if e.n <= skipAfter {
		e.n++
	}
	e.last = now
	if _, ok := s.m[dst]; !ok && len(s.m) >= skipEntries {
		// Bounded: drop the oldest entry.
		var oldest netip.AddrPort
		var at time.Time
		for k, v := range s.m {
			if at.IsZero() || v.last.Before(at) {
				oldest, at = k, v.last
			}
		}
		delete(s.m, oldest)
	}
	s.m[dst] = e
}

func (s *sniffSkips) succeeded(dst netip.AddrPort) {
	s.mu.Lock()
	delete(s.m, dst)
	s.mu.Unlock()
}

const (
	sniffFirstByte = time.Second // how long the first byte of the stream is waited for
	sniffRest      = time.Second // how long the rest of what the parse asks for is waited for, in all
)

// sniff reads ahead on pc until the name is known, the protocol is ruled out, or the time is up. It never consumes
// bytes: whatever it read is still in front of the stream. It reports the name and whether there was one.
func (d *Dispatcher) sniff(pc *peekConn, m *Meta) (string, bool) {
	proto := sniffProtoFor(m.Port)
	if proto == protoNone {
		return "", false
	}
	dst := netip.AddrPortFrom(m.IP, m.Port)
	now := time.Now()
	if d.skips.skipped(dst, now) {
		return "", false
	}
	// The first byte may take a moment (the client has not written yet); a server-first protocol never sends one.
	_ = pc.Conn.SetReadDeadline(now.Add(sniffFirstByte))
	err := pc.fill(1)
	_ = pc.Conn.SetReadDeadline(time.Time{})
	if err != nil {
		d.skips.failed(dst, time.Now())
		return "", false
	}
	deadline := time.Now().Add(sniffRest)
	for {
		data := pc.buffered()
		var (
			host string
			need int
			res  sniffResult
		)
		if proto == protoTLS {
			host, need, res = sniffTLS(data)
		} else {
			host, need, res = sniffHTTP(data)
		}
		switch res {
		case sniffFound:
			name, ok := validName(host)
			if !ok {
				d.skips.failed(dst, time.Now())
				return "", false
			}
			d.skips.succeeded(dst)
			return name, true
		case sniffNo:
			d.skips.failed(dst, time.Now())
			return "", false
		}
		if need <= len(data) {
			need = len(data) + 1 // a parse that only wants "more" gets at least one more byte
		}
		if need > maxSniffBuffer {
			d.skips.failed(dst, time.Now())
			return "", false
		}
		_ = pc.Conn.SetReadDeadline(deadline)
		err := pc.fill(need)
		_ = pc.Conn.SetReadDeadline(time.Time{})
		if err != nil {
			// The data that arrived is not a complete request or hello; the flow goes on without a name.
			d.skips.failed(dst, time.Now())
			return "", false
		}
	}
}
