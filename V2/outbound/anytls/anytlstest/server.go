// Package anytlstest is a minimal AnyTLS server written from the protocol document, for the tests of the client in
// the parent package: it speaks version 2, relays streams to real TCP targets, serves UDP over TCP, and can misbehave
// on request (no acknowledgement, silence, an alert).
package anytlstest

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const DefaultScheme = `stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000`

// Options shape the server. The zero value is a well-behaved version 2 server with the password "pw".
type Options struct {
	Password string
	// Scheme is the padding scheme the server holds and sends to clients that have another.
	Scheme string
	// Version 1 server: no server settings, no acknowledgements.
	V1 bool
	// AckDelay holds back the acknowledgement of a stream, as a slow target does.
	AckDelay time.Duration
	// Stuck: the server answers the settings and then nothing at all, not even a heartbeat: a connection that is gone
	// without a reset.
	Stuck bool
	// Silent: after the authentication the server reads and says nothing, a connection that is gone without a reset.
	Silent bool
	// RefuseWith answers every stream with an error acknowledgement carrying this text.
	RefuseWith string
	// Alert sends this text as an alert after the settings and closes.
	Alert string
	// Dial reaches the target of a stream; default net.Dial.
	Dial func(network, addr string) (net.Conn, error)
	// Wrap wraps the accepted TCP connection under TLS (to observe it).
	Wrap func(net.Conn) net.Conn
}

// Server is a running test server.
type Server struct {
	Addr       *net.TCPAddr
	CertDER    []byte
	CertSHA256 [32]byte

	Sessions atomic.Int64 // authenticated sessions
	Streams  atomic.Int64
	BadAuth  atomic.Int64
	Packets  atomic.Int64 // UDP over TCP datagrams relayed

	mu      sync.Mutex
	clients []string // the "client" line of each session's settings
	md5s    []string
	live    int
	ln      net.Listener
	opt     Options
}

// Clients returns the client names the sessions reported.
func (s *Server) Clients() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.clients...)
}

// MD5s returns the padding digests the sessions reported.
func (s *Server) MD5s() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.md5s...)
}

// Live is the number of sessions open now.
func (s *Server) Live() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.live
}

// Start listens on 127.0.0.1 and serves until the test ends.
func Start(t testing.TB, o Options) *Server {
	t.Helper()
	if o.Password == "" {
		o.Password = "pw"
	}
	if o.Scheme == "" {
		o.Scheme = DefaultScheme
	}
	cert, der := selfSigned(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Addr: ln.Addr().(*net.TCPAddr), CertDER: der, CertSHA256: sha256.Sum256(der), ln: ln, opt: o}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func selfSigned(t testing.TB) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, der
}

const (
	cmdWaste, cmdSYN, cmdPSH, cmdFIN, cmdSettings, cmdAlert, cmdUpdatePadding = 0, 1, 2, 3, 4, 5, 6
	cmdSYNACK, cmdHeartRequest, cmdHeartResponse, cmdServerSettings           = 7, 8, 9, 10
)

type conn struct {
	s       *Server
	c       net.Conn
	wmu     sync.Mutex
	mu      sync.Mutex
	streams map[uint32]*stream
	peerV   int
}

type stream struct {
	id     uint32
	addr   []byte // the destination bytes received so far
	target net.Conn
	uot    *io.PipeWriter
	done   bool
}

func (c *conn) send(cmd byte, sid uint32, data []byte) error {
	b := make([]byte, 7, 7+len(data))
	b[0] = cmd
	binary.BigEndian.PutUint32(b[1:], sid)
	binary.BigEndian.PutUint16(b[5:], uint16(len(data)))
	b = append(b, data...)
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err := c.c.Write(b)
	return err
}

func (s *Server) serve(raw net.Conn) {
	var tc net.Conn = raw
	if s.opt.Wrap != nil {
		tc = s.opt.Wrap(raw)
	}
	defer tc.Close()
	r := bufio.NewReaderSize(tc, 64<<10)
	var auth [34]byte
	if _, err := io.ReadFull(r, auth[:]); err != nil {
		return
	}
	want := sha256.Sum256([]byte(s.opt.Password))
	if !bytes.Equal(auth[:32], want[:]) {
		s.BadAuth.Add(1)
		return
	}
	if _, err := io.CopyN(io.Discard, r, int64(binary.BigEndian.Uint16(auth[32:]))); err != nil {
		return
	}
	s.Sessions.Add(1)
	s.mu.Lock()
	s.live++
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.live--; s.mu.Unlock() }()
	if s.opt.Silent {
		_, _ = io.Copy(io.Discard, r)
		return
	}
	c := &conn{s: s, c: tc, streams: map[uint32]*stream{}}
	stuck := false
	defer c.closeAll()
	gotSettings := false
	var hdr [7]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return
		}
		cmd, sid, n := hdr[0], binary.BigEndian.Uint32(hdr[1:]), int(binary.BigEndian.Uint16(hdr[5:]))
		data := make([]byte, n)
		if _, err := io.ReadFull(r, data); err != nil {
			return
		}
		if stuck {
			continue
		}
		switch cmd {
		case cmdSettings:
			gotSettings = true
			m := parse(data)
			s.mu.Lock()
			s.clients = append(s.clients, m["client"])
			s.md5s = append(s.md5s, m["padding-md5"])
			s.mu.Unlock()
			if s.opt.Alert != "" {
				_ = c.send(cmdAlert, 0, []byte(s.opt.Alert))
				return
			}
			if m["padding-md5"] != md5hex(s.opt.Scheme) {
				_ = c.send(cmdUpdatePadding, 0, []byte(s.opt.Scheme))
			}
			if v := m["v"]; v == "2" && !s.opt.V1 {
				c.peerV = 2
				_ = c.send(cmdServerSettings, 0, []byte("v=2"))
			}
			stuck = s.opt.Stuck
		case cmdSYN:
			if !gotSettings {
				_ = c.send(cmdAlert, 0, []byte("client did not send its settings"))
				return
			}
			c.mu.Lock()
			c.streams[sid] = &stream{id: sid}
			c.mu.Unlock()
			s.Streams.Add(1)
		case cmdPSH:
			c.mu.Lock()
			st := c.streams[sid]
			c.mu.Unlock()
			if st != nil {
				c.data(st, data)
			}
		case cmdFIN:
			c.mu.Lock()
			st := c.streams[sid]
			delete(c.streams, sid)
			c.mu.Unlock()
			if st != nil {
				st.close()
			}
		case cmdHeartRequest:
			_ = c.send(cmdHeartResponse, sid, nil)
		}
	}
}

func (st *stream) close() {
	if st.target != nil {
		_ = st.target.Close()
	}
	if st.uot != nil {
		_ = st.uot.Close()
	}
}

func (c *conn) closeAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, st := range c.streams {
		st.close()
	}
}

// data handles a data frame: the first bytes of a stream are its destination, the rest goes to the target.
func (c *conn) data(st *stream, b []byte) {
	if st.done {
		return
	}
	if st.target == nil && st.uot == nil {
		st.addr = append(st.addr, b...)
		host, port, rest, ok := parseSocks(st.addr)
		if !ok {
			return
		}
		st.addr = nil
		if host == "sp.v2.udp-over-tcp.arpa" {
			c.startUoT(st)
		} else if !c.connect(st, net.JoinHostPort(host, itoa(port))) {
			st.done = true
			return
		}
		b = rest
	}
	if len(b) == 0 {
		return
	}
	switch {
	case st.uot != nil:
		_, _ = st.uot.Write(b)
	case st.target != nil:
		_, _ = st.target.Write(b)
	}
}

func (c *conn) ack(st *stream, errText string) {
	if c.peerV < 2 || c.s.opt.V1 {
		return
	}
	_ = c.send(cmdSYNACK, st.id, []byte(errText))
}

func (c *conn) connect(st *stream, addr string) bool {
	if c.s.opt.RefuseWith != "" {
		c.ack(st, c.s.opt.RefuseWith)
		return false
	}
	dial := c.s.opt.Dial
	if dial == nil {
		dial = net.Dial
	}
	t, err := dial("tcp", addr)
	if err != nil {
		c.ack(st, err.Error())
		return false
	}
	st.target = t
	if d := c.s.opt.AckDelay; d > 0 {
		// The target answers late; the session goes on being read meanwhile.
		go func() { time.Sleep(d); c.ack(st, "") }()
	} else {
		c.ack(st, "")
	}
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, err := t.Read(buf)
			if n > 0 {
				if c.send(cmdPSH, st.id, buf[:n]) != nil {
					return
				}
			}
			if err != nil {
				c.mu.Lock()
				_, live := c.streams[st.id]
				delete(c.streams, st.id)
				c.mu.Unlock()
				if live {
					_ = c.send(cmdFIN, st.id, nil)
				}
				return
			}
		}
	}()
	return true
}

// startUoT serves UDP over TCP (version 2): a request, then packets in both directions.
func (c *conn) startUoT(st *stream) {
	c.ack(st, "")
	pr, pw := io.Pipe()
	st.uot = pw
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return
	}
	go func() {
		defer pc.Close()
		r := bufio.NewReader(pr)
		connect, err := r.ReadByte()
		if err != nil {
			return
		}
		var req [1]byte
		_ = req
		// The request's destination, in the SOCKS form.
		first, err := readSocks(r)
		if err != nil {
			return
		}
		go func() { // replies
			buf := make([]byte, 64<<10)
			for {
				n, from, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				ua := from.(*net.UDPAddr)
				out := []byte{0}
				if ip4 := ua.IP.To4(); ip4 != nil {
					out = append(out, ip4...)
				} else {
					out = []byte{1}
					out = append(out, ua.IP.To16()...)
				}
				out = binary.BigEndian.AppendUint16(out, uint16(ua.Port))
				out = binary.BigEndian.AppendUint16(out, uint16(n))
				out = append(out, buf[:n]...)
				if connect != 0 {
					out = binary.BigEndian.AppendUint16(nil, uint16(n))
					out = append(out, buf[:n]...)
				}
				if c.send(cmdPSH, st.id, out) != nil {
					return
				}
			}
		}()
		for {
			var dst *net.UDPAddr
			if connect != 0 {
				dst = first
			} else {
				fam, err := r.ReadByte()
				if err != nil {
					return
				}
				switch fam {
				case 0, 1:
					l := 4
					if fam == 1 {
						l = 16
					}
					ip := make([]byte, l)
					if _, err := io.ReadFull(r, ip); err != nil {
						return
					}
					var p [2]byte
					if _, err := io.ReadFull(r, p[:]); err != nil {
						return
					}
					dst = &net.UDPAddr{IP: ip, Port: int(binary.BigEndian.Uint16(p[:]))}
				case 2:
					l, _ := r.ReadByte()
					name := make([]byte, l)
					if _, err := io.ReadFull(r, name); err != nil {
						return
					}
					var p [2]byte
					if _, err := io.ReadFull(r, p[:]); err != nil {
						return
					}
					a, err := net.ResolveUDPAddr("udp", net.JoinHostPort(string(name), itoa(binary.BigEndian.Uint16(p[:]))))
					if err != nil {
						return
					}
					dst = a
				default:
					return
				}
			}
			var l [2]byte
			if _, err := io.ReadFull(r, l[:]); err != nil {
				return
			}
			data := make([]byte, binary.BigEndian.Uint16(l[:]))
			if _, err := io.ReadFull(r, data); err != nil {
				return
			}
			c.s.Packets.Add(1)
			_, _ = pc.WriteTo(data, dst)
		}
	}()
}

func readSocks(r *bufio.Reader) (*net.UDPAddr, error) {
	t, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	var host net.IP
	switch t {
	case 1:
		host = make([]byte, 4)
	case 4:
		host = make([]byte, 16)
	case 3:
		l, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		name := make([]byte, l)
		if _, err := io.ReadFull(r, name); err != nil {
			return nil, err
		}
		host = net.ParseIP("127.0.0.1")
	}
	if t != 3 {
		if _, err := io.ReadFull(r, host); err != nil {
			return nil, err
		}
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return nil, err
	}
	return &net.UDPAddr{IP: host, Port: int(binary.BigEndian.Uint16(p[:]))}, nil
}

func parseSocks(b []byte) (host string, port uint16, rest []byte, ok bool) {
	if len(b) < 1 {
		return
	}
	var n int
	switch b[0] {
	case 1:
		n = 4
		if len(b) < 1+n+2 {
			return
		}
		host = net.IP(b[1 : 1+n]).String()
	case 4:
		n = 16
		if len(b) < 1+n+2 {
			return
		}
		host = net.IP(b[1 : 1+n]).String()
	case 3:
		if len(b) < 2 {
			return
		}
		n = int(b[1])
		if len(b) < 2+n+2 {
			return
		}
		host = string(b[2 : 2+n])
		b = b[1:]
	default:
		return
	}
	off := 1 + n
	port = binary.BigEndian.Uint16(b[off:])
	return host, port, b[off+2:], true
}

func parse(data []byte) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			m[k] = v
		}
	}
	return m
}

func itoa[T ~uint16 | ~int](n T) string {
	var b [8]byte
	i := len(b)
	v := int(n)
	if v == 0 {
		return "0"
	}
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}
