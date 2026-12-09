package engine

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Loopback-only HTTP / SOCKS5 mixed proxy inbound for CLI tools (curl, git, Docker, etc.).
// Controlled by Profile.MixedPort (0 = disabled, 1024..65535 = listen on 127.0.0.1:<port>).
// Every accepted connection is dispatched through ServeTCPConn so it follows the same V2 rules,
// policy groups, chains, and live connection reporting as transparent proxy flows.

var (
	mixedMu   sync.Mutex
	mixedPort int
	mixedLn   net.Listener
)

type mixedPlan struct {
	wantPort  int
	unchanged bool
	newLn     net.Listener
	committed bool
}

func prepareMixedPort(port, controllerPort int) (*mixedPlan, error) {
	if port < 0 || (port > 0 && (port < 1024 || port > 65535)) {
		return nil, fmt.Errorf("mixed proxy port %d out of range", port)
	}
	if port > 0 && controllerPort > 0 && port == controllerPort {
		return nil, fmt.Errorf("mixed proxy port %d conflicts with controller port", port)
	}
	mixedMu.Lock()
	curPort := mixedPort
	hasLn := mixedLn != nil
	mixedMu.Unlock()

	if port == curPort && (port == 0 || hasLn) {
		return &mixedPlan{wantPort: port, unchanged: true}, nil
	}
	if port == 0 {
		return &mixedPlan{wantPort: 0}, nil
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return nil, fmt.Errorf("mixed proxy port %d is unavailable: %w", port, err)
	}
	return &mixedPlan{wantPort: port, newLn: ln}, nil
}

func (p *mixedPlan) commit() {
	if p == nil || p.committed {
		return
	}
	p.committed = true
	if p.unchanged {
		return
	}
	mixedMu.Lock()
	old := mixedLn
	mixedLn = p.newLn
	mixedPort = p.wantPort
	mixedMu.Unlock()

	if old != nil {
		_ = old.Close()
	}
	if p.newLn != nil {
		go serveMixedListener(p.newLn)
	}
}

func (p *mixedPlan) discard() {
	if p == nil || p.committed {
		return
	}
	if p.newLn != nil {
		_ = p.newLn.Close()
		p.newLn = nil
	}
}

func stopMixedProxy() {
	mixedMu.Lock()
	ln := mixedLn
	mixedLn = nil
	mixedPort = 0
	mixedMu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
}

// MixedProxyAddr returns the bound loopback address ("127.0.0.1:<port>") while the mixed proxy
// listener is active, or "" when disabled.
func MixedProxyAddr() string {
	mixedMu.Lock()
	ln := mixedLn
	mixedMu.Unlock()
	if ln == nil {
		return ""
	}
	return ln.Addr().String()
}

func serveMixedListener(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go handleMixedConn(conn)
	}
}

const mixedHandshakeTimeout = 10 * time.Second

func handleMixedConn(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(mixedHandshakeTimeout))
	br := bufio.NewReaderSize(conn, 4096)
	first, err := br.Peek(1)
	if err != nil {
		_ = conn.Close()
		return
	}

	var (
		host       string
		dst        netip.AddrPort
		downstream net.Conn
	)
	if first[0] == 0x05 {
		host, dst, err = mixedSOCKS5Handshake(conn, br)
		if err != nil {
			_ = conn.Close()
			return
		}
		downstream = wrapBufferedConn(conn, br)
	} else {
		var replay []byte
		host, dst, replay, err = mixedHTTPHandshake(conn, br)
		if err != nil {
			_ = conn.Close()
			return
		}
		downstream = wrapPrefixConn(conn, replay, br)
	}
	_ = conn.SetDeadline(time.Time{})

	var src netip.AddrPort
	if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		src = ta.AddrPort()
	}
	id := Identity{
		Process: "本地代理",
		User:    "local-proxy",
	}
	_ = ServeTCPConn(downstream, src, host, dst, id, 0)
}

func mixedSOCKS5Handshake(conn net.Conn, br *bufio.Reader) (host string, dst netip.AddrPort, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(br, hdr[:]); err != nil {
		return "", netip.AddrPort{}, err
	}
	if hdr[0] != 0x05 {
		return "", netip.AddrPort{}, errors.New("unsupported socks version")
	}
	methods := make([]byte, hdr[1])
	if _, err = io.ReadFull(br, methods); err != nil {
		return "", netip.AddrPort{}, err
	}
	noAuth := false
	for _, m := range methods {
		if m == 0x00 {
			noAuth = true
			break
		}
	}
	if !noAuth {
		_, _ = conn.Write([]byte{0x05, 0xff})
		return "", netip.AddrPort{}, errors.New("no acceptable auth method")
	}
	if _, err = conn.Write([]byte{0x05, 0x00}); err != nil {
		return "", netip.AddrPort{}, err
	}

	var req [4]byte
	if _, err = io.ReadFull(br, req[:]); err != nil {
		return "", netip.AddrPort{}, err
	}
	if req[0] != 0x05 || req[1] != 0x01 { // CONNECT only
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return "", netip.AddrPort{}, errors.New("unsupported socks5 command")
	}
	switch req[3] {
	case 0x01: // IPv4
		var buf [6]byte
		if _, err = io.ReadFull(br, buf[:]); err != nil {
			return "", netip.AddrPort{}, err
		}
		ip := netip.AddrFrom4([4]byte{buf[0], buf[1], buf[2], buf[3]})
		port := binary.BigEndian.Uint16(buf[4:6])
		dst = netip.AddrPortFrom(ip, port)
	case 0x03: // Domain
		var l [1]byte
		if _, err = io.ReadFull(br, l[:]); err != nil {
			return "", netip.AddrPort{}, err
		}
		buf := make([]byte, int(l[0])+2)
		if _, err = io.ReadFull(br, buf); err != nil {
			return "", netip.AddrPort{}, err
		}
		host = string(buf[:l[0]])
		port := binary.BigEndian.Uint16(buf[l[0]:])
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			host = ""
			dst = netip.AddrPortFrom(ip, port)
		} else {
			dst = netip.AddrPortFrom(netip.Addr{}, port)
		}
	case 0x04: // IPv6
		var buf [18]byte
		if _, err = io.ReadFull(br, buf[:]); err != nil {
			return "", netip.AddrPort{}, err
		}
		var b16 [16]byte
		copy(b16[:], buf[:16])
		ip := netip.AddrFrom16(b16)
		port := binary.BigEndian.Uint16(buf[16:18])
		dst = netip.AddrPortFrom(ip, port)
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return "", netip.AddrPort{}, errors.New("unsupported socks5 address type")
	}
	if _, err = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return "", netip.AddrPort{}, err
	}
	return host, dst, nil
}

func mixedHTTPHandshake(conn net.Conn, br *bufio.Reader) (host string, dst netip.AddrPort, replay []byte, err error) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return "", netip.AddrPort{}, nil, err
	}
	if req.Method == http.MethodConnect {
		target := req.Host
		if target == "" {
			target = req.URL.Host
		}
		host, dst, err = parseMixedTarget(target, 443)
		if err != nil {
			_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return "", netip.AddrPort{}, nil, err
		}
		if _, err = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return "", netip.AddrPort{}, nil, err
		}
		return host, dst, nil, nil
	}

	target := req.URL.Host
	if target == "" {
		target = req.Host
	}
	host, dst, err = parseMixedTarget(target, 80)
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return "", netip.AddrPort{}, nil, err
	}

	// Rewrite proxy-form absolute URI to origin-form and strip hop-by-hop proxy headers.
	req.RequestURI = ""
	if req.Host == "" {
		req.Host = req.URL.Host
	}
	req.URL.Scheme = ""
	req.URL.Host = ""
	if req.URL.Path == "" {
		req.URL.Path = "/"
	}
	if pc := req.Header.Get("Proxy-Connection"); pc != "" && req.Header.Get("Connection") == "" {
		req.Header.Set("Connection", pc)
	}
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")

	var buf bytes.Buffer
	if err = req.Write(&buf); err != nil {
		return "", netip.AddrPort{}, nil, err
	}
	return host, dst, buf.Bytes(), nil
}

func parseMixedTarget(raw string, defaultPort uint16) (string, netip.AddrPort, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", netip.AddrPort{}, errors.New("empty proxy target")
	}
	var hostPart string
	var port uint16 = defaultPort
	if h, p, err := net.SplitHostPort(raw); err == nil {
		hostPart = h
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return "", netip.AddrPort{}, errors.New("invalid proxy target port")
		}
		port = uint16(n)
	} else {
		hostPart = strings.Trim(raw, "[]")
	}
	if hostPart == "" {
		return "", netip.AddrPort{}, errors.New("empty proxy target host")
	}
	if ip, err := netip.ParseAddr(hostPart); err == nil {
		return "", netip.AddrPortFrom(ip, port), nil
	}
	return hostPart, netip.AddrPortFrom(netip.Addr{}, port), nil
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func wrapBufferedConn(conn net.Conn, br *bufio.Reader) net.Conn {
	if br.Buffered() == 0 {
		return conn
	}
	return &bufferedConn{Conn: conn, r: io.MultiReader(io.LimitReader(br, int64(br.Buffered())), conn)}
}

func wrapPrefixConn(conn net.Conn, prefix []byte, br *bufio.Reader) net.Conn {
	var readers []io.Reader
	if len(prefix) > 0 {
		readers = append(readers, bytes.NewReader(prefix))
	}
	if br.Buffered() > 0 {
		readers = append(readers, io.LimitReader(br, int64(br.Buffered())))
	}
	if len(readers) == 0 {
		return conn
	}
	readers = append(readers, conn)
	return &bufferedConn{Conn: conn, r: io.MultiReader(readers...)}
}
