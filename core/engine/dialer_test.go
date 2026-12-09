package engine

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

func aps(texts ...string) []netip.AddrPort {
	out := make([]netip.AddrPort, len(texts))
	for i, t := range texts {
		out[i] = netip.MustParseAddrPort(t)
	}
	return out
}

func TestScheduleAlternatesFamiliesAndHoldsTheOtherOneBackOnlyWithAPreference(t *testing.T) {
	list := aps("[2001:db8::1]:443", "[2001:db8::2]:443", "192.0.2.1:443", "192.0.2.2:443", "192.0.2.3:443", "192.0.2.1:443")
	text := func(a []attempt) (out []string) {
		for _, x := range a {
			s := x.ap.String()
			if x.after > 0 {
				s += "+"
			}
			out = append(out, s)
		}
		return
	}
	got := text(schedule(list, preferNone))
	want := []string{"[2001:db8::1]:443", "192.0.2.1:443", "[2001:db8::2]:443", "192.0.2.2:443", "192.0.2.3:443"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("no preference: %v, want %v (the resolver's first family first, duplicates gone, nothing held back)", got, want)
	}
	got = text(schedule(list, prefer4))
	want = []string{"192.0.2.1:443", "[2001:db8::1]:443+", "192.0.2.2:443", "[2001:db8::2]:443+", "192.0.2.3:443"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("prefer IPv4: %v, want %v", got, want)
	}
	got = text(schedule(list, prefer6))
	if got[0] != "[2001:db8::1]:443" || !strings.HasSuffix(got[1], "+") {
		t.Errorf("prefer IPv6: %v", got)
	}
	// One family only: a preference holds nothing back.
	for _, a := range schedule(aps("192.0.2.1:1", "192.0.2.2:1"), prefer6) {
		if a.after != 0 {
			t.Errorf("held back %v although there is no other family", a)
		}
	}
	// A name with a great many addresses is cut.
	var many []netip.AddrPort
	for i := 1; i <= 40; i++ {
		many = append(many, netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), 443))
	}
	if n := len(schedule(many, preferNone)); n != maxAddrs {
		t.Errorf("%d attempts, want the cap %d", n, maxAddrs)
	}
}

func TestRaceDialTakesTheFirstThatAnswersAndCancelsTheRest(t *testing.T) {
	var started, cancelled atomic.Int32
	dead := netip.MustParseAddrPort("192.0.2.1:80")
	live := netip.MustParseAddrPort("192.0.2.2:80")
	dialOne := func(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
		started.Add(1)
		if ap == dead {
			<-ctx.Done() // a silent address: only cancellation ends it
			cancelled.Add(1)
			return nil, ctx.Err()
		}
		a, _ := net.Pipe()
		return a, nil
	}
	begin := time.Now()
	conn, err := raceDial(context.Background(), []attempt{{ap: dead}, {ap: live}}, 6, dialOne)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if d := time.Since(begin); d > time.Second {
		t.Errorf("took %v: a dead first address must not delay the live one", d)
	}
	deadline := time.Now().Add(time.Second)
	for cancelled.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if cancelled.Load() != 1 {
		t.Error("the silent attempt was not cancelled")
	}
}

func TestRaceDialClosesALateWinnerAndJoinsTheErrors(t *testing.T) {
	var closed atomic.Int32
	gate := make(chan struct{})
	dialOne := func(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
		if ap.Port() == 1 {
			return &countClose{closed: &closed}, nil
		}
		<-gate // a second success that arrives after the first
		return &countClose{closed: &closed}, nil
	}
	c, err := raceDial(context.Background(), []attempt{{ap: netip.MustParseAddrPort("192.0.2.1:1")}, {ap: netip.MustParseAddrPort("192.0.2.2:2")}}, 6, dialOne)
	if err != nil {
		t.Fatal(err)
	}
	close(gate)
	deadline := time.Now().Add(time.Second)
	for closed.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if closed.Load() != 1 {
		t.Errorf("%d late connections closed, want 1", closed.Load())
	}
	_ = c

	e1, e2 := errors.New("first"), errors.New("second")
	_, err = raceDial(context.Background(), []attempt{{ap: netip.MustParseAddrPort("192.0.2.1:1")}, {ap: netip.MustParseAddrPort("192.0.2.2:2")}}, 6,
		func(_ context.Context, ap netip.AddrPort) (net.Conn, error) {
			if ap.Port() == 1 {
				return nil, e1
			}
			return nil, e2
		})
	if !errors.Is(err, e1) || !errors.Is(err, e2) {
		t.Errorf("error %v does not carry both failures", err)
	}
}

type countClose struct {
	net.Conn
	closed *atomic.Int32
}

func (c *countClose) Close() error { c.closed.Add(1); return nil }

func TestRaceDialWindowAndDelays(t *testing.T) {
	// The window keeps the attempts in flight bounded; a failure gives its place to the next address.
	var inflight, peak atomic.Int32
	var order []string
	var mu sync.Mutex
	var list []attempt
	for i := 1; i <= 10; i++ {
		list = append(list, attempt{ap: netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), 80)})
	}
	_, err := raceDial(context.Background(), list, 3, func(_ context.Context, ap netip.AddrPort) (net.Conn, error) {
		n := inflight.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		mu.Lock()
		order = append(order, ap.String())
		mu.Unlock()
		time.Sleep(10 * time.Millisecond)
		inflight.Add(-1)
		return nil, errors.New("down")
	})
	if err == nil || len(order) != 10 {
		t.Fatalf("err %v, %d attempts, want all ten to fail", err, len(order))
	}
	if peak.Load() > 3 {
		t.Errorf("%d attempts at once, the window is 3", peak.Load())
	}

	// A held-back attempt starts at once when everything before it failed, not after its delay.
	begin := time.Now()
	conn, err := raceDial(context.Background(),
		[]attempt{{ap: netip.MustParseAddrPort("192.0.2.1:80")}, {ap: netip.MustParseAddrPort("[2001:db8::1]:80"), after: time.Hour}}, 6,
		func(_ context.Context, ap netip.AddrPort) (net.Conn, error) {
			if ap.Addr().Is4() {
				return nil, errors.New("refused")
			}
			a, _ := net.Pipe()
			return a, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if time.Since(begin) > time.Second {
		t.Errorf("took %v: the other family should start as soon as the preferred one failed", time.Since(begin))
	}

	// ... and after its delay when the first is merely slow.
	begin = time.Now()
	conn, err = raceDial(context.Background(),
		[]attempt{{ap: netip.MustParseAddrPort("192.0.2.1:80")}, {ap: netip.MustParseAddrPort("[2001:db8::1]:80"), after: 50 * time.Millisecond}}, 6,
		func(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
			if ap.Addr().Is4() {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			a, _ := net.Pipe()
			return a, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if d := time.Since(begin); d < 40*time.Millisecond || d > time.Second {
		t.Errorf("took %v, want about the 50 ms delay", d)
	}
}

// halfCloseServer accepts on l and echoes until the peer half-closes, then says "bye" and closes.
func halfCloseServer(t *testing.T, l net.Listener) {
	t.Helper()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
				_, _ = c.Write([]byte("bye"))
			}()
		}
	}()
}

func realDirect() *direct {
	return newDirect("DIRECT", directOptions{socks: plainSockets, resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "dead-first.test" {
			// The first address has nothing listening; the second is the server.
			return []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.1")}, nil
		}
		return nil, errors.New("no such host")
	}})
}

func TestRealDirectDialsHalfClosesAndKeepsAlive(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	halfCloseServer(t, l)
	port := uint16(l.Addr().(*net.TCPAddr).Port)

	x := realDirect()
	res, err := x.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{IP: netip.MustParseAddr("127.0.0.1"), Port: port}})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Conn.Close()
	if _, err := res.Conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	// Half-close must reach the TCP socket: the server only answers "bye" after it sees the end of our stream.
	cw, ok := res.Conn.(interface{ CloseWrite() error })
	if !ok {
		t.Fatalf("%T has no CloseWrite: the relay would close the whole stream where it should half-close", res.Conn)
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = res.Conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := io.ReadAll(res.Conn)
	if err != nil || string(got) != "hellobye" {
		t.Errorf("read %q, %v; want hellobye", got, err)
	}

	// TCP keepalive is on, and the relay can still reach the socket.
	res2, err := x.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{IP: netip.MustParseAddr("127.0.0.1"), Port: port}})
	if err != nil {
		t.Fatal(err)
	}
	defer res2.Conn.Close()
	if tc := tcpOf(res2.Conn); tc == nil {
		t.Fatalf("%T does not expose its *net.TCPConn", res2.Conn)
	} else if on := keepAliveOn(t, tc); !on {
		t.Error("TCP keepalive is not enabled on the socket")
	}
}

func TestRealDirectLoopbackGuardForgetsAClosedConnection(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	halfCloseServer(t, l)
	x := realDirect()
	res, err := x.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{IP: netip.MustParseAddr("127.0.0.1"), Port: uint16(l.Addr().(*net.TCPAddr).Port)}})
	if err != nil {
		t.Fatal(err)
	}
	local := res.Conn.LocalAddr().(*net.TCPAddr).AddrPort()
	if !x.loop.hasConn(local) {
		t.Error("the guard does not know the connection it opened")
	}
	res.Conn.Close()
	res.Conn.Close() // idempotent
	if x.loop.hasConn(local) {
		t.Error("the guard still knows a closed connection")
	}
}

func TestRealDirectDialsAllAddressesAtOnce(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	halfCloseServer(t, l)
	x := realDirect()
	// 127.0.0.2 refuses at once; with the server second, the dial still ends at the server.
	res, err := x.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{Host: "dead-first.test", Port: uint16(l.Addr().(*net.TCPAddr).Port)}})
	if err != nil {
		t.Fatal(err)
	}
	res.Conn.Close()
	if got := res.Conn.RemoteAddr().(*net.TCPAddr).IP.String(); got != "127.0.0.1" {
		t.Errorf("connected to %s", got)
	}
}

func TestRealDirectIPv6AndRefusals(t *testing.T) {
	l, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	defer l.Close()
	halfCloseServer(t, l)
	x := realDirect()
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	res, err := x.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{IP: netip.MustParseAddr("::1"), Port: port}})
	if err != nil {
		t.Fatal(err)
	}
	res.Conn.Close()

	// A refused connection is a refused connection, not a strict refusal and not "unknown".
	l2, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := uint16(l2.Addr().(*net.TCPAddr).Port)
	l2.Close()
	_, err = x.DialTCP(context.Background(), &V2X.Dial{Dest: V2X.Dest{IP: netip.MustParseAddr("127.0.0.1"), Port: closedPort}})
	var de *V2X.DialError
	if !errors.As(err, &de) || de.Kind != V2X.FailRefused || de.Final {
		t.Errorf("a closed port gave %+v (%v), want a retryable refusal", de, err)
	}
}

func TestRealDirectUDPRoundTrip(t *testing.T) {
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := srv.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = srv.WriteTo(buf[:n], from)
		}
	}()
	x := realDirect()
	dst := srv.LocalAddr().(*net.UDPAddr).AddrPort()
	res, err := x.ListenUDP(context.Background(), &V2X.Dial{Dest: V2X.Dest{IP: dst.Addr(), Port: dst.Port()}})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Conn.Close()
	if !res.Direct || len(res.Chain) != 1 || res.Chain[0] != "DIRECT" {
		t.Errorf("result %+v", res)
	}
	if _, err := res.Conn.WriteTo([]byte("ping"), dst); err != nil {
		t.Fatal(err)
	}
	_ = res.Conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	data, done, from, err := res.Conn.ReadFrom()
	if err != nil || string(data) != "ping" || from != dst {
		t.Fatalf("read %q from %v: %v", data, from, err)
	}
	done()
	// A name resolves to its IPv4 address first.
	ap, err := res.Conn.Resolve(context.Background(), &V2X.Dest{Host: "dead-first.test", Port: 7})
	if err != nil || ap.Port() != 7 || !ap.Addr().Is4() {
		t.Errorf("resolved %v, %v", ap, err)
	}
}

func tcpOf(c net.Conn) *net.TCPConn {
	switch x := c.(type) {
	case *net.TCPConn:
		return x
	case *trackedConn:
		return x.TCPConn
	}
	return nil
}

func keepAliveOn(t *testing.T, tc *net.TCPConn) bool {
	t.Helper()
	rc, err := tc.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var on int
	var gerr error
	if err := rc.Control(func(fd uintptr) {
		on, gerr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE)
	}); err != nil || gerr != nil {
		t.Fatal(err, gerr)
	}
	return on != 0
}

// TestOnlyTheDialerOpensSockets is the source scan of the S4a spec: the engine opens a socket in two files, dialer.go and
// direct.go (the latter through the former), so that strict mode has one place to be enforced and one place to audit.
func TestOnlyTheDialerOpensSockets(t *testing.T) {
	// What opens a socket toward a destination. A listener (the controller's, on loopback) and the descriptor pair of a
	// flow (FileConn) are not that.
	banned := map[string]bool{
		"net.Dialer": true, "net.ListenConfig": true, "net.Dial": true, "net.DialTimeout": true, "net.DialTCP": true,
		"net.DialUDP": true, "net.ListenPacket": true, "net.ListenUDP": true,
	}
	allowed := map[string]bool{"dialer.go": true, "direct.go": true}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || allowed[f] {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		assigned := map[*ast.SelectorExpr]bool{}
		ast.Inspect(file, func(n ast.Node) bool {
			if assignment, ok := n.(*ast.AssignStmt); ok {
				for _, lhs := range assignment.Lhs {
					if sel, ok := lhs.(*ast.SelectorExpr); ok {
						assigned[sel] = true
					}
				}
			}
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "net" && banned["net."+sel.Sel.Name] {
				found = append(found, f+": net."+sel.Sel.Name)
			}
			// Reading a method (including aliasing it) is guarded; assigning a transport callback opens no socket.
			if sel.Sel.Name == "ListenPacket" && !assigned[sel] {
				found = append(found, f+": ."+sel.Sel.Name)
			}
			return true
		})
		for _, spec := range file.Imports {
			if strings.Contains(spec.Path.Value, "mihomo/component/dialer") {
				found = append(found, f+": imports mihomo's dialer")
			}
		}
	}
	sort.Strings(found)
	if len(found) > 0 {
		t.Errorf("sockets opened outside dialer.go and direct.go:\n%s", strings.Join(found, "\n"))
	}
	// The allowed files must be the ones that really open them, or the test guards nothing.
	if b, _ := os.ReadFile("dialer.go"); !strings.Contains(string(b), "net.Dialer") || !strings.Contains(string(b), "ListenConfig") {
		t.Error("dialer.go no longer opens the sockets; update the scan")
	}
}

// A listen socket with an interface set is bound to it, in its own family: the wildcard address it is made with is not a
// destination that the dial-side check would skip.
func TestListenBindsTheInterface(t *testing.T) {
	ifc, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Skip("no lo0")
	}
	s := &netSockets{iface: "lo0"}
	for network, level := range map[string][2]int{"udp4": {unix.IPPROTO_IP, unix.IP_BOUND_IF}, "udp6": {unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF}} {
		pc, err := s.listen(context.Background(), network)
		if err != nil {
			t.Fatalf("%s: %v", network, err)
		}
		rc, err := pc.(*net.UDPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var got int
		var gerr error
		if err := rc.Control(func(fd uintptr) { got, gerr = unix.GetsockoptInt(int(fd), level[0], level[1]) }); err != nil || gerr != nil {
			t.Fatalf("%s: getsockopt %v %v", network, err, gerr)
		}
		_ = pc.Close()
		if got != ifc.Index {
			t.Errorf("%s: bound to interface %d, want lo0 (%d)", network, got, ifc.Index)
		}
	}
}

// Outgoing TCP sockets carry Surge's keepalive (60 s idle, 2 s interval, 3 probes), set on the socket itself.
func TestDialSetsTheKeepAlive(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if c, err := l.Accept(); err == nil {
			defer c.Close()
			_, _ = io.Copy(io.Discard, c)
		}
	}()
	c, err := (&netSockets{}).dialOne(context.Background(), netip.MustParseAddrPort(l.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	rc, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][3]int{
		"SO_KEEPALIVE":  {unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1},
		"TCP_KEEPALIVE": {unix.IPPROTO_TCP, unix.TCP_KEEPALIVE, 60},
		"TCP_KEEPINTVL": {unix.IPPROTO_TCP, unix.TCP_KEEPINTVL, 2},
		"TCP_KEEPCNT":   {unix.IPPROTO_TCP, unix.TCP_KEEPCNT, 3},
	}
	for name, w := range want {
		var got int
		var gerr error
		if err := rc.Control(func(fd uintptr) { got, gerr = unix.GetsockoptInt(int(fd), w[0], w[1]) }); err != nil || gerr != nil {
			t.Fatalf("%s: %v %v", name, err, gerr)
		}
		if (name == "SO_KEEPALIVE" && got == 0) || (name != "SO_KEEPALIVE" && got != w[2]) {
			t.Errorf("%s = %d, want %d", name, got, w[2])
		}
	}
}
