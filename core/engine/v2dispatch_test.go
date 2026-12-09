package engine

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
)

// V2-R4 (docs/specs/V2-R4-dispatcher.md): TCP flows served by V2's dispatcher. Since V2-R9 S1 it is the only path, so the
// scenarios below are checked against what they must do, not against another implementation.

// What a scenario leaves behind: the bytes the app got, and every event of its connection with the clock removed.
type scenarioResult struct {
	Data   string
	Events []Event
	Closed bool // the app side saw the connection end
}

func normalize(evs []Event) []Event {
	out := make([]Event, len(evs))
	for i, ev := range evs {
		ev.At = time.Time{}
		ev.reserved = false
		if ev.HasElapsed {
			ev.ElapsedMs = 0 // the time spent differs; that it was measured does not
		}
		out[i] = ev
	}
	return out
}

type scenario struct {
	name  string
	rules string
	run   func(t *testing.T, ev *collector, port uint16) scenarioResult
	// want checks the last event; data is what the app must read back ("" for a scenario that reads nothing meaningful,
	// anyData for one whose bytes are random).
	want func(t *testing.T, end Event)
	data string
}

// anyData: the scenario reads something back whose content the test does not know in advance.
const anyData = "\x00any"

// freePortIn finds a free loopback port in [lo, hi] and returns a listener on it.
func listenIn(t *testing.T, lo, hi int) net.Listener {
	t.Helper()
	for p := lo; p <= hi; p++ {
		if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p)); err == nil {
			t.Cleanup(func() { l.Close() })
			return l
		}
	}
	t.Skipf("no free port in %d-%d", lo, hi)
	return nil
}

func serveEcho(l net.Listener) {
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
}

func scenarios() []scenario {
	echoThrough := func(id Identity, flags Flags, payload []byte) func(t *testing.T, ev *collector, port uint16) scenarioResult {
		return func(t *testing.T, ev *collector, port uint16) scenarioResult {
			echo, _ := echoServer(t)
			fd, err := OpenTCPWithFlags("127.0.0.1", uint16(echo), id, port, uint64(port), flags)
			if err != nil {
				t.Fatal(err)
			}
			conn := swiftSide(t, fd)
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			go func() { _, _ = conn.Write(payload) }()
			got := make([]byte, 0, len(payload))
			buf := make([]byte, 32<<10)
			for len(got) < len(payload) {
				n, err := conn.Read(buf)
				got = append(got, buf[:n]...)
				if err != nil {
					break
				}
			}
			conn.Close()
			return scenarioResult{Data: string(got), Events: normalize(ev.end(t, port))}
		}
	}
	hello := []byte("hello through the core")
	big := bytes.Repeat([]byte("0123456789abcdef"), 1<<15)
	return []scenario{
		{name: "match direct", rules: "MATCH,DIRECT", want: func(t *testing.T, end Event) { wantEnd(t, end, "Match", "", []string{"DIRECT"}, "") },
			data: string(hello), run: echoThrough(barApp, 0, hello)},
		{name: "in-user through the selector", rules: "IN-USER,com.example.foo," + SelectGroup + "\nMATCH,DIRECT",
			want: func(t *testing.T, end Event) {
				wantEnd(t, end, "InUser", "com.example.foo", []string{SelectGroup, "DIRECT"}, "")
			},
			data: string(hello),
			run: func(t *testing.T, ev *collector, port uint16) scenarioResult {
				selectNodeViaEngine(t, SelectGroup, "DIRECT")
				return echoThrough(fooApp, 0, hello)(t, ev, port)
			}},
		{name: "large transfer is counted", rules: "MATCH,DIRECT", data: string(big),
			want: func(t *testing.T, end Event) {
				wantEnd(t, end, "Match", "", []string{"DIRECT"}, "")
				if !end.HasBytes || end.Upload != int64(len(big)) || end.Download != int64(len(big)) {
					t.Errorf("counted %d up %d down, want %d each", end.Upload, end.Download, len(big))
				}
			},
			run: echoThrough(barApp, 0, big)},
		{name: "reject", rules: "IN-USER,com.example.foo,REJECT\nMATCH,DIRECT", want: func(t *testing.T, end Event) {
			wantEnd(t, end, "InUser", "com.example.foo", []string{"REJECT"}, "rejected")
		},
			run: echoThrough(fooApp, 0, hello)},
		{name: "strict app on DIRECT", rules: "MATCH,DIRECT", want: func(t *testing.T, end Event) { wantEnd(t, end, "Match", "", []string{"DIRECT"}, "strict-direct") },
			run: echoThrough(barApp, FlagStrict, hello)},
		{name: "direct flag skips the rules", rules: "MATCH,REJECT", want: func(t *testing.T, end Event) { wantEnd(t, end, "", "", []string{"DIRECT"}, "") },
			data: string(hello), run: echoThrough(barApp, FlagDirect, hello)},
		{name: "dial refused", rules: "MATCH,DIRECT",
			want: func(t *testing.T, end Event) { wantEnd(t, end, "Match", "", []string{"DIRECT"}, "refused") },
			run: func(t *testing.T, ev *collector, port uint16) scenarioResult {
				l, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				closed := l.Addr().(*net.TCPAddr).Port
				l.Close()
				fd, err := OpenTCPFrom("127.0.0.1", uint16(closed), barApp, port, uint64(port))
				if err != nil {
					t.Fatal(err)
				}
				conn := swiftSide(t, fd)
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				_, _ = conn.Write([]byte("x"))
				data, _ := io.ReadAll(conn)
				return scenarioResult{Data: string(data), Events: normalize(ev.end(t, port))}
			}},
		{name: "host name resolved by the core", rules: "MATCH,DIRECT",
			want: func(t *testing.T, end Event) { wantEnd(t, end, "Match", "", []string{"DIRECT"}, "") },
			run: func(t *testing.T, ev *collector, port uint16) scenarioResult {
				echo, _ := echoServer(t)
				fd, err := OpenTCPFrom("localhost", uint16(echo), barApp, port, uint64(port))
				if err != nil {
					t.Fatal(err)
				}
				conn := swiftSide(t, fd)
				expectEcho(t, conn)
				conn.Close()
				return scenarioResult{Events: normalize(ev.end(t, port))}
			}},
		{name: "address flow named by its request", rules: "DOMAIN,named.example.com,REJECT\nMATCH,DIRECT",
			want: func(t *testing.T, end Event) {
				wantEnd(t, end, "Domain", "named.example.com", []string{"REJECT"}, "rejected")
				if end.Host != "named.example.com" || end.DstIP != "127.0.0.1" {
					t.Errorf("host %q ip %q", end.Host, end.DstIP)
				}
			},
			run: func(t *testing.T, ev *collector, port uint16) scenarioResult {
				l := listenIn(t, 8080, 8880)
				defer l.Close()
				serveEcho(l)
				fd, err := OpenTCPFrom("127.0.0.1", uint16(l.Addr().(*net.TCPAddr).Port), barApp, port, uint64(port))
				if err != nil {
					t.Fatal(err)
				}
				conn := swiftSide(t, fd)
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: named.example.com\r\n\r\n"))
				data, _ := io.ReadAll(conn)
				return scenarioResult{Data: string(data), Events: normalize(ev.end(t, port))}
			}},
		{name: "address flow named by its hello", rules: "DOMAIN-SUFFIX,tls.example.com,REJECT\nMATCH,DIRECT",
			want: func(t *testing.T, end Event) {
				wantEnd(t, end, "DomainSuffix", "tls.example.com", []string{"REJECT"}, "rejected")
				if end.Host != "tls.example.com" || end.DstIP != "127.0.0.1" {
					t.Errorf("host %q ip %q", end.Host, end.DstIP)
				}
			},
			run: func(t *testing.T, ev *collector, port uint16) scenarioResult {
				l := listenIn(t, 8443, 8443)
				defer l.Close()
				serveEcho(l)
				fd, err := OpenTCPFrom("127.0.0.1", 8443, barApp, port, uint64(port))
				if err != nil {
					t.Fatal(err)
				}
				conn := swiftSide(t, fd)
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				hello := tlsHello(t, "tls.example.com")
				go func() { _, _ = conn.Write(hello) }()
				got := make([]byte, len(hello))
				n, _ := io.ReadFull(conn, got)
				conn.Close()
				return scenarioResult{Data: string(got[:n]), Events: normalize(ev.end(t, port))}
			}},
	}
}

// wantEnd checks the rule, payload, chain and failure of an end event.
func wantEnd(t *testing.T, end Event, rule, payload string, chain []string, failure string) {
	t.Helper()
	if !end.Closed || end.Rule != rule || end.RulePayload != payload || !reflect.DeepEqual(end.Chain, chain) || end.Failure != failure {
		t.Errorf("end event %+v, want rule %q/%q chain %v failure %q", end, rule, payload, chain, failure)
	}
}

func tlsHello(t *testing.T, name string) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() { _ = tls.Client(a, &tls.Config{ServerName: name, InsecureSkipVerify: true}).Handshake() }()
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(b, hdr); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
	if _, err := io.ReadFull(b, body); err != nil {
		t.Fatal(err)
	}
	return append(hdr, body...)
}

// selectNodeViaEngine picks a node of a group through the running controller.
func selectNodeViaEngine(t *testing.T, group, node string) {
	t.Helper()
	selectNode(t, currentControllerPort(), "test-secret", group, node)
}

// Each connection ends with the bytes it must and the events it must: rule, payload, chain, host, failure kind, byte counts
// and how many there are.
func TestV2DispatchScenarios(t *testing.T) {
	for i, sc := range scenarios() {
		t.Run(sc.name, func(t *testing.T) {
			startCore(t, sc.rules)
			defer Stop()
			res := sc.run(t, collectEvents(t), uint16(43100+10*i))
			switch {
			case sc.data == anyData:
				if res.Data == "" {
					t.Error("nothing came back")
				}
			case res.Data != sc.data:
				t.Errorf("data: %d bytes came back, want %d", len(res.Data), len(sc.data))
			}
			if len(res.Events) == 0 || len(res.Events) > 2 {
				t.Fatalf("%d events, want one or two", len(res.Events))
			}
			if sc.want != nil {
				sc.want(t, res.Events[len(res.Events)-1])
			}
		})
	}
}

// A connection of the dispatcher is a connection of the engine: the registry lists it with its rule and chain (outermost
// first), can end it from outside, and it leaves the list when it ends.
func TestV2DispatchRegistersConnections(t *testing.T) {
	port, secret := startCore(t, "IN-USER,com.example.foo,"+SelectGroup+"\nMATCH,DIRECT")
	selectNode(t, port, secret, SelectGroup, "DIRECT")
	events := collectEvents(t)
	echo, _ := echoServer(t)
	conn := dialFrom(t, "127.0.0.1", echo, fooApp, 43401)
	expectEcho(t, conn)

	rows, _ := theConns.Connections()
	if len(rows) != 1 {
		t.Fatalf("%d connections registered, want 1", len(rows))
	}
	row := rows[0]
	if row.Network != "tcp" || row.Rule != "InUser" || row.RulePayload != "com.example.foo" || row.SrcPort != 43401 ||
		row.DstPort != uint16(echo) || row.ID == "" || !slices.Equal(row.Chain, []string{SelectGroup, "DIRECT"}) {
		t.Errorf("row %+v, want InUser com.example.foo from 43401, chain [%s DIRECT]", row, SelectGroup)
	}
	if !row.LocalIP.IsValid() {
		t.Errorf("no local address for %+v", row)
	}
	// Ending it from outside, the way a switch of the group or a network change does.
	if closed := theConns.CloseAll(); closed != 1 {
		t.Fatalf("closed %d", closed)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Error("the app side stayed open after the row was closed")
	}
	evs := events.end(t, 43401)
	if len(evs) != 2 || !evs[1].HasBytes || evs[1].Upload == 0 {
		t.Errorf("events %+v", evs)
	}
	waitFor(t, func() bool { return theConns.Count() == 0 })
}

func controllerGet(t *testing.T, port int, secret, path string) string {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d%s", port, path), nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

// Stopping the core ends the flows the dispatcher is serving, and a flow that arrives afterwards is refused.
func TestV2DispatchStopsWithTheCore(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	echo, _ := echoServer(t)
	conn := dialFrom(t, "127.0.0.1", echo, barApp, 43402)
	expectEcho(t, conn)
	Stop()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Error("the flow outlived the core")
	}
	if _, err := OpenTCP("127.0.0.1", uint16(echo), barApp); err == nil {
		t.Error("a flow was accepted by a stopped core")
	}
}

// Many flows at once through the dispatcher: every byte comes back, every flow is counted once and nothing stays
// registered afterwards.
func TestV2DispatchUnderLoad(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	events := collectEvents(t)
	echo, _ := echoServer(t)
	const flows = 150
	var wg sync.WaitGroup
	for i := 0; i < flows; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			port := uint16(44000 + i)
			fd, err := OpenTCPFrom("127.0.0.1", uint16(echo), barApp, port, uint64(port))
			if err != nil {
				t.Error(err)
				return
			}
			conn := swiftSide(t, fd)
			msg := bytes.Repeat([]byte{byte(i)}, 1000+37*i)
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			go func() { _, _ = conn.Write(msg) }()
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, msg) {
				t.Errorf("flow %d: %v", i, err)
			}
			conn.Close()
		}(i)
	}
	wg.Wait()
	for i := 0; i < flows; i++ {
		evs := events.end(t, uint16(44000+i))
		want := int64(1000 + 37*i)
		if end := evs[len(evs)-1]; len(evs) != 2 || end.Upload != want || end.Download != want {
			t.Fatalf("flow %d events %+v", i, evs)
		}
	}
	waitFor(t, func() bool { return theConns.Count() == 0 })
}

// A request followed by a half-close gets its answer through a real node: the relay finds the protocol's CloseWrite
// behind the adapter's wrappers and uses it, where a full close would lose the answer.
func TestV2DispatchHalfCloseThroughANode(t *testing.T) {
	e := vlesstest.Start(t)
	if _, err := Start(Options{HomeDir: homeDir, ShareLinks: vlessRealityLink(e), Rules: "MATCH,bench", ControllerPort: freePort(t), ControllerSecret: "s"}); err != nil {
		t.Fatal(err)
	}
	defer Stop()
	fd, err := OpenTCP("127.0.0.1", uint16(e.Delayed), barApp)
	if err != nil {
		t.Fatal(err)
	}
	conn := swiftSide(t, fd)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	_ = conn.(*net.UnixConn).CloseWrite()
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "reply" {
		t.Fatalf("answer %q, %v", got, err)
	}
}
