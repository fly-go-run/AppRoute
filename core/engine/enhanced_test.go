package engine

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	D "github.com/miekg/dns"
)

// Enhanced mode (E0). The switch is process-wide state, so every test that turns it on restores it when it ends.

func enableEnhanced(t *testing.T) {
	t.Helper()
	if err := SetEnhancedMode(EnhancedOn, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = SetEnhancedMode(EnhancedOff, "") })
}

// startEnhancedCore starts a core with the fake-ip DNS service on an empty pool: the cache file is shared by the whole
// test process, so earlier tests' mappings are flushed first.
func startEnhancedCore(t *testing.T, links, rules string) (port int, secret string) {
	t.Helper()
	enableEnhanced(t)
	if links == "" {
		port, secret = startCore(t, rules)
	} else {
		port, secret = startCoreWithLinks(t, links, rules)
	}
	if err := liveNames().pool.Flush(); err != nil {
		t.Fatal(err)
	}
	return port, secret
}

func dnsQuery(t *testing.T, name string, qtype uint16) []byte {
	t.Helper()
	m := new(D.Msg)
	m.SetQuestion(D.Fqdn(name), qtype)
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func exchange(t *testing.T, name string, qtype uint16) *D.Msg {
	t.Helper()
	raw, err := DNSExchange(dnsQuery(t, name, qtype))
	if err != nil {
		t.Fatalf("%s type %d: %v", name, qtype, err)
	}
	var resp D.Msg
	if err := resp.Unpack(raw); err != nil {
		t.Fatal(err)
	}
	return &resp
}

// fakeIPOf asks for name's A record and returns the fake address.
func fakeIPOf(t *testing.T, name string) netip.Addr {
	t.Helper()
	resp := exchange(t, name, D.TypeA)
	if resp.Rcode != D.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("%s: rcode %d, %d answers", name, resp.Rcode, len(resp.Answer))
	}
	a, ok := resp.Answer[0].(*D.A)
	if !ok {
		t.Fatalf("%s: answer is %T", name, resp.Answer[0])
	}
	ip, _ := netip.AddrFromSlice(a.A)
	return ip.Unmap()
}

// Switch off (acceptance criterion 1): nothing stores a fake pool, and the DNS bridge answers nothing.
func TestEnhancedModeOffChangesNothing(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	if fakeActive.Load() || fakeIssuing.Load() {
		t.Error("fake-ip service reported active with the switch off")
	}
	if _, err := DNSExchange(dnsQuery(t, "example.com", D.TypeA)); err != ErrNotFake {
		t.Errorf("DNSExchange with the switch off: %v, want ErrNotFake", err)
	}
	if fakeIssuing.Load() {
		t.Error("the resolver runs in fake-ip mode with the switch off")
	}
}

func TestEnhancedModeRejectsABadRange(t *testing.T) {
	enableEnhanced(t)
	if err := SetEnhancedMode(EnhancedOn, "not a prefix"); err == nil {
		t.Error("an invalid range was accepted")
	}
	if err := SetEnhancedMode(EnhancedOn, "fd00::/64"); err == nil {
		t.Error("an IPv6 range was accepted")
	}
}

// §2: each answer, through resolver.ServeMsg.
func TestDNSExchangeAnswers(t *testing.T) {
	startEnhancedCore(t, "", "MATCH,DIRECT")
	prefix := netip.MustParsePrefix("198.18.0.0/16")

	t.Run("A is a fake IP with TTL 1", func(t *testing.T) {
		resp := exchange(t, "fake-a.example.com", D.TypeA)
		if resp.Rcode != D.RcodeSuccess || len(resp.Answer) != 1 {
			t.Fatalf("rcode %d, %d answers", resp.Rcode, len(resp.Answer))
		}
		a := resp.Answer[0].(*D.A)
		ip, _ := netip.AddrFromSlice(a.A)
		if !prefix.Contains(ip) || a.Hdr.Ttl != 1 {
			t.Errorf("answer %v ttl %d, want an address in %v and ttl 1", ip, a.Hdr.Ttl, prefix)
		}
		if host, ok := liveNames().HostByIP(ip); !ok || host != "fake-a.example.com" {
			t.Errorf("mapping %q %v", host, ok)
		}
		// Case-insensitive and stable: the same name keeps its address, another name gets another one.
		if again := fakeIPOf(t, "FAKE-A.example.com"); again != ip {
			t.Errorf("same name got %v and %v", ip, again)
		}
		if other := fakeIPOf(t, "fake-b.example.com"); other == ip {
			t.Error("two names share one fake IP")
		}
	})

	for name, qtype := range map[string]uint16{"AAAA": D.TypeAAAA, "HTTPS": D.TypeHTTPS, "SVCB": D.TypeSVCB} {
		t.Run(name+" is an empty NOERROR", func(t *testing.T) {
			resp := exchange(t, "fake-a.example.com", qtype)
			if resp.Rcode != D.RcodeSuccess || len(resp.Answer) != 0 {
				t.Errorf("rcode %d with %d answers, want NOERROR and none", resp.Rcode, len(resp.Answer))
			}
		})
	}

	t.Run("use-application-dns.net is NXDOMAIN", func(t *testing.T) {
		for _, qtype := range []uint16{D.TypeA, D.TypeAAAA, D.TypeHTTPS} {
			resp := exchange(t, "use-application-dns.net", qtype)
			if resp.Rcode != D.RcodeNameError || len(resp.Answer) != 0 {
				t.Errorf("type %d: rcode %d with %d answers, want NXDOMAIN", qtype, resp.Rcode, len(resp.Answer))
			}
		}
	})

	t.Run("other types are left to the system's resolver", func(t *testing.T) {
		for _, qtype := range []uint16{D.TypeMX, D.TypeTXT, D.TypePTR, D.TypeSRV, D.TypeNS, D.TypeCNAME} {
			if _, err := DNSExchange(dnsQuery(t, "fake-a.example.com", qtype)); err != ErrNotFake {
				t.Errorf("type %d: %v, want ErrNotFake (never a lookup through the core's resolvers)", qtype, err)
			}
		}
	})

	t.Run("unreadable and unsupported messages", func(t *testing.T) {
		if _, err := DNSExchange([]byte{1, 2, 3}); err == nil {
			t.Error("garbage was answered")
		}
		m := new(D.Msg)
		if raw, _ := m.Pack(); raw != nil {
			if _, err := DNSExchange(raw); err != ErrNotFake {
				t.Errorf("a message without a question: %v, want ErrNotFake", err)
			}
		}
		chaos := new(D.Msg)
		chaos.SetQuestion("version.bind.", D.TypeA)
		chaos.Question[0].Qclass = D.ClassCHAOS
		raw, _ := chaos.Pack()
		if _, err := DNSExchange(raw); err != ErrNotFake {
			t.Errorf("a CHAOS query: %v, want ErrNotFake", err)
		}
	})

	t.Run("no answers while the core is down", func(t *testing.T) {
		Stop()
		if _, err := DNSExchange(dnsQuery(t, "fake-a.example.com", D.TypeA)); err != ErrNotFake {
			t.Errorf("after Stop: %v, want ErrNotFake", err)
		}
	})
}

// Rules do not decide which names get a fake: an order-dependent rule set must not change the answer.
func TestFakeAnswerIgnoresRules(t *testing.T) {
	startEnhancedCore(t, "", "DOMAIN,api.example.com,"+SelectGroup+"\nDOMAIN-SUFFIX,example.com,DIRECT\nMATCH,DIRECT")
	for _, name := range []string{"api.example.com", "www.example.com", "unrelated.org"} {
		if ip := fakeIPOf(t, name); !netip.MustParsePrefix("198.18.0.0/16").Contains(ip) {
			t.Errorf("%s: %v is not a fake address", name, ip)
		}
	}
}

// mihomo's default fake-ip-filter (the Windows connectivity probes) must not be in effect: those names are answered
// with a fake IP like every other, never resolved upstream (a strict app's lookup would leave the Mac directly).
func TestFakeAnswerHasNoDefaultFilter(t *testing.T) {
	startEnhancedCore(t, "", "MATCH,DIRECT")
	prefix := netip.MustParsePrefix("198.18.0.0/16")
	for _, name := range []string{"dns.msftnsci.com", "www.msftnsci.com", "www.msftconnecttest.com"} {
		if ip := fakeIPOf(t, name); !prefix.Contains(ip) {
			t.Errorf("%s: %v is not a fake address", name, ip)
		}
	}
}

// §3: the direct flag restores the host from the fake pool and dials DIRECT, whatever the rules say.
func TestDirectFlagRestoresHostAndDialsDirect(t *testing.T) {
	echo, accepted := echoServer(t)
	startEnhancedCore(t, "", policyBlock("IN-USER,com.example.app,REJECT")+"MATCH,REJECT")
	events := collectEvents(t)
	// The pool maps a name to an address; the name "127.0.0.1" makes the restored host dial the local echo server.
	fake := fakeIPOf(t, "127.0.0.1")

	conn := dialFlags(t, fake.String(), echo, Identity{Process: "p", User: "com.example.app"}, 49101, FlagDirect)
	if _, err := tryEcho(conn, 3*time.Second); err != nil {
		t.Fatalf("a direct flow to a fake IP: %v", err)
	}
	_ = conn.Close()
	ev := events.endWithin(t, 49101, 3*time.Second)
	if ev.Failure != "" || len(ev.Chain) != 1 || ev.Chain[0] != "DIRECT" || ev.Rule != "" {
		t.Errorf("end event: failure %q rule %q chain %v, want a bare DIRECT chain", ev.Failure, ev.Rule, ev.Chain)
	}
	if ev.Host != "127.0.0.1" || ev.DstIP != fake.String() {
		t.Errorf("restored host %q from %q, want 127.0.0.1 from %s", ev.Host, ev.DstIP, fake)
	}
	if accepted.Load() != 1 {
		t.Fatalf("destination accepted %d connections, want 1", accepted.Load())
	}

	// Without the flag the same flow follows the rules (REJECT): the flag is what skips them.
	conn = dialFlags(t, fake.String(), echo, Identity{Process: "p", User: "com.example.app"}, 49102, 0)
	_, _ = tryEcho(conn, 2*time.Second)
	if ev := events.endWithin(t, 49102, 3*time.Second); ev.Failure != "rejected" || ev.Host != "127.0.0.1" {
		t.Errorf("rule-routed flow: failure %q host %q, want rejected with the restored host", ev.Failure, ev.Host)
	}
	if accepted.Load() != 1 {
		t.Fatalf("a rejected flow reached the destination (%d accepted)", accepted.Load())
	}
}

func TestStrictAndDirectFlagsAreRejected(t *testing.T) {
	startCore(t, "MATCH,DIRECT")
	echo, accepted := echoServer(t)
	if _, err := OpenTCPWithFlags("127.0.0.1", uint16(echo), Identity{}, 49110, 49110, FlagStrict|FlagDirect); err != ErrStrictDirect {
		t.Fatalf("strict+direct: %v, want ErrStrictDirect", err)
	}
	if _, claimed := livePorts.Load(uint16(49110)); claimed {
		t.Error("the rejected call kept its source port")
	}
	time.Sleep(100 * time.Millisecond)
	if accepted.Load() != 0 {
		t.Error("a strict+direct flow reached the destination")
	}
	// Either flag alone is fine.
	conn := dialFlags(t, "127.0.0.1", echo, Identity{}, 49111, FlagDirect)
	if _, err := tryEcho(conn, 3*time.Second); err != nil {
		t.Errorf("direct flag alone: %v", err)
	}
}

// §3: a fake IP the pool no longer knows is never dialled; the failure is a "dns" one that says why.
func TestUnknownFakeIPFailsBeforeDialling(t *testing.T) {
	// A listener the unknown fake IP would reach if it were dialled as an address: the flow carries the port of a live
	// echo server, but the destination address is in the fake range and unmapped.
	echo, accepted := echoServer(t)
	startEnhancedCore(t, "", "MATCH,DIRECT")
	events := collectEvents(t)

	for i, flags := range []Flags{0, FlagStrict, FlagDirect} {
		port := uint16(49120 + i)
		conn := dialFlags(t, "198.18.77.77", echo, Identity{Process: "p", User: "com.example.app"}, port, flags)
		_, _ = tryEcho(conn, 2*time.Second)
		ev := events.endWithin(t, port, 3*time.Second)
		if ev.Failure != "dns" || ev.Reason != "fake-ip-missing" {
			t.Errorf("flags %d: failure %q reason %q, want dns / fake-ip-missing", flags, ev.Failure, ev.Reason)
		}
		if ev.HasDecision || len(ev.Chain) != 0 {
			t.Errorf("flags %d: a decision was reported for a flow that never got one: %+v", flags, ev)
		}
		if ev.ElapsedMs > 500 {
			t.Errorf("flags %d: failed after %d ms: it was dialled", flags, ev.ElapsedMs)
		}
	}
	if accepted.Load() != 0 {
		t.Fatalf("the destination accepted %d connections", accepted.Load())
	}
	if !strings.Contains(string(Event{Failure: "dns", Reason: "fake-ip-missing"}.JSON()), `"reason":"fake-ip-missing"`) {
		t.Error("the reason is missing from the wire event")
	}
}

// K2's prerequisite: a strict flow restored from a fake IP still never exits DIRECT, also when its group is DIRECT.
func TestStrictFlowToFakeIPNeverExitsDirect(t *testing.T) {
	echo, accepted := echoServer(t)
	live, relayed := socksServer(t, echo)
	rules := policyBlock("IN-USER,com.example.strict,"+SelectGroup, "IN-USER,com.example.loose,"+SelectGroup) + "MATCH,DIRECT"
	port, secret := startEnhancedCore(t, socksLink(live, "Live"), rules)
	events := collectEvents(t)
	fake := fakeIPOf(t, "127.0.0.1")
	strict := Identity{Process: "p", User: "com.example.strict"}

	selectNode(t, port, secret, SelectGroup, "DIRECT")
	conn := dialFlags(t, fake.String(), echo, strict, 49131, FlagStrict)
	if _, err := tryEcho(conn, 3*time.Second); err == nil {
		t.Fatal("a strict flow to a fake IP got through 节点选择 set to DIRECT")
	}
	if ev := events.endWithin(t, 49131, 3*time.Second); ev.Failure != "strict-direct" || ev.Host != "127.0.0.1" {
		t.Errorf("strict flow: failure %q host %q, want strict-direct with the restored host", ev.Failure, ev.Host)
	}
	if accepted.Load() != 0 {
		t.Fatal("a strict flow reached the destination directly")
	}

	// Through the node it works, and the node (not DIRECT) carried it.
	selectNode(t, port, secret, SelectGroup, "Live")
	conn = dialFlags(t, fake.String(), echo, strict, 49132, FlagStrict)
	if _, err := tryEcho(conn, 3*time.Second); err != nil {
		t.Fatalf("strict flow to a fake IP through a node: %v", err)
	}
	_ = conn.Close()
	if ev := events.endWithin(t, 49132, 3*time.Second); ev.Failure != "" || chainLast(ev) != "Live" {
		t.Errorf("event: failure %q chain %v", ev.Failure, ev.Chain)
	}
	if relayed.Load() != 1 {
		t.Fatalf("relayed %d, want 1", relayed.Load())
	}
}

// §3: the pool survives a stop and start (the cursor is saved on Stop) and a reload.
func TestFakePoolSurvivesStopStartAndReload(t *testing.T) {
	startEnhancedCore(t, "", "MATCH,DIRECT")
	first := fakeIPOf(t, "persist-a.example.com")

	Stop()
	if _, err := Start(Options{HomeDir: homeDir, ShareLinks: testLinks, Rules: "MATCH,DIRECT", ControllerPort: freePort(t), ControllerSecret: "test-secret"}); err != nil {
		t.Fatal(err)
	}
	if host, ok := liveNames().HostByIP(first); !ok || host != "persist-a.example.com" {
		t.Fatalf("after a restart %v maps to %q (%v)", first, host, ok)
	}
	if again := fakeIPOf(t, "persist-a.example.com"); again != first {
		t.Errorf("the name moved from %v to %v", first, again)
	}
	// Without the saved cursor the new pool starts over at the first address, flushes the pool and hands it out again.
	second := fakeIPOf(t, "persist-b.example.com")
	if second != first.Next() {
		t.Errorf("a new name got %v after a restart, want %v (the cursor continues)", second, first.Next())
	}

	if _, err := Reload("MATCH,REJECT"); err != nil {
		t.Fatal(err)
	}
	if host, ok := liveNames().HostByIP(first); !ok || host != "persist-a.example.com" {
		t.Fatalf("after a reload %v maps to %q (%v)", first, host, ok)
	}
	if third := fakeIPOf(t, "persist-c.example.com"); third != second.Next() {
		t.Errorf("a new name got %v after a reload, want %v", third, second.Next())
	}
}

// A crash or kill skips Stop: the periodic save is what keeps the cursor.

func TestRestoreOnlyKeepsRestoringAfterTheSwitchGoesOff(t *testing.T) {
	echo, accepted := echoServer(t)
	rules := policyBlock("IN-USER,com.example.app,REJECT") + "MATCH,REJECT"
	startEnhancedCore(t, "", rules)
	fake := fakeIPOf(t, "127.0.0.1")
	Stop()

	// The switch is off, but the extension remembers the range: restore only.
	if err := SetEnhancedMode(EnhancedRestoreOnly, ""); err != nil {
		t.Fatal(err)
	}
	startCore(t, rules)
	events := collectEvents(t)
	if fakeIssuing.Load() || !fakeActive.Load() {
		t.Fatalf("restore-only: issuing %v active %v, want false and true", fakeIssuing.Load(), fakeActive.Load())
	}
	if _, err := DNSExchange(dnsQuery(t, "new.example.com", D.TypeA)); err != ErrNotFake {
		t.Fatalf("a new fake IP was issued after the switch went off: %v", err)
	}
	if host, ok := liveNames().HostByIP(fake); !ok || host != "127.0.0.1" {
		t.Fatalf("the mapping was lost: %q %v", host, ok)
	}
	// A direct flow (a 直连 app, or non-strict while paused) still gets its domain back and reaches it.
	conn := dialFlags(t, fake.String(), echo, Identity{Process: "p", User: "com.example.app"}, 49201, FlagDirect)
	if _, err := tryEcho(conn, 3*time.Second); err != nil {
		t.Fatalf("a restored direct flow after the switch went off: %v", err)
	}
	_ = conn.Close()
	if ev := events.endWithin(t, 49201, 3*time.Second); ev.Failure != "" || ev.Host != "127.0.0.1" || chainLast(ev) != "DIRECT" {
		t.Errorf("event: failure %q host %q chain %v", ev.Failure, ev.Host, ev.Chain)
	}
	if accepted.Load() != 1 {
		t.Fatalf("accepted %d, want 1", accepted.Load())
	}
	// An address that was never issued still fails before dialling, with the reason.
	conn = dialFlags(t, "198.18.200.200", echo, Identity{Process: "p"}, 49202, FlagDirect)
	_, _ = tryEcho(conn, time.Second)
	if ev := events.endWithin(t, 49202, 3*time.Second); ev.Failure != "dns" || ev.Reason != "fake-ip-missing" {
		t.Errorf("unknown address: failure %q reason %q", ev.Failure, ev.Reason)
	}
}

// Item 3: DNS queries are ordered against stop and start. A query in flight cannot allocate after the cursor was saved,
// so no address is ever handed to two names across restarts.
func TestFakeQueriesDoNotRaceRestarts(t *testing.T) {
	startEnhancedCore(t, "", "MATCH,DIRECT")
	type answer struct {
		name string
		ip   netip.Addr
	}
	var (
		mu      sync.Mutex
		answers []answer
		stop    = make(chan struct{})
		wg      sync.WaitGroup
	)
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				name := fmt.Sprintf("race-%d-%d.example.com", w, i)
				// Paced: an unthrottled worker issues tens of thousands of names a second on V2's pool, and the range
				// has 65531 addresses, so it would wrap (legitimately re-issuing the first ones) inside one test run.
				time.Sleep(100 * time.Microsecond)
				raw, err := DNSExchange(dnsQuery(t, name, D.TypeA))
				if err != nil {
					continue // between a stop and the next start: forwarded
				}
				var resp D.Msg
				if resp.Unpack(raw) != nil || len(resp.Answer) != 1 {
					continue
				}
				ip, _ := netip.AddrFromSlice(resp.Answer[0].(*D.A).A)
				mu.Lock()
				answers = append(answers, answer{name, ip.Unmap()})
				mu.Unlock()
			}
		}()
	}
	for i := 0; i < 5; i++ {
		time.Sleep(60 * time.Millisecond)
		Stop()
		if _, err := Start(Options{HomeDir: homeDir, ShareLinks: testLinks, Rules: "MATCH,DIRECT", ControllerPort: freePort(t), ControllerSecret: "test-secret"}); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(60 * time.Millisecond)
	close(stop)
	wg.Wait()

	byIP := map[netip.Addr]string{}
	for _, a := range answers {
		if other, taken := byIP[a.ip]; taken && other != a.name {
			t.Fatalf("%v was issued to %q and to %q", a.ip, other, a.name)
		}
		byIP[a.ip] = a.name
	}
	if len(answers) < 50 {
		t.Fatalf("only %d answers: the test did not exercise the race", len(answers))
	}
	if len(answers) > 60000 {
		t.Fatalf("%d answers: the pool wrapped, so a repeated address says nothing about the race", len(answers))
	}
}

// Item 4: the cache file is a process singleton; its durability settings come back when enhanced mode stops.

func TestEnhancedModeWithProfileAndApply(t *testing.T) {
	enableEnhanced(t)
	profile := profileJSON(t, Profile{SystemDNSDomains: []string{"+.sysdns.test"}})
	startProfile(t, Options{Rules: "MATCH,DIRECT", Profile: profile})
	if err := liveNames().pool.Flush(); err != nil {
		t.Fatal(err)
	}
	ip := fakeIPOf(t, "apply.example.com")
	service := liveNames()
	if _, err := Apply(current.ShareLinks, "MATCH,REJECT", profile); err != nil {
		t.Fatal(err)
	}
	if liveNames() != service {
		t.Error("Apply replaced the DNS service")
	}
	if host, ok := liveNames().HostByIP(ip); !ok || host != "apply.example.com" {
		t.Errorf("the mapping did not survive Apply: %q %v", host, ok)
	}
	// Not "the next sequential address": another goroutine may query the same service between the two names (the pool
	// is process-wide and the core's DNS proxy answers for any flow in flight), so only a fresh address that maps back
	// to the new name is guaranteed.
	next := fakeIPOf(t, "apply-2.example.com")
	if next == ip || !netip.MustParsePrefix(DefaultFakeIPRange).Contains(next) {
		t.Errorf("after Apply a new name got %v (first name %v)", next, ip)
	}
	if host, ok := liveNames().HostByIP(next); !ok || host != "apply-2.example.com" {
		t.Errorf("the new mapping is %q %v", host, ok)
	}
	if host, ok := liveNames().HostByIP(ip); !ok || host != "apply.example.com" {
		t.Errorf("the first mapping was overwritten: %q %v", host, ok)
	}
}

// Saving the pool fails (a full disk, a read-only home): Status says so, once, and says when it works again.
func TestFakePersistFailureIsReportedAndClears(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes to a read-only directory")
	}
	startEnhancedCore(t, "", "MATCH,DIRECT")
	type persist struct {
		Failing bool   `json:"fakeIPPersistFailing"`
		Errors  uint64 `json:"fakeIPPersistErrors"`
	}
	read := func() persist {
		var p persist
		if err := json.Unmarshal([]byte(Status()), &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	save := func() { // what the periodic saver does
		fakeQuery.Lock()
		syncFakePool()
		fakeQuery.Unlock()
	}
	if got := read(); got.Failing || strings.Contains(Status(), "fakeIPPersist") {
		t.Fatalf("a healthy pool reports %+v in %s", got, Status())
	}

	// Rewriting the file needs a new file in the directory, which a read-only one does not allow.
	if err := os.Chmod(homeDir, 0o555); err != nil {
		t.Fatal(err)
	}
	restored := false
	restore := func() {
		if !restored {
			restored = true
			_ = os.Chmod(homeDir, 0o755)
		}
	}
	t.Cleanup(restore)
	if err := liveNames().pool.Flush(); err == nil {
		t.Fatal("the flush worked in a read-only directory")
	}
	first := read()
	if !first.Failing || first.Errors == 0 {
		t.Fatalf("after a failed write: %+v in %s", first, Status())
	}
	// A status poll never clears it and the same episode is not counted again.
	if again := read(); !again.Failing || again.Errors != first.Errors {
		t.Fatalf("a second look changed the state: %+v then %+v", first, again)
	}

	restore()
	save()
	if got := read(); got.Failing || strings.Contains(Status(), "fakeIPPersist") {
		t.Fatalf("still failing after a clean save: %s", Status())
	}
}
