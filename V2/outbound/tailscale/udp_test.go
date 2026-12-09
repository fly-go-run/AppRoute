package tailscale

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound"
	"github.com/fly-go-run/AppRoute/V2/outbound/tailscale/lab"
)

// roundTrip sends payload to `to` and expects it back from the same address.
func roundTrip(t testing.TB, pc net.PacketConn, to net.Addr, want netip.AddrPort, payload string) {
	t.Helper()
	if _, err := pc.WriteTo([]byte(payload), to); err != nil {
		t.Fatalf("write to %v: %v", to, err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(15 * time.Second))
	buf := make([]byte, 64)
	k, from, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:k]) != payload {
		t.Fatalf("read after %v: %q %v", to, buf[:k], err)
	}
	if got := from.(*net.UDPAddr).AddrPort(); got != want {
		t.Fatalf("reply from %v, want %v", got, want)
	}
}

// One association: IPv4 and IPv6, several devices, an address and a name, in any order.
func TestUDPFamiliesAndDestinations(t *testing.T) {
	c := lab.StartControl(t, false, "")
	a := lab.StartPeer(t, c, "alpha", "")
	b := lab.StartPeer(t, c, "beta", "")
	n := newNode(t, c, "", &logSink{})
	running(t, n)
	if !n.SupportsUDP() {
		t.Fatal("SupportsUDP")
	}
	pc, err := n.ListenUDP(ctx30(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	ap := func(ip netip.Addr) netip.AddrPort { return netip.AddrPortFrom(ip, 7002) }

	roundTrip(t, pc, udpAddr(a.IP, 7002), ap(a.IP), "v4 alpha")
	roundTrip(t, pc, udpAddr(b.IP, 7002), ap(b.IP), "v4 beta")    // another device, same socket
	roundTrip(t, pc, udpAddr(a.IP6, 7002), ap(a.IP6), "v6 alpha") // the other family joins
	roundTrip(t, pc, udpAddr(b.IP6, 7002), ap(b.IP6), "v6 beta")
	roundTrip(t, pc, &outbound.HostAddr{Host: "alpha." + c.Domain, Port: 7002}, ap(a.IP), "by name") // a name
	roundTrip(t, pc, udpAddr(a.IP, 7002), ap(a.IP), "v4 again")
	// The reply addresses are plain: IPv4 is not shown as 4in6.
	pc.WriteTo([]byte("x"), udpAddr(a.IP, 7002))
	pc.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, from, err := pc.ReadFrom(make([]byte, 8))
	if err != nil || len(from.(*net.UDPAddr).IP) != net.IPv4len {
		t.Errorf("reply address %v (%d bytes) %v", from, len(from.(*net.UDPAddr).IP), err)
	}
}

// The first datagram of an IPv6 association, and a read that is already waiting when the other family appears.
func TestUDPSecondFamilyWhileReading(t *testing.T) {
	c := lab.StartControl(t, false, "")
	a := lab.StartPeer(t, c, "alpha", "")
	n := newNode(t, c, "", &logSink{})
	running(t, n)
	for i := 0; i < 10; i++ {
		pc, err := n.ListenUDP(ctx30(t))
		if err != nil {
			t.Fatal(err)
		}
		type result struct {
			payload string
			from    netip.AddrPort
			err     error
		}
		got := make(chan result, 4)
		for r := 0; r < 2; r++ { // two readers, both blocked in the first socket before anything is sent
			go func() {
				buf := make([]byte, 64)
				pc.SetReadDeadline(time.Now().Add(20 * time.Second))
				k, from, err := pc.ReadFrom(buf)
				var ap netip.AddrPort
				if err == nil {
					ap = from.(*net.UDPAddr).AddrPort()
				}
				got <- result{string(buf[:k]), ap, err}
			}()
		}
		time.Sleep(time.Duration(i) * 5 * time.Millisecond)
		// The other family is what makes the association switch to its queue; the answers come back to the readers.
		if _, err := pc.WriteTo([]byte("six"), udpAddr(a.IP6, 7002)); err != nil {
			t.Fatal(err)
		}
		if _, err := pc.WriteTo([]byte("four"), udpAddr(a.IP, 7002)); err != nil {
			t.Fatal(err)
		}
		seen := map[string]netip.Addr{}
		for r := 0; r < 2; r++ {
			select {
			case res := <-got:
				if res.err != nil {
					t.Fatalf("round %d: read: %v", i, res.err)
				}
				seen[res.payload] = res.from.Addr()
			case <-time.After(25 * time.Second):
				t.Fatalf("round %d: a reader never got its datagram", i)
			}
		}
		if seen["six"] != a.IP6 || seen["four"] != a.IP {
			t.Fatalf("round %d: %v", i, seen)
		}
		pc.Close()
	}
}

// Deadlines and Close end reads, in both modes; a name lookup for a datagram ends with the association.
func TestUDPCancellation(t *testing.T) {
	c := lab.StartControl(t, false, "")
	a := lab.StartPeer(t, c, "alpha", "")
	n := newNode(t, c, "", &logSink{})
	running(t, n)

	for _, twoSockets := range []bool{false, true} {
		pc, err := n.ListenUDP(ctx30(t))
		if err != nil {
			t.Fatal(err)
		}
		if twoSockets {
			roundTrip(t, pc, udpAddr(a.IP6, 7002), netip.AddrPortFrom(a.IP6, 7002), "six")
			roundTrip(t, pc, udpAddr(a.IP, 7002), netip.AddrPortFrom(a.IP, 7002), "four")
		}
		// A deadline.
		pc.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		t0 := time.Now()
		_, _, err = pc.ReadFrom(make([]byte, 8))
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() || time.Since(t0) > 2*time.Second {
			t.Errorf("two=%v: deadline: %v after %v", twoSockets, err, time.Since(t0))
		}
		// A deadline moved while a read is waiting.
		pc.SetReadDeadline(time.Now().Add(time.Hour))
		res := make(chan error, 1)
		go func() { _, _, err := pc.ReadFrom(make([]byte, 8)); res <- err }()
		time.Sleep(100 * time.Millisecond)
		pc.SetReadDeadline(time.Now().Add(-time.Second))
		select {
		case err := <-res:
			if !errors.As(err, &ne) || !ne.Timeout() {
				t.Errorf("two=%v: moved deadline: %v", twoSockets, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("two=%v: a moved deadline did not end the read", twoSockets)
		}
		// Close.
		pc.SetReadDeadline(time.Time{})
		go func() { _, _, err := pc.ReadFrom(make([]byte, 8)); res <- err }()
		time.Sleep(100 * time.Millisecond)
		pc.Close()
		select {
		case err := <-res:
			if err == nil {
				t.Errorf("two=%v: read returned data after Close", twoSockets)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("two=%v: Close did not end the read", twoSockets)
		}
		if _, err := pc.WriteTo([]byte("x"), udpAddr(a.IP, 7002)); err == nil {
			t.Errorf("two=%v: write after Close succeeded", twoSockets)
		}
		if err := pc.Close(); err != nil {
			t.Errorf("two=%v: second Close: %v", twoSockets, err)
		}
	}

	// Close of the node ends an association's read too.
	pc, _ := n.ListenUDP(ctx30(t))
	res := make(chan error, 1)
	go func() { _, _, err := pc.ReadFrom(make([]byte, 8)); res <- err }()
	time.Sleep(100 * time.Millisecond)
	n.Close()
	select {
	case <-res:
	case <-time.After(10 * time.Second):
		t.Fatal("closing the node did not end a read")
	}
}

// Writes from several goroutines to both families while reads run (run with -race).
func TestUDPConcurrentUse(t *testing.T) {
	c := lab.StartControl(t, false, "")
	a := lab.StartPeer(t, c, "alpha", "")
	n := newNode(t, c, "", &logSink{})
	running(t, n)
	pc, err := n.ListenUDP(ctx30(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	const sends = 50
	var wg sync.WaitGroup
	for _, ip := range []netip.Addr{a.IP, a.IP6, a.IP, a.IP6} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < sends; i++ {
				pc.WriteTo([]byte("p"), udpAddr(ip, 7002))
				time.Sleep(2 * time.Millisecond)
			}
		}()
	}
	received := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 64)
		for {
			pc.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
			received++
		}
	}()
	wg.Wait()
	<-done
	if received < 4*sends/2 { // UDP may drop; most must arrive
		t.Errorf("received %d of %d", received, 4*sends)
	}
}
