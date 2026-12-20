package tuic

import (
	"runtime"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/tuic/tuictest"
)

func TestMobileTuicIdle(t *testing.T) {
	srv := tuictest.Start(t, tuictest.Options{})
	n := newNode(t, cfgFor(srv)).(*node)
	if (n.idleTimeout == time.Minute) != (runtime.GOOS == "android" || runtime.GOOS == "ios") {
		t.Fatal("unexpected platform idle policy")
	}
	n.idleTimeout = 100 * time.Millisecond
	pc, err := n.ListenUDP(ctx20(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	current := func() *session {
		n.mu.Lock()
		defer n.mu.Unlock()
		if len(n.sessions) == 0 {
			return nil
		}
		return n.sessions[0]
	}
	first := current()
	time.Sleep(2 * n.idleTimeout)
	if current() != first || first == nil {
		t.Fatal("reaped active UDP association")
	}
	c, err := n.DialTCP(ctx20(t), "127.0.0.1", uint16(srv.Echo))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	pc.Close()
	time.Sleep(2 * n.idleTimeout)
	if current() != first {
		t.Fatal("reaped active TCP stream")
	}
	c.Close()
	select {
	case <-first.done:
	case <-time.After(2 * time.Second):
		t.Fatal("idle session retained")
	}
	echoOnce(t, n, srv.Echo, 1200)
	if current() == first {
		t.Fatal("reused a retired connection")
	}
}
