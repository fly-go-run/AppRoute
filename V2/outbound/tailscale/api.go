package tailscale

// Everything here touches an interface of tailscale.com that upstream does not promise to keep: the process-wide
// switches tsnet offers no per-node field for, and the exported fields of its subsystems that Server.Sys exposes ("not a
// stable API"). On an upgrade this is the file to re-read, and TestUpstreamSeams (the tests that exercise each one)
// is what fails first.

import (
	"context"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"tailscale.com/envknob"
	"tailscale.com/net/dnscache"
	"tailscale.com/net/netns"
	"tailscale.com/tsnet"
	"tailscale.com/wgengine/netstack"
)

// processSetup runs once, before the first node starts, and is never repeated for a later node: the settings are
// process-wide, so rewriting them per node would race a node that is already running.
var processSetup sync.Once

// resolveHook is how the core's own resolver reaches tsnet: set per node, read by the one resolver processSetup installs.
var resolveHook atomic.Pointer[func(ctx context.Context, host string) ([]netip.Addr, error)]

func installProcessSettings(logsDir string, resolve func(ctx context.Context, host string) ([]netip.Addr, error)) {
	if resolve != nil {
		resolveHook.Store(&resolve)
	}
	processSetup.Do(func() {
		// No log upload, ever: with logtail compiled out (the release tags) this is already so, and it keeps a build
		// without those tags (the tests) off the network too.
		envknob.SetNoLogsNoSupport()
		// tsnet asks for "the logs directory" when it starts its backend, and without this answer creates a system one
		// (/Library/Tailscale on macOS) even when no log is ever written. Ours is the state directory.
		_ = os.Setenv("TS_LOGS_DIR", logsDir)
		// The node's own sockets (control, DERP, STUN, WireGuard) come from the extension process, which the transparent
		// proxy never captures (the pid guard). netns would bind them to the default-route interface, which the system
		// already does and which breaks where another client owns the default route.
		netns.SetEnabled(false)
		// The control client's HTTP transport reads the proxy environment variables with net/http's own function, also in
		// the build without tshttpproxy (ts_omit_useproxy only removes Tailscale's extras), so the tag alone does not keep
		// the node's control traffic off a proxy that some shell exported. The extension is launched by the system and has
		// none of these; this makes it a rule instead of a coincidence. net/http reads them once, at its first use.
		for _, k := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
			_ = os.Unsetenv(k)
		}
		// The control client, DERP and STUN take their name lookups from dnscache's forwarding resolver. Pointing it at
		// the core's resolver keeps those lookups off the system resolver, which answers an extension's own query with a
		// fake IP while the enhanced mode is on. (tsnet's dnsfallback still falls back to Tailscale's built-in
		// addresses when a lookup fails; it cannot be turned off from outside.)
		dnscache.Get().Forward = resolverFromFunc(func(ctx context.Context, host string) ([]netip.Addr, error) {
			if f := resolveHook.Load(); f != nil {
				return (*f)(ctx, host)
			}
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		})
	})
}

// netstackDialTCP dials through the user-space stack only. tsnet.Server.Dial is not used: for an address that is not a
// peer it falls back to a plain system socket.
func netstackDialTCP(ctx context.Context, srv *tsnet.Server, dst netip.AddrPort) (net.Conn, error) {
	return srv.Sys().Dialer.Get().NetstackDialTCP(ctx, dst)
}

// rebindAndRestun re-opens WireGuard's sockets and probes the network again; established flows inside the stack stay.
func rebindAndRestun(srv *tsnet.Server) {
	if runtime.GOOS == "android" {
		srv.Sys().NetMon.Get().InjectEvent()
	}
	ms := srv.Sys().MagicSock.Get()
	ms.Rebind()
	ms.ReSTUN("approute-network-change")
}

// listenPacket opens a UDP socket in the user-space stack, bound to one of the node's own tailnet addresses (tsnet wants
// a concrete address; it has no wildcard).
func listenPacket(srv *tsnet.Server, own netip.Addr) (net.PacketConn, error) {
	return srv.ListenPacket("udp", netip.AddrPortFrom(own, 0).String())
}

// ownAddrs are the node's tailnet addresses (either may be invalid).
func ownAddrs(srv *tsnet.Server) (v4, v6 netip.Addr) { return srv.TailscaleIPs() }

// shortenLingering makes the user-space stack forget closed streams quickly (TIME_WAIT 30 s -> 2 s, FIN_WAIT_2 60 s -> 5 s).
// Not for speed: tsnet's Close aborts every endpoint the stack still has, each abort queues a reset for the WireGuard side
// (a queue of 512 packets), and by then nothing reads that queue any more. Enough endpoints, and Close never returns:
// 1500 streams opened and closed in a row were enough (TestManyClosedStreamsDoNotBlockClose). A tailnet is WireGuard over
// UDP, where a stray segment of an old stream arriving after 2 s is not a case worth 30 s of memory.
func shortenLingering(srv *tsnet.Server) {
	ns, ok := srv.Sys().Netstack.Get().(*netstack.Impl)
	if !ok {
		return
	}
	tw := tcpip.TCPTimeWaitTimeoutOption(2 * time.Second)
	_ = ns.SetTransportProtocolOption(tcp.ProtocolNumber, &tw)
	fw := tcpip.TCPLingerTimeoutOption(5 * time.Second)
	_ = ns.SetTransportProtocolOption(tcp.ProtocolNumber, &fw)
}
