//go:build darwin && !ios

package tailnetlab

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/tailscale/lab"
	"github.com/fly-go-run/AppRoute/V2/outbound/vless/vlesstest"
	"github.com/miekg/dns"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
)

// labBinary is rust-tailnet/tests/lab.swift linked with rust-tailnet's lab
// build, from scripts/test-tailnet-lab.sh.
func labBinary(t *testing.T) string {
	dir := os.Getenv("APPROUTE_LAB_DIR")
	if dir == "" {
		t.Skip("use scripts/test-tailnet-lab.sh")
	}
	return filepath.Join(dir, "lab")
}

// TestTailnetRounds runs the Swift caller against a fresh local network per
// round: -1 machine approval, 0 browser authorization, 1..N data rounds with
// measurements. Never pass a real credential. An interactive test's URL stays
// on a private pipe.
func TestTailnetRounds(t *testing.T) {
	binary := labBinary(t)
	rounds, err := strconv.Atoi(os.Getenv("APPROUTE_ROUNDS"))
	if err != nil || rounds < 1 || rounds > 50 {
		t.Fatal("use 1..50 rounds")
	}
	t.Setenv("HOME", t.TempDir())
	for i := -1; i <= rounds; i++ {
		t.Run(fmt.Sprintf("%02d", i), func(t *testing.T) { runRound(t, binary, i) })
	}
}
func TestTailnetSplitDNS(t *testing.T) {
	binary := labBinary(t)
	t.Setenv("HOME", t.TempDir())
	runRound(t, binary, 1)
}

func runRound(t *testing.T, binary string, round int) {
	key := "tskey-auth-kTESTSECRET1234567890-abcdefghijklmnopqrstuvwxyz0123"
	if round == 0 {
		key = ""
	}
	c := lab.StartControl(t, false, key)
	peer := lab.StartPeer(t, c, "peer", key)
	split := t.Name() == "TestTailnetSplitDNS"
	if split {
		conn, err := peer.Srv.ListenPacket("udp", netip.AddrPortFrom(peer.IP, 7053).String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		go func() {
			buf := make([]byte, 1500)
			for {
				n, from, err := conn.ReadFrom(buf)
				if err != nil {
					return
				}
				var q dns.Msg
				if q.Unpack(buf[:n]) != nil || len(q.Question) != 1 {
					continue
				}
				reply := new(dns.Msg).SetReply(&q)
				addr := peer.IP.AsSlice()
				if strings.HasPrefix(q.Question[0].Name, "bad.") {
					addr = net.ParseIP("192.0.2.1").To4()
				}
				reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: addr}}
				wire, err := reply.Pack()
				if err == nil {
					conn.WriteTo(wire, from)
				}
			}
		}()
	}
	c.Srv.AddDNSRecords(tailcfg.DNSRecord{Name: "alias." + c.Domain, Value: peer.IP.String()}, tailcfg.DNSRecord{Name: "outside." + c.Domain, Value: "192.0.2.1"})
	if round == 0 {
		c.Srv.RequireAuth = true
	} else if round < 0 {
		c.Srv.RequireMachineAuth = true
	}
	// Both the inbound loopback target and outbound peer wait for the
	// request FIN before writing a response. A full close loses that reply.
	eof, err := peer.Srv.Listen("tcp", ":7003")
	if err != nil {
		t.Fatal(err)
	}
	defer eof.Close()
	go func() {
		conn, err := eof.Accept()
		if err == nil {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(12 * time.Second))
			data, err := io.ReadAll(io.LimitReader(conn, 200000))
			if err == nil && len(data) == 131072 {
				conn.Write(data)
			}
		}
	}()
	local, err := vlesstest.ListenLow("tcp4", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	go func() {
		conn, err := local.Accept()
		if err == nil {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(10 * time.Second))
			data, err := io.ReadAll(io.LimitReader(conn, 32))
			if err == nil && string(data) == "test" {
				io.WriteString(conn, "test")
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 95*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary)
	cmd.Env = []string{"RUST_BACKTRACE=1", "HOME=" + t.TempDir(), "APPROUTE_LAB_CONTROL=" + c.URL, "APPROUTE_LAB_HOME=" + t.TempDir(), "APPROUTE_LAB_IP=" + peer.IP.String(), "APPROUTE_LAB_TARGET=" + local.Addr().String()}
	if round < 0 {
		cmd.Env = append(cmd.Env, "APPROUTE_LAB_APPROVAL=1")
	}
	if split {
		cmd.Env = append(cmd.Env, "APPROUTE_LAB_SPLIT=1")
	}
	if round > 0 && os.Getenv("APPROUTE_TCP_SWEEP") == "1" {
		cmd.Env = append(cmd.Env, "APPROUTE_TCP_SWEEP=1")
	}
	if key != "" {
		cmd.Env = append(cmd.Env, "APPROUTE_LAB_KEY="+key)
	}
	if peer.IP6.IsValid() {
		cmd.Env = append(cmd.Env, "APPROUTE_LAB_IP6="+peer.IP6.String())
	}
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	var diagnostics bytes.Buffer
	cmd.Stderr = &diagnostics
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		if cmd.ProcessState == nil {
			cmd.Wait()
		}
	}()
	scanner := bufio.NewScanner(pipe)
	passed, forwarded, authorized := false, false, false
	for scanner.Scan() {
		msg := scanner.Text()
		op, arg, _ := strings.Cut(msg, " ")
		switch op {
		case "AUTH":
			if round != 0 || !c.Srv.CompleteAuth(arg) {
				t.Fatal("local authorization failed")
			}
			authorized = true
		case "FORWARD":
			ip, err := netip.ParseAddr(arg)
			if err != nil || !netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
				t.Fatal("expected test node")
			}
			// The peer's control stream can lag the local self map. Do not
			// start measuring transport until it too has a route for us.
			client, err := peer.Srv.LocalClient()
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			for {
				st, err := client.Status(ctx)
				if err != nil {
					t.Fatal(err)
				}
				known := false
				for _, p := range st.Peer {
					for _, addr := range p.TailscaleIPs {
						if addr == ip && (p.Relay != "" || len(p.Addrs) > 0) {
							known = true
						}
					}
				}
				if known {
					break
				}
				if time.Since(start) > 12*time.Second {
					t.Fatal("node has not advertised a usable endpoint")
				}
				time.Sleep(time.Millisecond * 50)
			}
			t.Logf("peer endpoint after %dms", time.Since(start).Milliseconds())
			dialCtx, stop := context.WithTimeout(ctx, 10*time.Second)
			conn, err := peer.Srv.Dial(dialCtx, "tcp", net.JoinHostPort(arg, "8001"))
			if err != nil {
				stop()
				t.Fatal(err)
			}
			conn.SetDeadline(time.Now().Add(4 * time.Second))
			buf := make([]byte, 4)
			_, err = io.WriteString(conn, "test")
			if err == nil {
				w, ok := conn.(interface{ CloseWrite() error })
				if !ok {
					t.Fatal("test peer cannot half-close")
				}
				err = w.CloseWrite()
				if err == nil {
					_, err = io.ReadFull(conn, buf)
				}
			}
			conn.Close()
			stop()
			if err != nil || string(buf) != "test" {
				t.Fatalf("inbound forward: %v", err)
			}
			if split {
				for _, node := range c.Srv.AllNodes() {
					if node.Hostinfo.Hostname() != "ar-lab" {
						continue
					}
					dnsConfig := &tailcfg.DNSConfig{Proxied: true, Routes: map[string][]*dnstype.Resolver{
						"svc." + c.Domain + ".": {{Addr: netip.AddrPortFrom(peer.IP, 7053).String()}},
						"local.svc." + c.Domain: nil,
						"untrusted." + c.Domain: {{Addr: "192.0.2.1"}},
					}}
					if !c.Srv.AddRawMapResponse(node.Key, &tailcfg.MapResponse{DNSConfig: dnsConfig}) {
						t.Fatal("send split configuration")
					}
				}
			}
			fmt.Fprintln(input, "OK")
			forwarded = true
		case "PROFILE":
			if os.Getenv("APPROUTE_SAMPLE_IDLE") == "1" {
				err := exec.Command("/usr/bin/sample", strconv.Itoa(cmd.Process.Pid), "1", "2", "-file", filepath.Join(filepath.Dir(binary), "idle.txt")).Run()
				if err != nil {
					t.Error(err)
				}
			}
		case "RESULT", "PASS":
			passed = (round < 0 && op == "PASS" && arg == "approval") || (round == 0 && op == "PASS" && authorized) || (round > 0 && op == "RESULT")
			if !split {
				fmt.Println("ROUND", round, arg)
			}
		case "FAIL":
			t.Fatal(arg)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	checkWorkers(t, diagnostics.String())
	if !passed || (round >= 0 && !forwarded) {
		t.Fatal("no result")
	}
}

// Exercise the browser renewal path against the actual control protocol.
// Verify the public key transition on the server, never read the private key.
func TestTailnetRenew(t *testing.T) {
	runRenew(t, false)
}
func TestTailnetTimedRenew(t *testing.T) {
	runRenew(t, true)
}
func runRenew(t *testing.T, timed bool) {
	binary := labBinary(t)
	t.Setenv("HOME", t.TempDir())
	c := lab.StartControl(t, true, "")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary)
	cmd.Env = []string{"RUST_BACKTRACE=1", "HOME=" + t.TempDir(), "APPROUTE_LAB_CONTROL=" + c.URL, "APPROUTE_LAB_HOME=" + t.TempDir(), "APPROUTE_LAB_RENEW=1"}
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var diagnostics bytes.Buffer
	cmd.Stderr = &diagnostics
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		if cmd.ProcessState == nil {
			cmd.Wait()
		}
	}()
	scanner := bufio.NewScanner(pipe)
	var old *tailcfg.Node
	passed, auths := false, 0
	for scanner.Scan() {
		op, arg, _ := strings.Cut(scanner.Text(), " ")
		switch op {
		case "AUTH":
			if !c.Srv.CompleteAuth(arg) {
				t.Fatal("authorization failed")
			}
			auths++
		case "EXPIRE":
			nodes := c.Srv.AllNodes()
			if len(nodes) != 1 {
				t.Fatal("expected one original node")
			}
			old = nodes[0].Clone()
			if timed {
				future := old.Clone()
				future.KeyExpiry = time.Now().Add(3200 * time.Millisecond)
				if !c.Srv.AddRawMapResponse(old.Key, &tailcfg.MapResponse{Node: future}) {
					t.Fatal("schedule key expiry")
				}
			} else {
				c.Srv.SetExpireAllNodes(true)
			}
		case "EXPIRED":
			c.Srv.SetExpireAllNodes(false)
		case "RENEWED":
			nodes := c.Srv.AllNodes()
			if old == nil || len(nodes) != 1 || nodes[0].Key == old.Key || nodes[0].StableID != old.StableID || nodes[0].Machine != old.Machine {
				t.Fatal("renewal did not replace only the node key")
			}
			passed = true
		case "FAIL":
			t.Fatal(arg)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	checkWorkers(t, diagnostics.String())
	if !passed || auths != 2 {
		t.Fatal("missing renewal confirmation")
	}
}

func checkWorkers(t *testing.T, diagnostics string) {
	t.Helper()
	if !strings.Contains(diagnostics, "panicked at") {
		return
	}
	for _, s := range strings.Split(diagnostics, "\n") {
		if strings.Contains(s, "panicked at") || strings.Contains(s, "ts_runtime::") || strings.Contains(s, "ts_netstack_smoltcp::") || strings.Contains(s, "kameo::") || strings.Contains(s, "approute_tailnet::") {
			t.Log(s)
		}
	}
	t.Error("worker panicked")
}

func TestTailnetShutdown(t *testing.T) {
	binary := labBinary(t)
	t.Setenv("HOME", t.TempDir())
	key := "tskey-auth-kTESTSECRET1234567890-abcdefghijklmnopqrstuvwxyz0123"
	c := lab.StartControl(t, false, key)
	_ = lab.StartPeer(t, c, "peer", key)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary)
	cmd.Env = []string{"RUST_BACKTRACE=1", "HOME=" + t.TempDir(), "APPROUTE_LAB_CONTROL=" + c.URL, "APPROUTE_LAB_KEY=" + key, "APPROUTE_LAB_HOME=" + t.TempDir(), "APPROUTE_LAB_CYCLES=40"}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.Output()
	checkWorkers(t, stderr.String())
	if err != nil || !strings.Contains(string(stdout), "PASS cycles") {
		t.Fatalf("cycles %s: %v", stdout, err)
	}
}
