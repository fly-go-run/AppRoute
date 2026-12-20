//go:build darwin && !ios

package tailnetlab

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"testing"
	"time"

	"github.com/fly-go-run/AppRoute/V2/outbound/tailscale/lab"
	"tailscale.com/tailcfg"
	"tailscale.com/tka"
)

// The signer, authority and both identities live only in this test.
func TestTailnetLock(t *testing.T) {
	binary := labBinary(t)
	t.Setenv("HOME", t.TempDir())
	key := "tskey-auth-kTESTSECRET1234567890-abcdefghijklmnopqrstuvwxyz0123"
	c := lab.StartControl(t, false, key)
	c.Srv.DefaultNodeCapabilities = &tailcfg.NodeCapMap{tailcfg.CapabilityTailnetLock: nil}
	peer := lab.StartPeer(t, c, "signer", key)
	lc, err := peer.Srv.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary)
	cmd.Env = []string{"HOME=" + t.TempDir(), "APPROUTE_LAB_HOME=" + t.TempDir(), "APPROUTE_LAB_LOCK=1", "APPROUTE_LAB_IP=" + peer.IP.String(), "APPROUTE_LAB_CONTROL=" + c.URL, "APPROUTE_LAB_KEY=" + key}
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var errors bytes.Buffer
	cmd.Stderr = &errors
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		if cmd.ProcessState == nil {
			cmd.Wait()
		}
		checkWorkers(t, errors.String())
	}()
	passed := false
	scanner := bufio.NewScanner(pipe)
	for scanner.Scan() {
		switch scanner.Text() {
		case "LOCK now":
			status, err := lc.TailnetLockStatus(ctx)
			if err != nil {
				t.Fatal(err)
			}
			_, err = lc.TailnetLockInit(ctx, []tka.Key{{Kind: tka.Key25519, Votes: 1, Public: status.PublicKey.KeyID()}}, [][]byte{make([]byte, 32)}, nil)
			if err != nil {
				t.Fatal(err)
			}
			c.Srv.SetExpireAllNodes(false)
			fmt.Fprintln(input, "OK")
		case "TAMPER now", "DOWNGRADE now":
			var client, signer *tailcfg.Node
			for _, n := range c.Srv.AllNodes() {
				if n.Hostinfo.Hostname() == "signer" {
					signer = n
				} else {
					client = n
				}
			}
			if client == nil || signer == nil || len(signer.KeySignature) < 4 {
				t.Fatal("missing signed test nodes")
			}
			change := &tailcfg.MapResponse{TKAInfo: &tailcfg.TKAInfo{Disabled: true}}
			if scanner.Text() == "TAMPER now" {
				signer.KeySignature[len(signer.KeySignature)-1] ^= 1
				change = &tailcfg.MapResponse{PeersChangedPatch: []*tailcfg.PeerChange{{NodeID: signer.ID, KeySignature: signer.KeySignature}}}
			}
			if !c.Srv.AddRawMapResponse(client.Key, change) {
				t.Fatal("test map disconnected")
			}
		case "PASS lock":
			passed = true
		default:
			t.Fatal(scanner.Text())
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if !passed {
		t.Fatal("missing lock confirmation")
	}
}
