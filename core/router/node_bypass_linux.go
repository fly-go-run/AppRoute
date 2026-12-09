//go:build linux

package router

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

func syncNFTNodeBypass(ctx context.Context, table, setName string, ipv4s []netip.Addr) error {
	nftPath, err := exec.LookPath("nft")
	if err != nil {
		return err
	}
	script := buildNFTNodeBypassScript(table, setName, ipv4s)
	cmd := exec.CommandContext(ctx, nftPath, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft sync %s %s: %w (%s)", table, setName, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}
