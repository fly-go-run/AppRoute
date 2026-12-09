//go:build !linux

package router

import (
	"context"
	"net/netip"
)

func syncNFTNodeBypass(context.Context, string, string, []netip.Addr) error {
	return nil
}
