// Package tailnetlab is test-only: end-to-end tests of the Rust Tailscale
// backend (rust-tailnet/). Each test starts Tailscale's own test control
// server, a local DERP and STUN server and a Go tsnet reference peer
// (V2/outbound/tailscale/lab) on loopback, then runs a Rust test binary
// that a script builds with rust-tailnet's lab feature:
//
//	scripts/test-rust-macos.sh       TestMacHost
//	scripts/test-tailnet-lab.sh      TestTailnet{Rounds,Renew,TimedRenew,Lock,SplitDNS,Shutdown}
//	scripts/test-tailnet-guest.sh    TestTailnetGuest (iOS Simulator, Android emulator)
//
// Without the scripts' environment every test skips. Nothing here ships.
package tailnetlab
