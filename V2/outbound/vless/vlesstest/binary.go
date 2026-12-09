package vlesstest

import "testing"

// SingBoxBinary is the path of the sing-box server the interop tests run (built on first use, see SingBox). Tests of
// other protocols use it for the inbounds the VLESS fixture does not start.
func SingBoxBinary(t testing.TB) string { t.Helper(); return singboxServer.binary(t) }
