//go:build tools

// Package tools pins the sing-box server binary (github.com/sagernet/sing-box/cmd/sing-box) that the interop tests talk
// to: the owner's real server runs sing-box. It is a module of its own because sing-box is GPL-3.0: the binary is only
// built here, run as a separate process by the tests, and never linked into, shipped with, or in the dependency closure
// of the V2 module or the core (scripts/license-gate.sh checks that closure, tests included).
package tools

import _ "github.com/sagernet/sing-box/cmd/sing-box"
