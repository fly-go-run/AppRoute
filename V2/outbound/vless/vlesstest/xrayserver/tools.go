//go:build tools

// Package tools pins the Xray server binary (github.com/xtls/xray-core/main) that the VLESS tests talk to. It is a
// module of its own because the server links github.com/juju/ratelimit (LGPL-3.0 with a static-linking exception)
// through the pristine REALITY: the binary is only built here, run as a separate process by the tests, and never ships
// or enters the closure of the V2 module (scripts/license-gate.sh checks that closure, tests included).
package tools

import _ "github.com/xtls/xray-core/main"
