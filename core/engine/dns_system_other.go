//go:build !ios || !cgo

package engine

import V2D "github.com/fly-go-run/AppRoute/V2/dns"

// Non-iOS platforms use Options.System (/etc/resolv.conf or configured servers) directly.
var systemDNSExchange V2D.SystemExchangeFunc
