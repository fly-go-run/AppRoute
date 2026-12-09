//go:build ios && cgo

package engine

import V2D "github.com/fly-go-run/AppRoute/V2/dns"

// On iOS, Kind==System queries run through mDNSResponder scoped to DefaultOutboundInterface
// so direct/systemDNSDomains lookups follow physical Wi-Fi/cellular DNS across network changes.
var systemDNSExchange V2D.SystemExchangeFunc = darwinScopedDNSExchange
