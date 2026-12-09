# github.com/xtls/reality, AppRoute client-only stub

AppRoute is a proxy client. Its REALITY client handshake runs in `V2/outbound/vless/secure.go`
using `github.com/refraction-networking/utls` directly and never calls any server-side code from
`github.com/xtls/reality`.

`github.com/xtls/xray-core/transport/internet/{reality,splithttp,grpc,tcp}` still references the
server-side `reality` types (`Config`, `Conn`, `Server`, `NewListener`, `DetectPostHandshakeRecordsLens`)
at compile time, and upstream `github.com/xtls/reality` pulls in `github.com/juju/ratelimit` (LGPL-3.0)
and `github.com/pires/go-proxyproto` solely for the server fallback path.

This minimal stub satisfies those compile-time references with zero external dependencies and returns
`ErrServerUnsupported` if any server-side entry point is ever invoked. It is wired via `replace` in
`V2/go.mod` and `core/go.mod`.
