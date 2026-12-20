# Third-party code

Every piece of borrowed or linked third-party code is recorded here: project, license, commit, what is used, and where it lives in this repository. Borrowed source also carries a `// Adapted from <project> <path> (<license>)` comment at the code.

The About panel's credits are generated from this file (`scripts/gen-credits.py`, checked by `scripts/test_credits.py`): every `##` or `###` heading of the form `<name> — <license>` is listed with its license and the address on its `- Project:` line, and an `- Includes:` line adds the grouped dependencies. A heading without ` — <license>` (our own code, build-time tools that do not ship) is not credited.

The Rust core is the default for macOS, iOS and Android. The legacy Go packages `core/` and `V2/` are checked together by `scripts/license-gate.sh`.

## approute-rules rule sets (bundled snapshot) — MIT, WTFPL, APNIC terms

- Project: https://github.com/fly-go-run/approute-rules (our own public repository; `main` has the compiler `cmd/rulegen` and its MIT `LICENSE`, branch `release` has the compiled data, `NOTICE` and `report.txt`), rebuilt daily from the upstream sources below.
- Version: the `release` branch at commit `0e3850341fc3f212c01db1f9a572510afa1141ba` (2026-10-08); upstream versions are in its `report.txt`: v2fly/domain-list-community `e84921279c9142434b43cb84ec6c17f987e025df`, APNIC `delegated-apnic-latest` serial 20261009, Google `goog.json` / `cloud.json` 2026-10-08, Telegram `cidr.txt`, felixonmars/dnsmasq-china-list `7184c9f1fe8817a04826e462dd695d08c5a68523`.
- Sources and licenses (the full texts are in the `NOTICE` of the `release` branch):
  - v2fly/domain-list-community (https://github.com/v2fly/domain-list-community), MIT: the domain lists `geosite/*.txt`.
  - felixonmars/dnsmasq-china-list (https://github.com/felixonmars/dnsmasq-china-list), WTFPL: merged into `geosite/cn.txt`.
  - APNIC `delegated-apnic-latest`, APNIC conditions of use (free to download and use, no warranty): the mainland China ranges in `geoip/cn.txt`.
  - Telegram `https://core.telegram.org/resources/cidr.txt` and Google `goog.json` minus `cloud.json` (Google's documented algorithm for Google services): official address lists, `geoip/telegram.txt` and `geoip/google.txt`.
  - `geoip/private.txt` is the IANA special-purpose address blocks (18 entries).
- Used: the built-in default's rule sets (`App/Logic/DefaultProfile.swift`), `text` format. The files are data as published, copied by `scripts/update-rulesets.sh`; the extension bundles them as the offline snapshot the core seeds its rule-set cache from (`core/engine/rulesets.go`), and the core downloads refreshed copies at run time from the same URLs. Since V2-R1 this replaces the MetaCubeX meta-rules-dat `.mrs` files (GPL-3.0), which are no longer bundled or referenced by the default; a saved profile that still names them is migrated (`App/Logic/RuleDataMigration.swift`).
- Our paths: `TransparentProxy/RuleSets/` (snapshot and manifest), `scripts/update-rulesets.sh`.
- Constraint: every source is permissive or freely usable, so the data may ship in an App Store build. Keep the v2fly MIT notice with the bundled data (it is in the `release` branch `NOTICE` and above).

## V2 (kernel without GPL)

Every dependency of the V2 Go module (`V2/go.mod`) and every piece of source copied into `V2/` is recorded here, with its license, version and path; `scripts/license-gate.sh` fails when `V2/go.mod` pulls in a license outside MIT, BSD-2/3, Apache-2.0, ISC, MPL-2.0, CC0-1.0 or Unlicense, or anything from `github.com/metacubex/`, `github.com/sagernet/` or `github.com/Dreamacro/`.

### google/licensecheck (build-time tool, not shipped)

- Project: https://github.com/google/licensecheck, version v0.3.1, BSD-3-Clause.
- Used: `V2/tools/licensegate` (own module `V2/tools/licensegate/go.mod`) identifies license texts for the gate. It runs at build time only and is not linked into any shipped binary.

### dlclark/regexp2 — MIT

- Project: https://github.com/dlclark/regexp2, version v1.12.0 (`V2/go.mod`; the same version the core already uses).
- Used: `V2/rule` compiles DOMAIN-REGEX and PROCESS-NAME/PATH-REGEX rules with it, ignore-case and no timeout, which is how Clash-compatible cores read them: .NET-style expressions (Unicode `\w` and `\d`, lookaround, back-references) that Go's RE2 does not give. It is linked into the shipped binary.
- Constraint: MIT, App Store compatible. The options stay as they are, so existing rules keep their meaning.

### Rule-set loader (V2/ruleset, V2-R9 S7): our own code

- Written by us from the behaviour of the rule-set formats: the domain trie, the address ranges, the `text` / `yaml` / `list` readers and the classical set (which reuses `V2/rule`). The `.mrs` reader follows the container layout (a zstd frame holding a header, then a level-order domain trie or a list of address ranges); the layout was learned by reading mihomo's converter and loader and the published files, and nothing of mihomo's code (GPL-3.0) is copied or translated. The trie is our own structure and the lookup our own algorithm.
- `github.com/klauspost/compress` v1.20.0 (`zstd`), BSD-3-Clause (already in the build through tsnet; now a direct dependency in `V2/go.mod`): decodes the `.mrs` container, with a decoded-size bound.
- `go.yaml.in/yaml/v3` v3.0.5, MIT and Apache-2.0 (`LICENSE`, `NOTICE` in the module; already in the build through tsnet; now direct): reads the `payload:` list of a YAML rule set.
- Test only: `V2/ruleset/mrs_fixtures_test.go` makes its `.mrs` fixtures at run time (a test-only encoder in `helpers_test.go`, written from the layout documented in `mrs.go`) from small lists copied from the bundled snapshot above (v2fly/domain-list-community names, MIT; IANA special-purpose blocks; Telegram's published address list), and round-trips every `TransparentProxy/RuleSets/geo*.txt`. No binary file is committed. No GPL rule-set fixtures are shipped or stored in this repository.

### TUIC v5, SOCKS5, HTTP proxy (V2/outbound/tuic, socks5, httpproxy): our own code, no borrowed source

- TUIC v5 is written from the protocol specification (`SPEC.md` of https://github.com/tuic-protocol/tuic, which describes the commands, the address format and the token derived from the TLS exporter). Implementations (mihomo's `transport/tuic`, sing-box's `sing-quic`) were read to check the details and the server behaviour and nothing was copied from them. It runs on `apernet/quic-go` (MIT, below). SOCKS5 (RFC 1928, 1929) and HTTP CONNECT proxying (RFC 9110) are standard-library code written from the RFCs. No new module.
- BBR for TUIC imports `github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr` directly (already in the `XTLS/Xray-core` module closure; no local copy).
- Test only: `V2/outbound/tuic/tuictest` starts the sing-box 1.13.18 server (GPL-3.0, same separate module and process as the VLESS interop tests) with a TUIC inbound. The engine tests use that server for TUIC and in-test SOCKS5 and HTTP servers (`core/engine/proxy_fixture_test.go`, written from the RFCs) for the other two. Neither is linked into or shipped with AppRoute.

### apernet/hysteria — MIT

- Project: https://github.com/apernet/hysteria, modules `core/v2` and `extras/v2`, version v2.13.0 (commit `ca8fbd874fd6ca82413948de6dc5924405e103e1`; `V2/go.mod`, `V2/go.sum`), MIT License.
- Used: `V2/outbound/hysteria2.go` builds the node on `core/v2/client` (the Hysteria 2 client: auth over HTTP/3, TCP streams, UDP sessions with fragmentation, Brutal and BBR congestion control); `extras/v2/obfs` gives Salamander and `extras/v2/transport/udphop` port hopping. Not used: `extras/v2/outbounds` (PLAN §2.1). The `core/v2/server` package serves the tests and benchmarks only (`V2/outbound/hy2test`, nothing that ships imports it).
- Our paths: `V2/outbound/` (session handling, UDP association, certificate pin, settings parsing), wired into the core by `core/engine/node.go`.
- Constraint: MIT, App Store compatible. Note: `core/v2/client` has a non-test file `mock_udpIO.go` that imports `stretchr/testify/mock`, so testify (MIT) and its closure are linked in; it cannot be left out without not using the client package.

### apernet/quic-go — MIT

- Project: https://github.com/apernet/quic-go (a fork of quic-go/quic-go with the Hysteria patches: datagram settings, Chrome parroting, congestion hooks), version `v0.63.1-0.20261004180939-a10df75c260c` (commit `a10df75c260cee8161f3261d63a37bd125a6bb2a`), MIT License. Required by `core/v2`; the client uses its `http3` for the auth request.
- Constraint: MIT, App Store compatible. The Hysteria client is the only user.

### Hysteria's other dependencies (V2/outbound closure) — BSD-3-Clause, MIT, Apache-2.0

- Includes: github.com/quic-go/qpack (MIT), github.com/andybalholm/brotli (MIT), github.com/klauspost/compress (BSD-3-Clause, with Apache-2.0 and MIT parts), golang.org/x/{crypto,net,sys,text,exp} (BSD-3-Clause), github.com/stretchr/testify and objx (MIT), go.yaml.in/yaml/v3 (MIT and Apache-2.0).

- `github.com/refraction-networking/utls` (BSD-3-Clause; the fork's Chrome parroting; since V2-R3c pinned at the Xray-core requirement, see below), `github.com/quic-go/qpack` v0.6.0 (MIT), `github.com/andybalholm/brotli` v1.1.0 (MIT), `github.com/klauspost/compress` v1.20.0 (BSD-3-Clause, with Apache-2.0 and MIT parts; raised by tsnet), `golang.org/x/crypto` v0.54.0, `golang.org/x/net` v0.57.0, `golang.org/x/sys` v0.47.0, `golang.org/x/text` v0.40.0, `golang.org/x/exp` (all BSD-3-Clause), and through `mock_udpIO.go` `github.com/stretchr/testify` v1.12.1, `github.com/stretchr/objx` v0.5.3 (MIT) and `go.yaml.in/yaml/v3` v3.0.5 (MIT and Apache-2.0). `scripts/license-gate.sh` checks the closure of the shipped build and of the tests.
- Side effect for the core: linking V2 into `core/` raised `golang.org/x/{crypto,net,sys,text,sync,time,mod,tools,term}`, `google.golang.org/protobuf`, `miekg/dns` (1.1.63 to 1.1.72) and `google/go-cmp` in `core/go.mod` to the versions Hysteria needs.

### XTLS/Xray-core — MPL-2.0

- Project: https://github.com/XTLS/Xray-core, tag v26.9.30, Go module version `v1.260327.1-0.20260930074004-b26a91de4f32` (commit `b26a91de4f3294e26a0ad0a970b81a386a41f789`; `V2/go.mod`, `V2/go.sum`), MPL-2.0. Needs Go 1.27.
- Used as a published module, no files copied: `proxy/vless` (account, encoding), `proxy` (Vision reader / writer and traffic state), `common/{buf,net,protocol,session,uuid,log,crypto}`, `transport/internet/{tls,reality}` (the uTLS wrappers and the Reality connection type Vision recognises), `core` (version constants) and what they import. Not used: its core instance, dispatcher, routing, DNS, stats, servers, or any transport other than TCP (R8).
- Our paths: `V2/outbound/vless/` is the glue that drives them. `flow.go`, `secure.go` and `vision.go` adapt Xray-core `proxy/vless/outbound/outbound.go` (Process) and `transport/internet/reality/reality.go` (UClient); each carries the MPL-2.0 notice and an `Adapted from` line, and counts as an MPL file. `xudp.go` (XUDP, V2-R3c part 2) is our own byte-slice implementation of the frame format of `common/xudp` and `common/mux/frame.go`, read for the format only, and carries the MPL notice and an `Adapted from` line for that reason. `config.go`, `vless.go`, `realityform.go`, `quiet.go` are ours. `core/engine/node.go` wires it into the core.
- Also used since V2-R8a (Shadowsocks, Trojan, VMess), same module and version, no files copied: `proxy/shadowsocks` (ciphers, TCP request and response, UDP packets), `proxy/shadowsocks_2022` (SIP022 streams and UDP sessions; it needs `lukechampine.com/blake3` v1.4.1, MIT), `proxy/trojan` (account, request header, UDP framing), `proxy/vmess` and `proxy/vmess/{encoding,aead}` (AEAD request and response headers, body chunks), `common/{crypto,drain,antireplay,dice}` and `transport/internet/tls`. Our paths: `V2/outbound/shadowsocks/`, `V2/outbound/trojan/`, `V2/outbound/vmess/` and the code they share, `V2/outbound/internal/xconn/`. `shadowsocks.go`, `udp.go`, `trojan.go`, `vmess.go`, `xconn/stream.go` and `xconn/tls.go` adapt Xray-core `proxy/shadowsocks/client.go`, `proxy/shadowsocks_2022/outbound.go`, `proxy/trojan/client.go`, `proxy/vmess/outbound/outbound.go` (Process) and `transport/internet/tls`; each carries the MPL-2.0 notice and an `Adapted from` line and counts as an MPL file. `shadowsocks/stream.go` (the TCP stream framing of both Shadowsocks generations) is written from SIP004 and SIP022; it uses Xray's key derivation and ciphers as published and copies no Xray code. VMess UDP is XUDP through `V2/outbound/vless` (`xudp_export.go`). `core/engine/node.go` wires them into the core. Test only: the same Xray server binary (`V2/outbound/vless/vlesstest/xrayserver`) serves the Shadowsocks, Trojan and VMess inbounds the tests talk to.
- Also used since V2-R8b (WebSocket and XHTTP transports), same module and version: `transport/internet/splithttp` (the XHTTP request builder: `Config` and its `FillStreamRequest` / `FillPacketRequest`, padding, session and sequence placement, `GenerateSessionID`; the package registers Xray's own client and server for XHTTP when imported, which nothing here calls; it brings `github.com/gorilla/websocket` (BSD-2-Clause) into the closure through `transport/internet/browser_dialer`, unused) and `transport/internet/tls` (`UConn.WebsocketHandshakeContext`). Our paths: `V2/outbound/transport/` (`xhttp.go` adapts Xray-core `infra/conf/transport_method.go` SplitHTTPConfig.Build (the defaults and checks); `xhttpconn.go` adapts the upload loop and `splitConn` of `transport/internet/splithttp/dialer.go` and `connection.go`; each carries the MPL-2.0 notice and an `Adapted from` line and counts as an MPL file). `V2/outbound/transport/ws.go`, `wsconn.go` and `lazy.go` are ours: the WebSocket client is written from RFC 6455 and reads no Xray code (Xray's depends on its global dialers and on gorilla, whose connection cannot read on after a deadline). `V2/outbound/vless/secure.go` (`handshakeWithALPN`) adapts `UConn.WebsocketHandshakeContext`. `core/engine/node.go` wires them into the core. Test only: the same Xray server binary serves the WebSocket and XHTTP inbounds (`V2/outbound/vless/vlesstest/transports.go`), and the sing-box server the WebSocket ones.
- MPL-2.0 source for a distributed build: the unmodified Xray-core source is the tag and commit above at https://github.com/XTLS/Xray-core (the module is fetched from the Go module proxy by `go.sum`), and the adapted files are in this repository. Ship this notice, the MPL-2.0 text (`LICENSE` of the module) and that link with the build; any change to an MPL file is published under MPL-2.0.
- Process-wide state it brings (V2/PLAN §0, spec A.7): Xray's default log handler writes every flow to standard output, so `quiet.go` replaces it at start-up by one that drops everything and reports the lowest severity, so Xray does not even build the messages; the XUDP global id base key (`XRAY_XUDP_BASEKEY` and its random key) is not used, because `common/xudp` is not imported by the shipped build: `xudp.go` writes a random 8-byte id per association instead (no base key, no source address in it); the Reality probing state (`maps` of SpiderX paths, not reachable: we never call `reality.UClient`) is not used either.
- Constraint: MPL-2.0 is file-level copyleft and App Store compatible. Xray reads the TLS libraries' private fields (`input`, `rawInput`, `peerCertificates`) with `reflect` and `unsafe`, and links `//go:linkname` to `context.newCancelCtx`, `crypto/tls.errNoCertificates` and `net/http.readRequest`: upgrading Go, uTLS or Xray means running `V2/outbound/vless` canary tests (`canary_test.go`) and the c-archive build, not only the compiler.

### github.com/xtls/reality compile-time stub (V2/third_party/reality): our own code

- `V2/third_party/reality/` is a minimal MIT stub (~75 lines, zero external dependencies) wired via `replace github.com/xtls/reality => ...` in `V2/go.mod` and `core/go.mod`.
- Why: AppRoute is a client-only proxy whose REALITY handshake runs via `refraction-networking/utls` in `V2/outbound/vless/secure.go` and never calls server-side `github.com/xtls/reality` code. Upstream `github.com/xtls/reality` pulls in `github.com/juju/ratelimit` (LGPL-3.0) solely for its server fallback path, so the stub satisfies Xray-core's compile-time server type references without vendoring upstream REALITY or linking LGPL code.

### refraction-networking/utls — BSD-3-Clause

- Project: https://github.com/refraction-networking/utls, version `v1.8.3-0.20260301010127-aa6edf4b11af` (commit `aa6edf4b11af82e110eea845bb2983d30138d651`), the version Xray-core v26.9.30 requires and V2 pins for the Vision / Reality checks.
- Used: the ClientHello imitation for Reality and TLS nodes (`V2/outbound/vless/secure.go`); the Hysteria 2 client's Chrome parroting.

### Xray-core's other dependencies (V2/outbound/vless closure) — BSD-3-Clause, BSD-2-Clause, MIT, Apache-2.0

- Includes: github.com/cloudflare/circl (BSD-3-Clause), github.com/klauspost/cpuid/v2 (MIT), lukechampine.com/blake3 (MIT), github.com/miekg/dns (BSD-3-Clause), github.com/pires/go-proxyproto (Apache-2.0), go4.org/netipx (BSD-3-Clause), google.golang.org/grpc (Apache-2.0), google.golang.org/protobuf (BSD-3-Clause), github.com/gorilla/websocket (BSD-2-Clause), golang.org/x/{crypto,net,sync,sys,text} (BSD-3-Clause).

- `github.com/cloudflare/circl` v1.6.5 (BSD-3-Clause), `github.com/klauspost/cpuid/v2` v2.4.0 (MIT), `lukechampine.com/blake3` v1.4.1 (MIT), `github.com/miekg/dns` v1.1.73 (BSD-3-Clause), `github.com/pires/go-proxyproto` v0.15.0 (Apache-2.0), `go4.org/netipx` (BSD-3-Clause), `google.golang.org/grpc` v1.84.0 (Apache-2.0), `google.golang.org/protobuf` v1.36.12 (BSD-3-Clause), `golang.org/x/{crypto,net,sync,sys,text}` (BSD-3-Clause): they come in through `proxy` and `transport/internet` and are linked, not all used. The acknowledgements page must list them.
- Test only: the Xray server the VLESS tests talk to is built from its own module (`V2/outbound/vless/vlesstest/xrayserver`, pristine Xray-core and REALITY, which link the LGPL rate limiter) and run as a separate process; it is not part of the V2 module's closure and never ships. The same holds for the sing-box 1.13.18 server (GPL-3.0, `V2/outbound/vless/vlesstest/singboxserver`, the owner's server software) that the interop tests of VLESS and Hysteria 2 talk to: a separate module, built into the user cache and run as a separate process, never linked into or shipped with AppRoute.
- Side effect for the core: linking V2 raised `golang.org/x/{crypto,net,sys,text,sync,term}`, `miekg/dns` (1.1.72 to 1.1.73), `klauspost/cpuid`, `pires/go-proxyproto` and `refraction-networking/utls` in `core/go.mod`.

### AnyTLS (V2/outbound/anytls): our own code, one adapted helper

- Written from the public protocol document of the AnyTLS project (`docs/protocol.md`, `docs/uri_scheme.md`, `docs/client-name.md` at https://github.com/anytls/anytls-go, which has no license file: none of its code is used). The wire details were checked against the behaviour of mihomo's inbound and sing-box's inbound and nothing was copied from them. Dependencies: the standard library and `refraction-networking/utls` (BSD-3-Clause, already above); no new module.
- Adapted: `V2/outbound/anytls/deadline.go` follows the shape of Go's `net/pipe.go` `pipeDeadline` (BSD-3-Clause, Copyright The Go Authors, the standard library of the pinned Go 1.27.2); the file carries an origin comment.
- Test only: `V2/outbound/anytls/anytlstest/singbox.go` starts sing-box v1.13.18 (GPL-3.0) as a separate process from a binary built from source in the user cache (`GOBIN=~/Library/Caches/AppRoute-fixtures/sing-box-1.13.18 go install github.com/sagernet/sing-box/cmd/sing-box@v1.13.18`); it is never linked into or shipped with anything. The engine tests use the independently written `anytlstest` server; external sing-box interoperability remains a separate-process test.

### tailscale-rs — BSD-3-Clause

- Project: https://github.com/tailscale/tailscale-rs, version 0.7.1. The published crate checksums in `rust-tailnet/Cargo.lock` identify the exact sources. See [the upstream notice](rust-tailnet/LICENSE.tailscale).
- The built-in Tailscale of the Rust-core hosts (macOS, iOS, Android) since 2026-12-18, when the Go tsnet bridge `V2/tsbridge` was deleted. `rust-tailnet/prepare.py` extends the pinned SDK in the build directory for peer enumeration, TCP source port selection, registration, sensitive log redaction, DERP measurement deduplication and a complete device shutdown (background tasks stop with their owner, `Device::stop` through a shared handle). The isolated test control and relay options are only enabled by the lab build.

### geiserx_ts_tka — BSD-3-Clause

- Project: https://github.com/GeiserX/tailscale-rs, crate `geiserx_ts_tka` 0.68.0. [BSD notice](rust-tailnet/LICENSE.tailscale). AppRoute uses signed authority replay, Ed25519 node-key verification and re-signing in the Rust Tailscale client. The project uses ed25519-dalek and ed25519-zebra through this verification path.
- The local `ts_tunnel` 0.7.1 adapter uses ring 0.17.14 for the same ChaCha20-Poly1305 transport format. The original counters, replay window, session and handshake are unchanged.

### smoltcp — 0BSD

- Project: https://github.com/smoltcp-rs/smoltcp, 0.14.0 in the Rust Tailscale module (`rust-tailnet/`). A local extension in `rust-tailnet/sdk/transport.py` reclaims payload buffers in TIME_WAIT. The proxy's separate smoltcp 0.12.0 remains unchanged.

### kameo — MIT OR Apache-2.0

- Project: https://github.com/tqwewe/kameo, 0.21.1. The Rust Tailscale runtime uses the actor message framework. `rust-tailnet/sdk/transport.py` returns an error instead of panicking when a forwarded message meets a closed or full mailbox (async and immediate forwarding), and notifies a supervised actor's sibling links when its supervisor shuts down for good.

### tailscale.com (tsnet) — BSD-3-Clause

- Project: https://github.com/tailscale/tailscale, module `tailscale.com`, version v1.104.1 (commit `9a522a9786c97eb7910c01ccb7bd66557b04c910`; `V2/go.mod`, `V2/go.sum`), BSD 3-Clause License (`LICENSE` in the module, plus its `PATENTS` file: an additional patent grant). Since V2-R7 it replaces the metacubex fork of the same project (and with it `github.com/metacubex/tailscale`, `metacubex/tailscale-wireguard-go` and `metacubex/gvisor`, which are no longer in the build; `core/go.mod` lost the first two).
- Since 2026-12-18 it ships only in the legacy Go core (`APPROUTE_GO_CORE` on macOS and iOS, and the Go router `approuted-go`); the Rust-core hosts use tailscale-rs above. The end-to-end tests of the Rust backend (`V2/tailnetlab`, test-only) use a tsnet node as the reference peer.
- Used as a published module, no files copied and no patch: `tsnet` (the embedded node), `client/local` (the in-process local API), `ipn`, `ipn/ipnstate`, `net/dnscache`, `net/netns`, `envknob`, and what they import (control and DERP clients, magicsock, the user-space WireGuard engine, netcheck, port mapping). The test bed `V2/outbound/tailscale/lab` uses its test control server (`tstest/integration/testcontrol`), DERP server and STUN server; it is imported by tests only and never ships.
- Build tags: the shipped build passes the `ts_omit_*` tags listed in `scripts/tailscale-tags.txt` (`scripts/build-core.sh`), which compile out the log uploader (logtail), the proxy-settings code (useproxy), metrics, policy, the web client, SSH, Taildrop and the other services this app does not offer; Tailnet Lock stays in.
- Our paths: `V2/outbound/tailscale/` (the outbound; `api.go` is the one file that touches interfaces upstream does not promise to keep: `Server.Sys()`, the netstack dialer, the magicsock rebind, `dnscache.Get().Forward`, `netns`), wired into the core by `core/engine/tailscale.go` and `node.go`; state in `<core home>/tailscale` at run time.
- Constraint: BSD-3-Clause is App Store compatible. Process-wide state it brings (installed once before the first node starts, `api.go`): netns off, `dnscache.Get().Forward` replaced by the core's resolver, `TS_LOGS_DIR`, `TS_NO_LOGS_NO_SUPPORT`, and the proxy environment variables unset (the control client reads them with net/http's own function even without tshttpproxy). Known and accepted: tsnet's `dnsfallback` cannot be turned off, so a failed name lookup for the control server or DERP falls back to Tailscale's built-in addresses.

### tailscale/wireguard-go — MIT

- Project: https://github.com/tailscale/wireguard-go (Tailscale's fork of WireGuard's user-space Go implementation), version `v0.0.0-20260928213032-417aef361226`, MIT License. Required by `tailscale.com`'s WireGuard engine; no code of ours.

### gVisor — Apache-2.0

- Project: https://github.com/google/gvisor (`gvisor.dev/gvisor`, `pkg/tcpip`: user-space network stack), version `v0.0.0-20260915211658-a6f909f08a72`, Apache License 2.0 (some files carry their own BSD-style headers). Upstream module, not the metacubex fork.
- Used: linked in by `tailscale.com`'s netstack (which terminates the node's tailnet TCP and UDP), and also imported directly by `core/go.mod` for our iOS PacketTunnel TUN stack (`core/tun/stack.go`: IPv4/IPv6 TCP/UDP/DNS packet handling). No gVisor source files are copied.
- Our paths: `core/tun/` (our own integration layer over `pkg/tcpip`).

### tsnet's other dependencies (V2/outbound/tailscale closure) — BSD-3-Clause, BSD-2-Clause, MIT, Apache-2.0

- Includes: filippo.io/edwards25519 (BSD-3-Clause), github.com/go-json-experiment/json (BSD-3-Clause), github.com/hdevalence/ed25519consensus (BSD-3-Clause), github.com/tailscale/peercred (BSD-3-Clause), golang.org/x/time (BSD-3-Clause), github.com/huin/goupnp (BSD-2-Clause), github.com/fxamacker/cbor/v2 (MIT), github.com/gaissmai/bart (MIT), github.com/tailscale/certstore (MIT), github.com/x448/float16 (MIT), github.com/golang/groupcache (Apache-2.0), github.com/google/btree (Apache-2.0), go4.org/mem (Apache-2.0).

- `filippo.io/edwards25519` v1.2.0, `github.com/go-json-experiment/json`, `github.com/hdevalence/ed25519consensus` v0.2.0, `github.com/huin/goupnp` v1.3.0, `github.com/tailscale/peercred`, `go4.org/netipx`, `golang.org/x/time` v0.16.0 (BSD-3-Clause or BSD-2-Clause), `github.com/fxamacker/cbor/v2` v2.9.3, `github.com/gaissmai/bart` v0.29.0, `github.com/tailscale/certstore`, `github.com/x448/float16` v0.8.4 (MIT), `github.com/golang/groupcache`, `github.com/google/btree` v1.1.3, `go4.org/mem` (Apache-2.0). The acknowledgements page must list them. `scripts/license-gate.sh` checks the closure of the shipped build (with the tags of `scripts/tailscale-tags.sh` in `LICENSE_GATE_TAGS`) and of the tests.
- Side effect for the core: linking V2 raised `klauspost/compress`, `fsnotify`, `logrus`, `golang.org/x/exp`, `coder/websocket`, `mdlayher/netlink`, `mdlayher/socket` and a few more in `core/go.mod` to the versions tsnet needs.

### gopkg.in/yaml.v3 — MIT and Apache-2.0

- Project: https://github.com/go-yaml/yaml, version v3.0.1 (`core/go.mod`; `LICENSE` and `NOTICE` in the module: the files ported from libyaml are MIT, the rest Apache-2.0).
- Used: `core/engine` reads and writes the configuration document and the Clash import with it (`config.go`, `dns_native.go`, `import_clash.go`). It is linked into the shipped core. No files copied.

### Go standard library and runtime — BSD-3-Clause

- Project: https://github.com/golang/go, version 1.27.2 (`go.mod` pin; `LICENSE` and `PATENTS` of the Go distribution). Every Go binary of the app links it; `V2/outbound/anytls/deadline.go` follows the shape of its `net/pipe.go` (see above).

## Rust core and optional keyword index

The Rust engine (the default core of the macOS, iOS and Android apps and of the
router daemon) and the optional keyword index use the crates in the
[Cargo inventory](rust-core/DEPENDENCIES.md). Versions and checksums are pinned
in [Cargo.lock](rust-core/Cargo.lock). The bridge column identifies the crates
used when building only the keyword index. The Rust engine includes snapshots from TransparentProxy/RuleSets
compiled at build time. Its TLS and AEAD implementations use ring, including
native C and assembly. WebSocket and HTTP/2 use tokio-tungstenite and h2. QUIC and HTTP/3 use
quinn, h3 and h3-quinn. The SIP022/023 client and Hysteria2 packet codec
use the RustCrypto AES, BLAKE2 and ChaCha20-Poly1305 crates, the BLAKE3
crate and ring. Android backup encryption uses ring.
The independent benchmark and interoperability tests launch external
FlClashCore, Mihomo and sing-box executables supplied locally. No code or
binary from those projects is included in the Rust engine or its test harness.

### Apple and Android HTTP module engine — MIT, Apache-2.0, Zlib

- Includes: Hyper, hyper-util, http-body-util, rcgen, time, rquickjs and QuickJS-NG. See the Cargo inventory for exact versions and transitive dependencies.
- Project: https://github.com/hyperium/hyper
- Used by the macOS, iOS and Android Rust cores for HTTP/1.1, client-side HTTP/2, temporary local development identities and bounded JavaScript module tasks. The JavaScript engine is built from the QuickJS-NG sources bundled in rquickjs-sys. The notices are in App/HTTPModuleLicenses.txt.
