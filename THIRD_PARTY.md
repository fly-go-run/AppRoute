# Third-party code

Every piece of borrowed or linked third-party code is recorded here: project, license, commit, what is used, and where it lives in this repository. Borrowed source also carries a `// Adapted from <project> <path> (<license>)` comment at the code.

The About panel's credits are generated from this file (`scripts/gen-credits.py`, checked by `scripts/test_credits.py`): every `##` or `###` heading of the form `<name> — <license>` is listed with its license and the address on its `- Project:` line, and an `- Includes:` line adds the grouped dependencies. A heading without ` — <license>` (our own code, build-time tools that do not ship) is not credited.

## approute-rules rule sets (bundled snapshot) — MIT, WTFPL, APNIC terms

- Project: https://github.com/fly-go-run/approute-rules (our own public repository; `main` has the compiler `cmd/rulegen` and its MIT `LICENSE`, branch `release` has the compiled data, `NOTICE` and `report.txt`), rebuilt daily from the upstream sources below.
- Version: the `release` branch at commit `0e3850341fc3f212c01db1f9a572510afa1141ba` (2026-10-08); upstream versions are in its `report.txt`: v2fly/domain-list-community `e84921279c9142434b43cb84ec6c17f987e025df`, APNIC `delegated-apnic-latest` serial 20261009, Google `goog.json` / `cloud.json` 2026-10-08, Telegram `cidr.txt`, felixonmars/dnsmasq-china-list `7184c9f1fe8817a04826e462dd695d08c5a68523`.
- Sources and licenses (the full texts are in the `NOTICE` of the `release` branch):
  - v2fly/domain-list-community (https://github.com/v2fly/domain-list-community), MIT: the domain lists `geosite/*.txt`.
  - felixonmars/dnsmasq-china-list (https://github.com/felixonmars/dnsmasq-china-list), WTFPL: merged into `geosite/cn.txt`.
  - APNIC `delegated-apnic-latest`, APNIC conditions of use (free to download and use, no warranty): the mainland China ranges in `geoip/cn.txt`.
  - Telegram `https://core.telegram.org/resources/cidr.txt` and Google `goog.json` minus `cloud.json` (Google's documented algorithm for Google services): official address lists, `geoip/telegram.txt` and `geoip/google.txt`.
  - `geoip/private.txt` is the IANA special-purpose address blocks (18 entries).
- Used by the Rust core from `TransparentProxy/RuleSets/`. Updated by `scripts/update-rulesets.sh`. Data remains subject to the sources' own terms.

## Integrated Tailscale

### tailscale-rs — BSD-3-Clause

- Project: https://github.com/tailscale/tailscale-rs, version 0.7.1. Archive checksums are pinned in `rust-tailnet/Cargo.lock` and `rust-tailnet/prepare.py`. See [the upstream notice](rust-tailnet/LICENSE.tailscale).
- The built-in Tailscale of the Rust-core hosts (macOS, iOS, Android). `rust-tailnet/prepare.py` extends the pinned SDK in the build directory for peer enumeration, TCP source port selection, registration, sensitive log redaction, DERP measurement deduplication and a complete device shutdown (background tasks stop with their owner, `Device::stop` through a shared handle). The isolated test control and relay options are only enabled by the lab build.

- The build patches `ts_transport` 0.7.1 (`crates/net/ts_transport`, upstream commit `a2a56c41b1db72d50d59d71d35c6669ff9639d14`). AppRoute implements endpoint equality using the SDK's existing dynamic ordering. The SDK files retain their BSD notices.

### geiserx_ts_tka — BSD-3-Clause

- Project: https://github.com/GeiserX/tailscale-rs, crate `geiserx_ts_tka` 0.68.0. [BSD notice](rust-tailnet/LICENSE.tailscale). AppRoute uses signed authority replay, Ed25519 node-key verification and re-signing in the Rust Tailscale client. The project uses ed25519-dalek and ed25519-zebra through this verification path.
- The local `ts_tunnel` 0.7.1 adapter uses ring 0.17.14 for the same ChaCha20-Poly1305 transport format. The original counters, replay window, session and handshake are unchanged.

### smoltcp — 0BSD

- Project: https://github.com/smoltcp-rs/smoltcp, 0.14.0 in the Rust Tailscale module (`rust-tailnet/`). A local extension in `rust-tailnet/sdk/transport.py` reclaims payload buffers in TIME_WAIT. The proxy's separate smoltcp 0.12.0 remains unchanged.

### kameo — MIT OR Apache-2.0

- Project: https://github.com/tqwewe/kameo, 0.21.1. The Rust Tailscale runtime uses the actor message framework. `rust-tailnet/sdk/transport.py` returns an error instead of panicking when a forwarded message meets a closed or full mailbox (async and immediate forwarding), and notifies a supervised actor's sibling links when its supervisor shuts down for good.

## Rust core

The Rust proxy and router use the [core inventory](rust-core/DEPENDENCIES.md).
Apple and Android also use the [Tailscale inventory](rust-tailnet/DEPENDENCIES.md).
The two Cargo.lock files pin the dependency versions. Each component retains its own license.
The engine includes snapshots from TransparentProxy/RuleSets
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

## Test tools

The isolated [loopback peer](rust-tailnet/tests/peer/go.mod) uses
[tailscale.com](https://github.com/tailscale/tailscale) v1.104.1 and
[miekg/dns](https://github.com/miekg/dns) v1.1.73 (BSD-3-Clause).
Only test processes run this code. No Go runtime ships with AppRoute.
