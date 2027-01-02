# Contributing

[简体中文](CONTRIBUTING.md)

Issues and pull requests are welcome.

## Setup

```sh
brew install xcodegen rustup
rustup toolchain install 1.96.1 --profile minimal
```

The built-in Tailscale module is pinned to Rust 1.96.1. Go is needed only to run the Tailscale test peer.

Do not edit `AppRoute.xcodeproj` by hand. It is generated from `project.yml`.

## Building

An unsigned build is enough for work on logic, the interface or unit tests.

```sh
APPROUTE_UNSIGNED=1 scripts/build.sh
```

Open the app with sample data. Replace `light` with `dark` for the dark appearance.

```sh
open -n .build/Build/Products/Debug/AppRoute.app --args --fixture sample --appearance light -ApplePersistenceIgnoreState YES
```

Activating the system extension takes a paid Apple developer account. Copy the signing template, fill in your own `DEVELOPMENT_TEAM` and `APPROUTE_BUNDLE_PREFIX`, then build and install.

```sh
cp Config/Local.xcconfig.example Config/Local.xcconfig
scripts/build.sh
scripts/install.sh
```

Other targets:

```sh
APPROUTE_UNSIGNED=1 scripts/build-ios.sh  # iOS
scripts/build-android.sh                  # Android, see Android/README.md
scripts/build-router.sh                   # Linux and OpenWrt
scripts/build-core.sh                     # Engine and Tailscale library for the macOS extension
scripts/release-dmg.sh                    # Sign, notarize and package the DMG
```

## Layout

```text
App/                macOS app
TransparentProxy/   macOS system extension
Shared/             Shared Swift code
iOS/                iOS app
Android/            Android app
rust-core/          Proxy engine and router daemon
rust-tailnet/       Built-in Tailscale
Tests/              Swift unit tests
deploy/linux/       Deployment scripts for Linux and OpenWrt
```

## Conventions

- An app in strict mode must never fall back to a direct connection. Local network addresses are the only exception.
- Logs, error messages and controller responses must not contain passwords, keys or full subscription URLs.
- Interface text uses labels and short words, not explanations. Say each thing once per screen.
- The main interface has no red and no warning icons, except for latency levels, form validation and delete buttons.

When you add a dependency or third-party code, record its source, version, license and use in [THIRD_PARTY.md](THIRD_PARTY.md). Only permissive licenses are accepted. After changing Cargo dependencies or SDK patches, run `python3 scripts/rust-dependencies.py` and check the lists for the [engine](rust-core/DEPENDENCIES.md) and [Tailscale](rust-tailnet/DEPENDENCIES.md).

## Before you submit

```sh
# Rust engine
scripts/check-platform-cfg.sh
scripts/test-rust-core.sh --native
scripts/test-rust-macos.sh

# Tailscale and licenses
rust-tailnet/cargo.sh test --release --lib
python3 scripts/rust-dependencies.py --check
python3 -B scripts/test_credits.py

# macOS
APPROUTE_UNSIGNED=1 scripts/build.sh
xcodebuild -project AppRoute.xcodeproj -scheme AppRoute \
  -destination 'platform=macOS,arch=arm64' -derivedDataPath .build-test \
  CODE_SIGNING_ALLOWED=NO -quiet test
```
