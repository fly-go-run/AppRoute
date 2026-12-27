import XCTest

/// Section 3 of docs/specs/E0-enhanced-mode-prototype.md: the table for a flow to a fake IP, its order against the other
/// checks, the catch path, and the proof that nothing changes while the destination is not a fake IP.
final class EnhancedModeFlowDecisionTests: XCTestCase {
    private typealias V = FlowDecision.Verdict
    private let routings: [FlowDecision.Routing] = [.active, .paused, .coreUnavailable]
    private let proxy = AppPolicy.Action.proxy(target: "HK")

    private func decide(_ policy: AppPolicy.Action?, strict: Bool = false, _ routing: FlowDecision.Routing,
                        _ transport: FlowDecision.Transport = .tcp, own: Bool = false,
                        unverified: Bool = false, targetMissing: Bool = false, hostname: String? = nil,
                        captive: Bool = false, fake: Bool = true) -> V {
        FlowDecision.decide(policy: policy, strict: strict, routing: routing, transport: transport,
                            ownProcess: own, identityUnverified: unverified, targetMissing: targetMissing,
                            hostname: hostname, captiveAssistant: captive, fakeIPDestination: fake)
    }

    private let direct = V(action: .direct, handling: .direct)
    private let core = V(action: .core, handling: .core)
    private let directExit = V(action: .core, handling: .core, reason: "fake-ip-direct", directExit: true)
    private let coreDown = V(action: .close, handling: .failed, reason: "core-unavailable")

    // MARK: the table

    func testFakeDestinationWithActiveOrPausedRouting() {
        for transport in [FlowDecision.Transport.tcp, .udp] {
            let strict = decide(proxy, strict: true, .active, transport)
            XCTAssertEqual(strict, V(action: .core, handling: .core, strictExit: true))
            XCTAssertFalse(strict.directExit)
            XCTAssertEqual(strict.coreFlags, FlowDecision.CoreFlowFlags.strict)
            XCTAssertEqual(decide(proxy, strict: true, .paused, transport), V(action: .close, handling: .rejected, reason: "strict"))
            for policy in [proxy, nil] as [AppPolicy.Action?] {
                let active = decide(policy, .active, transport)
                XCTAssertEqual(active, core)
                XCTAssertEqual(active.coreFlags, 0)
                XCTAssertEqual(decide(policy, .paused, transport), directExit)
            }
            for routing in [FlowDecision.Routing.active, .paused] {
                XCTAssertEqual(decide(.direct, routing, transport), directExit)
            }
        }
    }

    func testDirectFlagIsBitOneAndNeverWithStrict() {
        XCTAssertEqual(FlowDecision.CoreFlowFlags.direct, 2, "bit 1 of the C API's flags")
        XCTAssertEqual(directExit.coreFlags, 2)
        for policy in [nil, proxy, .direct, .block] as [AppPolicy.Action?] {
            for strict in [false, true] {
                for routing in routings {
                    for transport in [FlowDecision.Transport.tcp, .udp] {
                        let flags = decide(policy, strict: strict, routing, transport).coreFlags
                        XCTAssertNotEqual(flags, 3, "a verdict never carries both flags")
                        // The strict flag only means something on a 代理 policy (a kept flag on 直连 has no effect).
                        XCTAssertFalse(strict && policy == proxy && flags & 2 != 0, "a strict flow never exits DIRECT")
                    }
                }
            }
        }
    }

    func testNothingToAFakeIPIsEverHandedToTheSystem() {
        for policy in [nil, proxy, .direct, .block] as [AppPolicy.Action?] {
            for strict in [false, true] {
                for routing in routings {
                    for transport in [FlowDecision.Transport.tcp, .udp] {
                        for port in [UInt16(443), 53, 8080] {
                            for captive in [false, true] {
                                for hostname in [nil, "nas", "printer.local", "example.com"] as [String?] {
                                    let verdict = decide(policy, strict: strict, routing, transport,
                                                         hostname: hostname, captive: captive)
                                    XCTAssertNotEqual(verdict.action, .direct,
                                                      "\(String(describing: policy)) strict \(strict) \(routing) \(transport) \(port) \(String(describing: hostname)) captive \(captive)")
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // MARK: order

    func testOwnProcessComesFirst() {
        for policy in [nil, proxy, .direct, .block] as [AppPolicy.Action?] {
            for routing in routings {
                XCTAssertEqual(decide(policy, routing, own: true), direct, "the extension's own flows never enter the core")
                XCTAssertEqual(decide(policy, routing, .udp, own: true), direct)
            }
        }
    }

    func testUnverifiedIdentityIsClosedBeforeTheFakeBranch() {
        for routing in routings {
            for transport in [FlowDecision.Transport.tcp, .udp] {
                XCTAssertEqual(decide(nil, routing, transport, unverified: true),
                               V(action: .close, handling: .rejected, reason: "unidentified"))
            }
        }
    }

    func testBlockedAndMissingTargetAreClosedBeforeTheFakeBranch() {
        for routing in routings {
            for transport in [FlowDecision.Transport.tcp, .udp] {
                XCTAssertEqual(decide(.block, routing, transport), V(action: .close, handling: .rejected, reason: "blocked"))
                XCTAssertEqual(decide(proxy, routing, transport, targetMissing: true),
                               V(action: .close, handling: .rejected, reason: "missing-target"))
                XCTAssertEqual(decide(proxy, strict: true, routing, transport, targetMissing: true),
                               V(action: .close, handling: .rejected, reason: "missing-target"))
            }
        }
    }

    func testFakeBranchComesBeforeTheCaptiveAndLocalNameExceptions() {
        // Without the fake destination these two are handed to the system (the existing exceptions)...
        XCTAssertEqual(decide(nil, .active, captive: true, fake: false),
                       V(action: .direct, handling: .direct, reason: "captive-assistant"))
        XCTAssertEqual(decide(nil, .active, hostname: "printer.local", fake: false),
                       V(action: .direct, handling: .direct, reason: "local-name"))
        // ...but a system that cannot reach a fake IP gets neither.
        XCTAssertEqual(decide(nil, .active, captive: true), core)
        XCTAssertEqual(decide(nil, .active, hostname: "printer.local"), core)
        XCTAssertEqual(decide(nil, .paused, hostname: "nas"), directExit)
        XCTAssertEqual(decide(proxy, .coreUnavailable, captive: true), coreDown)
    }

    func testWithoutAFakeDestinationNothingChanges() {
        // The default of the new input is false, and false is exactly the old function.
        for policy in [nil, proxy, .direct, .block] as [AppPolicy.Action?] {
            for strict in [false, true] {
                for routing in routings {
                    for transport in [FlowDecision.Transport.tcp, .udp] {
                        for port in [UInt16(443), 53] {
                            let withDefault = FlowDecision.decide(policy: policy, strict: strict, routing: routing, transport: transport,
                                                                  ownProcess: false)
                            XCTAssertEqual(withDefault, decide(policy, strict: strict, routing, transport, fake: false))
                            XCTAssertFalse(withDefault.directExit)
                        }
                    }
                }
            }
        }
    }

    // MARK: the catch path

    /// `handleNewFlow` decides again as `.coreUnavailable` when the core refuses a flow. With the fake destination it must
    /// stay closed; without it a non-strict flow goes direct as before.
    func testCatchPathKeepsTheFakeDestination() {
        let state = RoutingState(policies: [], paused: false, coreRunning: true)
        let identity = CoreIdentity(executablePath: "/usr/bin/curl", bundleIdentifier: nil, signingIdentifier: "com.apple.curl")
        let caught = state.decide(identity: identity, transport: .tcp, ownProcess: false,
                                  routing: .coreUnavailable, hostname: nil, fakeIPDestination: true)
        XCTAssertEqual(caught, coreDown)
        XCTAssertEqual(FlowCloseCode.kind(for: caught), .aborted)
        let ordinary = state.decide(identity: identity, transport: .tcp, ownProcess: false,
                                    routing: .coreUnavailable, hostname: nil)
        XCTAssertEqual(ordinary, V(action: .direct, handling: .direct, reason: "core-unavailable"))

        let strictApp = AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "curl", action: proxy, strict: true)
        let strictState = RoutingState(policies: [strictApp], paused: false, coreRunning: true)
        XCTAssertEqual(strictState.decide(identity: identity, transport: .tcp, ownProcess: false,
                                          routing: .coreUnavailable, fakeIPDestination: true),
                       V(action: .close, handling: .failed, reason: "strict"))

        let directApp = AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "curl", action: .direct)
        let directState = RoutingState(policies: [directApp], paused: false, coreRunning: true)
        XCTAssertEqual(directState.decide(identity: identity, transport: .tcp, ownProcess: false,
                                          routing: .coreUnavailable, fakeIPDestination: true), coreDown)
    }

    func testSnapshotDecisionUsesThePolicyOfTheApp() {
        let policies = [AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "curl", action: .direct)]
        let state = RoutingState(policies: policies, paused: false, coreRunning: true)
        let curl = CoreIdentity(executablePath: "/usr/bin/curl", bundleIdentifier: nil, signingIdentifier: "x")
        XCTAssertEqual(state.decide(identity: curl, transport: .tcp, ownProcess: false, fakeIPDestination: true),
                       directExit)
        let other = CoreIdentity(executablePath: "/usr/bin/git", bundleIdentifier: nil, signingIdentifier: "y")
        XCTAssertEqual(state.decide(identity: other, transport: .tcp, ownProcess: false, fakeIPDestination: true), core)
    }

    // MARK: presentation

    func testOutcomeTexts() {
        XCTAssertEqual(FlowOutcome.make(handling: .core, reason: "fake-ip-direct", chain: ["DIRECT"]).detail, "增强模式还原")
        XCTAssertEqual(FlowOutcome.make(handling: .core, reason: "fake-ip-direct", chain: ["DIRECT"]).group, .direct)
        let missing = FlowOutcome.make(handling: .core, reason: "fake-ip-missing", chain: nil, dialFailed: true, failure: "dns")
        XCTAssertEqual(missing.text, "失败")
        XCTAssertEqual(missing.detail, "增强模式映射丢失")
        XCTAssertEqual(missing.group, .blocked)
        // A "dns" failure without the reason keeps its ordinary text.
        XCTAssertEqual(FlowOutcome.make(handling: .core, reason: nil, chain: nil, dialFailed: true, failure: "dns").detail, "DNS 失败")
        // The core's reason is read from the update of a flow it never dialled.
        let update = FlowUpdate(flowID: UUID(), timestamp: Date(), rule: nil, rulePayload: nil, chain: nil, uploadBytes: nil,
                                downloadBytes: nil, closedAt: Date(), reason: "fake-ip-missing", failure: "dns", elapsedMs: 0)
        XCTAssertEqual(FlowCoreInfo(update: update, live: nil).reason, "fake-ip-missing")
        let policyChanged = FlowUpdate(flowID: UUID(), timestamp: Date(), rule: nil, rulePayload: nil, chain: nil, uploadBytes: nil,
                                       downloadBytes: nil, closedAt: Date(), reason: "policy-changed")
        XCTAssertEqual(FlowCoreInfo(update: policyChanged, live: nil).reason, "policy-changed", "the extension's own reason is read too")
    }

    func testLinkLocalViaProxyKeepsTheFailedCellAndNamesTheAddress() {
        let outcome = FlowOutcome.make(handling: .core, reason: "link-local-via-proxy", chain: ["节点选择", "HK"], dialFailed: true,
                                       failure: "refused")
        XCTAssertEqual(outcome.text, "失败")
        XCTAssertEqual(outcome.detail, "本地网络地址")
        XCTAssertEqual(outcome.emphasis, .error)
        // Without the reason the same failure reads as a refusing node.
        XCTAssertEqual(FlowOutcome.make(handling: .core, reason: nil, chain: ["节点选择", "HK"], dialFailed: true, failure: "refused").detail,
                       "节点拒绝")
        let update = FlowUpdate(flowID: UUID(), timestamp: Date(), rule: nil, rulePayload: nil, chain: nil, uploadBytes: nil,
                                downloadBytes: nil, closedAt: Date(), reason: "link-local-via-proxy", failure: "refused", elapsedMs: 0)
        XCTAssertEqual(FlowCoreInfo(update: update, live: nil).reason, FlowReason.linkLocalViaProxy)
    }

    func testCoreEventCarriesTheReason() throws {
        let json = #"{"token":7,"port":1030,"at":1700000000000,"failure":"dns","elapsedMs":0,"reason":"fake-ip-missing","closed":true}"#
        let event = try JSONDecoder().decode(CoreEvent.self, from: Data(json.utf8))
        XCTAssertEqual(event.reason, "fake-ip-missing")
        let update = event.flowUpdate(flowID: UUID())
        XCTAssertEqual(update.reason, "fake-ip-missing")
        XCTAssertEqual(update.failure, "dns")
        // An event without it (every event of a switch-off run) leaves the field empty.
        let plain = try JSONDecoder().decode(CoreEvent.self, from: Data(#"{"token":1,"port":1024,"at":1,"closed":true}"#.utf8))
        XCTAssertNil(plain.flowUpdate(flowID: UUID()).reason)
    }
}

final class FakeIPMemoryTests: XCTestCase {
    private let on: [String: Any] = [CoreConfigurationKey.enhancedMode: true, CoreConfigurationKey.fakeIPRange: "198.18.0.1/16"]
    private let boot = "5F0D7C1E-1111-4222-8333-444455556666"
    private let nextBoot = "A1B2C3D4-1111-4222-8333-444455556666"

    func testSwitchOnIssuesAndRemembers() {
        let resolution = FakeIPResolution.resolve(providerConfiguration: on, remembered: nil, bootSession: boot)
        XCTAssertTrue(resolution.issuing)
        XCTAssertTrue(resolution.range?.contains("198.18.4.4") ?? false)
        XCTAssertEqual(resolution.remember, RememberedFakeIPRange(range: "198.18.0.1/16", bootSession: boot))
        XCTAssertFalse(resolution.forget)
    }

    func testSwitchOffWithNothingRememberedIsPlain() {
        for config in [nil, [:], [CoreConfigurationKey.enhancedMode: false]] as [[String: Any]?] {
            let resolution = FakeIPResolution.resolve(providerConfiguration: config, remembered: nil, bootSession: boot)
            XCTAssertEqual(resolution, FakeIPResolution(), "exactly the behaviour without E0")
            XCTAssertNil(resolution.range)
        }
    }

    /// on -> off -> restart: the range is still recognised, nothing new is issued.
    func testSwitchOffAfterOnStillRecognisesTheRange() throws {
        let remembered = try XCTUnwrap(FakeIPResolution.resolve(providerConfiguration: on, remembered: nil, bootSession: boot).remember)
        let resolution = FakeIPResolution.resolve(providerConfiguration: [CoreConfigurationKey.enhancedMode: false],
                                                  remembered: remembered, bootSession: boot)
        XCTAssertFalse(resolution.issuing, "no new fake answers")
        XCTAssertEqual(resolution.rangeText, "198.18.0.1/16")
        XCTAssertNil(resolution.remember)
        XCTAssertFalse(resolution.forget)
        XCTAssertTrue(resolution.range?.contains("198.18.9.9") ?? false)
        // The same again after another restart: kept, however often.
        XCTAssertEqual(FakeIPResolution.resolve(providerConfiguration: nil, remembered: remembered, bootSession: boot), resolution)
    }

    func testTheMemoryEndsAtTheNextReboot() {
        let old = RememberedFakeIPRange(range: "198.18.0.1/16", bootSession: boot)
        let resolution = FakeIPResolution.resolve(providerConfiguration: nil, remembered: old, bootSession: nextBoot)
        XCTAssertEqual(resolution, FakeIPResolution(forget: true))
        XCTAssertNil(resolution.range)
        XCTAssertEqual(FakeIPResolution.resolve(providerConfiguration: nil, remembered: RememberedFakeIPRange(range: "junk", bootSession: boot),
                                                bootSession: boot), FakeIPResolution(forget: true), "an unreadable record is dropped")
        // Turning the switch on after a reboot writes a fresh record.
        XCTAssertEqual(FakeIPResolution.resolve(providerConfiguration: on, remembered: old, bootSession: nextBoot).remember?.bootSession, nextBoot)
    }

    /// Setting the clock changes `kern.boottime` but not the boot session: the memory must survive it, or fake IPs still
    /// cached in apps would be handed to the system.
    func testAClockChangeInTheSameBootKeepsTheMemory() {
        let remembered = RememberedFakeIPRange(range: "198.18.0.1/16", bootSession: boot)
        // Whatever the clock says, the session is what is compared: same session, kept, any number of restarts.
        for _ in 0..<3 {
            let resolution = FakeIPResolution.resolve(providerConfiguration: nil, remembered: remembered, bootSession: boot)
            XCTAssertFalse(resolution.issuing)
            XCTAssertFalse(resolution.forget)
            XCTAssertNotNil(resolution.range)
        }
        // A new session is a reboot: dropped.
        XCTAssertEqual(FakeIPResolution.resolve(providerConfiguration: nil, remembered: remembered, bootSession: nextBoot),
                       FakeIPResolution(forget: true))
        // A file written before the session was recorded, or with an empty one, counts as a different boot.
        let legacy = Data(#"{"range":"198.18.0.1/16","bootTime":1700000000}"#.utf8)
        let decoded = try? JSONDecoder().decode(RememberedFakeIPRange.self, from: legacy)
        XCTAssertNotNil(decoded)
        XCTAssertEqual(FakeIPResolution.resolve(providerConfiguration: nil, remembered: decoded, bootSession: boot), FakeIPResolution(forget: true))
        XCTAssertEqual(FakeIPResolution.resolve(providerConfiguration: nil, remembered: RememberedFakeIPRange(range: "198.18.0.1/16", bootSession: ""),
                                                bootSession: boot), FakeIPResolution(forget: true))
        // The current session cannot be read: keep (a closed flow is the safe error).
        let unknownBoot = FakeIPResolution.resolve(providerConfiguration: nil, remembered: remembered, bootSession: "")
        XCTAssertFalse(unknownBoot.issuing)
        XCTAssertNotNil(unknownBoot.range)
    }

    func testTheSwitchOnWinsOverAnOldRange() {
        let old = RememberedFakeIPRange(range: "100.64.0.1/16", bootSession: boot)
        let resolution = FakeIPResolution.resolve(providerConfiguration: on, remembered: old, bootSession: boot)
        XCTAssertTrue(resolution.range?.contains("198.18.0.9") ?? false)
        XCTAssertFalse(resolution.range?.contains("100.64.0.9") ?? true)
    }

    func testStoreRoundTripAndApply() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("fakeip-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = FakeIPRangeStore(directory: directory)
        XCTAssertNil(store.load())
        store.apply(FakeIPResolution.resolve(providerConfiguration: nil, remembered: nil, bootSession: boot))
        XCTAssertNil(store.load(), "off with nothing remembered writes nothing")
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.path))

        store.apply(FakeIPResolution.resolve(providerConfiguration: on, remembered: nil, bootSession: boot))
        XCTAssertEqual(store.load(), RememberedFakeIPRange(range: "198.18.0.1/16", bootSession: boot))
        // Off and restarted: kept.
        store.apply(FakeIPResolution.resolve(providerConfiguration: nil, remembered: store.load(), bootSession: boot))
        XCTAssertNotNil(store.load())
        // After a reboot: removed.
        store.apply(FakeIPResolution.resolve(providerConfiguration: nil, remembered: store.load(), bootSession: nextBoot))
        XCTAssertNil(store.load())
        XCTAssertFalse(SystemBoot.session.isEmpty)
    }

    /// The decisions for flows to the remembered range after the switch went off: a 直连 app, a paused non-strict app and
    /// plain UDP are never handed to the system.
    func testFlowsToTheRememberedRangeAreStillNeverHandedToTheSystem() throws {
        let remembered = RememberedFakeIPRange(range: "198.18.0.1/16", bootSession: boot)
        let resolution = FakeIPResolution.resolve(providerConfiguration: nil, remembered: remembered, bootSession: boot)
        let range = try XCTUnwrap(resolution.range)
        let destination = range.contains(octets: [198, 18, 3, 3])
        XCTAssertTrue(destination)

        let directApp = AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "curl", action: .direct)
        let identity = CoreIdentity(executablePath: "/usr/bin/curl", bundleIdentifier: nil, signingIdentifier: "x")
        let direct = RoutingState(policies: [directApp], paused: false, coreRunning: true)
        let tcp = direct.decide(identity: identity, transport: .tcp, ownProcess: false, fakeIPDestination: destination)
        XCTAssertEqual(tcp.action, .core)
        XCTAssertTrue(tcp.directExit, "a 直连 app: core with the direct flag, which restores the domain")
        let directUDP = direct.decide(identity: identity, transport: .udp, ownProcess: false, fakeIPDestination: destination)
        XCTAssertEqual(directUDP.action, .core)
        XCTAssertTrue(directUDP.directExit, "a 直连 app's UDP to a fake IP: core with the direct flag")

        let paused = RoutingState(policies: [], paused: true, coreRunning: true)
        let other = CoreIdentity(executablePath: "/usr/bin/git", bundleIdentifier: nil, signingIdentifier: "y")
        let pausedTCP = paused.decide(identity: other, transport: .tcp, ownProcess: false, fakeIPDestination: destination)
        XCTAssertEqual(pausedTCP.action, .core)
        XCTAssertTrue(pausedTCP.directExit, "a paused non-strict app")
        let pausedUDP = paused.decide(identity: other, transport: .udp, ownProcess: false, fakeIPDestination: destination)
        XCTAssertEqual(pausedUDP, pausedTCP)
        let plainUDP = RoutingState(policies: [], paused: false, coreRunning: true)
            .decide(identity: other, transport: .udp, ownProcess: false, fakeIPDestination: destination)
        XCTAssertEqual(plainUDP.action, .core, "plain UDP to a fake IP: the core restores the domain")
        XCTAssertFalse(plainUDP.directExit)
    }
}

/// Section 3 of docs/specs/EM1-enhanced-mode-fail-open.md: while the core is unavailable a non-strict app's new names resolve to
/// real addresses and go back to the system like without 增强模式; only a fake IP an app still holds is closed. Covers the
/// core-unavailable rows for both real and fake addresses.
final class EnhancedModeFailOpenTests: XCTestCase {
    private typealias V = FlowDecision.Verdict
    private let proxy = AppPolicy.Action.proxy(target: "HK")
    private let transports: [FlowDecision.Transport] = [.tcp, .udp]

    private func decide(_ policy: AppPolicy.Action?, strict: Bool = false, _ transport: FlowDecision.Transport,
                        fake: Bool, tailnet: Bool = false, unverified: Bool = false, tailscaleOnly: Bool = false) -> V {
        FlowDecision.decide(policy: policy, strict: strict, routing: .coreUnavailable, transport: transport, ownProcess: false,
                            identityUnverified: unverified, fakeIPDestination: fake, tailnetDestination: tailnet,
                            tailscaleOnly: tailscaleOnly)
    }

    private let fakeClosed = V(action: .close, handling: .failed, reason: FlowReason.coreUnavailable)
    private let strictClosed = V(action: .close, handling: .failed, reason: FlowReason.strict)
    private let blocked = V(action: .close, handling: .rejected, reason: FlowReason.blocked)

    // MARK: §3.1 the fail-open pair

    func testNonStrictAppsCloseAFakeIPAndHandARealAddressBack() {
        for transport in transports {
            for policy in [nil, proxy] as [AppPolicy.Action?] {
                let label = "\(String(describing: policy)) \(transport)"
                XCTAssertEqual(decide(policy, transport, fake: true), fakeClosed, label)
                XCTAssertEqual(decide(policy, transport, fake: false),
                               V(action: .direct, handling: .direct, reason: FlowReason.coreUnavailable), label)
            }
            XCTAssertEqual(decide(.direct, transport, fake: true), fakeClosed, "直连 \(transport)")
            XCTAssertEqual(decide(.direct, transport, fake: false), V(action: .direct, handling: .direct), "直连 \(transport)")
        }
    }

    func testStrictBlockedAndUnverifiedStayClosedWhateverTheAddress() {
        for transport in transports {
            for fake in [true, false] {
                let label = "\(transport) fake \(fake)"
                XCTAssertEqual(decide(proxy, strict: true, transport, fake: fake), strictClosed, label)
                XCTAssertEqual(decide(.block, transport, fake: fake), blocked, label)
                // An identity too incomplete to clear a restrictive policy resolves to no policy, and is closed.
                XCTAssertEqual(decide(nil, transport, fake: fake, unverified: true),
                               V(action: .close, handling: .rejected, reason: FlowReason.unidentified), "\(label) unverified")
            }
        }
    }

    func testTailscaleOnlyHandsAFakeIPBackAndClosesTheTailnet() {
        for transport in transports {
            for policy in [nil, proxy, .direct, .block] as [AppPolicy.Action?] {
                for strict in [false, true] {
                    let label = "\(String(describing: policy)) strict \(strict) \(transport)"
                    XCTAssertEqual(decide(policy, strict: strict, transport, fake: true, tailscaleOnly: true),
                                   V(action: .direct, handling: .direct, reason: FlowReason.tailscaleOnly), label)
                    XCTAssertEqual(decide(policy, strict: strict, transport, fake: false, tailnet: true, tailscaleOnly: true),
                                   fakeClosed, label)
                }
            }
        }
    }

    // MARK: §3.2 the DNS side follows the core

    private let follow = CoreIdentity(executablePath: "/usr/bin/curl", bundleIdentifier: nil, signingIdentifier: "com.apple.curl")
    private let strictApp = CoreIdentity(executablePath: "/S.app/Contents/MacOS/S", bundleIdentifier: "com.s", signingIdentifier: "com.s")
    private let proxyApp = CoreIdentity(executablePath: "/P.app/Contents/MacOS/P", bundleIdentifier: "com.p", signingIdentifier: "com.p")
    private let directApp = CoreIdentity(executablePath: "/D.app/Contents/MacOS/D", bundleIdentifier: "com.d", signingIdentifier: "com.d")
    private let blockedApp = CoreIdentity(executablePath: "/B.app/Contents/MacOS/B", bundleIdentifier: "com.b", signingIdentifier: "com.b")

    private func state() -> RoutingState {
        RoutingState(policies: [
            AppPolicy(match: .bundle(identifier: "com.s", path: "/S.app"), displayName: "S", action: proxy, strict: true),
            AppPolicy(match: .bundle(identifier: "com.p", path: "/P.app"), displayName: "P", action: proxy),
            AppPolicy(match: .bundle(identifier: "com.d", path: "/D.app"), displayName: "D", action: .direct),
            AppPolicy(match: .bundle(identifier: "com.b", path: "/B.app"), displayName: "B", action: .block),
        ], coreRunning: false)
    }

    private func gate(_ snapshot: RoutingState.Snapshot) -> Bool {
        EnhancedModeGate.issuesFakes(enabled: true, captureApplied: true, routing: snapshot.routing, tailscaleOnly: false)
    }

    private func query(_ snapshot: RoutingState.Snapshot, _ identity: CoreIdentity) -> DNSQueryDecision.Action {
        DNSQueryDecision.decide(question: DNSQuestion(name: "www.bilibili.com", type: DNSRecordType.a, qclass: 1),
                                issuingFakes: gate(snapshot), access: snapshot.dnsAccess(identity: identity), ownProcess: false,
                                supplementalDomains: [])
    }

    func testWhileTheCoreIsDownNonStrictQueriesAreForwarded() {
        let state = state()
        for starting in [false, true] {
            state.setCoreStarting(starting)
            let snapshot = state.snapshot
            XCTAssertEqual(snapshot.routing, .coreUnavailable, "starting \(starting)")
            XCTAssertFalse(gate(snapshot), "no fake while the core is down, starting \(starting)")
            for identity in [follow, proxyApp, directApp] {
                XCTAssertEqual(query(snapshot, identity), .forward, "\(identity.user) starting \(starting)")
            }
            XCTAssertEqual(query(snapshot, strictApp), .refuse, "a strict app's query is never forwarded")
            XCTAssertEqual(DNSQueryDecision.holds(.refuse, access: snapshot.dnsAccess(identity: strictApp), coreStarting: starting),
                           starting, "held only while the core is starting (DNS5)")
            XCTAssertEqual(query(snapshot, blockedApp), .refuse)
            XCTAssertFalse(DNSQueryDecision.holds(.refuse, access: snapshot.dnsAccess(identity: blockedApp), coreStarting: starting))
        }
        XCTAssertTrue(DNSQueryDecision.holds(.refuse, access: .strict, coreStarting: true))

        state.setCoreStarting(false)
        state.setCoreRunning(true)
        let running = state.snapshot
        XCTAssertEqual(running.routing, .active)
        XCTAssertTrue(gate(running))
        XCTAssertEqual(query(running, follow), .fake, "fakes come back with the core")
    }
}
