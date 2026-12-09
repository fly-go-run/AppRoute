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

    func testStrictProxyRow() {
        XCTAssertEqual(decide(proxy, strict: true, .active), V(action: .core, handling: .core, strictExit: true),
                       "routing active: core with the strict flag, so K2's exit constraint applies")
        XCTAssertEqual(decide(proxy, strict: true, .paused), V(action: .close, handling: .rejected, reason: "strict"))
        XCTAssertEqual(decide(proxy, strict: true, .coreUnavailable), V(action: .close, handling: .failed, reason: "strict"))
        XCTAssertEqual(decide(proxy, strict: true, .active, .udp), V(action: .core, handling: .core, strictExit: true),
                       "strict UDP to a fake IP is a strict core flow, like TCP")
        XCTAssertEqual(decide(proxy, strict: true, .paused, .udp), V(action: .close, handling: .rejected, reason: "strict"))
        XCTAssertEqual(decide(proxy, strict: true, .coreUnavailable, .udp), V(action: .close, handling: .failed, reason: "strict"))
        XCTAssertFalse(decide(proxy, strict: true, .active).directExit)
        XCTAssertEqual(decide(proxy, strict: true, .active).coreFlags, 1, "strict only: strict and direct are never combined")
    }

    func testNonStrictProxyAndNoPolicyRow() {
        for policy in [proxy, nil] as [AppPolicy.Action?] {
            XCTAssertEqual(decide(policy, .active), core, "rules decide")
            XCTAssertEqual(decide(policy, .active).coreFlags, 0)
            XCTAssertEqual(decide(policy, .paused), directExit)
            XCTAssertEqual(decide(policy, .coreUnavailable), coreDown, "core down: closed, never handed to the system")
            // UDP to a fake IP is decided like TCP: the core restores the domain and the rules decide.
            XCTAssertEqual(decide(policy, .active, .udp), core)
            XCTAssertEqual(decide(policy, .paused, .udp), directExit)
            XCTAssertEqual(decide(policy, .coreUnavailable, .udp), coreDown)
        }
    }

    func testDirectPolicyRow() {
        for routing in [FlowDecision.Routing.active, .paused] {
            XCTAssertEqual(decide(.direct, routing), directExit, "core with the direct flag, whatever the routing state")
            XCTAssertEqual(decide(.direct, routing, .udp), directExit,
                           "UDP of a 直连 app to a fake IP goes through the core with the direct flag, never to the system")
        }
        XCTAssertEqual(decide(.direct, .coreUnavailable), coreDown)
        XCTAssertEqual(decide(.direct, .coreUnavailable, .udp), coreDown)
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
