import AppKit
import XCTest

/// D1c: policies on a verified signing identity, and the guard for another proxy client's tunnel.
final class SignedIdentityTests: XCTestCase {
    private let claude = SignedIdentity(identifier: "com.anthropic.claude-code", team: "Q6L2SF6YDW")!
    private let otherTeam = SignedIdentity(identifier: "com.anthropic.claude-code", team: "ZZZZZZZZZZ")!
    private let claudePath = "/Users/me/.local/share/claude/versions/2.1.284"
    private let movedPath = "/Users/me/.local/share/claude/versions/2.1.300"

    private func signedPolicy(_ action: AppPolicy.Action, strict: Bool = false, path: String? = nil) -> AppPolicy {
        AppPolicy(match: .signed(identifier: claude.identifier, team: claude.team, path: path ?? claudePath),
                  displayName: "claude", action: action, strict: strict)
    }

    private func tool(path: String, signed: SignedIdentity?, signing: String = "com.anthropic.claude-code") -> CoreIdentity {
        CoreIdentity(executablePath: path, bundleIdentifier: nil, signingIdentifier: signing, signed: signed)
    }

    // MARK: identity

    func testKeyAndRequirement() {
        XCTAssertEqual(claude.key, "signed:Q6L2SF6YDW:com.anthropic.claude-code")
        // Anchored to Apple, the identifier, and the team's certificate or the Mac App Store's (Shadowrocket is store-signed).
        XCTAssertEqual(claude.requirement,
                       "anchor apple generic and identifier \"com.anthropic.claude-code\" and "
                       + "(certificate leaf[subject.OU] = \"Q6L2SF6YDW\" or certificate leaf[field.1.2.840.113635.100.6.1.9] exists)")
    }

    func testIdentityRefusesValuesThatCouldBreakTheRequirementOrTheRule() {
        for bad in ["", "a b", "a\"b", "a/b", "a,b", "a:b", "a\nb", "é"] {
            XCTAssertNil(SignedIdentity(identifier: bad, team: "Q6L2SF6YDW"), bad)
            XCTAssertNil(SignedIdentity(identifier: "ok", team: bad), bad)
        }
        XCTAssertNotNil(SignedIdentity(identifier: "com.example.tool-1_x", team: "ABCDE12345"))
    }

    func testProtectedTunnelIsExactlyShadowrocketsSigningIdentityAndTeam() {
        XCTAssertEqual(ProtectedClient.shadowrocketTunnel.key, "signed:JBJ55K5C9X:com.liguangming.Shadowrocket.PacketTunnel")
        XCTAssertTrue(ProtectedClient.isProtectedTunnel(ProtectedClient.shadowrocketTunnel))
        XCTAssertFalse(ProtectedClient.isProtectedTunnel(nil))
        XCTAssertFalse(ProtectedClient.isProtectedTunnel(SignedIdentity(identifier: "com.liguangming.Shadowrocket.PacketTunnel", team: "AAAAAAAAAA")))
        XCTAssertFalse(ProtectedClient.isProtectedTunnel(SignedIdentity(identifier: "com.liguangming.Shadowrocket", team: "JBJ55K5C9X")))
    }

    // MARK: stored policies

    func testPoliciesStoredBeforeSignedIdentitiesStillDecode() {
        let old = """
        [{"action":{"direct":{}},"displayName":"curl","match":{"executable":{"path":"/usr/bin/curl"}},"strict":false},
         {"action":{"block":{}},"displayName":"Foo","match":{"bundle":{"identifier":"com.foo","path":"/Applications/Foo.app"}},"strict":false},
         {"action":{"proxy":{"target":"HK"}},"displayName":"ssh","match":{"executable":{"path":"/usr/bin/ssh"}},"strict":true}]
        """
        let decoded = AppPolicyCoding.decode(old)
        XCTAssertEqual(decoded.map(\.id), ["exec:/usr/bin/curl", "bundle:com.foo", "exec:/usr/bin/ssh"])
        XCTAssertEqual(decoded.map { RoutingRules.rule(for: $0) },
                       ["PROCESS-PATH,/usr/bin/curl,DIRECT", "IN-USER,com.foo,REJECT", "PROCESS-PATH,/usr/bin/ssh,HK"])
    }

    func testSignedPolicyRoundTripsAndWritesAnInUserRuleOnItsKey() {
        let policy = signedPolicy(.proxy(target: "AI"), strict: true)
        XCTAssertEqual(AppPolicyCoding.decode(AppPolicyCoding.encode([policy])), [policy])
        XCTAssertEqual(policy.id, "signed:Q6L2SF6YDW:com.anthropic.claude-code")
        XCTAssertEqual(RoutingRules.rule(for: policy), "IN-USER,signed:Q6L2SF6YDW:com.anthropic.claude-code,AI")
        XCTAssertEqual(RoutingRules.rule(for: signedPolicy(.block)), "IN-USER,signed:Q6L2SF6YDW:com.anthropic.claude-code,REJECT")
        let unsafe = AppPolicy(match: .signed(identifier: "a,b", team: "T", path: ""), displayName: "x", action: .direct)
        XCTAssertNil(RoutingRules.rule(for: unsafe))
    }

    // MARK: matching

    func testTheSameIdentityMatchesAtANewPath() {
        let index = AppPolicyIndex([signedPolicy(.block)])
        XCTAssertNotNil(index.lookup(tool(path: claudePath, signed: claude)))
        XCTAssertNotNil(index.lookup(tool(path: movedPath, signed: claude)), "an update moved the file")
    }

    func testAnotherTeamWithTheSameIdentifierDoesNotMatch() {
        let index = AppPolicyIndex([signedPolicy(.block)])
        XCTAssertNil(index.lookup(tool(path: movedPath, signed: otherTeam)))
        // Not even at the path the policy was made at: the verified identity is the stronger statement.
        XCTAssertNil(index.lookup(tool(path: claudePath, signed: otherTeam)))
    }

    func testUnverifiedCodeFallsBackToThePathThePolicyWasMadeAt() {
        let index = AppPolicyIndex([signedPolicy(.block)])
        XCTAssertNotNil(index.lookup(tool(path: claudePath, signed: nil)), "a failed verification must not lift a block")
        XCTAssertNil(index.lookup(tool(path: movedPath, signed: nil)), "an ad-hoc binary elsewhere claiming the identifier")
        XCTAssertNil(index.lookup(tool(path: "/tmp/fake", signed: nil, signing: "signed:Q6L2SF6YDW:com.anthropic.claude-code")),
                     "a signing identifier shaped like a key is not one")
    }

    func testNothingCanImpersonateAKeyThroughTheIdentifiersItClaims() {
        let key = claude.key
        let byBundle = CoreIdentity(executablePath: "/tmp/x.app/Contents/MacOS/x", bundleIdentifier: key, signingIdentifier: "x")
        let bySigning = CoreIdentity(executablePath: "/tmp/x", bundleIdentifier: nil, signingIdentifier: key)
        XCTAssertNotEqual(byBundle.user, key)
        XCTAssertNotEqual(bySigning.user, key)
        let index = AppPolicyIndex([signedPolicy(.block, path: "/elsewhere")])
        XCTAssertNil(index.lookup(byBundle))
        XCTAssertNil(index.lookup(bySigning))
    }

    func testBundleAndPathPoliciesWinOverTheSignedOneAndTheCoreSeesTheSameUser() {
        let bundle = AppPolicy(match: .bundle(identifier: "com.anthropic.claude-code", path: "/Applications/Claude.app"),
                               displayName: "Claude", action: .direct)
        let path = AppPolicy(match: .executable(path: claudePath), displayName: "exec", action: .direct)
        let signed = signedPolicy(.block)
        let identity = tool(path: claudePath, signed: claude)

        // The CLI whose signing identifier equals a bundle policy's id keeps belonging to that policy (and the core's rule).
        let claimed = AppPolicyIndex([bundle, signed])
        XCTAssertEqual(claimed.lookup(identity), bundle)
        XCTAssertEqual(claimed.forCore(identity).user, "com.anthropic.claude-code")

        let byPath = AppPolicyIndex([path, signed])
        XCTAssertEqual(byPath.lookup(identity), path)
        XCTAssertEqual(byPath.forCore(identity).user, identity.user, "PROCESS-PATH sorts before the signed rule in the core")

        let only = AppPolicyIndex([signed])
        XCTAssertEqual(only.lookup(identity), signed)
        XCTAssertEqual(only.forCore(identity).user, claude.key)
        XCTAssertEqual(only.lookup(only.forCore(identity)), signed, "deciding on the identity the core gets gives the same policy")
    }

    /// The extension's lookup and the core's rule must pick the same policy: the rule is `IN-USER,<key>`, so the identity the
    /// core gets has to carry the key exactly when the extension matched the signed policy.
    func testCoreRuleConsistency() {
        let policy = signedPolicy(.proxy(target: "AI"), strict: true)
        let rule = RoutingRules.rule(for: policy)
        let index = AppPolicyIndex([policy])
        for (identity, matches) in [(tool(path: claudePath, signed: claude), true), (tool(path: movedPath, signed: claude), true),
                                    (tool(path: claudePath, signed: nil), true), (tool(path: movedPath, signed: otherTeam), false),
                                    (tool(path: movedPath, signed: nil), false)] {
            let forCore = index.forCore(identity)
            XCTAssertEqual(index.lookup(identity) != nil, matches)
            XCTAssertEqual(rule == "IN-USER,\(forCore.user),AI", matches, identity.processPath)
        }
    }

    func testARestrictiveSignedPolicyCannotBeRuledOutForAFlowWithoutAPath() {
        let blocked = AppPolicyIndex([signedPolicy(.block)])
        let noPath = CoreIdentity(executablePath: nil, bundleIdentifier: nil, signingIdentifier: "x")
        XCTAssertEqual(blocked.resolve(noPath), .unidentified)
        XCTAssertEqual(blocked.resolve(tool(path: movedPath, signed: otherTeam)), .none)
        XCTAssertEqual(AppPolicyIndex([signedPolicy(.direct)]).resolve(noPath), .none)
    }

    func testSignedBlockAndStrictClosePerTheTableWhateverTheState() {
        let blocked = RoutingState(policies: [signedPolicy(.block)], coreRunning: true)
        let strict = RoutingState(policies: [signedPolicy(.proxy(target: "AI"), strict: true)], coreRunning: false)
        for transport in [FlowDecision.Transport.tcp, .udp] {
            XCTAssertEqual(blocked.decide(identity: tool(path: movedPath, signed: claude), transport: transport, ownProcess: false).action, .close)
            XCTAssertEqual(strict.decide(identity: tool(path: movedPath, signed: claude), transport: transport, ownProcess: false).action, .close)
            XCTAssertEqual(strict.decide(identity: tool(path: movedPath, signed: otherTeam), transport: transport, ownProcess: false).action, .direct)
        }
    }

    // MARK: the Shadowrocket guard

    private var tunnel: CoreIdentity {
        CoreIdentity(executablePath: "/Applications/Shadowrocket.app/Contents/PlugIns/MacPacketTunnel.appex/Contents/MacOS/MacPacketTunnel",
                     bundleIdentifier: "com.liguangming.Shadowrocket", signingIdentifier: "com.liguangming.Shadowrocket.PacketTunnel",
                     signed: ProtectedClient.shadowrocketTunnel)
    }

    private func shadowrocket(_ action: AppPolicy.Action, strict: Bool = false) -> AppPolicy {
        AppPolicy(match: .bundle(identifier: "com.liguangming.Shadowrocket", path: "/Applications/Shadowrocket.app"),
                  displayName: "Shadowrocket", action: action, strict: strict)
    }

    func testTheTunnelGoesBackToTheSystemInEveryStateForTcpAndUdp() {
        for policy in [nil, shadowrocket(.direct), shadowrocket(.proxy(target: "HK")), shadowrocket(.proxy(target: "HK"), strict: true)] {
            for (running, paused) in [(true, false), (true, true), (false, false)] {
                let state = RoutingState(policies: policy.map { [$0] } ?? [], paused: paused, coreRunning: running)
                for transport in [FlowDecision.Transport.tcp, .udp] {
                    for (fake, tailnet) in [(false, false), (true, false), (false, true)] {
                        let verdict = state.decide(identity: tunnel, transport: transport, ownProcess: false,
                                                   fakeIPDestination: fake, tailnetDestination: tailnet)
                        XCTAssertEqual(verdict.action, .direct, "\(String(describing: policy?.action)) running \(running) paused \(paused)")
                        XCTAssertEqual(verdict.handling, .direct)
                        XCTAssertEqual(verdict.reason, FlowReason.protectedClient)
                    }
                }
            }
        }
    }

    func testBlockBeatsTheGuardAndTheGuardBeatsEveryOtherPolicy() {
        let blocked = RoutingState(policies: [shadowrocket(.block)], coreRunning: true)
        for transport in [FlowDecision.Transport.tcp, .udp] {
            let verdict = blocked.decide(identity: tunnel, transport: transport, ownProcess: false)
            XCTAssertEqual(verdict.action, .close)
            XCTAssertEqual(verdict.reason, FlowReason.blocked)
        }
        // The loop guard of the extension's own flows stays first.
        XCTAssertNil(FlowDecision.decide(policy: .block, strict: false, routing: .active, transport: .tcp, ownProcess: true,
                                         protectedClient: true).reason)
        // Pure table: strict, paused, unavailable and a missing target all yield to the guard.
        for routing in [FlowDecision.Routing.active, .paused, .coreUnavailable] {
            let strict = FlowDecision.decide(policy: .proxy(target: "HK"), strict: true, routing: routing, transport: .tcp,
                                             ownProcess: false, targetMissing: true, protectedClient: true)
            XCTAssertEqual(strict, FlowDecision.Verdict(action: .direct, handling: .direct, reason: FlowReason.protectedClient))
        }
    }

    func testOnlyTheVerifiedTunnelIsProtected() {
        let state = RoutingState(policies: [], coreRunning: true)
        // The same names without a verified signature (ad-hoc build claiming them), or from another team: ordinary traffic.
        var claimed = tunnel
        claimed.signed = nil
        var otherTeamTunnel = tunnel
        otherTeamTunnel.signed = SignedIdentity(identifier: "com.liguangming.Shadowrocket.PacketTunnel", team: "AAAAAAAAAA")
        var mainApp = tunnel
        mainApp.signed = SignedIdentity(identifier: "com.liguangming.Shadowrocket", team: "JBJ55K5C9X")
        for identity in [claimed, otherTeamTunnel, mainApp] {
            XCTAssertEqual(state.decide(identity: identity, transport: .tcp, ownProcess: false).action, .core)
        }
        XCTAssertEqual(state.decide(identity: tunnel, transport: .tcp, ownProcess: false).action, .direct)
    }

    /// What a configuration saved before 代理 was taken away from proxy clients reads as: 直连, not strict, wherever it is read.
    private func loaded(_ policy: AppPolicy) -> AppPolicy { AppPolicyCoding.decode(AppPolicyCoding.encode([policy]))[0] }

    func testAStoredNonStrictProxyPolicyOnShadowrocketIsReadAsDirectWhenLoaded() {
        let stored = shadowrocket(.proxy(target: "HK"))
        let policy = loaded(stored)
        XCTAssertEqual(policy.action, .direct)
        XCTAssertFalse(policy.strict)
        XCTAssertEqual(RoutingRules.rule(for: policy), "IN-USER,com.liguangming.Shadowrocket,DIRECT")
        // The same through a provider message.
        let message = try? JSONDecoder().decode(ProviderMessage.self, from: JSONEncoder().encode(ProviderMessage.applyRouting(appPolicies: [stored], rules: "")))
        guard case let .applyRouting(policies, _, _)? = message else { return XCTFail("message") }
        XCTAssertEqual(policies.map(\.action), [.direct])
        // Other apps and the other actions are untouched.
        let other = AppPolicy(match: .bundle(identifier: "com.other", path: "/O.app"), displayName: "O", action: .proxy(target: "HK"))
        XCTAssertEqual(loaded(other), other)
        XCTAssertEqual(loaded(shadowrocket(.block)).action, .block)
    }

    /// The bundle identifier is no proof of who is asking, so a strict policy is never weakened by reading it.
    func testAStrictPolicyOnTheShadowrocketBundleIdStaysExactlyAsStored() {
        let stored = shadowrocket(.proxy(target: "HK"), strict: true)
        XCTAssertEqual(loaded(stored), stored)
        XCTAssertEqual(RoutingRules.rule(for: loaded(stored)), "IN-USER,com.liguangming.Shadowrocket,HK")
        let app = CoreIdentity(executablePath: "/Applications/Shadowrocket.app/Contents/MacOS/Shadowrocket",
                               bundleIdentifier: "com.liguangming.Shadowrocket", signingIdentifier: "com.liguangming.Shadowrocket")
        XCTAssertEqual(RoutingState(policies: [loaded(stored)], coreRunning: false).decide(identity: app, transport: .tcp, ownProcess: false).action, .close)
        // The runtime guard is unchanged: only the verified tunnel goes back to the system.
        XCTAssertEqual(RoutingState(policies: [loaded(stored)], coreRunning: false).decide(identity: tunnel, transport: .tcp, ownProcess: false).action, .direct)
    }

    func testTheTunnelOfABlockedClientIsClosedAndAnUnrelatedPolicyChangeEndsNothing() {
        let before = RoutingState(policies: [], coreRunning: true).snapshot
        let after = RoutingState(policies: [shadowrocket(.block)], coreRunning: true).snapshot
        // Setting Shadowrocket to 拦截 ends its tunnel's live flows (none reach the core, so this is the table, not a kill list).
        XCTAssertEqual(PolicyChange.closeKind(for: tunnel, from: before, to: after), FlowCloseCode.kind(for: after.decide(identity: tunnel, transport: .tcp, ownProcess: false)))
        let stored = RoutingState(policies: [shadowrocket(.direct)], coreRunning: true).snapshot
        XCTAssertNil(PolicyChange.closeKind(for: tunnel, from: before, to: stored))
    }
}

final class SignedIdentityAppTests: XCTestCase {
    private let path = "/Users/me/.local/share/claude/versions/2.1.284"

    private func record(path: String, verified: Bool, team: String? = "Q6L2SF6YDW") -> FlowRecord {
        FlowRecord(timestamp: Date(timeIntervalSince1970: 1), proto: "tcp", signingIdentifier: "com.anthropic.claude-code",
                   executablePath: path, teamIdentifier: team,
                   verifiedSigningIdentifier: verified ? "com.anthropic.claude-code" : nil,
                   remoteHostname: "api.anthropic.com", remoteEndpoint: "1.2.3.4:443", handling: .core)
    }

    private func stats(_ records: [FlowRecord]) -> [FlowIndex.AppStat] {
        var index = FlowIndex()
        index.apply(records)
        return index.apps
    }

    func testAVerifiedToolIsSelectedByItsIdentityAndEveryVersionIsOneApp() {
        let first = AppIdentity(record: record(path: path, verified: true), home: "/Users/me")
        XCTAssertEqual(first.policyMatch, .signed(identifier: "com.anthropic.claude-code", team: "Q6L2SF6YDW", path: path))
        XCTAssertEqual(first.name, "claude")
        let sections = AppList.sections(stats: stats([record(path: path, verified: true),
                                                      record(path: "/Users/me/.local/share/claude/versions/2.1.300", verified: true)]),
                                        policies: [], home: "/Users/me")
        XCTAssertEqual(sections.all.count, 1)
        XCTAssertEqual(sections.all.first?.id, "signed:Q6L2SF6YDW:com.anthropic.claude-code")
    }

    func testAnUnverifiedToolStaysPathBased() {
        let tool = AppIdentity(record: record(path: path, verified: false), home: "/Users/me")
        XCTAssertEqual(tool.policyMatch, .executable(path: path))
        XCTAssertEqual(tool.key, path)
        // A verified identifier without a Team ID is not an identity either.
        XCTAssertNil(AppIdentity(record: record(path: path, verified: true, team: nil), home: "/Users/me").signed)
    }

    func testAnOldPathPolicyKeepsTheToolsRowAndIsWhatAnEditChanges() {
        let old = AppPolicy(match: .executable(path: path), displayName: "claude", action: .block)
        let identity = AppIdentity(record: record(path: path, verified: true), home: "/Users/me")
        XCTAssertEqual(AppList.policyMatch(for: identity, in: [old]), .executable(path: path))
        let sections = AppList.sections(stats: stats([record(path: path, verified: true)]), policies: [old], home: "/Users/me")
        XCTAssertEqual(sections.all.map(\.id), ["exec:" + path], "one row, not the stored policy and a second one for the identity")
        XCTAssertEqual(sections.all.first?.choice, .block)
        // Without it, a new selection writes the signed identity.
        XCTAssertEqual(AppList.policyMatch(for: identity, in: []), identity.policyMatch)
    }

    func testASignedPolicyFollowsTheToolToItsNewPath() throws {
        let policy = AppPolicy(match: .signed(identifier: "com.anthropic.claude-code", team: "Q6L2SF6YDW", path: path),
                               displayName: "claude", action: .direct)
        let moved = "/Users/me/.local/share/claude/versions/2.1.300"
        let sections = AppList.sections(stats: stats([record(path: moved, verified: true)]), policies: [policy], home: "/Users/me")
        XCTAssertEqual(sections.configured.map(\.id), [policy.id])
        XCTAssertEqual(sections.configured.first?.choice, .direct)
        XCTAssertTrue(sections.others.isEmpty)
        // A policy without flows keeps the row.
        let idle = AppList.sections(stats: [], policies: [policy], home: "/Users/me")
        XCTAssertEqual(idle.configured.first?.name, "claude")
    }

    func testOldLogsWithoutTheFieldStillDecode() throws {
        let json = #"{"id":"6C0E6C54-5B4D-4B63-8F61-7A8E9B3D2C11","timestamp":"2026-10-08T10:00:00Z","proto":"tcp","signingIdentifier":"x"}"#
        let line = try JSONDecoder.flowLog.decode(FlowLogLine.self, from: Data(json.utf8))
        guard case let .record(decoded) = line else { return XCTFail("not a record") }
        XCTAssertNil(decoded.verifiedSigningIdentifier)
    }

    // MARK: Shadowrocket in the 应用 page

    private func loadedPolicy(_ policy: AppPolicy) -> AppPolicy { AppPolicyCoding.decode(AppPolicyCoding.encode([policy]))[0] }

    private func shadowrocketEntry(policy: AppPolicy?) -> AppEntry {
        let identity = AppIdentity(bundlePath: "/Applications/Shadowrocket.app", bundleIdentifier: "com.liguangming.Shadowrocket",
                                   name: "Shadowrocket", executablePath: nil, home: "/Users/me")
        let sections = AppList.sections(stats: [], policies: policy.map { [$0] } ?? [], pending: [identity], home: "/Users/me")
        return sections.all[0]
    }

    func testProxyIsNotAChoiceForAProxyClient() {
        let entry = shadowrocketEntry(policy: nil)
        XCTAssertTrue(entry.isProtectedClient)
        XCTAssertEqual(entry.choices, [.followRules, .direct, .block])
        XCTAssertEqual(PolicyEdit.policies([], choosing: .proxy, for: entry, defaultTarget: "节点选择"), [])
        XCTAssertEqual(PolicyEdit.policies([], proxyTarget: "HK", for: entry), [])
        let blocked = PolicyEdit.policies([], choosing: .block, for: entry, defaultTarget: "节点选择")
        XCTAssertEqual(blocked.first?.action, .block)
        let chrome = AppList.sections(stats: [], policies: [], pending: [AppIdentity(bundlePath: "/Applications/Google Chrome.app",
                                      bundleIdentifier: "com.google.Chrome", name: "Google Chrome", executablePath: nil)]).all[0]
        XCTAssertEqual(chrome.choices, AppChoice.allCases)
    }

    func testAStoredProxyPolicyShowsAsDirectWithoutATarget() {
        let stored = loadedPolicy(AppPolicy(match: .bundle(identifier: "com.liguangming.Shadowrocket", path: "/Applications/Shadowrocket.app"),
                                            displayName: "Shadowrocket", action: .proxy(target: "HK")))
        let entry = shadowrocketEntry(policy: stored)
        XCTAssertEqual(entry.choice, .direct)
        XCTAssertNil(entry.proxyTarget)
        XCTAssertFalse(entry.isStrict)
        XCTAssertEqual(entry.listWord(), "直连")
        // Its old target going missing does not block it: it is 直连.
        let missing = AppList.sections(stats: [], policies: [stored], missingTargets: ["HK"], home: "/Users/me").all[0]
        XCTAssertFalse(missing.targetMissing)
        // A strict one kept as stored keeps its choice on screen, so it can be changed away from.
        let strict = AppPolicy(match: stored.match, displayName: "Shadowrocket", action: .proxy(target: "HK"), strict: true)
        let kept = shadowrocketEntry(policy: strict)
        XCTAssertEqual(kept.choice, .proxy)
        XCTAssertEqual(kept.choices, AppChoice.allCases)
    }

    func testTheInspectorExplainsAGuardedFlow() {
        let record = FlowRecord(timestamp: Date(timeIntervalSince1970: 1), proto: "udp",
                                signingIdentifier: "com.liguangming.Shadowrocket.PacketTunnel",
                                executablePath: "/Applications/Shadowrocket.app/Contents/PlugIns/MacPacketTunnel.appex/Contents/MacOS/MacPacketTunnel",
                                appBundlePath: "/Applications/Shadowrocket.app", appBundleIdentifier: "com.liguangming.Shadowrocket",
                                remoteEndpoint: "198.18.0.2:53", handling: .direct, reason: FlowReason.protectedClient)
        let chain = DecisionChain.make(record: record, app: AppIdentity(record: record, home: "/Users/me"), info: .none,
                                       activeSeconds: nil, ended: true)
        XCTAssertEqual(chain.steps.map { [$0.name, $0.via].compactMap { $0 }.joined(separator: "|") }, ["Shadowrocket", "直连|受保护"])
        XCTAssertEqual(chain.steps.last?.help, "代理客户端自己的连接")
        let outcome = FlowOutcome.make(handling: .direct, reason: FlowReason.protectedClient, chain: nil, dialFailed: false, failure: nil)
        XCTAssertEqual(outcome.text, "直连")
        XCTAssertEqual(outcome.detail, "受保护：代理客户端自己的连接")
        XCTAssertEqual(outcome.group, .direct)
    }
}

// MARK: review round 1

/// The policy decoder of an extension from before signed identities, copied as it was: synthesized Codable, one enum case per
/// match, the whole array dropped (`try?` in `AppPolicyCoding.decode`) when one element does not decode.
private struct LegacyPolicy: Decodable, Equatable {
    enum Match: Decodable, Equatable {
        case bundle(identifier: String, path: String)
        case executable(path: String)
    }
    enum Action: Decodable, Equatable {
        case direct
        case proxy(target: String)
        case block
    }
    var match: Match
    var displayName: String
    var action: Action
    var strict: Bool

    static func decode(_ string: String) -> [LegacyPolicy] {
        (try? JSONDecoder().decode([LegacyPolicy].self, from: Data(string.utf8))) ?? []
    }
}

private final class RecordingHandle: LiveFlowHandle, @unchecked Sendable {
    private let lock = NSLock()
    private var kinds: [FlowCloseKind] = []
    func terminate(_ kind: FlowCloseKind) { lock.lock(); kinds.append(kind); lock.unlock() }
    var terminated: [FlowCloseKind] { lock.lock(); defer { lock.unlock() }; return kinds }
}

final class SignedIdentityReviewTests: XCTestCase {
    private let path = "/Users/me/.local/share/claude/versions/2.1.2"
    private let newer = "/Users/me/.local/share/claude/versions/2.1.3"

    // MARK: an older extension still reads every policy

    func testAnOlderExtensionStillReadsEveryNonSignedPolicyAndSeesASignedOneAsItsPath() {
        let policies = [
            AppPolicy(match: .bundle(identifier: "com.strict", path: "/S.app"), displayName: "S", action: .proxy(target: "HK"), strict: true),
            AppPolicy(match: .signed(identifier: "com.anthropic.claude-code", team: "Q6L2SF6YDW", path: path),
                      displayName: "claude", action: .block),
            AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "curl", action: .block),
            AppPolicy(match: .bundle(identifier: "com.blocked", path: "/B.app"), displayName: "B", action: .block),
        ]
        let encoded = AppPolicyCoding.encode(policies)
        let old = LegacyPolicy.decode(encoded)
        XCTAssertEqual(old.count, 4, "one element the old decoder could not read would drop all of them")
        XCTAssertEqual(old.map(\.displayName), ["S", "claude", "curl", "B"])
        XCTAssertEqual(old[0].action, .proxy(target: "HK"))
        XCTAssertTrue(old[0].strict)
        XCTAssertEqual(old[1].match, .executable(path: path), "path-based for the old extension, like an unverified tool")
        XCTAssertEqual(old[1].action, .block)
        XCTAssertEqual(old[3].action, .block)
        // The current decoder gets the identity back.
        XCTAssertEqual(AppPolicyCoding.decode(encoded), policies)
        // Everything that is not signed is written exactly as before.
        XCTAssertFalse(AppPolicyCoding.encode([policies[0], policies[2]]).contains("signed"))
    }

    // MARK: a rewritten identity must not leave the registry

    func testALaterBundleBlockEndsALiveFlowOfAToolThatAnotherPolicyClaimedBySignature() {
        let claude = SignedIdentity(identifier: "com.anthropic.claude-code", team: "Q6L2SF6YDW")!
        let identity = CoreIdentity(executablePath: path, bundleIdentifier: nil, signingIdentifier: "com.anthropic.claude-code", signed: claude)
        let signedPolicy = AppPolicy(match: .signed(identifier: claude.identifier, team: claude.team, path: path),
                                     displayName: "claude", action: .proxy(target: "HK"))
        let bundleBlock = AppPolicy(match: .bundle(identifier: "com.anthropic.claude-code", path: "/Applications/Claude.app"),
                                    displayName: "Claude", action: .block)
        let state = RoutingState(policies: [signedPolicy], coreRunning: true)
        let old = state.snapshot
        // The registry holds the identity as the flow had it; the core was given the copy with the signed key.
        XCTAssertEqual(old.index.forCore(identity).user, claude.key)
        let registry = LiveFlowRegistry()
        let handle = RecordingHandle()
        registry.register(token: 1, flowID: UUID(), identity: identity, handle: handle, transport: .tcp)
        state.setPolicies([signedPolicy, bundleBlock])
        XCTAssertEqual(registry.terminateChanged(from: old, to: state.snapshot).count, 1)
        XCTAssertEqual(handle.terminated, [.refused])
        // The rewritten copy would have been missed.
        XCTAssertNil(PolicyChange.closeKind(for: old.index.forCore(identity), from: old, to: state.snapshot))
    }

    // MARK: DNS

    func testTheTunnelsDnsIsForwardedUnlessItsClientIsBlocked() {
        let tunnel = CoreIdentity(executablePath: "/Applications/Shadowrocket.app/Contents/PlugIns/MacPacketTunnel.appex/Contents/MacOS/MacPacketTunnel",
                                  bundleIdentifier: "com.liguangming.Shadowrocket",
                                  signingIdentifier: "com.liguangming.Shadowrocket.PacketTunnel", signed: ProtectedClient.shadowrocketTunnel)
        func policy(_ action: AppPolicy.Action, strict: Bool = false) -> AppPolicy {
            AppPolicy(match: .bundle(identifier: "com.liguangming.Shadowrocket", path: "/Applications/Shadowrocket.app"),
                      displayName: "Shadowrocket", action: action, strict: strict)
        }
        let question = DNSQuestion(name: "example.com", type: DNSRecordType.a, qclass: 1)
        func action(_ snapshot: RoutingState.Snapshot) -> DNSQueryDecision.Action {
            DNSQueryDecision.decide(question: question, issuingFakes: true, access: snapshot.dnsAccess(identity: tunnel),
                                    ownProcess: false, supplementalDomains: [])
        }
        XCTAssertEqual(action(RoutingState(policies: [], coreRunning: true).snapshot), .forward)
        XCTAssertEqual(action(RoutingState(policies: [policy(.direct)], coreRunning: true).snapshot), .forward)
        // Hypothetical in-memory states (loading turns these into 直连): a strict flag or a missing target never reaches the tunnel.
        let strict = RoutingState(policies: [policy(.proxy(target: "HK"), strict: true)], coreRunning: true).snapshot
        XCTAssertEqual(action(strict), .forward)
        let missing = RoutingState(policies: [policy(.proxy(target: "HK"))], coreRunning: true, missingTargets: ["HK"]).snapshot
        XCTAssertEqual(action(missing), .forward)
        XCTAssertEqual(action(RoutingState(policies: [policy(.block)], coreRunning: true).snapshot), .refuse)
        // Everyone else is unchanged.
        var other = tunnel
        other.signed = nil
        let strictMissing = RoutingState(policies: [policy(.proxy(target: "HK"), strict: true)], coreRunning: true, missingTargets: ["HK"]).snapshot
        XCTAssertEqual(DNSQueryDecision.decide(question: question, issuingFakes: true,
                                               access: strictMissing.dnsAccess(identity: other), ownProcess: false, supplementalDomains: []), .refuse)
    }

    // MARK: 应用 page

    private func record(_ version: String, at seconds: TimeInterval) -> FlowRecord {
        FlowRecord(timestamp: Date(timeIntervalSince1970: 1_000 + seconds), proto: "tcp", signingIdentifier: "com.anthropic.claude-code",
                   executablePath: "/Users/me/.local/share/claude/versions/\(version)", teamIdentifier: "Q6L2SF6YDW",
                   verifiedSigningIdentifier: "com.anthropic.claude-code", remoteHostname: "api.anthropic.com",
                   remoteEndpoint: "1.2.3.4:443", handling: .core)
    }

    private func stats(_ records: [FlowRecord]) -> [FlowIndex.AppStat] {
        var index = FlowIndex()
        index.apply(records)
        return index.apps
    }

    func testAPathPolicyOnOneVersionDoesNotClaimTheNextOne() {
        let old = AppPolicy(match: .executable(path: path), displayName: "claude", action: .block)
        let sections = AppList.sections(stats: stats([record("2.1.2", at: 0), record("2.1.3", at: 10)]), policies: [old], home: "/Users/me")
        XCTAssertEqual(Set(sections.all.map(\.id)), ["exec:" + path, "signed:Q6L2SF6YDW:com.anthropic.claude-code"])
        let v1 = sections.all.first { $0.id == "exec:" + path }
        let v2 = sections.all.first { $0.id != "exec:" + path }
        XCTAssertEqual(v1?.choice, .block)
        XCTAssertEqual(v1?.flows, 1)
        XCTAssertEqual(v2?.choice, .followRules, "version 2 follows the rules, as the extension decides")
        // Editing version 2 writes the signed identity and leaves the stored path policy alone.
        let edited = PolicyEdit.policies([old], choosing: .direct, for: v2!, defaultTarget: "节点选择")
        XCTAssertEqual(edited.count, 2)
        XCTAssertEqual(edited[0], old)
        XCTAssertEqual(edited[1].id, "signed:Q6L2SF6YDW:com.anthropic.claude-code")
        // The extension agrees: each version meets its own policy.
        let index = AppPolicyIndex(edited)
        let claude = SignedIdentity(identifier: "com.anthropic.claude-code", team: "Q6L2SF6YDW")!
        func identity(_ p: String) -> CoreIdentity { CoreIdentity(executablePath: p, bundleIdentifier: nil, signingIdentifier: "com.anthropic.claude-code", signed: claude) }
        XCTAssertEqual(index.lookup(identity(path))?.action, .block)
        XCTAssertEqual(index.lookup(identity(newer))?.action, .direct)
    }

    func testVersionsWithoutAPathPolicyAreOneRowShowingTheNewestVersion() {
        // The older record is the one the index would list first for the bare stat.
        let sections = AppList.sections(stats: stats([record("2.1.3", at: 10), record("2.1.2", at: 0), record("2.1.3", at: 20)]),
                                        policies: [], home: "/Users/me")
        XCTAssertEqual(sections.all.count, 1)
        let row = sections.all[0]
        XCTAssertEqual(row.flows, 3)
        XCTAssertEqual(row.identity.executablePath, "/Users/me/.local/share/claude/versions/2.1.3")
        // The 连接 filter shows every version, except one a path policy was stored for.
        let filter = AppList.connectionFilter(for: row.identity, policies: [])
        let first = AppIdentity(record: record("2.1.2", at: 0), home: "/Users/me")
        XCTAssertTrue(filter.includes(first, policies: []))
        XCTAssertFalse(filter.includes(first, policies: [AppPolicy(match: .executable(path: first.executablePath!), displayName: "c", action: .block)]))
    }

    func testOneReasonTextForTheTunnelEverywhere() {
        XCTAssertEqual(FlowOutcome.protectedClientDetail, "代理客户端自己的连接")
    }

    // MARK: round 2

    func testARowWithAPathPolicyAlwaysEditsThePathPolicyWhateverOtherPoliciesExist() {
        let pathPolicy = AppPolicy(match: .executable(path: "/Users/me/.local/share/claude/versions/2.1.2"), displayName: "claude", action: .direct)
        let signedPolicy = AppPolicy(match: .signed(identifier: "com.anthropic.claude-code", team: "Q6L2SF6YDW", path: newer),
                                     displayName: "claude", action: .block)
        let policies = [pathPolicy, signedPolicy]
        for records in [[record("2.1.2", at: 0), record("2.1.3", at: 10)], [record("2.1.3", at: 0), record("2.1.2", at: 10)]] {
            let sections = AppList.sections(stats: stats(records), policies: policies, home: "/Users/me")
            XCTAssertEqual(Set(sections.all.map(\.id)), [pathPolicy.id, signedPolicy.id], "neither row disappears")
            XCTAssertEqual(sections.all.first { $0.id == pathPolicy.id }?.choice, .direct)
            XCTAssertEqual(sections.all.first { $0.id == signedPolicy.id }?.choice, .block)
            let v1 = AppIdentity(record: record("2.1.2", at: 0), home: "/Users/me")
            XCTAssertEqual(AppList.policyMatch(for: v1, in: policies), pathPolicy.match)
            XCTAssertEqual(AppList.policyMatch(for: AppIdentity(record: record("2.1.3", at: 0), home: "/Users/me"), in: policies), signedPolicy.match)
        }
    }

    func testAVerifiedRecordUpgradesAPathFirstSeenWithoutOne() {
        let unsigned = FlowRecord(timestamp: Date(timeIntervalSince1970: 1_000), proto: "tcp", signingIdentifier: "com.anthropic.claude-code",
                                  executablePath: path, remoteHostname: "a.example", remoteEndpoint: "1.2.3.4:443", handling: .core)
        let sections = AppList.sections(stats: stats([unsigned, record("2.1.2", at: 10)]), policies: [], home: "/Users/me")
        XCTAssertEqual(sections.all.count, 1)
        XCTAssertEqual(sections.all[0].flows, 2)
        XCTAssertEqual(sections.all[0].id, "signed:Q6L2SF6YDW:com.anthropic.claude-code", "the row offers the signed identity")
        // A path policy keeps precedence for that path.
        let pathPolicy = AppPolicy(match: .executable(path: path), displayName: "claude", action: .block)
        XCTAssertEqual(AppList.sections(stats: stats([unsigned, record("2.1.2", at: 10)]), policies: [pathPolicy], home: "/Users/me").all.map(\.id),
                       [pathPolicy.id])
    }
}
