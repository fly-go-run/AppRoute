import XCTest

/// SUB1-core review round 1, extension side: missing targets after a background publish, the subscription URLs through
/// the pending state of a start, and through a core retry.
final class SubscriptionReviewTests: XCTestCase {
    private let urls = ["ab12": "https://sub.example.com/link/xyz?token=hunter2-sub-token"]
    private let alpha = CoreIdentity(executablePath: "/Applications/Alpha.app/Contents/MacOS/Alpha", bundleIdentifier: "com.alpha",
                                     signingIdentifier: "com.alpha")

    private func policy(target: String) -> AppPolicy {
        AppPolicy(match: .bundle(identifier: "com.alpha", path: "/Applications/Alpha.app"), displayName: "Alpha",
                  action: .proxy(target: target), strict: true)
    }

    private func data(_ message: ProviderMessage) -> Data { try! JSONEncoder().encode(message) }

    // MARK: 1. missing targets after a background publish

    func testTheCoreEventForMissingTargetsDecodes() throws {
        let wire = #"{"token":0,"port":0,"at":1,"kind":"missing-targets","missingTargets":["A · s1"]}"#
        let event = try JSONDecoder().decode(CoreEvent.self, from: Data(wire.utf8))
        XCTAssertTrue(event.isMissingTargetsChange)
        XCTAssertEqual(event.missingTargets, ["A · s1"])
        let flow = try JSONDecoder().decode(CoreEvent.self, from: Data(#"{"token":5,"port":9,"at":1,"closed":true}"#.utf8))
        XCTAssertFalse(flow.isMissingTargetsChange)
    }

    func testAnAppBlockedAtColdStartIsUnblockedWhenTheFirstDownloadPublishes() {
        // The switch-on recorded the target as missing (the subscription had no cache): the app is closed.
        let state = RoutingState(policies: [policy(target: "A · s1")], coreRunning: true, missingTargets: ["A · s1"])
        XCTAssertEqual(state.snapshot.decide(identity: alpha, transport: .tcp, ownProcess: false).action, .close)

        nonisolated(unsafe) var changes: [(RoutingState.Snapshot, RoutingState.Snapshot)] = []
        MissingTargetsSync.apply(state: state, currentMissing: { [] }, currentGroupIssues: { ["Hollow"] },
                                 policyChanged: { changes.append(($0, $1)) })
        XCTAssertNotEqual(state.snapshot.decide(identity: alpha, transport: .tcp, ownProcess: false).action, .close,
                          "the node exists now: the app is no longer blocked, no restart")
        XCTAssertEqual(state.snapshot.missingTargets, [])
        XCTAssertEqual(state.snapshot.groupIssues, ["Hollow"])
        XCTAssertEqual(changes.count, 1)
        XCTAssertTrue(changes[0].0.missingTargets.contains("A · s1"))
        XCTAssertTrue(changes[0].1.missingTargets.isEmpty, "the callback gets both snapshots, so only changed flows end")

        // And back: the node leaves upstream, the app is closed again.
        MissingTargetsSync.apply(state: state, currentMissing: { ["A · s1"] }, currentGroupIssues: { [] }, policyChanged: { _, _ in })
        XCTAssertEqual(state.snapshot.decide(identity: alpha, transport: .tcp, ownProcess: false).action, .close)
    }

    // MARK: 4. the URLs in the pending state

    func testApplyConfigurationDuringTheStartKeepsTheURLsAndAURLOnlyChangeAppliesAtSwitchOn() {
        let state = RoutingState(coreRunning: false)
        state.setCoreStarting(true)
        nonisolated(unsafe) var handed: [String: String]?
        let message = data(.applyConfiguration(shareLinks: "links", rules: "", profile: "", appPolicies: [], secretURLs: urls))
        let reply = ProviderMessageHandler.process(message, state: state, reload: { _ in XCTFail("no core call"); return [] },
                                                   secretURLs: { handed = $0 })
        XCTAssertTrue(reply.ok)
        XCTAssertEqual(handed, urls)

        // Links, rules and profile equal the start's; only the URLs differ: still a full apply.
        nonisolated(unsafe) var applied = 0
        CoreSwitchOn.run(state: state, startedWith: CoreStartedWith(shareLinks: "links", rules: "", profile: "", secretURLs: [:]),
                         reload: { _ in XCTFail("an apply, not a reload"); return [] },
                         apply: { _, _, _ in applied += 1; return CoreApplyResult() },
                         startMissingTargets: { [] }, policyChanged: { _, _ in })
        XCTAssertEqual(applied, 1)
        XCTAssertTrue(state.snapshot.coreRunning)

        // The same URLs as the start's: nothing to apply.
        state.setCoreStarting(true)
        state.setPendingConfiguration(policies: [], userRules: "", shareLinks: "links", profile: "", secretURLs: urls)
        CoreSwitchOn.run(state: state, startedWith: CoreStartedWith(shareLinks: "links", rules: "", profile: "", secretURLs: urls),
                         reload: { _ in XCTFail("same rules"); return [] },
                         apply: { _, _, _ in XCTFail("same everything"); return CoreApplyResult() },
                         startMissingTargets: { [] }, policyChanged: { _, _ in })
        XCTAssertFalse(state.takePending().secretURLs != nil, "taken once")
    }

    func testPendingStateCountsTheURLs() {
        let state = RoutingState()
        XCTAssertTrue(RoutingState.Pending().isEmpty)
        state.setPendingSecretURLs(urls)
        XCTAssertFalse(state.takePending().isEmpty)
        // A later message without URLs does not drop what an earlier one left.
        state.setPendingSecretURLs(urls)
        state.setPendingConfiguration(policies: [], userRules: "", shareLinks: "l", profile: "")
        XCTAssertEqual(state.takePending().secretURLs, urls)
    }

    func testRetryCoreDuringTheStartKeepsItsURLs() {
        let state = RoutingState(coreRunning: false)
        state.setCoreStarting(true)
        let request = CoreRetryRequest(shareLinks: "l", rules: "", appPolicies: [], profile: "", secretURLs: urls)
        nonisolated(unsafe) var handed: [String: String]?
        let reply = ProviderMessageHandler.process(data(.retryCore(request)), state: state, reload: { _ in [] },
                                                   retryCore: { _ in XCTFail("the current start is kept") },
                                                   secretURLs: { handed = $0 })
        XCTAssertTrue(reply.ok)
        XCTAssertEqual(handed, urls)
        XCTAssertEqual(state.takePending().secretURLs, urls)
    }

    // MARK: 5. a retry inherits the current URLs

    func testRetryConfigurationInheritsClearsAndOverridesTheURLs() {
        let started = ["old": "https://old.example.com/?t=1"]
        let base: [String: Any] = [CoreConfigurationKey.secretURLs: started, CoreConfigurationKey.controllerSecret: "s",
                                   CoreConfigurationKey.shareLinks: "start-links"]
        func request(_ urls: [String: String]?) -> CoreRetryRequest {
            CoreRetryRequest(shareLinks: "now-links", rules: "r", appPolicies: [], profile: "{\"version\":1}", secretURLs: urls)
        }
        // From an older app: the newest the extension knows, not the start's.
        let inherited = request(nil).restartConfiguration(base: base, currentSecretURLs: urls)
        XCTAssertEqual(inherited[CoreConfigurationKey.secretURLs] as? [String: String], urls)
        XCTAssertEqual(inherited[CoreConfigurationKey.shareLinks] as? String, "now-links")
        XCTAssertEqual(inherited[CoreConfigurationKey.profile] as? String, "{\"version\":1}")
        XCTAssertEqual(inherited[CoreConfigurationKey.controllerSecret] as? String, "s")
        // An explicit empty dictionary clears.
        let cleared = request([:]).restartConfiguration(base: base, currentSecretURLs: urls)
        XCTAssertEqual(cleared[CoreConfigurationKey.secretURLs] as? [String: String], [:])
        // The request's own wins.
        let own = request(["x": "https://x.example.com"]).restartConfiguration(base: base, currentSecretURLs: urls)
        XCTAssertEqual(own[CoreConfigurationKey.secretURLs] as? [String: String], ["x": "https://x.example.com"])
        // Nothing known anywhere: the start's stay.
        let kept = request(nil).restartConfiguration(base: base, currentSecretURLs: nil)
        XCTAssertEqual(kept[CoreConfigurationKey.secretURLs] as? [String: String], started)
        // And the settings built from it carry them.
        XCTAssertEqual((try? CoreStartSettings(providerConfiguration: inherited))?.secretURLs, urls)
    }
}
