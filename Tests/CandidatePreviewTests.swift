import XCTest

/// AG1 dry run: the extension's half, from the message to the sample of recent connections. The core's half is tested in
/// `rust-core/src/candidate.rs`.
final class CandidatePreviewTests: XCTestCase {
    private func policy(_ id: String, _ action: AppPolicy.Action, strict: Bool = false) -> AppPolicy {
        AppPolicy(match: .bundle(identifier: id, path: "/Applications/\(id).app"), displayName: id, action: action, strict: strict)
    }

    private func row(_ host: String, user: String = "", path: String = "", port: Int = 443, network: String = "tcp") -> [String: Any] {
        ["id": 1, "host": host, "destinationIP": "", "destinationPort": port, "network": network, "user": user, "path": path, "process": "p"]
    }

    private func request(_ policies: [AppPolicy] = [], rules: String = "MATCH,自动选择") -> CandidateRequest {
        CandidateRequest(shareLinks: "", rules: rules, profile: "", appPolicies: policies, secretURLs: [:], mode: .rule)
    }

    func testEachRecentDestinationIsAskedOnceUnderBothSetsOfPolicies() throws {
        let history = try JSONSerialization.data(withJSONObject: [
            row("a.test", user: "com.a"), row("a.test", user: "com.a"), row("b.test", user: "com.b"), row("c.test", port: 0),
            ["destinationIP": "192.0.2.1", "destinationPort": 53, "network": "udp"],
        ])
        var asked: [[String: Any]] = [], rules = ""
        let preview = try CandidateReplay.run(
            request([policy("com.a", .proxy(target: "HK"), strict: true)]), current: AppPolicyIndex([policy("com.b", .proxy(target: "JP"), strict: true)]),
            history: history) { composed, flows in
            (rules, asked) = (composed, flows)
            return Data(#"""
            {"flows":[{"from":{"candidateChain":["节点选择","JP"],"outcome":"proxy"},"to":{"candidateChain":["DIRECT"],"outcome":"strict-direct"}},
            {"from":{"candidateChain":["JP"],"outcome":"proxy"},"to":{"candidateChain":["JP"],"outcome":"proxy"}},{"from":null,"to":null}],
            "groups":[{"group":"节点选择","from":"JP","to":"HK"}],"missingTargets":["gone"],"missingSources":["机场"],"at":1}
            """#.utf8)
        }
        XCTAssertEqual(asked.map { $0["host"] as? String }, ["a.test", "b.test", "192.0.2.1"])
        XCTAssertEqual(asked.map { $0["strict"] as? Bool }, [false, true, false])
        XCTAssertEqual(asked.map { ($0["after"] as? [String: Any])?["strict"] as? Bool }, [true, false, false])
        XCTAssertTrue(rules.contains("IN-USER,com.a,HK\n") && rules.hasSuffix("MATCH,自动选择"), rules)
        // A strict app the rules would send direct is closed: that is what the sample says, never DIRECT.
        XCTAssertEqual(preview, CandidatePreview(sampled: 3, moves: [.init(host: "a.test", process: "p", network: "tcp", from: "JP", to: "REJECT")],
                                                 groups: [.init(group: "节点选择", from: "JP", to: "HK")], missingSources: ["机场"], missingTargets: ["gone"]))
    }

    /// The history has the signing identifier of a tool no policy claimed; a new policy on its signature is found by its path.
    func testAToolIsFollowedIntoANewSignedPolicy() {
        let signed = AppPolicy(match: .signed(identifier: "gh", team: "ABCDE12345", path: "/opt/gh"), displayName: "gh", action: .block, strict: false)
        let key = SignedIdentity(identifier: "gh", team: "ABCDE12345")!.key
        let index = AppPolicyIndex([signed])
        XCTAssertEqual(index.replay(user: "gh", path: "/opt/gh").user, key)
        XCTAssertEqual(index.replay(user: key, path: "/elsewhere/gh").user, key)
        XCTAssertEqual(AppPolicyIndex([]).replay(user: "gh", path: "/opt/gh").user, "gh")
    }

    func testTheMessageNeedsARunningCoreAndRunsOffTheUpdateQueue() throws {
        var configuration = ProxyConfiguration(providerConfiguration: nil)
        configuration.shareLinks = "ss://secret"
        let data = try ProviderExchange.candidateRequest(configuration, selections: ["节点选择": "HK"])
        XCTAssertTrue(ProviderMessageProcessor.isPreview(data))
        let answer = CandidatePreview(sampled: 2)
        let running = ProviderMessageHandler.process(data, state: RoutingState(coreRunning: true), reload: { _ in [] },
                                                     previewCandidate: { request, _ in
            XCTAssertEqual(request.selections, ["节点选择": "HK"])
            XCTAssertFalse("\(request)".contains("secret"))
            return answer
        })
        XCTAssertEqual(ProviderExchange.interpretCandidate(try JSONEncoder().encode(running)), .success(answer))
        let stopped = ProviderMessageHandler.process(data, state: RoutingState(coreRunning: false), reload: { _ in [] },
                                                     previewCandidate: { _, _ in XCTFail(); return answer })
        XCTAssertEqual(ProviderExchange.interpretCandidate(try JSONEncoder().encode(stopped)), .failure(CandidateRefusal(text: "内核未运行")))
        struct Refused: Error {}
        let refused = ProviderMessageHandler.process(data, state: RoutingState(coreRunning: true), reload: { _ in [] },
                                                     previewCandidate: { _, _ in throw Refused() })
        XCTAssertEqual(ProviderExchange.interpretCandidate(try JSONEncoder().encode(refused)), .failure(CandidateRefusal(text: "内核不接受这项改动")))
        XCTAssertNil(ProviderExchange.interpretCandidate(nil))
    }
}
