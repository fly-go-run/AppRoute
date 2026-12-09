import XCTest

/// DNS1: a port-53 flow the core answers itself reads as answered by the core, not as a connection to the resolver.
final class DNSFlowTests: XCTestCase {
    private let cursorID = "com.todesktop.230313mzl4w4u92"

    private func record() -> FlowRecord {
        FlowRecord(timestamp: Date(timeIntervalSince1970: 1_000), proto: "udp", signingIdentifier: "node", pid: 4182,
                   executablePath: "/Applications/Cursor.app/Contents/Resources/node", appBundlePath: "/Applications/Cursor.app",
                   appBundleIdentifier: cursorID, remoteHostname: nil, remoteEndpoint: "192.168.1.1:53", handling: .core)
    }

    private func steps(_ info: FlowCoreInfo) -> [String] {
        let flow = record()
        let chain = DecisionChain.make(record: flow, app: AppIdentity(record: flow, home: "/Users/x"), info: info,
                                       activeSeconds: nil, ended: true)
        return chain.steps.map { [$0.name, $0.via].compactMap { $0 }.joined(separator: "|") }
    }

    private func tones(_ info: FlowCoreInfo) -> [DecisionChain.Tone] {
        let flow = record()
        return DecisionChain.make(record: flow, app: AppIdentity(record: flow, home: "/Users/x"), info: info,
                                  activeSeconds: nil, ended: true).steps.map(\.tone)
    }

    // MARK: Outcome

    func testAnsweredByDoHNamesTheNode() {
        let result = FlowOutcome.make(handling: .core, reason: nil, chain: ["节点选择", "154"], dns: FlowDNS.doh)
        XCTAssertEqual(result.text, "DNS 已应答")
        XCTAssertEqual(result.detail, "经 154 DoH 解析")
        XCTAssertEqual(result.group, .proxy)
        XCTAssertEqual(result.node, "154", "searchable by the node")
        XCTAssertEqual(result.emphasis, .normal)
    }

    func testAnsweredByTheCoreAndByEnhancedMode() {
        let core = FlowOutcome.make(handling: .core, reason: nil, chain: ["节点选择", "154"], dns: FlowDNS.core)
        XCTAssertEqual(core.text, "DNS 已应答")
        XCTAssertEqual(core.detail, "内核解析")
        XCTAssertNil(core.node)
        let fake = FlowOutcome.make(handling: .core, reason: nil, chain: ["节点选择", "154"], dns: FlowDNS.fake)
        XCTAssertEqual(fake.detail, "增强模式")
        XCTAssertNil(fake.node)
    }

    func testFailureIsAnErrorWithTheNodeForDoH() {
        let doh = FlowOutcome.make(handling: .core, reason: nil, chain: ["节点选择", "154"], dialFailed: true,
                                   failure: FlowFailure.dns, dns: FlowDNS.doh)
        XCTAssertEqual(doh.text, "DNS 解析失败")
        XCTAssertEqual(doh.emphasis, .error)
        XCTAssertEqual(doh.group, .blocked)
        XCTAssertEqual(doh.detail, "经 154 DoH 解析失败", "a failed row does not read like a success")
        let core = FlowOutcome.make(handling: .core, reason: nil, chain: ["节点选择", "154"], dialFailed: true,
                                    failure: FlowFailure.dns, dns: FlowDNS.core)
        XCTAssertEqual(core.text, "DNS 解析失败")
        XCTAssertEqual(core.detail, "内核解析失败")
        XCTAssertNil(core.node, "the core's own answer is not carried by a node")
    }

    func testStrictDirectKeepsItsKind() {
        let result = FlowOutcome.make(handling: .core, reason: nil, chain: ["节点选择", "DIRECT"], dialFailed: true,
                                      failure: FlowFailure.strictDirect, dns: FlowDNS.doh)
        XCTAssertEqual(result.text, "已拦截")
        XCTAssertEqual(result.detail, "严格模式下 节点选择 当前是直连")
    }

    func testFlowsWithoutDNSAreUnchanged() {
        XCTAssertEqual(FlowOutcome.make(handling: .core, reason: nil, chain: ["节点选择", "154"]).text, "154")
        XCTAssertEqual(FlowOutcome.make(handling: .core, reason: nil, chain: nil, dialFailed: true, failure: FlowFailure.dns).text, "失败")
    }

    // MARK: Decision chain

    func testChainOfAStrictFlowAnsweredByDoH() {
        let info = FlowCoreInfo(rule: "InUser", rulePayload: cursorID, chain: ["节点选择", "154"], closedAt: Date(), dns: FlowDNS.doh)
        XCTAssertEqual(steps(info), ["Cursor", "节点选择|应用策略", "DoH 解析|应答"])
        let flow = record()
        let help = DecisionChain.make(record: flow, app: AppIdentity(record: flow, home: "/Users/x"), info: info, activeSeconds: nil, ended: true).steps.last?.help
        XCTAssertEqual(help, "经 154 DoH 解析", "the node is in the tooltip, not the row")
        XCTAssertEqual(tones(info), [.normal, .normal, .final])
    }

    func testChainOfAFlowAnsweredByTheCore() {
        // The route's chain gives the policy step its target; no group or node step, nothing was carried by it.
        let info = FlowCoreInfo(rule: "InUser", rulePayload: cursorID, chain: ["节点选择", "154"], closedAt: Date(), dns: FlowDNS.core)
        XCTAssertEqual(steps(info), ["Cursor", "节点选择|应用策略", "内核解析|应答"])
        XCTAssertEqual(steps(FlowCoreInfo(rule: "InUser", rulePayload: cursorID, chain: ["节点选择", "154"], closedAt: Date(), dns: FlowDNS.fake)),
                       ["Cursor", "节点选择|应用策略", "增强模式|应答"])
    }

    func testChainOfAFailureShowsTheRouteThenTheError() {
        let doh = FlowCoreInfo(rule: "InUser", rulePayload: cursorID, chain: ["节点选择", "154"], closedAt: Date(),
                               failure: FlowFailure.dns, dns: FlowDNS.doh)
        XCTAssertEqual(steps(doh), ["Cursor", "节点选择|应用策略", "154|节点", "DoH 解析|失败"])
        XCTAssertEqual(tones(doh).last, .error)
        let core = FlowCoreInfo(rule: "InUser", rulePayload: cursorID, chain: ["节点选择", "154"], closedAt: Date(),
                                failure: FlowFailure.dns, dns: FlowDNS.core)
        XCTAssertEqual(steps(core), ["Cursor", "节点选择|应用策略", "内核解析|失败"])
    }

    func testStrictDirectDNSFlowReadsLikeAnyStrictBlock() {
        let info = FlowCoreInfo(rule: "InUser", rulePayload: cursorID, chain: ["节点选择", "DIRECT"], closedAt: Date(),
                                failure: FlowFailure.strictDirect, dns: FlowDNS.doh)
        XCTAssertEqual(steps(info).last, "已拦截|严格模式")
    }

    // MARK: The wire

    func testEventAndUpdateCarryTheFields() throws {
        let json = #"{"token":1,"port":100,"at":1000,"rule":"InUser","rulePayload":"x","chain":["节点选择","154"],"dns":"doh","dnsAnswered":3,"dnsFailed":1,"closed":true}"#
        let event = try JSONDecoder().decode(CoreEvent.self, from: Data(json.utf8))
        XCTAssertEqual(event.dns, FlowDNS.doh)
        XCTAssertEqual(event.dnsAnswered, 3)
        let update = event.flowUpdate(flowID: UUID())
        XCTAssertEqual(update.dns, FlowDNS.doh)
        XCTAssertEqual(update.dnsAnswered, 3)
        XCTAssertEqual(update.dnsFailed, 1)
        let data = try JSONEncoder.flowLog.encode(update)
        let back = try JSONDecoder.flowLog.decode(FlowUpdate.self, from: data)
        XCTAssertEqual(back, update)
        let info = FlowCoreInfo(update: back, live: nil)
        XCTAssertEqual(info.dns, FlowDNS.doh)
    }

    func testOlderLinesDecodeAsBefore() throws {
        let line = #"{"kind":"update","flowID":"6F1A1C57-3C0E-4E4B-8B2D-0B0F6C9F0A11","timestamp":"2026-10-01T08:00:05Z","rule":"Match","rulePayload":"","chain":["DIRECT"],"closedAt":"2026-10-01T08:00:05Z"}"#
        let update = try JSONDecoder.flowLog.decode(FlowUpdate.self, from: Data(line.utf8))
        XCTAssertNil(update.dns)
        XCTAssertNil(update.dnsAnswered)
        XCTAssertNil(update.dnsFailed)
        XCTAssertNil(FlowCoreInfo(update: update, live: nil).dns)
        let event = try JSONDecoder().decode(CoreEvent.self, from: Data(#"{"token":1,"port":1,"at":1}"#.utf8))
        XCTAssertNil(event.dns)
    }
}
