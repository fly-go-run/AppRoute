import XCTest

final class FlowIndexTests: XCTestCase {
    private func record(_ app: String, host: String, at second: Double) -> FlowRecord {
        FlowRecord(timestamp: Date(timeIntervalSince1970: second), proto: "tcp", signingIdentifier: app,
                   executablePath: "/usr/bin/\(app)", remoteHostname: host, remoteEndpoint: "1.1.1.1:443", handling: .core)
    }

    func testAppKeepsItsLatestFiveFlowsNewestFirst() {
        var index = FlowIndex()
        index.apply((0..<8).map { record("curl", host: "h\($0)", at: Double($0)) })
        let curl = index.apps[0]
        XCTAssertEqual(curl.flows, 8)
        XCTAssertEqual(curl.recent.map { $0.record.remoteHostname }, ["h7", "h6", "h5", "h4", "h3"])
        // Across batches too.
        index.apply([record("curl", host: "h8", at: 8)])
        XCTAssertEqual(index.apps[0].recent.first?.record.remoteHostname, "h8")
        XCTAssertEqual(index.apps[0].recent.count, FlowIndex.recentPerApp)
    }

    func testAppRecentSurvivesOtherAppsPushingItOutOfTheGlobalWindow() {
        var index = FlowIndex(recentLimit: 10)
        index.apply((0..<3).map { record("quiet", host: "q\($0)", at: Double($0)) })
        index.apply((0..<50).map { record("chatty", host: "c\($0)", at: 100 + Double($0)) })
        XCTAssertFalse(index.recent.contains { $0.app.key == "/usr/bin/quiet" }, "gone from the global window")
        XCTAssertEqual(index.recent.count, 10)
        let quiet = index.apps.first { $0.id == "/usr/bin/quiet" }
        XCTAssertEqual(quiet?.recent.map { $0.record.remoteHostname }, ["q2", "q1", "q0"])
        XCTAssertEqual(quiet?.flows, 3)
    }

    func testGlobalRecentIsNewestFirstAndAppsSortedByFlowCount() {
        var index = FlowIndex()
        index.apply([record("a", host: "1", at: 1), record("b", host: "2", at: 2), record("b", host: "3", at: 3)])
        XCTAssertEqual(index.recent.map { $0.record.remoteHostname }, ["3", "2", "1"])
        XCTAssertEqual(index.apps.map(\.id), ["/usr/bin/b", "/usr/bin/a"])
        XCTAssertEqual(index.apps[0].processList.map(\.name), ["b"])
    }

    func testConnectionScopeIncludesQuietAppHistoryAndDeduplicatesGlobalRecords() {
        var index = FlowIndex(recentLimit: 2)
        let quiet = record("quiet", host: "quiet.example", at: 1)
        index.apply([quiet])
        index.apply([record("chatty", host: "c1", at: 2), record("chatty", host: "c2", at: 3)])
        let scoped = FlowIndex.connectionEntries(recent: index.recent, apps: index.apps, appKey: quiet.executablePath)
        XCTAssertEqual(scoped.filter { $0.app.key == quiet.executablePath }.map(\.id), [quiet.id])
        XCTAssertEqual(scoped.count, 3)
        let unscoped = FlowIndex.connectionEntries(recent: index.recent, apps: index.apps, appKey: nil)
        XCTAssertEqual(unscoped.count, 2, "clearing scope restores the bounded global history")
        let chatty = FlowIndex.connectionEntries(recent: index.recent, apps: index.apps, appKey: "/usr/bin/chatty")
        XCTAssertEqual(Set(chatty.map(\.id)).count, chatty.count)
        XCTAssertEqual(chatty.count, 2)
    }

    // MARK: Core updates

    private func update(_ record: FlowRecord, rule: String? = nil, chain: [String]? = nil, up: Int64? = nil, down: Int64? = nil,
                        closed: Double? = nil, at second: Double = 10) -> FlowUpdate {
        FlowUpdate(flowID: record.id, timestamp: Date(timeIntervalSince1970: second), rule: rule, rulePayload: rule == nil ? nil : "",
                   chain: chain, uploadBytes: up, downloadBytes: down, closedAt: closed.map(Date.init(timeIntervalSince1970:)))
    }

    func testUpdateAfterItsRecordJoinsIt() {
        var index = FlowIndex()
        let flow = record("curl", host: "a", at: 1)
        index.apply([flow])
        XCTAssertNil(index.updates[flow.id])
        index.apply(updates: [update(flow, rule: "Match", chain: ["节点选择", "香港 Reality"])])
        XCTAssertEqual(index.updates[flow.id]?.chain, ["节点选择", "香港 Reality"])
    }

    func testUpdateInTheSameBatchOrAnEarlierOneJoinsIt() {
        var index = FlowIndex()
        let same = record("curl", host: "same", at: 1)
        index.apply(FlowLogBatch(records: [same], updates: [update(same, rule: "Match")]))
        XCTAssertEqual(index.updates[same.id]?.rule, "Match")

        // An update that arrives before its record (an earlier read) waits as an orphan and joins when the record comes.
        let late = record("curl", host: "late", at: 2)
        index.apply(updates: [update(late, rule: "GeoSite", chain: ["DIRECT"])])
        XCTAssertNil(index.updates[late.id], "no record yet")
        index.apply([late])
        XCTAssertEqual(index.updates[late.id]?.rule, "GeoSite")
        XCTAssertEqual(index.updates[late.id]?.chain, ["DIRECT"])
    }

    /// DNS1: the first event predicts the path, a later one corrects it, and the counters arrive with the end event.
    func testDNSFieldsMergeLatestWins() {
        var index = FlowIndex()
        let flow = record("curl", host: "a", at: 1)
        index.apply([flow])
        var first = update(flow, rule: "InUser", chain: ["节点选择", "154"], at: 2)
        first.dns = FlowDNS.doh
        var fake = update(flow, rule: "InUser", chain: ["节点选择", "154"], at: 3)
        fake.dns = FlowDNS.fake
        var end = update(flow, up: 100, down: 300, closed: 9, at: 9)
        end.dnsAnswered = 4
        end.dnsFailed = 1
        index.apply(updates: [first])
        XCTAssertEqual(index.updates[flow.id]?.dns, FlowDNS.doh)
        index.apply(updates: [fake])
        XCTAssertEqual(index.updates[flow.id]?.dns, FlowDNS.fake, "a later path replaces the predicted one")
        index.apply(updates: [end])
        let merged = index.updates[flow.id]
        XCTAssertEqual(merged?.dns, FlowDNS.fake, "an end event without a path keeps it")
        XCTAssertEqual(merged?.dnsAnswered, 4)
        XCTAssertEqual(merged?.dnsFailed, 1)
    }

    func testUpdatesOfOneFlowMerge() {
        var index = FlowIndex()
        let flow = record("curl", host: "a", at: 1)
        index.apply([flow])
        index.apply(updates: [update(flow, rule: "InUser", chain: ["AI", "美国 洛杉矶"], at: 5)])
        index.apply(updates: [update(flow, up: 10, down: 20, closed: 9, at: 9)])
        let merged = index.updates[flow.id]
        XCTAssertEqual(merged?.rule, "InUser", "the closing update does not erase what the first one knew")
        XCTAssertEqual(merged?.chain, ["AI", "美国 洛杉矶"])
        XCTAssertEqual(merged?.uploadBytes, 10)
        XCTAssertEqual(merged?.closedAt, Date(timeIntervalSince1970: 9))
        XCTAssertEqual(merged?.timestamp, Date(timeIntervalSince1970: 9))
    }

    func testPolicyChangedSurvivesTheCoreEndEvent() {
        var index = FlowIndex()
        let flow = record("curl", host: "a", at: 1)
        index.apply([flow])
        index.apply(updates: [update(flow, rule: "InUser", chain: ["AI", "美国 洛杉矶"], at: 2)])
        var cut = update(flow, closed: 5, at: 5)
        cut.reason = FlowReason.policyChanged
        index.apply(updates: [cut])
        // The core reports the end after the extension cut the flow; its event carries no reason.
        index.apply(updates: [update(flow, up: 10, down: 20, closed: 6, at: 6)])
        let merged = index.updates[flow.id]
        XCTAssertEqual(merged?.reason, FlowReason.policyChanged)
        XCTAssertEqual(merged?.rule, "InUser")
        XCTAssertEqual(merged?.uploadBytes, 10)
        let outcome = FlowOutcome.make(record: flow, update: merged)
        XCTAssertEqual(outcome.text, "已断开")
        XCTAssertEqual(outcome.detail, "应用策略已更改")
        XCTAssertEqual(outcome.group, .proxy)
    }

    func testPolicyChangedWithoutARuleIsNotAFailure() {
        var index = FlowIndex()
        let flow = record("curl", host: "a", at: 1)
        index.apply([flow])
        // Cut before the core reported a rule: only the closing time and the reason, then the core's empty end event.
        var cut = update(flow, closed: 2, at: 2)
        cut.reason = FlowReason.policyChanged
        index.apply(updates: [cut, update(flow, up: 0, down: 0, closed: 3, at: 3)])
        let outcome = FlowOutcome.make(record: flow, update: index.updates[flow.id])
        XCTAssertEqual(outcome.text, "已断开")
        XCTAssertEqual(outcome.emphasis, .secondary)
    }

    func testOrphanBufferIsBoundedAndDropsTheOldestFirst() {
        var index = FlowIndex()
        let flows = (0..<(FlowIndex.orphanLimit + 10)).map { record("curl", host: "h\($0)", at: Double($0)) }
        index.apply(updates: flows.map { update($0, rule: "Match") })
        index.apply(flows)
        XCTAssertNil(index.updates[flows[0].id], "the oldest orphan was dropped")
        XCTAssertNil(index.updates[flows[9].id])
        XCTAssertNotNil(index.updates[flows[10].id])
        XCTAssertNotNil(index.updates[flows.last!.id])
        XCTAssertEqual(index.updates.count, FlowIndex.orphanLimit)
    }

    func testAppHistoryKeepsUpdatesUntilBothHistoryWindowsEvictTheFlow() {
        var index = FlowIndex(recentLimit: 2)
        let old = record("curl", host: "old", at: 1)
        index.apply([old])
        index.apply(updates: [update(old, rule: "Match")])
        index.apply([record("curl", host: "b", at: 2), record("curl", host: "c", at: 3)])
        XCTAssertEqual(index.updates[old.id]?.rule, "Match", "app history still shows this flow")
        index.apply(updates: [update(old, chain: ["DIRECT"], closed: 4, at: 4)])
        XCTAssertEqual(index.updates[old.id]?.chain, ["DIRECT"], "late outcomes join retained app history")
        index.apply((4...7).map { record("curl", host: "h\($0)", at: Double($0)) })
        XCTAssertNil(index.updates[old.id], "both bounded history windows have evicted it")
    }
}
