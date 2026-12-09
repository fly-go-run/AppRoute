import XCTest

final class LiveConnectionsTests: XCTestCase {
    private static let json = """
    {"downloadTotal":123,"uploadTotal":45,"memory":1,"connections":[
      {"id":"a","metadata":{"network":"tcp","type":"Tunnel","sourceIP":"127.0.0.1","sourcePort":"40123","destinationIP":"160.79.104.10","destinationPort":"443","host":"api.anthropic.com","process":"node","processPath":"/x/node","inboundUser":"com.todesktop"},
       "upload":123,"download":456,"start":"2026-10-07T10:00:00.123456789+08:00","chains":["美国 洛杉矶","AI","AI · 可回退"],"rule":"InUser","rulePayload":"com.todesktop"},
      {"id":"b","metadata":{"sourcePort":40124,"destinationIP":"1.1.1.1","destinationPort":"443","host":""},
       "upload":1,"download":2,"start":"2026-10-07T02:00:00Z","chains":["DIRECT"],"rule":"Match","rulePayload":""}
    ]}
    """

    private func decode() throws -> ConnectionsResponse {
        try JSONDecoder().decode(ConnectionsResponse.self, from: Data(Self.json.utf8))
    }

    private func record(port: UInt16?, host: String? = "api.anthropic.com", endpoint: String? = "160.79.104.10:443") -> FlowRecord {
        FlowRecord(timestamp: Date(), proto: "tcp", signingIdentifier: "node", remoteHostname: host, remoteEndpoint: endpoint,
                   handling: .core, coreSourcePort: port)
    }

    func testDecodesTheControllerResponse() throws {
        let response = try decode()
        XCTAssertEqual(response.connections.count, 2)
        let first = response.connections[0]
        XCTAssertEqual(first.metadata.sourcePort, "40123", "ports are strings")
        XCTAssertEqual(first.metadata.host, "api.anthropic.com")
        XCTAssertEqual(first.upload, 123)
        XCTAssertEqual(first.download, 456)
        XCTAssertEqual(first.chains, ["美国 洛杉矶", "AI", "AI · 可回退"])
        XCTAssertEqual(first.rule, "InUser")
        XCTAssertEqual(response.connections[1].metadata.sourcePort, "40124", "a numeric port is accepted too")
        XCTAssertEqual(try JSONDecoder().decode(ConnectionsResponse.self, from: Data("{}".utf8)).connections, [])
    }

    func testStartDateParsesNanosecondsAndPlainSeconds() throws {
        let response = try decode()
        let nanos = try XCTUnwrap(response.connections[0].startDate)
        XCTAssertEqual(nanos.timeIntervalSince1970, 1_791_338_400, accuracy: 1) // 2026-10-07T02:00:00Z
        XCTAssertEqual(response.connections[1].startDate?.timeIntervalSince1970 ?? 0, 1_791_338_400, accuracy: 1)
        XCTAssertNil(LiveConnectionEntry(start: "yesterday").startDate)
    }

    func testStartDateVariantsAndDecodeTimeParsing() throws {
        let utc = 1_791_338_400.0 // 2026-10-07T02:00:00Z
        for text in ["2026-10-07T02:00:00Z", "2026-10-07T10:00:00+08:00", "2026-10-07T10:00:00.000+08:00",
                     "2026-10-07T10:00:00.000000000+08:00", "2026-10-07T10:00:00.123456789012+08:00"] {
            let date = try XCTUnwrap(LiveConnectionEntry(start: text).startDate, text)
            XCTAssertEqual(date.timeIntervalSince1970, utc, accuracy: 1, text)
        }
        let millis = try XCTUnwrap(LiveConnectionEntry(start: "2026-10-07T02:00:00.5Z").startDate)
        XCTAssertEqual(millis.timeIntervalSince1970, utc + 0.5, accuracy: 0.001)
        for text in ["", "yesterday", "2026-10-07", "2026-10-07T02:00:00.", "2026-10-07T02:00:00.Z"] {
            XCTAssertNil(LiveConnectionEntry(start: text).startDate, text)
        }
        XCTAssertNil(LiveConnectionEntry(start: nil).startDate)
        // The decoder parses once; the date does not depend on when `startDate` is read.
        let decoded = try decode().connections[0]
        XCTAssertEqual(decoded.startDate, LiveConnectionEntry(start: decoded.start).startDate)
        let missing = try JSONDecoder().decode(LiveConnectionEntry.self, from: Data(#"{"id":"x"}"#.utf8))
        XCTAssertNil(missing.start)
        XCTAssertNil(missing.startDate)
    }

    func testJoinByCoreSourcePortNormalisesTheChain() throws {
        let flow = record(port: 40123)
        let snapshot = LiveTraffic.join(records: [flow], connections: try decode().connections, fetchedAt: Date(timeIntervalSince1970: 5))
        let live = try XCTUnwrap(snapshot.byFlow[flow.id])
        XCTAssertEqual(live.upload, 123)
        XCTAssertEqual(live.download, 456)
        XCTAssertEqual(live.chain, ["AI · 可回退", "AI", "美国 洛杉矶"], "outermost first, like the log")
        XCTAssertEqual(live.rule, "InUser")
        XCTAssertEqual(live.rulePayload, "com.todesktop")
        XCTAssertTrue(snapshot.isKnown)
        XCTAssertEqual(snapshot.fetchedAt, Date(timeIntervalSince1970: 5))
    }

    func testJoinIgnoresFlowsWithoutAPortOrWithAnotherHost() throws {
        let connections = try decode().connections
        let noPort = record(port: nil)
        let unknownPort = record(port: 40999)
        let recycled = record(port: 40123, host: "other.example.com", endpoint: "9.9.9.9:443")
        let snapshot = LiveTraffic.join(records: [noPort, unknownPort, recycled], connections: connections, fetchedAt: Date())
        XCTAssertTrue(snapshot.byFlow.isEmpty)
        XCTAssertTrue(snapshot.isKnown, "an empty result of a successful poll still says what has ended")
    }

    func testHostOrDestinationIPIsEnough() throws {
        let connections = try decode().connections
        // Same host, other address (the app resolved differently): still the same connection.
        XCTAssertTrue(LiveTraffic.agrees(record(port: 40123, endpoint: "9.9.9.9:443"), connections[0].metadata))
        // No hostname in the log: the IP decides.
        XCTAssertTrue(LiveTraffic.agrees(record(port: 40123, host: nil), connections[0].metadata))
        XCTAssertFalse(LiveTraffic.agrees(record(port: 40123, host: nil, endpoint: "9.9.9.9:443"), connections[0].metadata))
        // Nothing to compare: accept, the port is unique anyway.
        XCTAssertTrue(LiveTraffic.agrees(record(port: 40123, host: nil, endpoint: nil), connections[0].metadata))
        // Hostname differs only in case.
        XCTAssertTrue(LiveTraffic.agrees(record(port: 40123, host: "API.Anthropic.com"), connections[0].metadata))
    }

    func testEndpointParsing() {
        XCTAssertEqual(LiveTraffic.endpointHost("1.2.3.4:443"), "1.2.3.4")
        XCTAssertEqual(LiveTraffic.endpointHost("[::1]:443"), "::1")
        XCTAssertEqual(LiveTraffic.endpointPort("1.2.3.4:443"), "443")
        XCTAssertNil(LiveTraffic.endpointHost("nonsense"))
        XCTAssertNil(LiveTraffic.endpointHost(nil))
    }

    // MARK: Rows

    func testRowsJoinUpdatesAndLiveTraffic() throws {
        let live = record(port: 40123)
        let ended = record(port: 40500, host: "ended.example.com", endpoint: "5.5.5.5:443")
        var liveRecord = live
        liveRecord.executablePath = "/usr/bin/node"
        var endedRecord = ended
        endedRecord.executablePath = "/usr/bin/node"
        let entries = [liveRecord, endedRecord].map { FlowIndex.Entry(record: $0, app: AppIdentity(record: $0, home: "/Users/x")) }
        let updates = [endedRecord.id: FlowUpdate(flowID: endedRecord.id, timestamp: endedRecord.timestamp, rule: "Match", rulePayload: "",
                                                  chain: ["节点选择", "香港 Reality"], uploadBytes: 10, downloadBytes: 90,
                                                  closedAt: endedRecord.timestamp.addingTimeInterval(7))]
        let snapshot = LiveTraffic.join(records: [liveRecord, endedRecord], connections: try decode().connections,
                                        fetchedAt: liveRecord.timestamp.addingTimeInterval(30))
        let rows = ConnectionRows.make(entries: entries, updates: updates, snapshot: snapshot)

        XCTAssertTrue(rows[0].isActive)
        XCTAssertEqual(rows[0].trafficBytes, 123 + 456)
        XCTAssertEqual(rows[0].outcome.text, "美国 洛杉矶", "the live chain stands in until the extension's update arrives")
        XCTAssertNotNil(rows[0].duration)
        XCTAssertFalse(rows[0].isEnded)

        XCTAssertFalse(rows[1].isActive)
        XCTAssertEqual(rows[1].trafficBytes, 100)
        XCTAssertEqual(rows[1].duration, 7)
        XCTAssertEqual(rows[1].outcome.text, "香港 Reality")
        XCTAssertTrue(rows[1].isEnded)
    }

    /// The 应用 page's 最近连接 is built like the 连接 rows: an open proxied flow with live chain info names its node there too,
    /// where the update-only outcome could say no more than 代理.
    func testAnAppsRecentConnectionsNameTheNodeOfAnOpenFlow() throws {
        var flow = record(port: 40123)
        flow.executablePath = "/usr/bin/node"
        var index = FlowIndex()
        index.apply([flow])
        let stat = try XCTUnwrap(index.apps.first)
        let snapshot = LiveTraffic.join(records: [flow], connections: try decode().connections, fetchedAt: Date())

        let recent = ConnectionRows.recentRows(of: stat, updates: index.updates, snapshot: snapshot)
        let connections = ConnectionRows.make(entries: FlowIndex.connectionEntries(recent: index.recent, apps: index.apps, appKey: stat.id), updates: index.updates, snapshot: snapshot)
        XCTAssertEqual(recent.map { $0.outcome.text }, ["美国 洛杉矶"])
        XCTAssertEqual(recent.map { $0.outcome }, connections.map { $0.outcome }, "one flow reads the same in both lists")
        XCTAssertEqual(FlowOutcome.make(record: flow, update: nil).text, "代理", "without live data the node is unknown")
        // No poll yet (or the proxy is stopped): the same fallback 连接 shows.
        XCTAssertEqual(ConnectionRows.recentRows(of: stat, updates: index.updates, snapshot: .empty).map { $0.outcome.text }, ["代理"])
    }

    func testAClosedFlowIsNeverLiveEvenIfItsPortIsListedAgain() throws {
        let flow = record(port: 40123)
        let entry = FlowIndex.Entry(record: flow, app: AppIdentity(record: flow, home: "/Users/x"))
        let closing = FlowUpdate(flowID: flow.id, timestamp: flow.timestamp, rule: "Match", rulePayload: "",
                                 chain: ["节点选择", "香港 Reality"], closedAt: flow.timestamp.addingTimeInterval(3))
        let snapshot = LiveTraffic.join(records: [flow], connections: try decode().connections, fetchedAt: Date())
        XCTAssertNotNil(snapshot.byFlow[flow.id], "the port was recycled by a new connection")
        let row = ConnectionRows.make(entries: [entry], updates: [flow.id: closing], snapshot: snapshot)[0]
        XCTAssertFalse(row.isActive)
        XCTAssertEqual(row.duration, 3)
        XCTAssertEqual(row.outcome.text, "香港 Reality", "the recorded chain, not the new connection's")
        XCTAssertTrue(row.isEnded)
    }

    func testFilteringAndSearch() {
        func entry(_ host: String, handling: FlowHandling, reason: String? = nil, app: String = "curl") -> FlowIndex.Entry {
            let record = FlowRecord(timestamp: Date(), proto: "tcp", signingIdentifier: app, executablePath: "/usr/bin/\(app)",
                                    remoteHostname: host, remoteEndpoint: "1.1.1.1:443", handling: handling, reason: reason)
            return FlowIndex.Entry(record: record, app: AppIdentity(record: record, home: "/Users/x"))
        }
        let entries = [entry("a.test", handling: .core), entry("b.test", handling: .direct),
                       entry("c.test", handling: .rejected, reason: FlowReason.blocked, app: "wget")]
        let proxyRecord = entries[0].record
        let updates = [proxyRecord.id: FlowUpdate(flowID: proxyRecord.id, timestamp: Date(), rule: "Match", rulePayload: "",
                                                  chain: ["节点选择", "香港 Reality"])]
        let rows = ConnectionRows.make(entries: entries, updates: updates, snapshot: .empty)
        func hosts(_ rows: [ConnectionRow]) -> [String?] { rows.map(\.record.remoteHostname) }

        XCTAssertEqual(hosts(ConnectionRows.filter(rows, filter: .proxy)), ["a.test"])
        XCTAssertEqual(hosts(ConnectionRows.filter(rows, filter: .direct)), ["b.test"])
        XCTAssertEqual(hosts(ConnectionRows.filter(rows, filter: .blocked)), ["c.test"])
        XCTAssertEqual(hosts(ConnectionRows.filter(rows, appKey: "/usr/bin/wget")), ["c.test"])
        XCTAssertEqual(hosts(ConnectionRows.filter(rows, query: "wget")), ["c.test"], "search matches the app")
        XCTAssertEqual(hosts(ConnectionRows.filter(rows, query: "b.test")), ["b.test"], "and the host")
        XCTAssertEqual(hosts(ConnectionRows.filter(rows, query: "香港")), ["a.test"], "and the node")
        XCTAssertEqual(hosts(ConnectionRows.filter(rows, activeOnly: true)), [])
        XCTAssertEqual(rows.count, 3)
    }

    /// An IP-only flow whose host the core sniffed: the host is the row's primary text (the IP secondary), search finds
    /// it, and 添加规则 offers it; a flow without a sniffed host and without a name offers nothing.
    func testSniffedHostIsTheTargetTheSearchKeyAndTheRuleHost() {
        let ipOnly = FlowRecord(timestamp: Date(), proto: "tcp", signingIdentifier: "curl", executablePath: "/usr/bin/curl",
                                remoteHostname: nil, remoteEndpoint: "93.184.216.34:443", handling: .core)
        let bare = FlowRecord(timestamp: Date(), proto: "tcp", signingIdentifier: "curl", executablePath: "/usr/bin/curl",
                              remoteHostname: nil, remoteEndpoint: "1.1.1.1:443", handling: .core)
        let named = FlowRecord(timestamp: Date(), proto: "tcp", signingIdentifier: "curl", executablePath: "/usr/bin/curl",
                               remoteHostname: "github.com", remoteEndpoint: "20.205.243.166:443", handling: .core)
        let entries = [ipOnly, bare, named].map { FlowIndex.Entry(record: $0, app: AppIdentity(record: $0, home: "/Users/x")) }
        func update(_ record: FlowRecord, host: String?) -> FlowUpdate {
            FlowUpdate(flowID: record.id, timestamp: Date(), rule: "Match", rulePayload: "", chain: ["DIRECT"], effectiveHost: host)
        }
        let rows = ConnectionRows.make(entries: entries, updates: [ipOnly.id: update(ipOnly, host: "example.com"),
                                                                    named.id: update(named, host: "other.example")], snapshot: .empty)

        let target = rows[0].target
        XCTAssertEqual(target.text, "example.com")
        XCTAssertTrue(target.isHostname)
        XCTAssertEqual(target.secondary, "93.184.216.34")
        XCTAssertEqual(rows[0].ruleHost, "example.com")
        XCTAssertEqual(ConnectionRows.filter(rows, query: "example.com").map(\.id), [ipOnly.id], "search matches the sniffed host")
        XCTAssertEqual(ConnectionRows.filter(rows, query: "93.184").map(\.id), [ipOnly.id], "and still the address")

        XCTAssertEqual(rows[1].target.text, "1.1.1.1:443")
        XCTAssertFalse(rows[1].target.isHostname)
        XCTAssertNil(rows[1].ruleHost)

        XCTAssertEqual(rows[2].target.text, "github.com", "the name the app used wins")
        XCTAssertNil(rows[2].target.secondary)
        XCTAssertEqual(rows[2].ruleHost, "github.com")
    }

    /// A blocked or failed connection never carried anything: `—` for duration and traffic, not `0 秒` or the bytes of
    /// a rejected attempt.
    func testBlockedAndFailedRowsHaveNoDurationOrTraffic() {
        let now = Date()
        func row(handling: FlowHandling, reason: String?, failure: String? = nil, chain: [String]? = nil) -> ConnectionRow {
            let record = FlowRecord(timestamp: now, proto: "tcp", signingIdentifier: "curl", executablePath: "/usr/bin/curl",
                                    remoteHostname: "x.test", remoteEndpoint: "1.1.1.1:443", handling: handling, reason: reason)
            let entry = FlowIndex.Entry(record: record, app: AppIdentity(record: record, home: "/Users/x"))
            let update = FlowUpdate(flowID: record.id, timestamp: now, rule: "InUser", rulePayload: "curl", chain: chain, uploadBytes: 40,
                                    downloadBytes: 0, closedAt: now, failure: failure)
            return ConnectionRows.make(entries: [entry], updates: [record.id: update], snapshot: .empty)[0]
        }
        let blocked = [row(handling: .rejected, reason: FlowReason.strict),
                       row(handling: .core, reason: nil, failure: FlowFailure.timeout, chain: ["AI", "HK"]),
                       row(handling: .core, reason: nil, failure: FlowFailure.quicBlocked, chain: ["AI", "HK"])]
        for item in blocked {
            XCTAssertNil(item.durationText, item.outcome.text)
            XCTAssertNil(item.trafficText, item.outcome.text)
        }
        let carried = row(handling: .core, reason: nil, chain: ["AI", "HK"])
        XCTAssertEqual(carried.durationText, "0 秒", "a connection that carried data keeps its real figures")
        XCTAssertEqual(carried.trafficBytes, 40)
    }

    func testCopyLinesJoinTheSelectedRowsAndSkipWhatIsMissing() {
        func entry(_ host: String?, _ endpoint: String?) -> FlowIndex.Entry {
            let record = FlowRecord(timestamp: Date(), proto: "tcp", signingIdentifier: "curl", executablePath: "/usr/bin/curl",
                                    remoteHostname: host, remoteEndpoint: endpoint, handling: .direct)
            return FlowIndex.Entry(record: record, app: AppIdentity(record: record, home: "/Users/x"))
        }
        let rows = ConnectionRows.make(entries: [entry("a.test", "1.1.1.1:443"), entry(nil, "2.2.2.2:80"), entry("a.test", "3.3.3.3:443")],
                                       updates: [:], snapshot: .empty)
        XCTAssertEqual(ConnectionRows.hostLines(rows), "a.test", "no host for the IP-only row, no duplicate for the repeat")
        XCTAssertEqual(ConnectionRows.endpointLines(rows), "1.1.1.1:443\n2.2.2.2:80\n3.3.3.3:443")
        XCTAssertNil(ConnectionRows.hostLines([rows[1]]), "the menu item is hidden for a row without a host")
        XCTAssertNil(ConnectionRows.hostLines([]))
    }

    private func failureRow(time: TimeInterval, app: String = "curl", endpoint: String = "1.1.1.1:443", proto: String = "tcp",
                            handling: FlowHandling = .core, reason: String? = nil, failure: String? = FlowFailure.timeout,
                            chain: [String] = ["AI", "HK"]) -> ConnectionRow {
        let record = FlowRecord(timestamp: Date(timeIntervalSince1970: time), proto: proto, signingIdentifier: app,
                                executablePath: "/usr/bin/\(app)", remoteHostname: "a.test", remoteEndpoint: endpoint,
                                handling: handling, reason: reason)
        let entry = FlowIndex.Entry(record: record, app: AppIdentity(record: record, home: "/Users/x"))
        let update = FlowUpdate(flowID: record.id, timestamp: record.timestamp, rule: "Match", rulePayload: "", chain: chain,
                                closedAt: record.timestamp, failure: failure)
        return ConnectionRows.make(entries: [entry], updates: [record.id: update], snapshot: .empty)[0]
    }

    func testFailureCoalescingKeepsOriginalRecordsAndUsesTheNewestInspector() {
        let old = failureRow(time: 10)
        let latest = failureRow(time: 20)
        let success = failureRow(time: 30, failure: nil)
        let rows = [old, latest, success]
        let grouped = ConnectionRows.coalesceFailures(rows, enabled: true)
        XCTAssertEqual(grouped.rows.map(\.id), [latest.id, success.id])
        XCTAssertEqual(grouped.members[latest.id]?.map(\.id), [latest.id, old.id])
        XCTAssertEqual(grouped.rows.first?.record, latest.record, "the inspector must show an original flow, not synthetic data")
        let unmerged = ConnectionRows.coalesceFailures(rows, enabled: false)
        XCTAssertEqual(unmerged.rows.map(\.id), rows.map(\.id))
        XCTAssertTrue(unmerged.members.isEmpty)
        XCTAssertEqual(rows.count, 3, "the backing records are never deleted")
    }

    func testCoalescingNeverCombinesDifferentAppsDestinationsTransportsRoutesOrReasons() {
        let rows = [failureRow(time: 1), failureRow(time: 2, app: "wget"), failureRow(time: 3, endpoint: "2.2.2.2:443"),
                    failureRow(time: 4, proto: "udp"), failureRow(time: 5, chain: ["AI", "US"]),
                    failureRow(time: 6, failure: FlowFailure.refused)]
        let grouped = ConnectionRows.coalesceFailures(rows, enabled: true)
        XCTAssertEqual(grouped.rows.map(\.id), rows.map(\.id))
        XCTAssertTrue(grouped.members.isEmpty)
        XCTAssertEqual(ConnectionRows.failureSummary(rows), .init(count: 6, appCount: 2))
    }

    func testIntentionalBlocksDoNotEnterTheFailureSummaryOrCoalescing() {
        let rows = [failureRow(time: 1, proto: "udp", failure: FlowFailure.quicBlocked),
                    failureRow(time: 2, proto: "udp", failure: FlowFailure.quicBlocked),
                    failureRow(time: 3, handling: .rejected, reason: FlowReason.blocked),
                    failureRow(time: 4, handling: .rejected, reason: FlowReason.strict),
                    failureRow(time: 5, failure: FlowFailure.strictDirect, chain: ["AI", "DIRECT"]),
                    failureRow(time: 6, failure: FlowFailure.rejected, chain: ["REJECT"])]
        XCTAssertEqual(ConnectionRows.failureSummary(rows), .init(count: 0, appCount: 0))
        let grouped = ConnectionRows.coalesceFailures(rows, enabled: true)
        XCTAssertEqual(grouped.rows.map(\.id), rows.map(\.id))
        XCTAssertTrue(grouped.members.isEmpty)
        XCTAssertTrue(rows.allSatisfy { $0.failureDiagnosis == nil })
    }

    func testLegacyFailuresAreCountedAsRecordsWithAnUnknownCause() {
        let flow = record(port: nil)
        let entry = FlowIndex.Entry(record: flow, app: AppIdentity(record: flow, home: "/Users/x"))
        let update = FlowUpdate(flowID: flow.id, timestamp: flow.timestamp, closedAt: flow.timestamp)
        let rows = ConnectionRows.make(entries: [entry], updates: [flow.id: update], snapshot: .empty)
        XCTAssertEqual(ConnectionRows.failureSummary(rows), .init(count: 1, appCount: 1, unclassifiedCount: 1))
        XCTAssertEqual(rows.first?.failureDiagnosis?.phase, "未记录")
    }
}
