import XCTest

/// The off-main aggregation publishes what `FlowIndex` would have produced on the main actor.
final class FlowIndexerTests: XCTestCase {
    private var dir: URL!
    private var log: URL { dir.appendingPathComponent("flows.jsonl") }
    private var rotated: URL { dir.appendingPathComponent("flows.1.jsonl") }

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("AppRouteTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws { try? FileManager.default.removeItem(at: dir) }

    private final class Box: @unchecked Sendable { var snapshots: [FlowIndexer.Snapshot] = [] }

    private func record(_ app: String, host: String, at second: Double) -> FlowRecord {
        FlowRecord(timestamp: Date(timeIntervalSince1970: second), proto: "tcp", signingIdentifier: app,
                   executablePath: "/usr/bin/\(app)", remoteHostname: host, remoteEndpoint: "1.1.1.1:443", handling: .core)
    }

    private func append(_ lines: [Data]) throws {
        if !FileManager.default.fileExists(atPath: log.path) { FileManager.default.createFile(atPath: log.path, contents: nil) }
        let handle = try FileHandle(forWritingTo: log)
        defer { try? handle.close() }
        try handle.seekToEnd()
        for line in lines { try handle.write(contentsOf: line + Data([0x0A])) }
    }

    private func poll(_ indexer: FlowIndexer) async -> [FlowIndexer.Snapshot] {
        let box = Box()
        await indexer.poll { box.snapshots.append($0) }
        return box.snapshots
    }

    func testPublishesOneSnapshotEqualToTheMainActorAggregation() async throws {
        let records = (0..<12).map { record(["curl", "node", "git"][$0 % 3], host: "h\($0)", at: Double($0)) }
        let update = FlowUpdate(flowID: records[11].id, timestamp: Date(timeIntervalSince1970: 20), rule: "Match", rulePayload: "",
                                chain: ["节点选择", "香港"])
        try append(try records.map { try JSONEncoder.flowLog.encode($0) } + [JSONEncoder.flowLog.encode(update)])

        var expected = FlowIndex()
        expected.apply(FlowLogBatch(records: records, updates: [update]))

        let indexer = FlowIndexer(reader: FlowLogReader(logFile: log, rotatedFile: rotated))
        let snapshots = await poll(indexer)
        XCTAssertEqual(snapshots.count, 1, "a small log is one batch: one publish at the end of the read")
        let snapshot = try XCTUnwrap(snapshots.first)
        XCTAssertEqual(snapshot.recent?.map(\.id), expected.recent.map(\.id))
        XCTAssertEqual(snapshot.apps?.map(\.id), expected.apps.map(\.id))
        XCTAssertEqual(snapshot.apps?.map(\.flows), expected.apps.map(\.flows))
        XCTAssertEqual(snapshot.apps?.map { $0.recent.map(\.id) }, expected.apps.map { $0.recent.map(\.id) })
        XCTAssertEqual(snapshot.updates, expected.updates)
        XCTAssertEqual(snapshot.updates[records[11].id]?.chain, ["节点选择", "香港"])
    }

    func testUpdatesAloneLeaveTheListsAndNothingNewPublishesNothing() async throws {
        let first = record("curl", host: "a", at: 1)
        try append([try JSONEncoder.flowLog.encode(first)])
        let indexer = FlowIndexer(reader: FlowLogReader(logFile: log, rotatedFile: rotated))
        let initial = await poll(indexer)
        XCTAssertNotNil(initial.first?.recent)

        let quiet = await poll(indexer)
        XCTAssertTrue(quiet.isEmpty)

        let update = FlowUpdate(flowID: first.id, timestamp: Date(timeIntervalSince1970: 3), closedAt: Date(timeIntervalSince1970: 4))
        try append([try JSONEncoder.flowLog.encode(update)])
        let later = await poll(indexer)
        let snapshot = try XCTUnwrap(later.first)
        XCTAssertNil(snapshot.recent)
        XCTAssertNil(snapshot.apps)
        XCTAssertEqual(snapshot.updates[first.id]?.closedAt, Date(timeIntervalSince1970: 4))
    }

    func testLaterPollKeepsAggregatingOnTheSameIndex() async throws {
        try append([try JSONEncoder.flowLog.encode(record("curl", host: "a", at: 1))])
        let indexer = FlowIndexer(reader: FlowLogReader(logFile: log, rotatedFile: rotated))
        _ = await poll(indexer)
        try append([try JSONEncoder.flowLog.encode(record("curl", host: "b", at: 2)),
                    try JSONEncoder.flowLog.encode(record("git", host: "c", at: 3))])
        let snapshots = await poll(indexer)
        let snapshot = try XCTUnwrap(snapshots.first)
        XCTAssertEqual(snapshot.recent?.map { $0.record.remoteHostname }, ["c", "b", "a"])
        XCTAssertEqual(snapshot.apps?.map(\.id), ["/usr/bin/curl", "/usr/bin/git"])
        XCTAssertEqual(snapshot.apps?.map(\.flows), [2, 1])
    }
}
