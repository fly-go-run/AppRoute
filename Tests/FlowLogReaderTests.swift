import XCTest

final class FlowLogReaderTests: XCTestCase {
    private var dir: URL!
    private var log: URL { dir.appendingPathComponent("flows.jsonl") }
    private var rotated: URL { dir.appendingPathComponent("flows.1.jsonl") }

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("AppRouteTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: dir)
    }

    // MARK: helpers

    private func line(_ host: String) throws -> Data {
        let record = FlowRecord(timestamp: Date(), proto: "tcp", signingIdentifier: "t", remoteHostname: host)
        return try JSONEncoder.flowLog.encode(record) + Data([0x0A])
    }

    private func append(_ data: Data, to url: URL) throws {
        if !FileManager.default.fileExists(atPath: url.path) { FileManager.default.createFile(atPath: url.path, contents: nil) }
        let handle = try FileHandle(forWritingTo: url)
        defer { try? handle.close() }
        try handle.seekToEnd()
        try handle.write(contentsOf: data)
    }

    private func poll(_ reader: FlowLogReader) async -> [String] {
        let box = Box()
        await reader.poll { box.hosts += $0.records.compactMap(\.remoteHostname) }
        return box.hosts
    }

    private final class Box: @unchecked Sendable { var hosts: [String] = [] }

    // MARK: scanner

    func testScannerKeepsPartialLineAcrossFeeds() {
        var scanner = LogLineScanner()
        var lines: [String] = []
        let collect: (Data) -> Void = { lines.append(String(decoding: $0, as: UTF8.self)) }
        scanner.feed(Data("a\nb".utf8), collect)
        XCTAssertEqual(lines, ["a"])
        scanner.feed(Data("c\n\nd\n".utf8), collect)
        XCTAssertEqual(lines, ["a", "bc", "d"])
    }

    // MARK: reader

    func testReadsIncrementallyAndHandlesPartialWrite() async throws {
        let reader = FlowLogReader(logFile: log, rotatedFile: rotated)
        let first = await poll(reader)
        XCTAssertTrue(first.isEmpty) // missing file is fine
        try append(try line("a") + line("b"), to: log)
        let second = await poll(reader)
        XCTAssertEqual(second, ["a", "b"])
        let half = try line("c")
        try append(half.prefix(10), to: log)
        let third = await poll(reader)
        XCTAssertTrue(third.isEmpty)
        try append(half.dropFirst(10), to: log)
        let fourth = await poll(reader)
        XCTAssertEqual(fourth, ["c"])
    }

    func testRotationReadsRestOfOldFileThenNewFileOnce() async throws {
        let reader = FlowLogReader(logFile: log, rotatedFile: rotated)
        try append(try line("a") + line("b"), to: log)
        let first = await poll(reader)
        XCTAssertEqual(first, ["a", "b"])
        // Writer appends, then rotates, then starts a new file, all between two polls.
        try append(try line("c"), to: log)
        try FileManager.default.moveItem(at: log, to: rotated)
        try append(try line("d") + line("e"), to: log)
        let second = await poll(reader)
        XCTAssertEqual(second, ["c", "d", "e"])
        try append(try line("f"), to: log)
        let third = await poll(reader)
        XCTAssertEqual(third, ["f"])
    }

    func testRotationOverwritesExistingRotatedFile() async throws {
        let reader = FlowLogReader(logFile: log, rotatedFile: rotated)
        try append(try line("old1"), to: rotated) // stale flows.1.jsonl from an earlier rotation
        try append(try line("a"), to: log)
        _ = await poll(reader)
        try append(try line("b"), to: log)
        try FileManager.default.removeItem(at: rotated)
        try FileManager.default.moveItem(at: log, to: rotated)
        try append(try line("c"), to: log)
        let second = await poll(reader)
        XCTAssertEqual(second, ["b", "c"])
    }

    func testSkipToEndNeverReimportsHistory() async throws {
        let reader = FlowLogReader(logFile: log, rotatedFile: rotated)
        try append(try line("a") + line("b"), to: log)
        _ = await poll(reader)
        try append(try line("c"), to: log)
        await reader.skipToEnd()
        let afterReset = await poll(reader)
        XCTAssertTrue(afterReset.isEmpty)
        try append(try line("d"), to: log)
        let next = await poll(reader)
        XCTAssertEqual(next, ["d"])
    }

    func testSkipToEndThenRotationDoesNotReplayOldFile() async throws {
        let reader = FlowLogReader(logFile: log, rotatedFile: rotated)
        try append(try line("a"), to: log)
        await reader.skipToEnd()
        try FileManager.default.moveItem(at: log, to: rotated)
        try append(try line("b"), to: log)
        let hosts = await poll(reader)
        XCTAssertEqual(hosts, ["b"]) // old file had nothing after the saved offset
    }

    func testLargeBacklogIsDeliveredInBatches() async throws {
        let reader = FlowLogReader(logFile: log, rotatedFile: rotated)
        var data = Data()
        for index in 0..<40_000 { data += try line("host-\(index).example.com") }
        try append(data, to: log)
        let hosts = await poll(reader)
        XCTAssertEqual(hosts.count, 40_000)
        XCTAssertEqual(hosts.first, "host-0.example.com")
        XCTAssertEqual(hosts.last, "host-39999.example.com")
    }

    func testUpdateLinesAreDecodedBesideRecords() async throws {
        let reader = FlowLogReader(logFile: log, rotatedFile: rotated)
        let record = FlowRecord(timestamp: Date(timeIntervalSince1970: 100), proto: "tcp", signingIdentifier: "t", remoteHostname: "a")
        let update = FlowUpdate(flowID: record.id, timestamp: Date(timeIntervalSince1970: 105), rule: "Match", rulePayload: "",
                                chain: ["节点选择", "香港 Reality"], uploadBytes: 1, downloadBytes: 2,
                                closedAt: Date(timeIntervalSince1970: 105))
        try append(try JSONEncoder.flowLog.encode(record) + Data([0x0A]) + JSONEncoder.flowLog.encode(update) + Data([0x0A])
                   + Data("not json\n".utf8), to: log)
        let box = BatchBox()
        await reader.poll { box.batches.append($0) }
        XCTAssertEqual(box.batches.count, 1)
        XCTAssertEqual(box.batches[0].records.map(\.id), [record.id])
        XCTAssertEqual(box.batches[0].updates.map(\.flowID), [record.id])
        XCTAssertEqual(box.batches[0].updates.first?.chain, ["节点选择", "香港 Reality"])
    }

    private final class BatchBox: @unchecked Sendable { var batches: [FlowLogBatch] = [] }
}
