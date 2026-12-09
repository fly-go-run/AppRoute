import XCTest

/// PERF9-A: reading a large backlog in summary mode leaves the `FlowIndex` exactly as replaying every record would.
final class FlowLogDigestTests: XCTestCase {
    private var dir: URL!
    private var log: URL { dir.appendingPathComponent("flows.jsonl") }
    private var rotated: URL { dir.appendingPathComponent("flows.1.jsonl") }

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("AppRouteTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws { try? FileManager.default.removeItem(at: dir) }

    // MARK: helpers

    private static let limit = 100
    private final class Box: @unchecked Sendable { var batches: [FlowLogBatch] = [] }

    /// One reader and the index it feeds, the way `FlowIndexer` does; `summary` picks the launch path.
    private final class Replay {
        let reader: FlowLogReader
        var index = FlowIndex(recentLimit: FlowLogDigestTests.limit)
        var batches = 0
        var records = 0

        init(log: URL, rotated: URL, summary: Bool) {
            let policy = FlowLogReader.BacklogPolicy(thresholdBytes: 1, recentLimit: FlowLogDigestTests.limit, recentPerApp: FlowIndex.recentPerApp)
            reader = FlowLogReader(logFile: log, rotatedFile: rotated, backlog: summary ? policy : nil)
        }

        func poll() async {
            let box = Box()
            await reader.poll { box.batches.append($0) }
            for batch in box.batches {
                index.apply(batch)
                batches += 1
                records += batch.records.count
            }
        }
    }

    private func write(_ lines: [Data], terminated: Bool = true, to url: URL) throws {
        var data = SyntheticFlowLog.joined(lines)
        if !terminated { data.removeLast() }
        if !FileManager.default.fileExists(atPath: url.path) { FileManager.default.createFile(atPath: url.path, contents: nil) }
        let handle = try FileHandle(forWritingTo: url)
        defer { try? handle.close() }
        try handle.seekToEnd()
        try handle.write(contentsOf: data)
    }

    private func assertSame(_ expected: FlowIndex, _ actual: FlowIndex, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(actual.recent.map(\.record), expected.recent.map(\.record), "global recent", file: file, line: line)
        XCTAssertEqual(actual.recent.map(\.app.key), expected.recent.map(\.app.key), file: file, line: line)
        XCTAssertEqual(actual.apps.count, expected.apps.count, file: file, line: line)
        let byID = Dictionary(uniqueKeysWithValues: actual.apps.map { ($0.id, $0) })
        for app in expected.apps {
            guard let other = byID[app.id] else { XCTFail("missing app \(app.id)", file: file, line: line); continue }
            XCTAssertEqual(other.flows, app.flows, app.id, file: file, line: line)
            XCTAssertEqual(other.processes, app.processes, app.id, file: file, line: line)
            XCTAssertEqual(other.identity, app.identity, app.id, file: file, line: line)
            XCTAssertEqual(other.recent.map(\.record), app.recent.map(\.record), "recent of \(app.id)", file: file, line: line)
        }
        XCTAssertEqual(actual.apps.map(\.id), expected.apps.map(\.id), "app order", file: file, line: line)
        XCTAssertEqual(actual.updates, expected.updates, "updates", file: file, line: line)
    }

    // MARK: equivalence

    func testSummaryReplayEqualsRecordByRecordReplay() async throws {
        let lines = try SyntheticFlowLog.lines(bytes: 1_500_000)
        try write(lines, to: log)
        let reference = Replay(log: log, rotated: rotated, summary: false)
        let summary = Replay(log: log, rotated: rotated, summary: true)
        await reference.poll()
        await summary.poll()
        XCTAssertGreaterThan(reference.records, 2_000)
        XCTAssertEqual(summary.batches, 1)
        XCTAssertLessThan(summary.records, 1_000, "only the flows the index keeps are decoded")
        XCTAssertEqual(reference.index.apps.count, 170)
        XCTAssertTrue(reference.index.apps.contains { $0.identity.signed != nil }, "the log includes the unsigned-then-signed upgrade")
        XCTAssertTrue(reference.index.updates.count > 20)
        assertSame(reference.index, summary.index)
    }

    func testRotationAndPartialLastLineMidReplay() async throws {
        let lines = try SyntheticFlowLog.lines(bytes: 2_400_000)
        let third = lines.count / 3
        let first = Array(lines[..<third]), second = Array(lines[third..<(2 * third)]), rest = Array(lines[(2 * third)...])
        let reference = Replay(log: log, rotated: rotated, summary: false)
        let summary = Replay(log: log, rotated: rotated, summary: true)

        // Part one, the last line cut in half.
        try write(first, terminated: false, to: log)
        let cut = second[0]
        try write([], to: log)
        for replay in [reference, summary] { await replay.poll() }
        assertSame(reference.index, summary.index)

        // The rest of that line and more, then rotation before the next poll, then the new file: both readers finish the old
        // file from their saved offset and continue in the new one.
        let handle = try FileHandle(forWritingTo: log)
        try handle.seekToEnd()
        try handle.write(contentsOf: Data([0x0A]) + SyntheticFlowLog.joined(Array(second[1...])))
        try handle.close()
        _ = cut
        try FileManager.default.moveItem(at: log, to: rotated)
        try write(rest, to: log)
        for replay in [reference, summary] { await replay.poll() }
        assertSame(reference.index, summary.index)

        // Steady tailing afterwards behaves as before: a small append is read record by record.
        let tail = try SyntheticFlowLog.lines(bytes: 3_000, seed: 99)
        try write(tail, to: log)
        let before = summary.records
        for replay in [reference, summary] { await replay.poll() }
        XCTAssertGreaterThan(summary.records, before)
        assertSame(reference.index, summary.index)
    }

    func testBacklogMidSessionIsReadRecordByRecord() async throws {
        // After the first read the index holds flows the digest cannot know about: a quiet app's connection that is still open when
        // a 2 MB burst arrives, and whose closing update is the first line of it, must keep that update.
        let quiet = FlowRecord(timestamp: Date(timeIntervalSince1970: 1_700_000_000), proto: "tcp", signingIdentifier: "quiet",
                               executablePath: "/usr/bin/quiet", remoteHostname: "q.example.com", remoteEndpoint: "1.1.1.1:443", handling: .core)
        let close = FlowUpdate(flowID: quiet.id, timestamp: Date(timeIntervalSince1970: 1_700_000_100), uploadBytes: 7, downloadBytes: 9,
                               closedAt: Date(timeIntervalSince1970: 1_700_000_100))
        try write([try JSONEncoder.flowLog.encode(quiet)], to: log)
        let reference = Replay(log: log, rotated: rotated, summary: false)
        let summary = Replay(log: log, rotated: rotated, summary: true)
        for replay in [reference, summary] { await replay.poll() }

        try write([try JSONEncoder.flowLog.encode(close)] + (try SyntheticFlowLog.lines(bytes: 1_500_000)), to: log)
        for replay in [reference, summary] { await replay.poll() }
        XCTAssertEqual(reference.index.updates[quiet.id]?.uploadBytes, 7)
        XCTAssertEqual(summary.batches, 2)
        XCTAssertGreaterThan(summary.records, 2_000, "the burst is not summarised")
        assertSame(reference.index, summary.index)
    }

    func testBelowTheThresholdNothingChanges() async throws {
        let lines = try SyntheticFlowLog.lines(bytes: 200_000)
        try write(lines, to: log)
        let policy = FlowLogReader.BacklogPolicy(thresholdBytes: 10_000_000, recentLimit: Self.limit, recentPerApp: FlowIndex.recentPerApp)
        let reader = FlowLogReader(logFile: log, rotatedFile: rotated, backlog: policy)
        let box = Box()
        await reader.poll { box.batches.append($0) }
        XCTAssertTrue(box.batches.allSatisfy { $0.totals.isEmpty })
        let recordLines = lines.filter { !String(decoding: $0, as: UTF8.self).contains("\"kind\":\"update\"") }
        XCTAssertEqual(box.batches.reduce(0) { $0 + $1.records.count }, recordLines.count)
    }

    // MARK: fields

    private func fields(_ text: String) -> (FlowLogFields, Data)? {
        let data = Data(text.utf8)
        return data.withUnsafeBytes { raw in FlowLogFields(raw).map { ($0, data) } }
    }

    func testFieldScannerFindsStringsThroughNestedValuesAndEscapes() throws {
        let line = #"{"chain":["a\"b","c"],"entry":{"x":[1,2]},"flowID":"0A0B0C0D-0102-0304-0506-070809101112","kind":"update","uploadBytes":12,"zero":null}"#
        let (found, data) = try XCTUnwrap(fields(line))
        let span = try XCTUnwrap(found.flowID)
        XCTAssertEqual(String(decoding: data[span], as: UTF8.self), "0A0B0C0D-0102-0304-0506-070809101112")
        XCTAssertEqual(String(decoding: data[try XCTUnwrap(found.kind)], as: UTF8.self), "update")
        let id = data.withUnsafeBytes { FlowLogFields.uuid($0, span) }
        XCTAssertEqual(id, UUID(uuidString: "0A0B0C0D-0102-0304-0506-070809101112"))
    }

    func testFieldScannerRefusesWhatItCannotBeSureOf() {
        XCTAssertNil(fields("not json"))
        XCTAssertNil(fields(#"{"id":"x""#), "unterminated")
        XCTAssertNil(fields(#"{"id":"a","id":"b"}"#), "repeated key")
        XCTAssertNil(fields(#"{"kind":5}"#), "a key we use with a number")
        XCTAssertNil(fields("{\"id\":\"a\\u0062\"}"), "escape where the value must be plain")
        XCTAssertNil(fields("{\"\\u0069d\":\"a\"}"), "escaped key")
        XCTAssertNil(fields(#"{"id":"a"} trailing"#))
        XCTAssertNotNil(fields(#"{"other":"a\"b","id":"a"}"#))
    }

    func testAnOddlyWrittenRecordCountsLikeTheOrdinaryDecode() async throws {
        // A record with a fractional-seconds date and a quote in its path: neither is the plain shape, so both take the slow way.
        let id = UUID()
        let odd = #"{"id":"\#(id.uuidString)","timestamp":"2025-10-09T12:00:00.250Z","proto":"tcp","signingIdentifier":"odd","executablePath":"/opt/\"odd\"/tool"}"#
        var lines = try SyntheticFlowLog.lines(bytes: 100_000)
        lines.append(Data(odd.utf8))
        lines.append(Data("garbage".utf8))
        lines += try SyntheticFlowLog.lines(bytes: 20_000, seed: 3)
        try write(lines, to: log)
        let reference = Replay(log: log, rotated: rotated, summary: false)
        let summary = Replay(log: log, rotated: rotated, summary: true)
        await reference.poll()
        await summary.poll()
        XCTAssertNotNil(reference.index.apps.first { $0.identity.executablePath == #"/opt/"odd"/tool"# })
        assertSame(reference.index, summary.index)
    }
}
