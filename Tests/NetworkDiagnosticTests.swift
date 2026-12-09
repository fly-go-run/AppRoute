import XCTest

final class NetworkDiagnosticTests: XCTestCase {
    private let atMs: Int64 = 1_800_000_000_123
    private var diagnosticJSON: String {
        #"{"schema":1,"runID":18446744073709551615,"sequence":3,"generation":2,"event":"tcp-window","established":4,"directFailed":2,"closedWithData":3,"closedWithoutData":1,"droppedEvents":1,"unexpected":"PASSWORD@private.example 192.0.2.19"}"#
    }

    private func diagnostic() throws -> CoreNetworkDiagnostic {
        try JSONDecoder().decode(CoreNetworkDiagnostic.self, from: Data(diagnosticJSON.utf8))
    }

    private func temporaryFile(_ name: String = "network-diagnostics.jsonl") -> URL {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("NetworkDiagnosticTests-\(UUID().uuidString)")
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        return directory.appendingPathComponent(name)
    }

    func testCoreWireSchemaKeepsUnsignedCountersAndDiscardsUnknownText() throws {
        let json = #"{"token":0,"port":0,"at":\#(atMs),"kind":"network-diagnostic","diagnostic":\#(diagnosticJSON),"host":"private.example"}"#
        let event = try JSONDecoder().decode(CoreEvent.self, from: Data(json.utf8))
        XCTAssertTrue(event.isNetworkDiagnostic)
        let diagnostic = try XCTUnwrap(event.diagnostic)
        XCTAssertEqual(diagnostic.runID, UInt64.max)
        XCTAssertEqual(diagnostic.closedWithData, 3)
        XCTAssertEqual(diagnostic.closedWithoutData, 1)
        XCTAssertNil(diagnostic.timeoutFailures, "absent counters mean zero")
        let record = try XCTUnwrap(NetworkDiagnosticCodec.record(atMs: event.at, diagnostic: diagnostic, extensionBuild: "123", pid: 456))
        let detail = try XCTUnwrap(record.detail)
        XCTAssertTrue(detail.contains("1800000000123"), "keep millisecond evidence independently of the event envelope's ISO timestamp")
        for forbidden in ["PASSWORD", "private.example", "192.0.2.19", "unexpected", "host"] { XCTAssertFalse(detail.contains(forbidden)) }
    }

    func testUnknownEnumsMalformedCountersAndFutureSchemaCannotBeExported() throws {
        for changed in [diagnosticJSON.replacingOccurrences(of: "tcp-window", with: "secret.example"),
                        diagnosticJSON.replacingOccurrences(of: "\"established\":4", with: "\"established\":-1"),
                        diagnosticJSON.replacingOccurrences(of: "\"established\":4", with: "\"established\":\"secret\"")] {
            XCTAssertThrowsError(try JSONDecoder().decode(CoreNetworkDiagnostic.self, from: Data(changed.utf8)))
        }
        var future = try diagnostic()
        future.schema = 2
        XCTAssertNil(NetworkDiagnosticCodec.record(atMs: atMs, diagnostic: future, extensionBuild: "123", pid: 456))
        XCTAssertNil(NetworkDiagnosticCodec.exportData(Data("{partial\n".utf8)))
    }

    func testExportRebuildsBothEnvelopeAndDetailFromWhitelist() throws {
        var record = try XCTUnwrap(NetworkDiagnosticCodec.record(atMs: atMs, diagnostic: diagnostic(), extensionBuild: "123", pid: 456))
        var detail = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(try XCTUnwrap(record.detail).utf8)) as? [String: Any])
        detail["secret"] = "PASSWORD@private.example 192.0.2.19"
        detail["extensionBuild"] = "999PASSWORD"
        record.detail = String(decoding: try JSONSerialization.data(withJSONObject: detail), as: UTF8.self)
        record.text = "private.example 192.0.2.19 PASSWORD"
        record.retry = "PASSWORD"
        record.notable = true
        let safe = try XCTUnwrap(NetworkDiagnosticCodec.exportData(EventLogCodec.data(for: [record])))
        let text = String(decoding: safe, as: UTF8.self)
        for forbidden in ["PASSWORD", "private.example", "192.0.2.19", "secret", "extensionBuild", "retry"] { XCTAssertFalse(text.contains(forbidden)) }
        let decoded = try XCTUnwrap(EventLogCodec.records(in: safe).first)
        XCTAssertEqual(decoded.text, "tcp-window")
        XCTAssertFalse(decoded.notable)
    }

    func testFileSurvivesStopAndRestartWithRetentionAndRestrictedPermissions() throws {
        let url = temporaryFile()
        let now = Date()
        let recentMs = Int64(now.timeIntervalSince1970 * 1000)
        let first = NetworkDiagnosticLog(url: url, extensionBuild: "123", pid: 456, now: { now })
        first.start()
        first.append(atMs: recentMs - 8 * 86_400_000, diagnostic: try diagnostic())
        first.append(atMs: recentMs, diagnostic: try diagnostic())
        first.stop()
        first.flush()
        let second = NetworkDiagnosticLog(url: url, extensionBuild: "124", pid: 789, now: { now })
        second.start()
        second.stop()
        second.flush()
        let data = try XCTUnwrap(NetworkDiagnosticCodec.exportFile(url))
        let records = EventLogCodec.records(in: data)
        XCTAssertEqual(records.filter { $0.text == "tcp-window" }.count, 1, "the eight-day-old record is pruned")
        XCTAssertEqual(records.filter { $0.text == "provider-stop" }.count, 2, "stop evidence is local, independent of the core queue")
        XCTAssertEqual((try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? NSNumber)?.intValue, 0o640)
    }

    private final class Failures: @unchecked Sendable {
        private let lock = NSLock()
        private var operations: [EventFileStore.Operation] = []
        func add(_ operation: EventFileStore.Operation) { lock.lock(); operations.append(operation); lock.unlock() }
        func count(_ operation: EventFileStore.Operation) -> Int { lock.lock(); defer { lock.unlock() }; return operations.filter { $0 == operation }.count }
    }

    func testPendingDiagnosticWritesAreBoundedWhenDiskWriterIsBlocked() throws {
        let url = temporaryFile()
        let entered = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        let failures = Failures()
        let store = EventFileStore(url: url, fileMode: 0o600, restrict: { _ in
            entered.signal()
            _ = release.wait(timeout: .now() + 10)
        }, pendingLimit: 64, onFailure: { operation, _ in failures.add(operation) })
        let record = try XCTUnwrap(NetworkDiagnosticCodec.record(atMs: atMs, diagnostic: diagnostic(), extensionBuild: nil, pid: 1))
        store.append(record)
        XCTAssertEqual(entered.wait(timeout: .now() + 5), .success)
        for _ in 1..<70 { store.append(record) }
        XCTAssertEqual(failures.count(.queueFull), 6)
        release.signal()
        store.flush()
        XCTAssertEqual(EventLogCodec.records(in: try Data(contentsOf: url)).count, 64)
    }

    func testWriteFailureReportsOnlyOperationAndNumericCode() throws {
        let blocker = temporaryFile("blocker")
        try FileManager.default.createDirectory(at: blocker.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data().write(to: blocker)
        let failures = Failures()
        let store = EventFileStore(url: blocker.appendingPathComponent("log"), fileMode: 0o600,
                                   onFailure: { operation, _ in failures.add(operation) })
        store.append(EventRecord(at: Date(), kind: .network, text: "safe"))
        store.flush()
        XCTAssertEqual(failures.count(.append), 1)
    }

    func testIndependentLogsDoNotShareTheCompactionTemporaryFile() throws {
        let firstURL = temporaryFile("events.jsonl")
        let secondURL = firstURL.deletingLastPathComponent().appendingPathComponent("network-diagnostics.jsonl")
        try FileManager.default.createDirectory(at: firstURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        let now = Date()
        let old = EventRecord(at: now.addingTimeInterval(-8 * 86_400), kind: .network, text: "old")
        try EventLogCodec.data(for: [old, EventRecord(at: now, kind: .network, text: "first")]).write(to: firstURL)
        try EventLogCodec.data(for: [old, EventRecord(at: now, kind: .network, text: "second")]).write(to: secondURL)
        let entered = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        let restrict: @Sendable (URL) -> Void = { _ in
            entered.signal()
            _ = release.wait(timeout: .now() + 10)
        }
        let first = EventFileStore(url: firstURL, fileMode: 0o600, restrict: restrict, now: { now })
        let second = EventFileStore(url: secondURL, fileMode: 0o600, restrict: restrict, now: { now })
        first.start()
        second.start()
        XCTAssertEqual(entered.wait(timeout: .now() + 5), .success)
        XCTAssertEqual(entered.wait(timeout: .now() + 5), .success)
        release.signal()
        release.signal()
        first.flush()
        second.flush()
        first.stop()
        second.stop()
        XCTAssertEqual(EventFileReader.read(firstURL).map(\.text), ["first"])
        XCTAssertEqual(EventFileReader.read(secondURL).map(\.text), ["second"])
    }

    func testDiagnosticsZipIncludesOnlyRevalidatedRecordsAndExplainsMissingEvidence() throws {
        var input = DiagnosticsBundle.Input(appVersion: "1", appBuild: "1", coreVersion: nil, macOSVersion: "26", extensionState: .activated,
                                             proxyStatus: "未运行", routingPaused: false, runtime: nil, coreCrashLog: nil,
                                             rules: "", profile: nil, shareLinks: "")
        let without = DiagnosticsBundle.entries(for: input)
        XCTAssertTrue(String(decoding: try XCTUnwrap(without.first { $0.name.hasSuffix("summary.txt") }).data, as: UTF8.self).contains("不代表没有发生网络故障"))
        let record = try XCTUnwrap(NetworkDiagnosticCodec.record(atMs: atMs, diagnostic: diagnostic(), extensionBuild: "123", pid: 456))
        input.networkDiagnostics = EventLogCodec.data(for: [record])
        let entries = DiagnosticsBundle.entries(for: input)
        XCTAssertTrue(entries.contains { $0.name.hasSuffix("network-diagnostics.jsonl") })
        let readme = String(decoding: try XCTUnwrap(entries.first { $0.name.hasSuffix("network-diagnostics-readme.txt") }).data, as: UTF8.self)
        XCTAssertTrue(readme.contains("not HTTP/TLS/application success"))
        XCTAssertTrue(readme.contains("still passing through AppRoute"))
    }
}
