import XCTest

final class DNSDiagnosticCollectorTests: XCTestCase {
    private final class Clock: @unchecked Sendable {
        private let lock = NSLock()
        private var time: TimeInterval = 0
        func now() -> TimeInterval { lock.lock(); defer { lock.unlock() }; return time }
        func advance(_ amount: TimeInterval) { lock.lock(); time += amount; lock.unlock() }
    }
    private final class Records: @unchecked Sendable {
        private let lock = NSLock()
        private var values: [CoreNetworkDiagnostic] = []
        func append(_ value: CoreNetworkDiagnostic) { lock.lock(); values.append(value); lock.unlock() }
        func all() -> [CoreNetworkDiagnostic] { lock.lock(); defer { lock.unlock() }; return values }
        func windows(_ transport: CoreNetworkDiagnostic.Transport? = nil) -> [CoreNetworkDiagnostic] {
            all().filter { $0.event == .dnsWindow && (transport == nil || $0.transport == transport) }
        }
    }
    private final class ForwardIO: @unchecked Sendable {
        private let lock = NSLock()
        private var scheduled: [(TimeInterval, @Sendable () -> Void)] = []
        private var completions: [@Sendable (Bool) -> Void] = []
        func schedule(_ delay: TimeInterval, _ block: @escaping @Sendable () -> Void) {
            lock.lock(); scheduled.append((delay, block)); lock.unlock()
        }
        func fire(_ delay: TimeInterval) {
            lock.lock()
            let due = scheduled.filter { $0.0 == delay }
            scheduled.removeAll { $0.0 == delay }
            lock.unlock()
            due.forEach { $0.1() }
        }
        func send(_ completion: @escaping @Sendable (Bool) -> Void) {
            lock.lock(); completions.append(completion); lock.unlock()
        }
        func completeSend(_ index: Int, sent: Bool) {
            lock.lock(); let completion = completions[index]; lock.unlock()
            completion(sent)
        }
    }
    private func make(maximum: Int = 4096) -> (DNSDiagnosticCollector, Clock, Records) {
        let clock = Clock(), records = Records()
        let collector = DNSDiagnosticCollector(log: nil, maximumPending: maximum, interval: 0, now: { clock.now() },
                                               wallTime: { 1_800_000_000_000 }, emit: { _, value in records.append(value) })
        collector.start()
        addTeardownBlock { collector.stop() }
        return (collector, clock, records)
    }
    private func response(_ rcode: UInt8 = 0, answers: UInt8 = 1) -> Data {
        Data([0, 1, 0x81, 0x80 | rcode, 0, 1, 0, answers, 0, 0, 0, 0])
    }

    private func forward(_ token: DNSDiagnosticCollector.Token, io: ForwardIO) -> DNSForwardRetry {
        token.path(.forward)
        return DNSForwardRetry(query: Data([0, 1]), send: { _, completed in
            token.sent()
            io.send(completed)
        }, schedule: { io.schedule($0, $1) }, deliver: { result, _ in
            switch result {
            case let .answer(data): token.reply(data) // NE delivery remains the session's later completion.
            case .timeout: token.finish(.timeout)
            case .transportError: token.finish(.transportError)
            case .cancelled: token.finish(.cancelled)
            }
        })
    }

    func testPendingWaitIsVisibleBeforeResponderOrDeliveryFinishes() throws {
        let (collector, clock, records) = make()
        let token = try XCTUnwrap(collector.begin(.udp))
        clock.advance(10)
        collector.flushWindow()
        var window = try XCTUnwrap(records.windows(.udp).last)
        XCTAssertEqual(window.dns?.started, 1)
        XCTAssertEqual(window.dns?.pending, 1)
        XCTAssertEqual(window.dns?.oldestPendingMs, 10_000)
        XCTAssertNil(window.dns?.completed)
        token.path(.fake)
        token.reply(response())
        clock.advance(10)
        collector.flushWindow()
        window = try XCTUnwrap(records.windows(.udp).last)
        XCTAssertEqual(window.dns?.pending, 1, "generating a reply does not mean the app received it")
        XCTAssertEqual(window.dns?.oldestPendingMs, 20_000)
        XCTAssertEqual(window.dns?.replies, 1)
        XCTAssertNil(window.dns?.delivered)
        token.finish(.delivered)
        collector.flushWindow()
        window = try XCTUnwrap(records.windows(.udp).last)
        XCTAssertEqual(window.dns?.pending, 0)
        XCTAssertEqual(window.dns?.completed, 1)
        XCTAssertEqual(window.dns?.delivered, 1)
        XCTAssertEqual(window.dns?.elapsedSumMs, 20_000)
    }

    func testHoldRetryAndDuplicateResponsesRemainOneLogicalQuery() throws {
        let (collector, clock, records) = make()
        let token = try XCTUnwrap(collector.begin(.udp))
        token.held()
        token.held()
        clock.advance(1)
        token.path(.forward)
        token.path(.forward)
        token.sent()
        token.sent()
        token.reply(response(3, answers: 0))
        token.reply(response(0))
        token.finish(.delivered)
        token.finish(.timeout)
        collector.flushWindow()
        let c = try XCTUnwrap(records.windows(.udp).last?.dns)
        XCTAssertEqual(c.started, 1)
        XCTAssertEqual(c.held, 1)
        XCTAssertEqual(c.forwarded, 1)
        XCTAssertEqual(c.attempts, 2)
        XCTAssertEqual(c.retried, 1)
        XCTAssertEqual(c.replies, 1)
        XCTAssertEqual(c.nxDomain, 1)
        XCTAssertNil(c.noError)
        XCTAssertEqual(c.completed, 1)
        XCTAssertEqual(c.delivered, 1)
        XCTAssertNil(c.timeouts)
    }

    func testFailuresAndWriteDeliveryAreSeparateFromResponses() throws {
        let (collector, _, records) = make()
        for end in [DNSDiagnosticCollector.End.timeout, .transportError, .cancelled, .writeError] {
            let token = try XCTUnwrap(collector.begin(.tcp))
            token.path(.forward)
            if case .writeError = end { token.reply(response(5, answers: 0)) }
            token.finish(end)
        }
        collector.flushWindow()
        let c = try XCTUnwrap(records.windows(.tcp).last?.dns)
        XCTAssertEqual(c.completed, 4)
        XCTAssertEqual(c.timeouts, 1)
        XCTAssertEqual(c.transportErrors, 1)
        XCTAssertEqual(c.cancelled, 1)
        XCTAssertEqual(c.writeErrors, 1)
        XCTAssertEqual(c.refused, 1)
        XCTAssertNil(c.delivered)
        XCTAssertEqual(c.pending, 0)
    }

    func testRealRetryHelperCountsTwoSendsButWaitsForNEWriteCompletion() throws {
        let (collector, _, records) = make()
        let token = try XCTUnwrap(collector.begin(.udp)), io = ForwardIO()
        let retry = forward(token, io: io)
        retry.start()
        XCTAssertTrue(retry.ready())
        io.completeSend(0, sent: true)
        io.fire(1.5)
        io.completeSend(1, sent: true)
        retry.received(response())
        retry.received(response(3))
        retry.cancelled()
        io.fire(5)
        collector.flushWindow()
        var c = try XCTUnwrap(records.windows(.udp).last?.dns)
        XCTAssertEqual(c.started, 1)
        XCTAssertEqual(c.attempts, 2)
        XCTAssertEqual(c.retried, 1)
        XCTAssertEqual(c.replies, 1)
        XCTAssertEqual(c.noError, 1)
        XCTAssertEqual(c.pending, 1)
        XCTAssertNil(c.completed, "upstream completion cannot masquerade as NE write completion")
        token.finish(.delivered)
        collector.flushWindow()
        c = try XCTUnwrap(records.windows(.udp).last?.dns)
        XCTAssertEqual(c.completed, 1)
        XCTAssertEqual(c.delivered, 1)
        XCTAssertEqual(c.pending, 0)
        XCTAssertNil(c.cancelled)
        XCTAssertNil(c.timeouts)
    }

    func testRealRetryHelperSeparatesTerminalFailureCausesWithoutDoubleCompletion() throws {
        let (collector, _, records) = make()
        for cause in 0..<5 {
            let token = try XCTUnwrap(collector.begin(.udp)), io = ForwardIO()
            let retry = forward(token, io: io)
            retry.start()
            XCTAssertTrue(retry.ready())
            switch cause {
            case 0:
                io.completeSend(0, sent: true)
                io.fire(1.5)
                io.completeSend(1, sent: true)
                io.fire(5)
            case 1: io.completeSend(0, sent: false)
            case 2: retry.cancelled()
            case 3: retry.received(nil)
            default: retry.failed()
            }
            retry.received(response())
            retry.cancelled()
            io.fire(1.5)
            io.fire(5)
        }
        collector.flushWindow()
        let c = try XCTUnwrap(records.windows(.udp).last?.dns)
        XCTAssertEqual(c.started, 5)
        XCTAssertEqual(c.completed, 5)
        XCTAssertEqual(c.attempts, 6)
        XCTAssertEqual(c.retried, 1)
        XCTAssertEqual(c.timeouts, 1)
        XCTAssertEqual(c.transportErrors, 3)
        XCTAssertEqual(c.cancelled, 1)
        XCTAssertEqual(c.pending, 0)
        XCTAssertNil(c.replies)
        XCTAssertNil(c.delivered)
    }

    func testStopCancelsPendingAndLateOldResultsCannotPolluteNewRun() throws {
        let (collector, clock, records) = make()
        let old = try XCTUnwrap(collector.begin(.udp))
        clock.advance(3)
        collector.stop()
        let oldID = try XCTUnwrap(records.all().first?.runID)
        XCTAssertEqual(records.windows(.udp).last?.dns?.cancelled, 1)
        collector.start()
        let current = try XCTUnwrap(collector.begin(.tcp))
        old.path(.fake)
        old.reply(response())
        old.finish(.delivered)
        current.path(.refuse)
        current.reply(response(5, answers: 0))
        current.finish(.delivered)
        collector.flushWindow()
        let newID = try XCTUnwrap(records.all().last?.runID)
        XCTAssertNotEqual(oldID, newID)
        let newRecords = records.all().filter { $0.runID == newID }
        XCTAssertFalse(newRecords.contains { $0.transport == .udp })
        XCTAssertEqual(newRecords.last?.dns?.completed, 1)
        XCTAssertEqual(newRecords.last?.dns?.policyRefused, 1)
        XCTAssertEqual(newRecords.map(\.sequence), [1, 2])
        XCTAssertTrue(newRecords.allSatisfy { $0.source == .dnsProxy && $0.generation == 0 })
    }

    func testTrackingCapDropsOnlyObservationAndReportsItSeparately() throws {
        let (collector, _, records) = make(maximum: 1)
        let first = try XCTUnwrap(collector.begin(.udp))
        XCTAssertNil(collector.begin(.udp))
        XCTAssertNil(collector.begin(.tcp))
        collector.flushWindow()
        XCTAssertEqual(records.windows(.udp).last?.dns?.trackingDrops, 1)
        XCTAssertEqual(records.windows(.udp).last?.dns?.started, 1)
        XCTAssertEqual(records.windows(.udp).last?.dns?.pending, 1)
        XCTAssertEqual(records.windows(.tcp).last?.dns?.trackingDrops, 1)
        XCTAssertNil(records.windows(.tcp).last?.dns?.started)
        XCTAssertTrue(records.windows().allSatisfy { $0.droppedEvents == nil })
        first.finish(.delivered)
        XCTAssertNotNil(collector.begin(.tcp), "a completed token releases the bounded slot")
    }

    func testOldSessionScopeCannotBeginQueriesInANewProviderRun() throws {
        let (collector, _, records) = make()
        let oldScope = collector.scope()
        collector.stop()
        collector.start()
        XCTAssertNil(oldScope.begin(.udp), "a queued callback from an old flow stays in its stopped run")
        let token = try XCTUnwrap(collector.scope().begin(.tcp))
        token.finish(.delivered)
        collector.flushWindow()
        let newID = try XCTUnwrap(records.all().last?.runID)
        let current = records.all().filter { $0.runID == newID }
        XCTAssertFalse(current.contains { $0.transport == .udp })
        XCTAssertEqual(current.last?.dns?.started, 1)
        XCTAssertEqual(current.last?.dns?.completed, 1)
    }

    func testStopCannotOvertakeAWindowWhileItIsBeingEnqueued() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("OBS2-order-\(UUID().uuidString)")
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        let logURL = directory.appendingPathComponent("dns-network-diagnostics.jsonl")
        let log = NetworkDiagnosticLog(url: logURL, extensionBuild: "123", pid: 456)
        let records = Records()
        let windowEntered = DispatchSemaphore(value: 0)
        let releaseWindow = DispatchSemaphore(value: 0)
        let flushFinished = DispatchSemaphore(value: 0)
        let stopEntered = DispatchSemaphore(value: 0)
        let stopFinished = DispatchSemaphore(value: 0)
        let collector = DNSDiagnosticCollector(log: log, interval: 0, emit: { at, value in
            if value.event == .dnsWindow && value.sequence == 2 {
                windowEntered.signal()
                _ = releaseWindow.wait(timeout: .now() + 2)
            }
            records.append(value)
            log.append(atMs: at, diagnostic: value)
        })
        collector.start()
        let token = try XCTUnwrap(collector.begin(.udp))
        DispatchQueue.global().async { collector.flushWindow(); flushFinished.signal() }
        XCTAssertEqual(windowEntered.wait(timeout: .now() + 2), .success)
        DispatchQueue.global().async { stopEntered.signal(); collector.stop(); stopFinished.signal() }
        XCTAssertEqual(stopEntered.wait(timeout: .now() + 2), .success)
        let earlyStop = stopFinished.wait(timeout: .now() + 0.05)
        XCTAssertEqual(earlyStop, .timedOut, "stop must enqueue after the already-created window")
        releaseWindow.signal()
        XCTAssertEqual(flushFinished.wait(timeout: .now() + 2), .success)
        if earlyStop != .success { XCTAssertEqual(stopFinished.wait(timeout: .now() + 2), .success) }
        token.finish(.delivered) // Stopped run ignores this late callback.
        let values = records.all()
        XCTAssertEqual(values.map(\.sequence), [1, 2, 3, 4])
        XCTAssertEqual(Set(values.map(\.runID)).count, 1)
        XCTAssertEqual(values.last?.event, .providerStop)
        XCTAssertEqual(values.first { $0.sequence == 3 }?.dns?.cancelled, 1)
        collector.flushStorage()
        struct Envelope: Decodable { let diagnostic: CoreNetworkDiagnostic }
        let data = try XCTUnwrap(NetworkDiagnosticCodec.exportFile(logURL))
        let onDisk = try EventLogCodec.records(in: data).map {
            try JSONDecoder().decode(Envelope.self, from: Data(try XCTUnwrap($0.detail).utf8)).diagnostic
        }
        XCTAssertEqual(onDisk.map(\.sequence), [1, 2, 3, 4])
        XCTAssertEqual(Set(onDisk.map(\.runID)).count, 1)
    }

    func testResponseClassificationIsNumericAndDoesNotRetainTheMessage() throws {
        let (collector, _, records) = make()
        let replies = [response(), response(0, answers: 0), response(3, answers: 0), response(2), response(5),
                       response(9), Data([1, 2, 3]), Data(repeating: 0, count: 12)]
        for reply in replies {
            let token = try XCTUnwrap(collector.begin(.udp))
            var bytes = reply
            bytes.append(contentsOf: "SECRET private.example 192.0.2.18".utf8)
            token.reply(bytes)
            token.finish(.delivered)
        }
        collector.flushWindow()
        let c = try XCTUnwrap(records.windows(.udp).last?.dns)
        XCTAssertEqual(c.noError, 2)
        XCTAssertEqual(c.noData, 1)
        XCTAssertEqual(c.nxDomain, 1)
        XCTAssertEqual(c.servfail, 1)
        XCTAssertEqual(c.refused, 1)
        XCTAssertEqual(c.otherResponses, 1)
        XCTAssertEqual(c.malformed, 2)
        let encoded = String(decoding: try JSONEncoder().encode(records.all()), as: UTF8.self)
        for secret in ["SECRET", "private.example", "192.0.2.18"] { XCTAssertFalse(encoded.contains(secret)) }
    }

    func testIndependentDNSFilePersistsAndExportsWithoutCore() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("OBS2-\(UUID().uuidString)")
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        let coreURL = directory.appendingPathComponent("network-diagnostics.jsonl")
        let dnsURL = directory.appendingPathComponent("dns-network-diagnostics.jsonl")
        let coreLog = NetworkDiagnosticLog(url: coreURL, extensionBuild: "123", pid: 456)
        let dnsLog = NetworkDiagnosticLog(url: dnsURL, extensionBuild: "123", pid: 456)
        let collector = DNSDiagnosticCollector(log: dnsLog, interval: 0)
        coreLog.start()
        collector.start()
        coreLog.stop()
        coreLog.flush()
        let token = try XCTUnwrap(collector.begin(.udp))
        token.path(.forward)
        token.sent()
        token.finish(.timeout)
        collector.stop()
        collector.flushStorage()
        let dnsData = try XCTUnwrap(NetworkDiagnosticCodec.exportFile(dnsURL))
        let coreData = try XCTUnwrap(NetworkDiagnosticCodec.exportFile(coreURL))
        XCTAssertTrue(String(decoding: dnsData, as: UTF8.self).contains("dns-proxy"))
        XCTAssertFalse(String(decoding: coreData, as: UTF8.self).contains("dns-proxy"))
        let mode = try FileManager.default.attributesOfItem(atPath: dnsURL.path)[.posixPermissions] as? NSNumber
        XCTAssertEqual(mode?.intValue, 0o640)
        var input = DiagnosticsBundle.Input(appVersion: "1", appBuild: "1", coreVersion: nil, macOSVersion: "26",
            extensionState: .activated, proxyStatus: "未运行", routingPaused: false, runtime: nil, coreCrashLog: nil,
            rules: "", profile: nil, shareLinks: "")
        input.dnsNetworkDiagnostics = dnsData
        let entries = DiagnosticsBundle.entries(for: input)
        XCTAssertTrue(entries.contains { $0.name.hasSuffix("/dns-network-diagnostics.jsonl") })
        XCTAssertFalse(entries.contains { $0.name.hasSuffix("/network-diagnostics.jsonl") })
        XCTAssertTrue(entries.contains { $0.name.hasSuffix("/network-diagnostics-readme.txt") })
        input.networkDiagnostics = coreData
        XCTAssertEqual(DiagnosticsBundle.entries(for: input).filter { $0.name.hasSuffix("diagnostics.jsonl") }.count, 2)
    }

    func testNewNestedSchemaAndSourceAreRevalidatedOnExport() throws {
        let raw = #"{"schema":1,"source":"core","runID":1,"sequence":1,"generation":1,"event":"udp-window","pendingTCPFlows":2,"oldestPendingTCPMs":3,"udp":{"direct":{"associationsOpened":1,"receivedPackets":2,"secret":"SECRET"},"unknown":{"associationFailures":1},"queueDrops":3},"dns":{"nxDomain":2,"secret":"SECRET"}}"#
        let value = try JSONDecoder().decode(CoreNetworkDiagnostic.self, from: Data(raw.utf8))
        XCTAssertEqual(value.udp?.direct?.receivedPackets, 2)
        XCTAssertEqual(value.dns?.nxDomain, 2)
        XCTAssertEqual(value.pendingTCPFlows, 2)
        let record = try XCTUnwrap(NetworkDiagnosticCodec.record(atMs: 1_800_000_000_000, diagnostic: value, extensionBuild: nil, pid: 1))
        let safe = try XCTUnwrap(NetworkDiagnosticCodec.exportData(EventLogCodec.data(for: [record])))
        XCTAssertFalse(String(decoding: safe, as: UTF8.self).contains("SECRET"))
        for invalid in [raw.replacingOccurrences(of: #""source":"core""#, with: #""source":"private.example""#),
                        raw.replacingOccurrences(of: #""nxDomain":2"#, with: #""nxDomain":-1"#)] {
            XCTAssertThrowsError(try JSONDecoder().decode(CoreNetworkDiagnostic.self, from: Data(invalid.utf8)))
        }
    }

    func testBothDiagnosticFilesAreSanitizedAgainInTheBundle() throws {
        let value = CoreNetworkDiagnostic(schema: 1, runID: 1, sequence: 1, generation: 0, event: .dnsWindow, source: .dnsProxy)
        var record = try XCTUnwrap(NetworkDiagnosticCodec.record(atMs: 1_800_000_000_000, diagnostic: value, extensionBuild: nil, pid: 1))
        record.text = "SECRET private.example"
        record.detail = try XCTUnwrap(record.detail).replacingOccurrences(of: #""diagnostic":{"#, with: #""diagnostic":{"host":"SECRET","dns":{"completed":1,"query":"private.example"},"#)
        let edited = EventLogCodec.data(for: [record])
        var input = DiagnosticsBundle.Input(appVersion: "1", appBuild: "1", coreVersion: nil, macOSVersion: "26",
            extensionState: .activated, proxyStatus: "未运行", routingPaused: false, runtime: nil, coreCrashLog: nil,
            rules: "", profile: nil, shareLinks: "")
        input.networkDiagnostics = edited
        input.dnsNetworkDiagnostics = edited
        let entries = DiagnosticsBundle.entries(for: input).filter { $0.name.hasSuffix("diagnostics.jsonl") }
        XCTAssertEqual(entries.count, 2)
        for entry in entries {
            let text = String(decoding: entry.data, as: UTF8.self)
            XCTAssertFalse(text.contains("SECRET"))
            XCTAssertFalse(text.contains("private.example"))
            XCTAssertTrue(text.contains("completed"))
        }
    }
}
