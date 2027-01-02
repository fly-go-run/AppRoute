import CryptoKit
import XCTest

final class TrafficTodayTests: XCTestCase {
    func testLedgerUsesGregorianDatesInTheDevicesTimeZone() throws {
        var calendar = Calendar(identifier: .buddhist)
        calendar.timeZone = try XCTUnwrap(TimeZone(secondsFromGMT: 8 * 3600))
        let instant = try Date("2026-12-31T20:00:00Z", strategy: .iso8601)
        let today = try XCTUnwrap(TrafficToday(day: "2027-01-01", proxy: 40, direct: 0))
        XCTAssertEqual(today.valid(on: instant, calendar: calendar), today)
        calendar.timeZone = try XCTUnwrap(TimeZone(secondsFromGMT: 0))
        XCTAssertNil(today.valid(on: instant, calendar: calendar))
    }

    func testStatusCarriesTodaysTraffic() throws {
        let core = CoreStatusReport(running: true, traffic: TrafficToday(day: "2026-10-08", proxy: 123_456_789_012, direct: 42))
        let state = RoutingState(policies: [], coreRunning: true)
        let status = ProviderMessageHandler.status(of: state, core: core)
        XCTAssertEqual(status.traffic?.proxy, 123_456_789_012)
        // Over the wire to the app and back.
        let reply = ProviderReply(ok: true, error: nil, status: status)
        let decoded = try JSONDecoder().decode(ProviderReply.self, from: ProviderMessageHandler.encode(reply))
        XCTAssertEqual(decoded.status?.traffic, status.traffic)
    }

    func testMalformedTrafficIsUnknownNotZero() throws {
        for json in ["null", #"{"day":"2026-10-08","proxy":-1,"direct":0}"#,
                     #"{"day":"yesterday","proxy":1,"direct":0}"#, #"{"proxy":1,"direct":0}"#, #""lots""#, "[1]"] {
            XCTAssertThrowsError(try JSONDecoder().decode(TrafficToday.self, from: Data(json.utf8)), json)
        }
        let quiet = #"{"day":"2026-10-08","proxy":0,"direct":0}"#
        XCTAssertEqual(try JSONDecoder().decode(TrafficToday.self, from: Data(quiet.utf8)).total, 0)
    }

    func testReplyFromAnOlderExtensionDecodesWithoutTraffic() throws {
        let json = #"{"ok":true,"missingTargets":[],"status":{"coreRunning":true,"paused":false,"missingTargets":[]}}"#
        let reply = try JSONDecoder().decode(ProviderReply.self, from: Data(json.utf8))
        XCTAssertNil(reply.status?.traffic)
    }

    func testNotReportedWhileTheCoreIsNotRunning() {
        let core = CoreStatusReport(running: false, traffic: TrafficToday(day: "2026-10-08", proxy: 5, direct: 5))
        let status = ProviderMessageHandler.status(of: RoutingState(policies: [], coreRunning: false), core: core)
        XCTAssertNil(status.traffic)
    }

    func testSharesForTheBars() {
        let day = TrafficToday(day: "2026-10-08", proxy: 750, direct: 250)!
        XCTAssertEqual(day.proxyShare, 0.75, accuracy: 1e-9)
        XCTAssertEqual(day.directShare, 0.25, accuracy: 1e-9)
        let quiet = TrafficToday(day: "2026-10-08", proxy: 0, direct: 0)!
        XCTAssertEqual(quiet.proxyShare, 0)
        XCTAssertEqual(quiet.directShare, 0)
    }

    func testAValueFromAnotherDayIsNotToday() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "Asia/Shanghai")!
        let noon = calendar.date(from: DateComponents(year: 2026, month: 10, day: 8, hour: 12))!
        XCTAssertEqual(TrafficToday.dayName(of: noon, calendar: calendar), "2026-10-08")
        let today = TrafficToday(day: "2026-10-08", proxy: 1, direct: 2)!
        XCTAssertEqual(today.valid(on: noon, calendar: calendar), today)
        let nextMorning = calendar.date(from: DateComponents(year: 2026, month: 10, day: 9, hour: 0, minute: 1))!
        XCTAssertNil(today.valid(on: nextMorning, calendar: calendar), "yesterday's numbers must not show under today")
    }
}

@MainActor
final class TrafficPublishTests: XCTestCase {
    private func status(_ traffic: TrafficToday?) -> ExtensionRuntimeStatus {
        ExtensionRuntimeStatus(coreRunning: true, paused: false, coreError: nil, coreStarting: false, traffic: traffic)
    }

    func testStatusesDifferingOnlyInTrafficAreTheSameStatus() {
        let a = status(TrafficToday(day: "2026-10-08", proxy: 1, direct: 2))
        let b = status(TrafficToday(day: "2026-10-08", proxy: 900, direct: 2))
        XCTAssertNotEqual(a, b)
        XCTAssertEqual(a.withoutTraffic, b.withoutTraffic)
        XCTAssertNil(a.withoutTraffic.traffic)
    }

    func testTrafficChangesDoNotRepublishRuntimeStatus() {
        let state = RunState()
        let first = status(TrafficToday(day: "2026-10-08", proxy: 1, direct: 2))
        state.runtimeStatus = first.withoutTraffic
        state.setTraffic(first.traffic)

        let counts = Counts()
        func watch() {
            withObservationTracking({ _ = state.runtimeStatus }, onChange: { counts.status.add(1) })
            withObservationTracking({ _ = state.traffic }, onChange: { counts.traffic.add(1) })
        }
        // What `ProxyController.apply(status:)` does with each poll.
        func receive(_ s: ExtensionRuntimeStatus) {
            if state.runtimeStatus != s.withoutTraffic { state.runtimeStatus = s.withoutTraffic }
            state.setTraffic(s.traffic)
        }
        watch()
        receive(status(TrafficToday(day: "2026-10-08", proxy: 500, direct: 2)))
        XCTAssertEqual(counts.status.value, 0, "a new traffic value must not touch the status the app observes")
        XCTAssertEqual(counts.traffic.value, 1)
        XCTAssertEqual(state.traffic?.proxy, 500)

        // The same value again publishes nothing.
        counts.traffic.reset()
        watch()
        receive(status(TrafficToday(day: "2026-10-08", proxy: 500, direct: 2)))
        XCTAssertEqual(counts.traffic.value, 0)
        XCTAssertEqual(counts.status.value, 0)
    }
}

private final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    var value: Int { lock.lock(); defer { lock.unlock() }; return count }
    func add(_ n: Int) { lock.lock(); count += n; lock.unlock() }
    func reset() { lock.lock(); count = 0; lock.unlock() }
}

private final class Counts: Sendable {
    let status = Counter()
    let traffic = Counter()

    /// The iPhone reads the core's ledger itself while the tunnel is off.
    func testTheStoredDayIsReadFromTheCoresLedger() throws {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent("traffic-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: home) }
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "Asia/Shanghai")!
        let noon = calendar.date(from: DateComponents(year: 2026, month: 12, day: 27, hour: 12))!
        func read(_ date: Date = noon) -> TrafficToday? { TrafficToday.stored(in: home, on: date, calendar: calendar) }
        func write(_ body: String, hash: Data? = nil) throws {
            let data = Data(body.utf8)
            try ((hash ?? Data(SHA256.hash(data: data))) + data).write(to: home.appendingPathComponent("traffic.v1.json"))
        }
        XCTAssertNil(read(), "no file")
        let body = #"{"version":1,"days":{"2026-12-26":{"direct":1,"proxy":2},"2026-12-27":{"direct":30,"proxy":40}}}"#
        try write(body)
        XCTAssertEqual(read(), TrafficToday(day: "2026-12-27", proxy: 40, direct: 30))
        XCTAssertNil(read(noon.addingTimeInterval(86400)), "yesterday's figures are not today's")
        try write(body, hash: Data(count: 32))
        XCTAssertNil(read(), "a damaged file")
        try write(#"{"version":2,"days":{"2026-12-27":{"direct":30,"proxy":40}}}"#)
        XCTAssertNil(read(), "a later format")
        try write(#"{"version":1,"days":{"2026-12-27":{"direct":0,"proxy":0}}}"#)
        XCTAssertNil(read(), "nothing counted")
    }
}
