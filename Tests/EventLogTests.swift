import XCTest

/// EV1 (`docs/specs/EV1-event-log.md`): the event line format, retention and cap, the file store, the extension's events from the
/// network decider's output, problem diffing, the merged log and the diagnostics bundle.
final class EventLogTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func event(_ text: String = "事件", at offset: TimeInterval = 0, kind: EventKind = .network, notable: Bool = false,
                       key: String? = nil, detail: String? = nil) -> EventRecord {
        EventRecord(at: now.addingTimeInterval(offset), kind: kind, text: text, detail: detail, notable: notable, key: key)
    }

    // MARK: format

    func testALineRoundTripsAndEndsWithANewline() throws {
        let record = EventRecord(at: now, kind: .subscription, text: "订阅 公司 更新失败", detail: "超时", notable: true, key: "subscription-failed:ab", retry: "ab")
        let line = try XCTUnwrap(EventLogCodec.line(for: record))
        XCTAssertEqual(line.last, 0x0A)
        XCTAssertEqual(EventLogCodec.records(in: line), [record])
    }

    func testPartialUnknownAndGarbageLinesAreSkipped() {
        var data = EventLogCodec.data(for: [event("一"), event("二", at: 1)])
        data.append(Data(#"{"at":"2026-10-09T00:00:00Z","kind":"from-the-future","text":"x"}"#.utf8) + Data([0x0A]))
        data.append(Data("not json\n".utf8))
        // A write cut off by a crash: no closing brace, no newline.
        data.append(Data(#"{"at":"2026-10-09T00:00:00Z","kind":"wake","te"#.utf8))
        XCTAssertEqual(EventLogCodec.records(in: data).map(\.text), ["一", "二"])
    }

    func testAnyAddressIsStrippedFromWhatIsWritten() throws {
        let record = EventRecord(at: now, kind: .subscription, text: "订阅 https://sub.example.com/link/SECRET?token=abc 更新失败",
                                 detail: "vless://uuid@host:443?pbk=KEY#名字 失败", notable: true,
                                 key: "k:hysteria2://pw@h:1", retry: "ab")
        let written = String(decoding: try XCTUnwrap(EventLogCodec.line(for: record)), as: UTF8.self)
        for secret in ["SECRET", "token=abc", "uuid", "pbk", "pw@", "://"] { XCTAssertFalse(written.contains(secret), secret) }
        XCTAssertTrue(written.contains("订阅 … 更新失败"))
    }

    func testAMissingNotableAndKeyDecodeToDefaults() {
        let data = Data(#"{"at":"2026-10-09T00:00:00Z","kind":"wake","text":"已唤醒"}"#.utf8)
        let record = EventLogCodec.records(in: data).first
        XCTAssertEqual(record?.notable, false)
        XCTAssertEqual(record?.key, "wake")
    }

    // MARK: retention and cap

    func testEntriesOlderThanSevenDaysAreDropped() {
        let day: TimeInterval = 86_400
        let kept = EventLogCodec.compacted([event("old", at: -8 * day), event("edge", at: -6.9 * day), event("new")], now: now)
        XCTAssertEqual(kept.map(\.text), ["edge", "new"])
    }

    func testTheCapDropsTheOldestHalfUntilItFits() {
        let detail = String(repeating: "字", count: 400)
        // About 1.3 KB per line: well over 2 MB for 2,500 of them.
        let records = (0..<2_500).map { event("e\($0)", at: Double($0) - 3_000, detail: detail) }
        XCTAssertGreaterThan(EventLogCodec.data(for: records).count, EventLogCodec.maxBytes)
        let kept = EventLogCodec.compacted(records, now: now)
        XCTAssertLessThanOrEqual(EventLogCodec.data(for: kept).count, EventLogCodec.maxBytes)
        XCTAssertEqual(kept.last?.text, "e2499")
        XCTAssertGreaterThan(kept.count, records.count / 4)
    }

    func testTwoFilesMergeByTimeAndEqualTimesKeepTheListOrder() {
        let extensionSide = [event("扩展 1", at: 0), event("扩展 2", at: 20)]
        let appSide = [event("应用 1", at: 10), event("应用 2", at: 20)]
        XCTAssertEqual(EventLogCodec.merged([extensionSide, appSide]).map(\.text), ["扩展 1", "应用 1", "扩展 2", "应用 2"])
    }

    // MARK: file store

    private func temporaryFile() -> URL {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("EventLogTests-\(UUID().uuidString)", isDirectory: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        return directory.appendingPathComponent("events.jsonl")
    }

    func testTheStoreAppendsWithTheGivenModeAndPrunesAtStart() throws {
        let url = temporaryFile()
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try EventLogCodec.data(for: [event("old", at: -9 * 86_400), event("kept", at: -3_600)]).write(to: url)
        let fixedNow = now
        let store = EventFileStore(url: url, fileMode: 0o600, directoryMode: 0o700, now: { fixedNow })
        store.start()
        store.append(event("new"))
        store.flush()
        XCTAssertEqual(EventFileReader.read(url).map(\.text), ["kept", "new"])
        let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
        XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.intValue, 0o600)
        store.stop()
    }

    func testANewFileGetsTheModeBeforeAnythingIsWritten() throws {
        let url = temporaryFile()
        let store = EventFileStore(url: url, fileMode: 0o640, directoryMode: 0o700)
        store.append(event("first"))
        store.flush()
        let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
        XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.intValue, 0o640)
    }

    func testAPartialLastLineDoesNotSwallowTheNextEvent() throws {
        let url = temporaryFile()
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        var data = EventLogCodec.data(for: [event("before")])
        data.append(Data(#"{"at":"2026-10-09T00:00"#.utf8))
        try data.write(to: url)
        let store = EventFileStore(url: url, fileMode: 0o600)
        store.append(event("after"))
        store.flush()
        XCTAssertEqual(EventFileReader.read(url).map(\.text), ["before", "after"])
    }

    func testTheFileNeverExceedsTheCapEvenWhenAppendedPastIt() throws {
        let url = temporaryFile()
        let fixedNow = now
        let store = EventFileStore(url: url, fileMode: 0o600, now: { fixedNow })
        let detail = String(repeating: "字", count: 800)
        for index in 0..<2_000 { store.append(event("e\(index)", at: Double(index) - 3_000, detail: detail)) }
        store.flush()
        let size = try XCTUnwrap(try FileManager.default.attributesOfItem(atPath: url.path)[.size] as? Int)
        XCTAssertLessThanOrEqual(size, EventLogCodec.maxBytes)
        XCTAssertEqual(EventFileReader.read(url).last?.text, "e1999")
    }

    // MARK: network events from the decider

    private func decide(_ steps: [(NetworkEvent, String?, TimeInterval)], interface: String? = "Wi-Fi") -> [EventRecord] {
        var recorder = NetworkEventRecorder()
        return steps.flatMap { recorder.record($0.0, summary: $0.1, interface: interface, at: now.addingTimeInterval($0.2)) }
    }

    func testAnOutageOfTwentySecondsIsOneLine() {
        let records = decide([(.offline, nil, 0), (.online(.same), "kept 12 connections, closed 0, 0 UDP associations closed", 20)])
        XCTAssertEqual(records.map(\.text), ["网络中断 20 秒"])
        XCTAssertEqual(records.first?.kind, .network)
        XCTAssertTrue(records[0].notable)
    }

    func testAFlapShorterThanTenSecondsIsNotRecorded() {
        XCTAssertTrue(decide([(.offline, nil, 0), (.online(.same), "kept 3 connections, closed 0, 0 UDP associations closed", 9)]).isEmpty)
    }

    func testAnotherNetworkIsRecordedEvenWhenNothingWentOffline() throws {
        let records = decide([(.online(.major), "kept 0 connections, closed 14, 2 UDP associations closed", 0)])
        XCTAssertEqual(records.map(\.text), ["网络已切换"])
        XCTAssertTrue(records[0].notable)
        XCTAssertEqual(records[0].key, "network:switched")
        let detail = try XCTUnwrap(records[0].detail)
        XCTAssertTrue(detail.contains("Wi-Fi") && detail.contains("关闭 14 个"), detail)
        // The gateway and addresses never get here: the recorder has no way to see them.
        XCTAssertFalse(detail.contains("."))
    }

    func testAnInterfaceChangeIsInTheListOnly() {
        let records = decide([(.online(.interfaces), "kept 9 connections, closed 1, 0 UDP associations closed", 0)])
        XCTAssertEqual(records.map(\.text), ["网络接口已变化"])
        XCTAssertFalse(records[0].notable)
    }

    func testMinorAndUnchangedAddNothing() {
        XCTAssertTrue(decide([(.online(.minor), "DNS refreshed, nothing closed", 0), (.online(.same), nil, 5)]).isEmpty)
    }

    func testWakeOnTheSameNetworkIsAQuietLineWithKeptConnections() throws {
        let records = decide([(.asleep, "kept 12 connections", 0), (.online(.same), "kept 12 connections, closed 0, 0 UDP associations closed", 3_600)])
        XCTAssertEqual(records.map(\.text), ["已唤醒，连接已保留"])
        XCTAssertFalse(records[0].notable)
        let detail = try XCTUnwrap(records[0].detail)
        XCTAssertTrue(detail.contains("休眠 1 小时") && detail.contains("网络未变") && detail.contains("保留 12 个连接"), detail)
    }

    func testWakeOnAnotherNetworkRecordsTheWakeAndTheSwitch() {
        let records = decide([(.asleep, nil, 0), (.online(.major), "kept 0 connections, closed 8, 0 UDP associations closed", 30_000)])
        XCTAssertEqual(records.map(\.text), ["已唤醒，已关闭 8 个连接", "网络已切换"])
        XCTAssertEqual(records.map(\.notable), [false, true])
    }

    func testSleepIsNotAnOutageAndAWakeWithoutNetworkWaitsForTheNextOnlineEvent() {
        let records = decide([(.asleep, nil, 0), (.offline, nil, 28_800), (.online(.same), "kept 4 connections, closed 0, 0 UDP associations closed", 28_830)])
        XCTAssertEqual(records.map(\.text), ["网络中断 30 秒", "已唤醒，连接已保留"])
    }

    func testConnectionCountsComeFromTheCoresSummary() {
        XCTAssertEqual(ConnectionCounts(summary: "kept 12 connections, closed 3, 1 UDP associations closed"), ConnectionCounts(kept: 12, closed: 3))
        XCTAssertEqual(ConnectionCounts(summary: "kept 5 connections"), ConnectionCounts(kept: 5, closed: 0))
        XCTAssertNil(ConnectionCounts(summary: "no core running, recorded"))
        XCTAssertNil(ConnectionCounts(summary: nil))
    }

    func testDurationsReadInTheLargestUnitThatFits() {
        XCTAssertEqual(NetworkEventRecorder.duration(25), "25 秒")
        XCTAssertEqual(NetworkEventRecorder.duration(180), "3 分钟")
        XCTAssertEqual(NetworkEventRecorder.duration(7_500), "2 小时 5 分钟")
        XCTAssertEqual(NetworkEventRecorder.duration(7_200), "2 小时")
    }

    // MARK: extension events

    func testStopReasonsDecideWhetherAStopIsNotable() {
        XCTAssertFalse(ExtensionEvents.stopped(reason: 1, at: now).notable)
        XCTAssertEqual(ExtensionEvents.stopped(reason: 1, at: now).detail, "用户关闭")
        XCTAssertTrue(ExtensionEvents.stopped(reason: 15, at: now).notable)
        XCTAssertEqual(ExtensionEvents.stopped(reason: 15, at: now).detail, "休眠")
        XCTAssertEqual(ExtensionEvents.stopped(reason: 2, at: now).detail, "出错")
        XCTAssertEqual(ExtensionEvents.stopped(reason: 5, at: now).detail, "系统")
        // A start replaces a stop on 概览.
        XCTAssertEqual(ExtensionEvents.stopped(reason: 5, at: now).key, ExtensionEvents.started(at: now).key)
    }

    private struct CoreMessage: Error, LocalizedError {
        var errorDescription: String?
    }

    func testARefusedConfigurationKeepsAtMostTheRuleLineNumber() {
        let rule = ExtensionEvents.applyFailed(CoreMessage(errorDescription: "rule on line 12 is invalid"), at: now)
        XCTAssertEqual(rule?.text, "配置未能应用")
        XCTAssertEqual(rule?.detail, "第 12 行规则无效")
        XCTAssertTrue(rule?.notable == true)
        let other = ExtensionEvents.applyFailed(CoreMessage(errorDescription: "proxy 'a': vless://uuid@host:1 unsupported"), at: now)
        XCTAssertNil(other?.detail)
        // Subscription and rule-set failures have their own events and problems.
        XCTAssertNil(ExtensionEvents.applyFailed(CoreMessage(errorDescription: "subscription ab12: the download failed"), at: now))
        XCTAssertNil(ExtensionEvents.applyFailed(CoreMessage(errorDescription: #"rule set "x": the download failed"#), at: now))
    }

    func testRecordingAFailureWritesOneEventAndRethrowsTheSameError() {
        final class Sink: @unchecked Sendable { var records: [EventRecord] = [] }
        let sink = Sink()
        XCTAssertThrowsError(try ExtensionEvents.recordingFailure({ sink.records.append($0) }) { throw CoreMessage(errorDescription: "boom") }) {
            XCTAssertEqual(($0 as? CoreMessage)?.errorDescription, "boom")
        }
        XCTAssertEqual(sink.records.map(\.kind), [.applyFailed])
        XCTAssertEqual(try ExtensionEvents.recordingFailure({ sink.records.append($0) }) { 7 }, 7)
        XCTAssertEqual(sink.records.count, 1)
    }

    func testTheCoreRecoversOnlyAfterItFailed() {
        var tracker = CoreEventTracker()
        XCTAssertNil(tracker.switchedOn(running: true, error: nil, at: now))
        XCTAssertEqual(tracker.startFailed(detail: "内核未能启动", at: now).kind, .coreFailed)
        XCTAssertEqual(tracker.switchedOn(running: true, error: nil, at: now)?.kind, .coreRecovered)
        XCTAssertNil(tracker.switchedOn(running: true, error: nil, at: now))
        // A switch-on that left the core off is a failure with the redacted reason.
        let failed = tracker.switchedOn(running: false, error: "第 3 行规则无效", at: now)
        XCTAssertEqual(failed?.kind, .coreFailed)
        XCTAssertEqual(failed?.detail, "第 3 行规则无效")
        XCTAssertEqual(tracker.switchedOn(running: true, error: nil, at: now)?.text, "内核已恢复")
    }

    func testACrashFoundAtStartIsARecoveryWithTheCrashTime() {
        let record = ExtensionEvents.coreCrashed(crashedAt: now.addingTimeInterval(-600), at: now)
        XCTAssertEqual(record.text, "内核曾崩溃，已重新启动")
        XCTAssertEqual(record.kind, .coreRecovered)
        XCTAssertNotNil(record.detail)
    }

    // MARK: problems

    private func strictProblem(_ name: String = "Cursor") -> Problem {
        Problem(id: "targetGone:香港", kind: .targetGone, text: "「\(name)」的目标已失效", action: .openWindow, notifies: true, blocksTraffic: true,
                subjects: [Problem.Subject(name: name, blocksTraffic: true)])
    }

    func testAProblemThatAppearsAndClearsBecomesTwoEvents() {
        var tracker = ProblemEventTracker()
        XCTAssertTrue(tracker.update([], loaded: false, now: now).isEmpty)
        // The first complete list is the baseline: what is already wrong is not new.
        XCTAssertTrue(tracker.update([strictProblem()], loaded: true, now: now).isEmpty)
        XCTAssertTrue(tracker.update([strictProblem()], loaded: true, now: now.addingTimeInterval(10)).isEmpty)
        let cleared = tracker.update([], loaded: true, now: now.addingTimeInterval(20))
        XCTAssertEqual(cleared.map(\.text), ["严格模式：Cursor 已恢复"])
        XCTAssertFalse(cleared[0].notable)
        let again = tracker.update([strictProblem()], loaded: true, now: now.addingTimeInterval(30))
        XCTAssertEqual(again.map(\.text), ["严格模式：Cursor 已断网"])
        XCTAssertTrue(again[0].notable)
        XCTAssertEqual(again[0].key, cleared[0].key)
        XCTAssertEqual(again[0].category, .blocked)
    }

    func testEachAppOfOneAggregatedProblemKeepsItsOwnTransitions() {
        func blocked(_ names: [String]) -> [Problem] {
            names.isEmpty ? [] : [Problem(id: "strictBlocked", kind: .strictBlocked, text: "…", notifies: true,
                                          subjects: names.map { Problem.Subject(name: $0, blocksTraffic: true) })]
        }
        var tracker = ProblemEventTracker()
        _ = tracker.update([], loaded: true, now: now)
        var lines: [String] = []
        for names in [["Cursor"], ["Cursor", "Chrome"], ["Chrome"], []] {
            lines += tracker.update(blocked(names), loaded: true, now: now).map(\.text)
        }
        XCTAssertEqual(lines, ["严格模式：Cursor 已断网", "严格模式：Chrome 已断网", "严格模式：Cursor 已恢复", "严格模式：Chrome 已恢复"])
    }

    func testTheLinesForEachKeptProblem() {
        func text(_ problem: Problem, _ subject: Problem.Subject? = nil, cleared: Bool = false) -> String? {
            ProblemEventTracker.text(for: problem, subject: subject, cleared: cleared)
        }
        let fallback = Problem(id: "targetGone:x", kind: .targetGone, text: "…")
        let wps = Problem.Subject(name: "WPS", blocksTraffic: false)
        XCTAssertEqual(text(fallback, wps), "WPS 已改用自动选择")
        XCTAssertEqual(text(fallback, wps, cleared: true), "WPS 的目标已恢复")
        XCTAssertEqual(text(Problem(id: "strictBlocked", kind: .strictBlocked, text: "…"), Problem.Subject(name: "迅雷", blocksTraffic: true)),
                       "严格模式：迅雷已断网")
        XCTAssertEqual(text(Problem(id: "needsLogin", kind: .needsLogin, text: "需要登录 Wi-Fi")), "需要登录 Wi-Fi")
        XCTAssertEqual(text(Problem(id: "needsLogin", kind: .needsLogin, text: "需要登录 Wi-Fi"), cleared: true), "不再需要登录 Wi-Fi")
        XCTAssertEqual(text(Problem(id: "ruleSets", kind: .ruleSets, text: "3 个规则集无法更新")), "3 个规则集无法更新")
        XCTAssertNil(text(Problem(id: "extension", kind: .systemExtension, text: "系统扩展已断开")))
    }

    func testOnlyTheKeptKindsAreTracked() {
        var tracker = ProblemEventTracker()
        _ = tracker.update([], loaded: true, now: now)
        let noisy = [Problem(id: "systemProxy", kind: .systemProxy, text: "系统代理 127.0.0.1:1082 无响应"),
                     Problem(id: "network", kind: .network, text: "网络不可用")]
        XCTAssertTrue(tracker.update(noisy, loaded: true, now: now).isEmpty)
    }

    func testProblemEventsSortIntoTheFilterCategories() {
        func category(_ id: String) -> EventCategory { EventRecord(at: now, kind: .problem, text: "x", key: "problem:" + id).category }
        XCTAssertEqual(category("needsLogin"), .network)
        XCTAssertEqual(category("ruleSets"), .subscription)
        XCTAssertEqual(category("strictBlocked"), .blocked)
        XCTAssertEqual(category("targetGone:香港"), .blocked)
    }

    // MARK: names, filtering, sections

    func testTheNetworkNameComesFromTheNameChangeAroundTheExtensionsEvent() {
        var timeline = NetworkNameTimeline()
        timeline.observe("Office Wi-Fi", at: now.addingTimeInterval(-3_600))
        timeline.observe(nil, at: now.addingTimeInterval(-20))
        timeline.observe("Café", at: now.addingTimeInterval(4))
        timeline.observe("Café", at: now.addingTimeInterval(5))
        XCTAssertEqual(timeline.entries.map(\.name), ["Office Wi-Fi", "Café"])
        let switched = event("网络已切换", at: 0, notable: true, key: "network:switched")
        let later = event("网络已切换", at: 3_600, notable: true, key: "network:switched")
        let wake = event("已唤醒，连接已保留", at: 1, key: "wake")
        XCTAssertEqual(timeline.named([switched, later, wake]).map(\.text), ["网络已切换到 Café", "网络已切换", "已唤醒，连接已保留"])
        // Two networks with the same display name leave no entry: the line simply has no name.
        XCTAssertEqual(NetworkNameTimeline().named([switched]).map(\.text), ["网络已切换"])
    }

    func testTheFilterAndTheSearchNarrowTheList() {
        let records = [event("网络中断 20 秒"), event("内核未能启动", kind: .coreFailed, detail: "第 4 行规则无效"),
                       event("订阅 公司 更新失败", kind: .subscription), event("严格模式：Cursor 已断网", kind: .problem, key: "problem:strictBlocked")]
        XCTAssertEqual(EventList.filtered(records, category: .all, search: "").count, 4)
        XCTAssertEqual(EventList.filtered(records, category: .network, search: "").map(\.text), ["网络中断 20 秒"])
        XCTAssertEqual(EventList.filtered(records, category: .core, search: "").map(\.kind), [.coreFailed])
        XCTAssertEqual(EventList.filtered(records, category: .subscription, search: "").count, 1)
        XCTAssertEqual(EventList.filtered(records, category: .blocked, search: "").count, 1)
        XCTAssertEqual(EventList.filtered(records, category: .all, search: "cursor").count, 1)
        XCTAssertEqual(EventList.filtered(records, category: .all, search: "第 4 行").count, 1)
        XCTAssertEqual(EventList.filtered(records, category: .network, search: "订阅").count, 0)
    }

    func testTheListGroupsByDayNewestFirst() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        let noon = Date(timeIntervalSince1970: TimeInterval(1_800_000_000 - 1_800_000_000 % 86_400 + 43_200))
        let records = [EventRecord(at: noon.addingTimeInterval(-86_400), kind: .wake, text: "昨天早"),
                       EventRecord(at: noon.addingTimeInterval(-86_400 + 60), kind: .wake, text: "昨天晚"),
                       EventRecord(at: noon, kind: .wake, text: "今天")]
        let sections = EventList.sections(records, calendar: calendar)
        XCTAssertEqual(sections.map { $0.records.map(\.text) }, [["今天"], ["昨天晚", "昨天早"]])
        XCTAssertEqual(sections.map { EventList.title(of: $0.day, now: noon, calendar: calendar) }, ["今天", "昨天"])
        XCTAssertEqual(EventList.title(of: noon.addingTimeInterval(-3 * 86_400), now: noon, calendar: calendar).contains("日"), true)
    }

    func testCopyTakesTheTimeAndTheLine() {
        XCTAssertTrue(EventList.copyText(event("网络已切换")).hasSuffix("  网络已切换"))
        XCTAssertTrue(EventList.copyText(event("x")).contains("-"))
    }

    // MARK: the merged log on 概览

    func testOverviewRowsComeFromBothFilesAndSurviveARestart() {
        let extensionSide = [event("网络已切换", at: -600, kind: .network, notable: true, key: "network:switched"),
                             event("已唤醒，连接已保留", at: -300, kind: .wake, key: "wake")]
        let appSide = [EventRecord(at: now.addingTimeInterval(-1_200), kind: .subscription, text: "订阅 公司 更新失败", notable: true,
                                   key: SubscriptionChanges.failedKey("ab"), retry: "ab")]
        let merged = EventLogCodec.merged([extensionSide, appSide])
        let rows = OverviewEvents.rows(problems: [], events: merged, now: now)
        // The wake is in the full list only.
        XCTAssertEqual(rows.map(\.text), ["网络已切换", "订阅 公司 更新失败"])
        XCTAssertNil(rows[1].action)
    }

    // MARK: diagnostics

    func testTheDiagnosticsBundleCarriesBothEventFilesWithoutAddresses() throws {
        let dirty = EventLogCodec.data(for: [event("正常")]) + Data(
            #"{"at":"2026-10-09T00:00:00Z","kind":"subscription","text":"订阅 https://sub.example.com/x?token=SECRETTOKEN 失败","key":"k","notable":true}"#.utf8
        ) + Data([0x0A])
        let url = temporaryFile()
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try dirty.write(to: url)
        let exported = try XCTUnwrap(EventFileReader.exportData(url))
        let input = DiagnosticsBundle.Input(appVersion: "1", appBuild: "1", coreVersion: nil, macOSVersion: "26", extensionState: .activated,
                                            proxyStatus: "运行中", routingPaused: false, runtime: nil, coreCrashLog: nil,
                                            extensionEvents: exported, appEvents: exported, rules: "", profile: nil, shareLinks: "")
        let entries = DiagnosticsBundle.entries(for: input)
        let names = entries.map(\.name)
        XCTAssertTrue(names.contains("AppRoute-diagnostics/events-extension.jsonl"))
        XCTAssertTrue(names.contains("AppRoute-diagnostics/events-app.jsonl"))
        let text = entries.map { String(decoding: $0.data, as: UTF8.self) }.joined()
        XCTAssertFalse(text.contains("SECRETTOKEN"))
        XCTAssertFalse(text.contains("sub.example.com"))
        // Without events the bundle has no such files.
        var empty = input
        empty.extensionEvents = nil
        empty.appEvents = nil
        XCTAssertFalse(DiagnosticsBundle.entries(for: empty).map(\.name).contains { $0.contains("events-") })
    }
}
