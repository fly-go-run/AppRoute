import XCTest

/// OV3: the core's minute of traffic per app and exit, and what 概览 does with it.
final class MinuteTrafficTests: XCTestCase {
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000) // 30 000 000 minutes: on a boundary
    private let hk = ["节点选择", "香港 Reality"]
    private let jp = ["流媒体", "日本 Hysteria2"]
    private let hkExit = MinuteExit(group: "节点选择", node: "香港 Reality")
    private let jpExit = MinuteExit(group: "流媒体", node: "日本 Hysteria2")

    private func row(_ user: String = "", _ process: String = "", _ path: String = "", _ chain: [String], up: Int64 = 0, down: Int64) -> TrafficMinute.Row {
        .init(inUser: user, process: process, processPath: path, chain: chain, upload: up, download: down)
    }

    /// A row whose identity the core folded away (or never had).
    private func nameless(_ chain: [String], down: Int64) -> TrafficMinute.Row { row("", "", "", chain, down: down) }

    private func minute(to: Date, _ rows: [TrafficMinute.Row], partial: Bool = false) -> TrafficMinute {
        TrafficMinute(from: to.addingTimeInterval(-60), to: to, partial: partial, rows: rows)
    }

    private let chromeHelper = "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"
    private let chromeMain = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"

    private func apps(known: [AppIdentity] = [], bundles: [String: String] = [:]) -> MinuteApps {
        MinuteApps(known: known, bundleIdentifier: { bundles[$0] })
    }

    // MARK: decoding

    func testTheEndpointIsDecodedWithMillisecondTimes() throws {
        let json = """
        {"from":1799999940000,"to":1800000000000,"partial":true,"rows":[
          {"inUser":"signed:TEAM:com.example.tool","process":"tool","processPath":"/opt/tool","chain":["节点选择","东京"],"upload":7,"download":9},
          {"inUser":"","process":"","processPath":"","chain":[],"upload":1,"download":2}]}
        """
        let decoded = try JSONDecoder().decode(TrafficMinute.self, from: Data(json.utf8))
        XCTAssertEqual(decoded.from, Date(timeIntervalSince1970: 1_799_999_940))
        XCTAssertEqual(decoded.to, Date(timeIntervalSince1970: 1_800_000_000))
        XCTAssertTrue(decoded.partial)
        XCTAssertEqual(decoded.rows.count, 2)
        XCTAssertEqual(decoded.rows[0], row("signed:TEAM:com.example.tool", "tool", "/opt/tool", ["节点选择", "东京"], up: 7, down: 9))
        XCTAssertEqual(decoded.rows[1].chain, [])
        // A minute without bytes still has its span.
        let empty = try JSONDecoder().decode(TrafficMinute.self, from: Data(#"{"from":1,"to":61000,"partial":false,"rows":[]}"#.utf8))
        XCTAssertEqual(empty.rows, [])
        XCTAssertThrowsError(try JSONDecoder().decode(TrafficMinute.self, from: Data(#"{"rows":[]}"#.utf8)))
    }

    func testTheClientAsksWithTheSecretAndReadsTheStatus() async throws {
        let seen = LockedBox<URLRequest?>(nil)
        func client(status: Int, body: String) -> ControllerClient {
            ControllerClient(port: 19190, secret: "s3cret") { request in
                seen.set(request)
                return (Data(body.utf8), HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!)
            }
        }
        let ok = try await client(status: 200, body: #"{"from":0,"to":60000,"partial":false,"rows":[]}"#).trafficMinute()
        XCTAssertEqual(ok?.to, Date(timeIntervalSince1970: 60))
        XCTAssertEqual(seen.value?.url?.absoluteString, "http://127.0.0.1:19190/traffic/minute")
        XCTAssertEqual(seen.value?.value(forHTTPHeaderField: "Authorization"), "Bearer s3cret")
        let none = try await client(status: 204, body: "").trafficMinute()
        XCTAssertNil(none)
        do {
            _ = try await client(status: 401, body: "{}").trafficMinute()
            XCTFail("401 must throw")
        } catch { XCTAssertEqual(error as? ControllerError, .unauthorized) }
        do {
            _ = try await client(status: 200, body: "nonsense").trafficMinute()
            XCTFail("a malformed body must throw")
        } catch { XCTAssertEqual(error as? ControllerError, .malformedResponse) }
    }

    func testTheClientReadsTheDaysTheCoreKeeps() async throws {
        let seen = LockedBox<URLRequest?>(nil)
        // The shape of rust-core/src/traffic.rs `Ledger::view`; a row that does not check out is dropped.
        let body = #"{"today":{"date":"2026-12-27","direct":0,"proxy":0},"days":[{"date":"2026-12-25","direct":7,"proxy":5},{"date":"x","direct":1,"proxy":1}]}"#
        let client = ControllerClient(port: 19190, secret: "s3cret") { request in
            seen.set(request)
            return (Data(body.utf8), HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!)
        }
        let days = try await client.trafficDays()
        XCTAssertEqual(days, [TrafficToday(day: "2026-12-25", proxy: 5, direct: 7)].compactMap { $0 })
        XCTAssertEqual(seen.value?.url?.absoluteString, "http://127.0.0.1:19190/traffic/days")
    }

    // MARK: identity

    func testHelpersAndTheMainProcessAreOneApp() {
        let resolver = apps(bundles: ["/Applications/Google Chrome.app": "com.google.Chrome"])
        let helper = resolver.app(for: row("com.google.Chrome.helper", "Google Chrome Helper", chromeHelper, hk, down: 1))
        let main = resolver.app(for: row("com.google.Chrome", "Google Chrome", chromeMain, hk, down: 1))
        XCTAssertEqual(helper, main)
        XCTAssertEqual(main.key, "com.google.Chrome")
        XCTAssertEqual(main.name, "Google Chrome")
        XCTAssertEqual(main.kind, .bundle(path: "/Applications/Google Chrome.app"))
        XCTAssertEqual(MinuteApps.outermostBundle(of: chromeHelper), "/Applications/Google Chrome.app")
    }

    func testAnAppTheLogKnowsKeepsItsNameAndIconKind() {
        let record = FlowRecord(timestamp: t0, proto: "tcp", signingIdentifier: "x", appBundlePath: "/Applications/Cursor.app",
                                appBundleIdentifier: "com.todesktop.230313mzl4w4u92")
        let resolver = apps(known: [AppIdentity(record: record)])
        let app = resolver.app(for: row("node", "node", "/Applications/Cursor.app/Contents/Resources/app/resources/helpers/node", hk, down: 1))
        XCTAssertEqual(app.key, "com.todesktop.230313mzl4w4u92")
        XCTAssertEqual(app.name, "Cursor")
        // Without the log the disk is asked; an app it cannot name is keyed by its bundle path, never dropped.
        let unknown = apps().app(for: row("", "", "/Applications/Gone.app/Contents/MacOS/Gone", hk, down: 1))
        XCTAssertEqual(unknown.key, "/Applications/Gone.app")
        XCTAssertEqual(unknown.name, "Gone")
    }

    func testToolsAreKeyedByTheirExecutablePath() {
        let curl = apps().app(for: row("com.apple.curl", "curl", "/usr/bin/curl", hk, down: 1))
        XCTAssertEqual(curl, MinuteApp(key: "/usr/bin/curl", name: "curl", kind: .commandLine(path: "/usr/bin/curl")))
        let daemon = apps().app(for: row("com.apple.mDNSResponder", "mDNSResponder", "/usr/sbin/mDNSResponder", hk, down: 1))
        XCTAssertEqual(daemon.kind, .systemTool(path: "/usr/sbin/mDNSResponder"))
        // A tool that updates itself into versioned folders is named by its folder.
        let claude = apps().app(for: row("signed:Q6L2SF6YDW:com.anthropic.claude-code", "2.1.3", "/Users/alice/.local/share/claude/versions/2.1.3", hk, down: 1))
        XCTAssertEqual(claude.name, "claude")
        XCTAssertEqual(claude.key, "/Users/alice/.local/share/claude/versions/2.1.3")
    }

    func testWithoutAPathTheClaimIsReadConservatively() {
        let signed = apps().app(for: row("signed:TEAM:com.example.tool", "tool", "", hk, down: 1))
        XCTAssertEqual(signed, MinuteApp(key: "com.example.tool", name: "tool", kind: .unknown))
        let unverified = apps().app(for: row("unverified:signed:TEAM:com.evil", "x", "", hk, down: 1))
        XCTAssertEqual(unverified.key, "com.evil")
        let plain = apps().app(for: row("com.example.plain", "", "", hk, down: 1))
        XCTAssertEqual(plain, MinuteApp(key: "com.example.plain", name: "com.example.plain", kind: .unknown))
        let processOnly = apps().app(for: row("", "mystery", "", hk, down: 1))
        XCTAssertEqual(processOnly.key, "mystery")
        XCTAssertEqual(apps().app(for: nameless(hk, down: 1)), .other)
        // A claim the log can match gets the log's name.
        let record = FlowRecord(timestamp: t0, proto: "tcp", signingIdentifier: "com.example.plain", appBundlePath: "/Applications/Plain.app",
                                appBundleIdentifier: "com.example.plain")
        XCTAssertEqual(apps(known: [AppIdentity(record: record)]).app(for: row("com.example.plain", "", "", hk, down: 1)).name, "Plain")
    }

    func testRawKeysOfOneAppAddUpAndNoBytesAreDropped() throws {
        let resolver = apps(bundles: ["/Applications/Google Chrome.app": "com.google.Chrome"])
        let rows = [
            row("com.google.Chrome.helper", "Google Chrome Helper", chromeHelper, hk, up: 10, down: 100),
            row("com.google.Chrome", "Google Chrome", chromeMain, hk, up: 20, down: 200),
            row("com.google.Chrome", "Google Chrome", chromeMain, jp, up: 5, down: 50),
            row("curl", "curl", "/usr/bin/curl", ["DIRECT"], down: 7),
            nameless(hk, down: 3), // nothing known about it: it still has bytes
        ]
        let flows = resolver.flows(of: minute(to: t0, rows))
        XCTAssertEqual(flows.reduce(0) { $0 + $1.bytes }, 395)
        let list = MinuteExitGroups(flows: flows)
        let listed = list.groups.flatMap(\.rows)
        let hkGroup = try XCTUnwrap(list.groups.first { $0.id == MinuteExit(group: nil, node: hkExit.node).id })
        let jpGroup = try XCTUnwrap(list.groups.first { $0.id == MinuteExit(group: nil, node: jpExit.node).id })
        // Chrome is in both of its exits' groups, each with that exit's bytes.
        XCTAssertEqual(hkGroup.rows.first { $0.appKeys == ["com.google.Chrome"] }?.bytes, 330)
        XCTAssertEqual(jpGroup.rows.first { $0.appKeys == ["com.google.Chrome"] }?.bytes, 55)
        // The nameless bytes are in 其他 of their exit, not in a row of their own.
        let other = try XCTUnwrap(hkGroup.rows.first(where: \.isOther))
        XCTAssertEqual(other.bytes, 3)
        XCTAssertEqual(listed.reduce(0) { $0 + $1.bytes }, 395)
        XCTAssertEqual(Set(list.groups.map(\.title)), [NodeFlag.prefixed("香港 Reality"), NodeFlag.prefixed("日本 Hysteria2"), "直连"])
    }

    func testARowWithoutAChainOrBytesHasNothingToList() {
        let resolver = apps()
        let flows = resolver.flows(of: minute(to: t0, [row("a", "a", "/usr/bin/a", [], down: 50), row("b", "b", "/usr/bin/b", hk, down: 0),
                                                       row("c", "c", "/usr/bin/c", ["REJECT"], down: 9)]))
        XCTAssertTrue(flows.isEmpty)
    }

    func testMoreThanFiveAppsLeaveTheRestInOther() {
        let rows = (1...8).map { row("app.\($0)", "p", "/usr/bin/p\($0)", hk, down: Int64($0) * 100) } + [nameless(jp, down: 1000)]
        let list = MinuteExitGroups(flows: apps().flows(of: minute(to: t0, rows)))
        // The nameless row went through 日本: it is 其他 there, alone; 香港 has eight apps, five and 其他.
        let hkRows = list.groups.first { $0.id == MinuteExit(group: nil, node: hkExit.node).id }?.rows
        XCTAssertEqual(hkRows?.count, 6)
        XCTAssertEqual(hkRows?.last?.isOther, true)
        XCTAssertEqual(hkRows?.last?.bytes, 100 + 200 + 300, "the three smallest")
        XCTAssertEqual(hkRows?.last?.title, "其他 3 个应用")
        let jpRows = list.groups.first { $0.id == MinuteExit(group: nil, node: jpExit.node).id }?.rows
        XCTAssertEqual(jpRows?.map(\.bytes), [1000])
        XCTAssertEqual(jpRows?.first?.title, "其他 1 个应用")
    }

    // MARK: when to look

    func testItLooksOnEnteringThenAfterEachClockMinuteBegins() {
        var summary = MinuteSummary()
        XCTAssertTrue(summary.isDue(now: t0.addingTimeInterval(20)), "on entering, at once")
        summary.record(.minute(minute(to: t0, [row("a", "a", "/usr/bin/a", hk, down: 5)])), apps: apps(), now: t0.addingTimeInterval(20))
        for second in [21.0, 40, 59.9, 60.4, 60.99] { XCTAssertFalse(summary.isDue(now: t0.addingTimeInterval(second)), "at \(second)") }
        XCTAssertTrue(summary.isDue(now: t0.addingTimeInterval(61)))
        XCTAssertTrue(summary.isDue(now: t0.addingTimeInterval(65)))
        // The next minute arrives: quiet until the following boundary.
        summary.record(.minute(minute(to: t0.addingTimeInterval(60), [])), apps: apps(), now: t0.addingTimeInterval(61))
        XCTAssertFalse(summary.isDue(now: t0.addingTimeInterval(62)))
        XCTAssertFalse(summary.isDue(now: t0.addingTimeInterval(120.5)))
        XCTAssertTrue(summary.isDue(now: t0.addingTimeInterval(121)))
    }

    func testEnteringAgainLooksAtOnceEvenWithinTheSameMinute() {
        var summary = MinuteSummary()
        summary.record(.minute(minute(to: t0, [])), apps: apps(), now: t0.addingTimeInterval(10))
        XCTAssertFalse(summary.isDue(now: t0.addingTimeInterval(30)))
        summary.resume()
        XCTAssertTrue(summary.isDue(now: t0.addingTimeInterval(30)))
        summary.record(.minute(minute(to: t0, [])), apps: apps(), now: t0.addingTimeInterval(30))
        XCTAssertFalse(summary.isDue(now: t0.addingTimeInterval(31)), "the same minute again satisfies it")
    }

    func testAMinuteNotSealedYetIsRetriedWithAGrowingWait() {
        var summary = MinuteSummary()
        // No minute at all yet (a core that just started): 204 each time.
        var now = t0.addingTimeInterval(5)
        var looks: [Double] = []
        for _ in 0..<60 {
            if summary.isDue(now: now) {
                looks.append(now.timeIntervalSince(t0))
                summary.record(.none, apps: apps(), now: now)
            }
            now.addTimeInterval(1)
        }
        XCTAssertEqual(looks, [5, 7, 11, 19, 34, 49, 64], "2, 4, 8, then 15 s apart: a core that never seals is not asked every second")
        XCTAssertEqual(summary.flow, .warming)
        // It answers: the wait is forgotten.
        summary.record(.minute(minute(to: t0.addingTimeInterval(60), [])), apps: apps(), now: now)
        XCTAssertEqual(summary.flow, .idle)
        XCTAssertFalse(summary.isDue(now: now.addingTimeInterval(1)))
    }

    // MARK: what is kept

    func testTheSameMinuteTwiceIsTheSameModelAndAnOlderOneChangesNothing() throws {
        let a = minute(to: t0, [row("a", "a", "/usr/bin/a", hk, down: 500), row("b", "b", "/usr/bin/b", jp, down: 300)])
        let b = minute(to: t0.addingTimeInterval(60), [row("a", "a", "/usr/bin/a", hk, down: 100), row("c", "c", "/usr/bin/c", jp, down: 900)])
        var once = MinuteSummary(), twice = MinuteSummary()
        once.record(.minute(a), apps: apps(), now: t0)
        twice.record(.minute(a), apps: apps(), now: t0)
        let shown = twice.flow
        twice.record(.minute(a), apps: apps(), now: t0.addingTimeInterval(30))
        XCTAssertEqual(twice.flow, shown, "re-entering within the minute shows the identical model")
        XCTAssertEqual(twice.held, a.to)
        once.record(.minute(b), apps: apps(), now: t0.addingTimeInterval(61))
        twice.record(.minute(b), apps: apps(), now: t0.addingTimeInterval(61))
        XCTAssertEqual(once.flow, twice.flow, "a minute that was seen is not taken twice")
        let newest = twice.flow
        twice.record(.minute(a), apps: apps(), now: t0.addingTimeInterval(62)) // a late, older answer
        XCTAssertEqual(twice.flow, newest)
        XCTAssertEqual(twice.held, b.to)
    }

    func testAnEmptyMinuteIsQuietAndFailuresAreSaidAtOnce() {
        var summary = MinuteSummary()
        summary.record(.none, apps: apps(), now: t0)
        XCTAssertEqual(summary.flow, .warming, "no minute yet: nothing is drawn, nothing is claimed")
        summary.record(.minute(minute(to: t0, [])), apps: apps(), now: t0)
        XCTAssertEqual(summary.flow, .idle)
        summary.record(.minute(minute(to: t0.addingTimeInterval(60), [row("a", "a", "/usr/bin/a", hk, down: 5)])), apps: apps(), now: t0.addingTimeInterval(61))
        let kept = summary.flow
        guard case .flowing = kept else { return XCTFail("no list") }
        // A newer minute is expected (the clock passed the next boundary) and cannot be had: said at once.
        summary.record(.failed, apps: apps(), now: t0.addingTimeInterval(121))
        XCTAssertTrue(summary.isFailing)
        XCTAssertEqual(summary.flow, kept, "what was known is kept for when the core answers again")
        XCTAssertTrue(summary.isDue(now: t0.addingTimeInterval(123)), "the retry is due when its wait is over")
        summary.record(.minute(minute(to: t0.addingTimeInterval(120), [])), apps: apps(), now: t0.addingTimeInterval(123))
        XCTAssertFalse(summary.isFailing)
        XCTAssertEqual(summary.flow, .idle)
    }

    func testATransientFailureDoesNotTakeAwayTheMinuteThatIsStillCurrent() {
        var summary = MinuteSummary()
        summary.record(.minute(minute(to: t0, [row("a", "a", "/usr/bin/a", hk, down: 5)])), apps: apps(), now: t0.addingTimeInterval(10))
        let cached = summary.flow
        // Entered again within the same minute and the look fails.
        summary.resume()
        XCTAssertTrue(summary.isDue(now: t0.addingTimeInterval(30)))
        summary.record(.failed, apps: apps(), now: t0.addingTimeInterval(30))
        XCTAssertFalse(summary.isFailing)
        XCTAssertEqual(summary.flow, cached)
        // The retry is honoured although no new minute is due, and the controller has recovered.
        XCTAssertFalse(summary.isDue(now: t0.addingTimeInterval(31)))
        XCTAssertTrue(summary.isDue(now: t0.addingTimeInterval(32)))
        summary.record(.minute(minute(to: t0, [row("a", "a", "/usr/bin/a", hk, down: 5)])), apps: apps(), now: t0.addingTimeInterval(32))
        XCTAssertEqual(summary.flow, cached)
        XCTAssertFalse(summary.isFailing)
        XCTAssertFalse(summary.isDue(now: t0.addingTimeInterval(33)), "satisfied: no more retries")
    }

    // MARK: the page's model

    @MainActor private func ingest(_ model: OverviewModel, total: Int64, minute fetch: MinuteFetch?, at second: Double, connected: Bool = true) {
        let live = [LiveConnectionEntry(id: "c1", download: total)]
        model.ingest(response: connected ? ConnectionsResponse(connections: live, uploadTotal: 0, downloadTotal: total) : nil,
                     minute: fetch, entries: [], updates: [:], apps: [], now: t0.addingTimeInterval(second))
    }

    @MainActor func testTheDiagramChangesOnlyWithANewMinuteWhileTheRatesMoveEverySecond() {
        let model = OverviewModel()
        let a = minute(to: t0, [row("a", "a", "/usr/bin/a", hk, down: 500)])
        ingest(model, total: 0, minute: .minute(a), at: 10)
        XCTAssertFalse(model.traffic.isMeasured, "the first poll is a baseline")
        guard case .flowing = model.traffic.flow else { return XCTFail("the minute is drawn at once, before any rate exists") }
        let shown = model.traffic.flow
        var rates: [Double] = []
        for second in 11...59 {
            ingest(model, total: Int64(second) * Int64(1 + second % 7) * 1000, minute: nil, at: Double(second))
            XCTAssertEqual(model.traffic.flow, shown, "at \(second)")
            rates.append(model.traffic.down)
        }
        XCTAssertGreaterThan(zip(rates, rates.dropFirst()).filter { $0 != $1 }.count, 30)
        XCTAssertTrue(model.traffic.isMeasured)
        ingest(model, total: 70_000, minute: .minute(minute(to: t0.addingTimeInterval(60), [row("b", "b", "/usr/bin/b", jp, down: 900)])), at: 61)
        XCTAssertNotEqual(model.traffic.flow, shown)
    }

    @MainActor func testAResumedPageKeepsItsFiguresUntilTheFirstNewRate() {
        let model = OverviewModel()
        XCTAssertTrue(model.ingest(response: ConnectionsResponse(connections: [LiveConnectionEntry(id: "c1", download: 0)], uploadTotal: 0, downloadTotal: 0),
                                   minute: nil, entries: [], updates: [:], apps: [], now: t0), "the first poll is a baseline")
        ingest(model, total: 400_000, minute: nil, at: 1)
        ingest(model, total: 800_000, minute: nil, at: 2)
        XCTAssertTrue(model.traffic.isMeasured)
        let shown = model.traffic.down
        XCTAssertGreaterThan(shown, 0)
        // The window was covered and comes back: the first poll is a baseline again.
        model.resume()
        ingest(model, total: 9_000_000, minute: nil, at: 30)
        XCTAssertTrue(model.traffic.isMeasured, "the tile does not empty while the rate is measured again")
        XCTAssertEqual(model.traffic.down, shown)
        ingest(model, total: 9_100_000, minute: nil, at: 31)
        XCTAssertNotEqual(model.traffic.down, shown, "the first new rate replaces the kept one")
    }

    @MainActor func testUnavailableIsSaidAtOnceAndTheMinuteComesBack() {
        let model = OverviewModel()
        ingest(model, total: 0, minute: .minute(minute(to: t0, [row("a", "a", "/usr/bin/a", hk, down: 500)])), at: 10)
        let shown = model.traffic.flow
        // The controller stops answering.
        ingest(model, total: 0, minute: nil, at: 11, connected: false)
        XCTAssertEqual(model.traffic.flow, .unavailable)
        XCTAssertFalse(model.traffic.isMeasured)
        ingest(model, total: 0, minute: nil, at: 12)
        XCTAssertEqual(model.traffic.flow, shown, "the same minute is still the last one")
        // The minute alone fails: while it is the current one nothing changes...
        ingest(model, total: 0, minute: .failed, at: 13)
        XCTAssertEqual(model.traffic.flow, shown)
        // ...and once a newer one is due and cannot be had, it is said at once, until a look succeeds.
        ingest(model, total: 0, minute: .failed, at: 62)
        XCTAssertEqual(model.traffic.flow, .unavailable)
        ingest(model, total: 0, minute: nil, at: 63)
        XCTAssertEqual(model.traffic.flow, .unavailable)
        ingest(model, total: 0, minute: .minute(minute(to: t0.addingTimeInterval(60), [])), at: 64)
        XCTAssertEqual(model.traffic.flow, .idle)
    }

    /// The network card's figures come from the live rate alone: neither an idle minute nor a failed minute look hides them.
    @MainActor func testTheNetworkCardDependsOnlyOnTheLiveSampling() {
        let model = OverviewModel()
        ingest(model, total: 0, minute: .minute(minute(to: t0, [])), at: 10)
        XCTAssertEqual(model.traffic.flow, .idle)
        XCTAssertNil(model.traffic.rates, "the first poll is a baseline")
        ingest(model, total: 0, minute: nil, at: 11)
        XCTAssertEqual(model.traffic.rates, .quiet)
        // A download starts while the last minute was empty.
        ingest(model, total: 3_000_000, minute: nil, at: 12)
        XCTAssertEqual(model.traffic.flow, .idle)
        XCTAssertEqual(model.traffic.rates, .figures)
        // The minute look fails (a newer minute is due) while /connections still answers.
        ingest(model, total: 6_000_000, minute: .failed, at: 62)
        XCTAssertEqual(model.traffic.flow, .unavailable)
        XCTAssertEqual(model.traffic.rates, .figures)
        // /connections itself failing is what takes the figures away.
        ingest(model, total: 0, minute: nil, at: 63, connected: false)
        XCTAssertNil(model.traffic.rates)
    }

    @MainActor func testAnEmptyMinuteIsQuietAtOnce() {
        let model = OverviewModel()
        ingest(model, total: 0, minute: .minute(minute(to: t0, [])), at: 10)
        XCTAssertEqual(model.traffic.flow, .idle)
        ingest(model, total: 0, minute: .none, at: 12)
        XCTAssertEqual(model.traffic.flow, .idle)
    }

    @MainActor func testResettingForgetsTheMinute() {
        let model = OverviewModel()
        ingest(model, total: 0, minute: .minute(minute(to: t0, [row("a", "a", "/usr/bin/a", hk, down: 5)])), at: 10)
        model.reset()
        XCTAssertEqual(model.traffic, .warming)
        // The same minute is news again: the core it came from is gone.
        ingest(model, total: 0, minute: .minute(minute(to: t0, [])), at: 11)
        XCTAssertEqual(model.traffic.flow, .idle)
    }

    /// A controller whose minute is far in the future, so a look is never due again once it has been made.
    private final class StubController: TestController, @unchecked Sendable {
        let lock = NSLock()
        private var looks = 0
        let minute: TrafficMinute
        init(minute: TrafficMinute) { self.minute = minute }
        var looksCount: Int { lock.lock(); defer { lock.unlock() }; return looks }
        func proxies() async throws -> ProxiesResponse { throw URLError(.cancelled) }
        func delay(of node: String) async throws -> DelayResult { .failed }
        func connections() async throws -> ConnectionsResponse { ConnectionsResponse(connections: [], uploadTotal: 0, downloadTotal: 0) }
        func ruleProviders() async throws -> RuleProvidersResponse { throw URLError(.cancelled) }
        func trafficMinute() async throws -> TrafficMinute? { countLook(); return minute }
        private func countLook() { lock.lock(); looks += 1; lock.unlock() }
    }

    /// Leaving 概览 and coming back: one look each time the page is entered, none in between, and the same picture.
    @MainActor func testLeavingAndReturningLooksOncePerVisitAndShowsTheSamePicture() async throws {
        let far = Date().addingTimeInterval(3600)
        let api = StubController(minute: minute(to: far, [row("a", "a", "/usr/bin/a", hk, down: 500), row("b", "b", "/usr/bin/b", jp, down: 300)]))
        let model = OverviewModel()
        var firstVisit: OverviewTraffic.Flow = .warming
        for visit in 1...2 {
            let task = Task { @MainActor in await model.sample(api: api, source: { ([], [:], []) }) }
            try await Task.sleep(for: .milliseconds(2500)) // three polls
            task.cancel()
            await task.value
            XCTAssertEqual(api.looksCount, visit, "one look per visit")
            if visit == 1 { firstVisit = model.traffic.flow } else { XCTAssertEqual(model.traffic.flow, firstVisit) }
        }
        guard case .flowing = firstVisit else { return XCTFail("no list") }
    }
}

private final class LockedBox<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Value
    init(_ value: Value) { stored = value }
    var value: Value { lock.lock(); defer { lock.unlock() }; return stored }
    func set(_ value: Value) { lock.lock(); stored = value; lock.unlock() }
}
