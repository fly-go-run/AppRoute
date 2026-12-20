import XCTest

final class IOSRuntimePolicyTests: XCTestCase {
    func testOnlyRealPathChangesCloseEstablishedConnections() {
        XCTAssertFalse(IOSPathTransition.changed(from: nil, to: "en0|a"))
        XCTAssertFalse(IOSPathTransition.changed(from: "en0|a", to: "en0|a"))
        XCTAssertFalse(IOSPathTransition.changed(from: "en0|", to: "en0|a"))
        XCTAssertFalse(IOSPathTransition.changed(from: "en0|a", to: "en0|"))
        XCTAssertTrue(IOSPathTransition.changed(from: "en0|a", to: "en0|b"))
        XCTAssertTrue(IOSPathTransition.changed(from: "en0|a", to: "pdp_ip0|"))
    }

    /// PL2 M4: only a moved path raises the core's level; a DNS-only update sends none.
    func testCoreChangeLevels() {
        func change(_ previous: String?, _ lastOnline: String?, _ next: String, wake: Bool = false) -> Int? {
            IOSPathTransition.change(previous: previous, lastOnline: lastOnline, next: next, wake: wake)
        }
        XCTAssertNil(change(nil, nil, "en0|a"), "the first path is a baseline")
        XCTAssertNil(change("en0|a", "en0|a", "en0|a"), "same path: DNS servers only")
        XCTAssertEqual(change("en0|a", "en0|a", "en0|a", wake: true), 0)
        XCTAssertEqual(change("", "en0|a", "en0|a"), 0, "back on the same network")
        XCTAssertEqual(change("", "en0|a", "en0|b"), 3)
        XCTAssertEqual(change("en0|a", "en0|a", "pdp_ip0|c"), 3)
        XCTAssertEqual(change("en0|a", "en0|a", "en0|"), 2, "an address fingerprint went missing")
        XCTAssertEqual(change("en0|", "en0|a", "en0|a"), 2, "it came back")
        XCTAssertEqual(change(nil, nil, "en0|a", wake: true), 2)
    }

    /// PL2 M4: an online path reaches the core after a debounce. A second callback for the same new path (new DNS
    /// servers) before that must keep the pending level, measured from what the core was told.
    func testPendingTransitionSurvivesARepeatedPath() {
        var path = IOSPathState()
        XCTAssertNil(path.change(to: "en0|a", wake: false), "the first path is a baseline")
        path.deliver("en0|a")
        XCTAssertNil(path.change(to: "en0|a", wake: false), "same path: DNS servers only")

        XCTAssertTrue(path.offline())
        XCTAssertFalse(path.offline(), "told once")
        XCTAssertEqual(path.change(to: "en0|a", wake: false), 0, "back on the same network")
        XCTAssertEqual(path.change(to: "en0|a", wake: false), 0, "still pending for a second callback")
        path.deliver("en0|a")
        XCTAssertNil(path.change(to: "en0|a", wake: false), "delivered")

        XCTAssertEqual(path.change(to: "pdp_ip0|c", wake: false), 3, "a switch")
        XCTAssertEqual(path.change(to: "pdp_ip0|c", wake: false), 3, "the switch stays pending")
        path.deliver("pdp_ip0|c")
        XCTAssertNil(path.change(to: "pdp_ip0|c", wake: false))

        path.deliver("pdp_ip0|")
        XCTAssertEqual(path.lastOnline, "pdp_ip0|c", "a missing fingerprint keeps the full path")
        XCTAssertEqual(path.change(to: "pdp_ip0|c", wake: false), 2, "it came back")
    }

    func testMobileNodeReceivesOnlyItsDeviceName() throws {
        let raw = #"{"tailscale":{"enabled":true,"only":true,"hostname":"my-phone","forwards":[{"port":8080}]}}"#
        let ts = try XCTUnwrap(IOSRustProfile.tailnet(raw))
        XCTAssertTrue(ts.only)
        XCTAssertEqual(ts.settings, #"{"hostname":"my-phone"}"#)
        XCTAssertNil(try IOSRustProfile.tailnet(#"{"tailscale":{"enabled":false,"only":true}}"#))
        XCTAssertThrowsError(try IOSRustProfile.tailnet(#"{"tailscale":{"enabled":true,"hostname":"bad name"}}"#))
    }

    func testLegacyTailscaleProfileDoesNotChangeOnlyModeToProxy() throws {
        let mixed = #"{"version":1,"tailscale":{"enabled":true,"only":false},"groups":["preserved"]}"#
        let result = try IOSRustProfile.project(mixed)
        XCTAssertNil(result["tailscale"])
        XCTAssertEqual(result["groups"] as? [String], ["preserved"])
        XCTAssertThrowsError(try IOSRustProfile.project(#"{"version":1,"tailscale":{"enabled":true,"only":true}}"#)) {
            guard case IOSRustProfile.Failure.tailscaleOnly = $0 else { return XCTFail("unexpected error") }
        }
        XCTAssertThrowsError(try IOSRustProfile.project("[]"))
        XCTAssertEqual(try IOSRustProfile.project("")["version"] as? Int, 1)
    }

    /// PL2-M1: the core keeps the choices; the App Group table only hands over the app's choices made while the tunnel
    /// was off (IUI2) and, once, every choice an older tunnel kept there. What the core took leaves the table.
    func testPendingChoicesAreHandedToTheCoreOnce() throws {
        let suite = "AppRoute.selection-test." + UUID().uuidString
        let store = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { store.removePersistentDomain(forName: suite) }
        let app = IOSPendingSelections(store: store)
        app.record(group: "节点选择", member: "代理 A")
        app.record(group: "流媒体", member: "已删除")
        app.record(group: "节点选择", member: "代理 B")
        var merged: [[String: String]] = []
        let tunnel = IOSPendingSelections(store: store)
        tunnel.settle { merged.append($0); return true }
        XCTAssertEqual(merged, [["节点选择": "代理 B", "流媒体": "已删除"]])
        XCTAssertEqual(tunnel.values, [:])
        XCTAssertNil(store.object(forKey: "rust.manualSelections.v1"))
        // Nothing left: the next start hands nothing over.
        tunnel.settle { merged.append($0); return true }
        XCTAssertEqual(merged.count, 1)
    }

    func testAChoiceTheCoreDidNotTakeStays() throws {
        let suite = "AppRoute.selection-test." + UUID().uuidString
        let store = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { store.removePersistentDomain(forName: suite) }
        let table = IOSPendingSelections(store: store)
        table.record(group: "节点选择", member: "美国 01")
        table.settle { _ in false }
        XCTAssertEqual(table.values, ["节点选择": "美国 01"], "kept for the next start")
        // The app chooses again while the tunnel merges: the newer choice stays for the next start.
        table.settle { _ in
            table.record(group: "节点选择", member: "日本 01")
            table.record(group: "Telegram", member: "新加坡 01")
            return true
        }
        XCTAssertEqual(IOSPendingSelections(store: store).values, ["节点选择": "日本 01", "Telegram": "新加坡 01"])
    }

    func testIngressRetriesOnlyUnacceptedSuffix() {
        var input = IOSTunnelIngress()
        let frames = (0..<70).map { Data([0x45, UInt8($0)]) }
        var calls = 0
        let remaining = input.inject(frames[...], attempt: 0, mtu: 1500) { batch in
            calls += 1
            return calls == 1 ? Int32(batch.count / 7) : 0
        }
        XCTAssertEqual(input.accepted, 64)
        XCTAssertEqual(input.dropped, 0)
        XCTAssertEqual(remaining.count, 6)
        let done = input.inject(remaining, attempt: 1, mtu: 1500) { batch in
            XCTAssertEqual(batch[6], 64)
            return Int32(batch.count / 7)
        }
        XCTAssertTrue(done.isEmpty)
        XCTAssertEqual(input.accepted, 70)
        XCTAssertEqual(input.dropped, 0)
    }

    func testIngressInvalidAndPersistentPressure() {
        var input = IOSTunnelIngress()
        let frames = [Data(), Data([0x45]), Data([0]), Data([0x60])]
        let rest = input.inject(frames[...], attempt: 0, mtu: 1500) { batch in
            batch.count == 6 && batch[5] != 0 ? 1 : -1
        }
        XCTAssertTrue(rest.isEmpty)
        XCTAssertEqual(input.accepted, 2)
        XCTAssertEqual(input.dropped, 2)
        for attempt in 0...5 {
            let pending = input.inject(frames[...], attempt: attempt, mtu: 1500) { _ in 0 }
            XCTAssertEqual(pending.isEmpty, attempt == 5)
        }
        XCTAssertEqual(input.dropped, 6)
    }

    func testWarningBurstAndEscalation() {
        var gate = IOSMemoryPressureGate()
        let t = ContinuousClock.now
        let mib: UInt64 = 1 << 20
        for i in 0..<21 {
            let accepted = gate.admit(now: t + .milliseconds(i * 45), critical: false, available: 10 * mib)
            XCTAssertEqual(accepted, i == 0)
        }
        XCTAssertEqual(gate.skipped, 20)
        XCTAssertTrue(gate.admit(now: t + .seconds(1), critical: true, available: 10 * mib))
        XCTAssertFalse(gate.admit(now: t + .milliseconds(1001), critical: true, available: 10 * mib))
        XCTAssertTrue(gate.admit(now: t + .milliseconds(1002), critical: true, available: 8 * mib))
        XCTAssertTrue(gate.admit(now: t + .milliseconds(1252), critical: true, available: 8 * mib))
    }

    func testWarningCooldownAndNearLimit() {
        var gate = IOSMemoryPressureGate()
        let t = ContinuousClock.now
        let mib: UInt64 = 1 << 20
        XCTAssertTrue(gate.admit(now: t, critical: false, available: 3 * mib))
        XCTAssertFalse(gate.admit(now: t + .milliseconds(1999), critical: false, available: 3 * mib))
        XCTAssertTrue(gate.admit(now: t + .seconds(2), critical: false, available: 3 * mib))
        XCTAssertTrue(gate.admit(now: t + .milliseconds(2001), critical: false, available: 2 * mib - 1))
        XCTAssertFalse(gate.admit(now: t + .milliseconds(2002), critical: false, available: 0))
        XCTAssertTrue(gate.admit(now: t + .milliseconds(2251), critical: false, available: 0))
    }

    func testSystemStopAndTrustedWiFi() {
        for flags in 0..<32 {
            let arm = IOSOnDemandPolicy.shouldArm(wanted: flags & 1 != 0, automation: flags & 2 != 0,
                hasRoute: flags & 4 != 0, explicitStart: flags & 8 != 0, systemEnabled: flags & 16 != 0)
            // Only explicit start, already armed (including trusted Wi-Fi), or both.
            XCTAssertEqual(arm, [15, 23, 31].contains(flags))
        }
    }

    @MainActor
    func testStopMustVerifyPersistedPreferences() async {
        enum Failure: Error { case unavailable }
        for (saveErrors, loadErrors, expected) in [
            (0, [], true), (1, [], true), (2, [], false), (0, [1, 2], false),
            (0, [2], true), (0, [2, 3], false), (1, [2], false)
        ] {
            var enabled = true
            var saves = 0, loads = 0
            let cleared = await IOSOnDemandPolicy.disable {
                loads += 1
                if loadErrors.contains(loads) { throw Failure.unavailable }
                return !enabled
            } clearAndSave: {
                saves += 1
                if saves <= saveErrors { throw Failure.unavailable }
                enabled = false
            } failure: { _, _ in }
            XCTAssertEqual(cleared, expected)
            if cleared { XCTAssertFalse(enabled) }
            XCTAssertLessThanOrEqual(saves, 2)
        }
        let stuck = await IOSOnDemandPolicy.disable(loadCleared: { false }, clearAndSave: {}, failure: { _, _ in })
        XCTAssertFalse(stuck)
    }

    @MainActor
    func testStopWaitsForOutstandingPreferenceWrite() async {
        let queue = IOSPreferenceQueue()
        var order = [String]()
        await queue.acquire()
        let stop = Task { @MainActor in
            await queue.acquire()
            defer { queue.release() }
            order.append("stop")
        }
        await Task.yield()
        order.append("save")
        queue.release()
        await stop.value
        XCTAssertEqual(order, ["save", "stop"])
    }
}
