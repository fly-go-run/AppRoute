import NetworkExtension
import XCTest

final class IOSRuntimePolicyTests: XCTestCase {
    func testSystemDNSHandoverKeepsRouterAfterVirtualServers() {
        let stale = "198.18.0.2,198.18.0.4,198.19.255.255,::ffff:198.19.0.2,fd00:198:18::2,fe80::1"
        XCTAssertEqual(IOSSystemDNS.upstreams(stale), [])
        XCTAssertEqual(IOSSystemDNS.upstreams(stale + ",192.168.100.1,::ffff:192.168.100.1,fd01::53"),
                       ["192.168.100.1:53", "[fd01::53]:53"])
        XCTAssertEqual(IOSSystemDNS.upstreams("127.0.0.1,::,::1,::ffff:127.0.0.1,198.17.255.255,198.20.0.1"),
                       ["198.17.255.255:53", "198.20.0.1:53"])
    }

    func testAutomationOffWhilePreparingStopCannotSupersedeCommand() {
        var intent = IOSVPNIntent()
        let arming = intent.editAutomation(toggle: true)
        let stop = intent.begin(.stop)
        XCTAssertNotEqual(arming, intent.preferences, "a queued enable is stale after stop")
        let disarm = intent.editAutomation(toggle: true)
        XCTAssertEqual(intent.command, stop, "still issue stop after disarming or timeout")
        XCTAssertEqual(intent.preparing, .stop)
        XCTAssertEqual(intent.editAutomation(toggle: false), disarm, "SSID edit shares the automation intent")
        intent.finish(stop)
        XCTAssertNil(intent.preparing)
        let start = intent.begin(.start)
        XCTAssertNotEqual(disarm, intent.preferences)
        intent.finish(stop)
        XCTAssertEqual(intent.preparing, .start, "ignore late completion for the old command")
        intent.finish(start)
        XCTAssertNil(intent.preparing)
    }

    func testApplyAfterStartBeforeConnectingNotification() {
        for status in [NEVPNStatus.disconnected, .invalid, .connecting, .reasserting, .connected] {
            var sync = IOSLiveConfigApply()
            sync.edit(status: status, starting: status == .disconnected || status == .invalid)
            guard let first = sync.pending else { XCTFail("lost edit at status \(status)"); continue }
            sync.disconnected(starting: true)
            XCTAssertEqual(sync.pending, first)
            sync.edit(status: .connected, starting: false)
            guard let latest = sync.pending else { XCTFail("missing live update"); continue }
            sync.acknowledge(first)
            XCTAssertEqual(sync.pending, latest, "ignore a stale IPC reply")
            sync.acknowledge(latest)
            XCTAssertNil(sync.pending)
        }
    }

    func testStopDropsLiveApplyAndDisconnectedEditDoesNotArmIt() {
        var sync = IOSLiveConfigApply()
        sync.edit(status: .connecting, starting: true)
        sync.disconnected(starting: false)
        XCTAssertNil(sync.pending)
        sync.edit(status: .disconnected, starting: false)
        XCTAssertNil(sync.pending)
    }

    func testReaderFailureIsTerminalOnlyWhileRunningAndDoesNotSplitBatches() {
        var stopped = IOSTunnelLifetime()
        stopped.stop()
        XCTAssertFalse(stopped.failRead(), "cancellation wakes the blocked reader")
        var failed = IOSTunnelLifetime()
        XCTAssertTrue(failed.failRead())
        XCTAssertFalse(failed.failRead(), "report at most once")
        let packets = Array(repeating: Data([0x45]), count: 64)
        var input = IOSTunnelIngress()
        var calls = 0
        let pending = input.inject(packets[...], attempt: 0, mtu: 1500, readerFailed: { failed.readFailed }) { _ in
            calls += 1
            return -1
        }
        XCTAssertTrue(pending.isEmpty)
        XCTAssertEqual(calls, 1)
        XCTAssertEqual(input.dropped, 64)
        XCTAssertEqual(input.accepted, 0)
    }

    func testBurstOfSamePathWakesOnlyRebindsOnce() {
        let now = ContinuousClock.now
        var gate = IOSTailnetRebind()
        XCTAssertFalse(gate.admit(node: 0, change: 3, now: now))
        XCTAssertFalse(gate.admit(node: 1, change: nil, now: now))
        for second in 0..<6 {
            XCTAssertEqual(gate.admit(node: 1, change: 0, now: now + .seconds(second)), second == 0)
        }
        XCTAssertTrue(gate.admit(node: 1, change: 0, now: now + .seconds(60)))
        XCTAssertTrue(gate.admit(node: 1, change: 2, now: now + .seconds(61)))
        XCTAssertTrue(gate.admit(node: 1, change: 3, now: now + .seconds(62)))
        XCTAssertTrue(gate.admit(node: 2, change: 0, now: now + .seconds(63)))
    }

    func testMissedNotificationsUseActualConnectionStatus() {
        let now = ContinuousClock.now
        var start = IOSVPNTransition(.start, now: now)
        XCTAssertEqual(start.observe(.disconnected, now: now), .waiting)
        // The app may have been suspended past the deadline.
        XCTAssertEqual(start.observe(.connected, now: now + .seconds(30)), .reached)
        var stop = IOSVPNTransition(.stop, now: now)
        XCTAssertEqual(stop.observe(.connected, now: now), .waiting)
        XCTAssertEqual(stop.observe(.disconnecting, now: now + .seconds(7)), .waiting)
        XCTAssertEqual(stop.observe(.disconnected, now: now + .seconds(9)), .reached)
    }

    func testStuckStopAndUnexpectedReconnectAllowRetry() {
        let now = ContinuousClock.now
        var stop = IOSVPNTransition(.stop, now: now)
        XCTAssertEqual(stop.observe(.disconnecting, now: now), .waiting)
        XCTAssertEqual(stop.observe(.disconnecting, now: now + .seconds(8)), .timedOut)
        var retry = IOSVPNTransition(.stop, now: now)
        XCTAssertEqual(retry.observe(.disconnecting, now: now), .waiting)
        XCTAssertEqual(retry.observe(.connected, now: now + .seconds(8)), .timedOut)
        XCTAssertEqual(retry.observe(.invalid, now: now + .seconds(8)), .reached)
    }

    func testStartWithoutAcknowledgementAndFailedStart() {
        let now = ContinuousClock.now
        for status in [NEVPNStatus.disconnected, .connecting, .reasserting, .invalid] {
            var start = IOSVPNTransition(.start, now: now)
            XCTAssertEqual(start.observe(status, now: now), .waiting)
            XCTAssertEqual(start.observe(status, now: now + .seconds(20)), .timedOut)
        }
        var start = IOSVPNTransition(.start, now: now)
        XCTAssertEqual(start.observe(.connecting, now: now), .waiting)
        XCTAssertEqual(start.observe(.disconnected, now: now), .failed)
    }

    @MainActor
    func testLateCallbackCannotCompleteOldStartOrBlockNextStop() async throws {
        let queue = IOSPreferenceQueue()
        var pending: CheckedContinuation<Void, Never>?
        var commands = [String]()
        let late = expectation(description: "callback arrived after timeout")
        await queue.acquire()
        do {
            defer { queue.release() }
            try await IOSVPNDeadline.run(for: .milliseconds(30), late: { late.fulfill() }) {
                // Like an OS callback, the suspended operation ignores cancellation.
                await withCheckedContinuation { pending = $0 }
            }
            commands.append("start")
            XCTFail("Preparation should have timed out")
        } catch is IOSVPNTimeout {}
        await queue.acquire()
        let command = try await IOSVPNDeadline.run(for: .seconds(1)) { "stop" }
        commands.append(command)
        queue.release()
        let callback = try XCTUnwrap(pending)
        callback.resume()
        await fulfillment(of: [late], timeout: 2)
        XCTAssertEqual(commands, ["stop"])
    }

    @MainActor
    func testPreferenceErrorsAreNotConvertedToTimeouts() async {
        enum Failure: Error { case rejected }
        do {
            try await IOSVPNDeadline<Void>.run(for: .seconds(1)) { throw Failure.rejected }
            XCTFail("Expected an error")
        } catch Failure.rejected {} catch { XCTFail("Unexpected error \(error)") }
    }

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
