import XCTest

final class StrictModeTests: XCTestCase {
    private func policy(_ action: AppPolicy.Action, strict: Bool = false) -> AppPolicy {
        AppPolicy(match: .bundle(identifier: "com.a", path: "/Applications/Alpha.app"), displayName: "Alpha",
                  action: action, strict: strict)
    }

    private func entry(_ policies: [AppPolicy]) -> AppEntry {
        let identity = AppIdentity(bundlePath: "/Applications/Alpha.app", bundleIdentifier: "com.a", name: "Alpha",
                                   executablePath: nil)
        return AppList.sections(stats: [], policies: policies, pending: [identity]).all[0]
    }

    func testTheSwitchIsOfferedForProxyOnly() {
        XCTAssertTrue(entry([policy(.proxy(target: "AI"))]).offersStrictMode)
        XCTAssertFalse(entry([policy(.direct)]).offersStrictMode)
        XCTAssertFalse(entry([policy(.block)]).offersStrictMode)
        XCTAssertFalse(entry([]).offersStrictMode, "跟随默认")
    }

    func testRowLockShowsOnlyForStrictProxyApps() {
        XCTAssertTrue(entry([policy(.proxy(target: "AI"), strict: true)]).isStrict)
        XCTAssertFalse(entry([policy(.proxy(target: "AI"))]).isStrict)
        XCTAssertFalse(entry([policy(.direct, strict: true)]).isStrict, "a kept flag has no effect off 代理")
        XCTAssertFalse(entry([policy(.block, strict: true)]).isStrict)
    }

    func testSwitchingStrictChangesOnlyThatFlag() {
        let other = AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "curl", action: .block)
        let policies = [other, policy(.proxy(target: "AI"))]
        let on = PolicyEdit.policies(policies, strict: true, for: entry(policies))
        XCTAssertEqual(on, [other, policy(.proxy(target: "AI"), strict: true)])
        XCTAssertEqual(PolicyEdit.policies(on, strict: false, for: entry(on)), policies)
        XCTAssertEqual(PolicyEdit.policies(on, strict: true, for: entry(on)), on, "unchanged")
    }

    func testStrictIsIgnoredForOtherChoices() {
        let policies = [policy(.direct)]
        XCTAssertEqual(PolicyEdit.policies(policies, strict: true, for: entry(policies)), policies)
        XCTAssertEqual(PolicyEdit.policies([], strict: true, for: entry([])), [])
    }

    func testStrictSurvivesLeavingAndReturningToProxy() {
        var policies = [policy(.proxy(target: "AI"), strict: true)]
        policies = PolicyEdit.policies(policies, choosing: .direct, for: entry(policies), defaultTarget: "节点选择")
        XCTAssertEqual(policies.first?.strict, true)
        XCTAssertFalse(entry(policies).isStrict)
        policies = PolicyEdit.policies(policies, choosing: .block, for: entry(policies), defaultTarget: "节点选择")
        XCTAssertEqual(policies.first?.strict, true)
        policies = PolicyEdit.policies(policies, choosing: .proxy, for: entry(policies), defaultTarget: "节点选择")
        XCTAssertEqual(policies.first?.action, .proxy(target: "节点选择"))
        XCTAssertTrue(entry(policies).isStrict, "switching back restores it")
    }
}

final class RoutingStatusTests: XCTestCase {
    func testStatusTextForRunningAndStopped() {
        XCTAssertEqual(RoutingStatus.lines(phase: .running), .init(title: "运行中", note: nil))
        XCTAssertEqual(RoutingStatus.lines(phase: .stopped), .init(title: "已停止", note: nil))
    }

    func testCoreDownReplacesRunning() {
        let down = ExtensionRuntimeStatus(coreRunning: false, paused: false, coreError: "第 2 行规则无效")
        let lines = RoutingStatus.lines(phase: .running, runtime: down)
        XCTAssertEqual(lines.title, "内核未运行")
        XCTAssertEqual(lines.help, "第 2 行规则无效")
    }

    func testRunningWhenCoreRunsOrUnknown() {
        let up = ExtensionRuntimeStatus(coreRunning: true, paused: false)
        XCTAssertEqual(RoutingStatus.lines(phase: .running, runtime: up).title, "运行中")
        XCTAssertEqual(RoutingStatus.lines(phase: .running).title, "运行中")
    }

    func testStoppedKeepsItsOwnText() {
        let down = ExtensionRuntimeStatus(coreRunning: false, paused: true)
        XCTAssertEqual(RoutingStatus.lines(phase: .stopped, runtime: down).title, "已停止")
    }

    func testTransitionalPhases() {
        XCTAssertEqual(RoutingStatus.lines(phase: .starting).title, "正在启动…")
        XCTAssertEqual(RoutingStatus.lines(phase: .reconnecting).title, "正在重连…")
        XCTAssertEqual(RoutingStatus.lines(phase: .stopping).title, "正在停止…")
    }

    func testTheSwitchIsOnWhileRunningOrOnItsWay() {
        XCTAssertTrue(RoutingStatus.isOn(phase: .running))
        XCTAssertTrue(RoutingStatus.isOn(phase: .starting))
        XCTAssertTrue(RoutingStatus.isOn(phase: .reconnecting))
        XCTAssertFalse(RoutingStatus.isOn(phase: .stopped))
        XCTAssertFalse(RoutingStatus.isOn(phase: .stopping))
    }

    func testTheSwitchFollowsTheTapWhileThePhaseCatchesUp() {
        // Tapped on from 已停止: the switch is on at once, the word is 正在启动…, never 运行中 before it runs.
        for phase in [RunPhase.stopped, .stopping] {
            XCTAssertTrue(RoutingStatus.isOn(phase: phase, intent: true))
            XCTAssertEqual(RoutingStatus.lines(phase: phase, intent: true).title, "正在启动…")
        }
        // The real phase decides once it has started: the word is the phase's own.
        XCTAssertEqual(RoutingStatus.lines(phase: .starting, intent: true).title, "正在启动…")
        XCTAssertEqual(RoutingStatus.lines(phase: .running, intent: true).title, "运行中")
        // Tapped off while running: off at once, 正在停止… until 已停止.
        for phase in [RunPhase.running, .starting, .reconnecting] {
            XCTAssertFalse(RoutingStatus.isOn(phase: phase, intent: false))
            XCTAssertEqual(RoutingStatus.lines(phase: phase, intent: false).title, "正在停止…")
        }
        XCTAssertEqual(RoutingStatus.lines(phase: .stopping, intent: false).title, "正在停止…")
        XCTAssertEqual(RoutingStatus.lines(phase: .stopped, intent: false).title, "已停止")
        // A cancelled or failed request clears the intent: the switch is back where the phase says.
        XCTAssertTrue(RoutingStatus.isOn(phase: .running, intent: nil))
        XCTAssertFalse(RoutingStatus.isOn(phase: .stopped, intent: nil))
        XCTAssertEqual(RoutingStatus.lines(phase: .running, intent: nil).title, "运行中")
    }

    func testThePreparingCoreStaysHonestUnderAnOnIntent() {
        let preparing = ExtensionRuntimeStatus(coreRunning: false, paused: false, coreError: nil, coreStarting: true)
        XCTAssertEqual(RoutingStatus.lines(phase: .running, intent: true, runtime: preparing).title, "正在准备内核…")
    }

    func testNoWordMentionsPause() {
        for phase in [RunPhase.stopped, .starting, .running, .reconnecting, .stopping] {
            for intent in [nil, true, false] as [Bool?] {
                XCTAssertFalse(RoutingStatus.lines(phase: phase, intent: intent).title.contains("暂停"))
            }
        }
    }

    func testAConfigurationSavedPausedIsReleasedAsTheSwitchBeingOff() {
        var paused = ProxyConfiguration(providerConfiguration: [CoreConfigurationKey.routingPaused: true])
        XCTAssertTrue(paused.releaseLegacyPause())
        XCTAssertFalse(paused.routingPaused)
        XCTAssertFalse(paused.releaseLegacyPause(), "already released: nothing more to stop")
        var plain = ProxyConfiguration(providerConfiguration: [:])
        XCTAssertFalse(plain.releaseLegacyPause())
        XCTAssertFalse(plain.routingPaused)
        let written = paused.providerConfiguration
        XCTAssertEqual(written[CoreConfigurationKey.routingPaused] as? Bool, false, "saved as not paused")
    }

}
