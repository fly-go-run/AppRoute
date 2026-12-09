import Observation
import XCTest
import NetworkExtension

/// PERF4: the backup runs behind one serial queue, off the main actor, in the order the saves were made.
private final class SlowSecrets: SecretStore, @unchecked Sendable {
    private let lock = NSLock()
    private var stored: String?
    private(set) var writes = 0
    let delay: TimeInterval
    var failsWrites = false
    init(delay: TimeInterval) { self.delay = delay }

    func read() throws -> String? { lock.withLock { stored } }
    func write(_ value: String?) throws {
        Thread.sleep(forTimeInterval: delay)
        if failsWrites { throw CocoaError(.fileWriteUnknown) }
        lock.withLock { stored = value; writes += 1 }
    }
}

final class QueuedBackupTests: XCTestCase {
    private func makeBackup(delay: TimeInterval) -> (QueuedConfigurationBackup, SlowSecrets, URL) {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("approute-queued-backup-\(UUID().uuidString)")
        let secrets = SlowSecrets(delay: delay)
        let backup = ConfigurationBackup(fileURL: dir.appendingPathComponent("configuration.json"), secrets: secrets)
        return (QueuedConfigurationBackup(backup), secrets, dir)
    }

    private func configuration(links: String, rules: String) -> ProxyConfiguration {
        ProxyConfiguration(providerConfiguration: [
            CoreConfigurationKey.shareLinks: links,
            CoreConfigurationKey.rules: rules,
            CoreConfigurationKey.controllerSecret: "s3cret",
        ])
    }

    func testSaveReturnsBeforeTheSlowWritesFinish() {
        let (backup, secrets, dir) = makeBackup(delay: 0.2)
        defer { try? FileManager.default.removeItem(at: dir) }
        let started = ContinuousClock.now
        backup.save(configuration(links: "vless://a@example.com:443#a", rules: "MATCH,DIRECT"))
        XCTAssertLessThan(started.duration(to: .now), .milliseconds(100), "the caller (the main actor) never waits for the Keychain")
        backup.flush()
        XCTAssertEqual(secrets.writes, 1)
    }

    func testTwoQuickSavesLeaveTheSecond() async throws {
        let (backup, secrets, dir) = makeBackup(delay: 0.05)
        defer { try? FileManager.default.removeItem(at: dir) }
        let first = configuration(links: "vless://a@example.com:443#a", rules: "MATCH,DIRECT")
        let second = configuration(links: "vless://b@example.com:443#b", rules: "MATCH,节点选择")
        backup.save(first)
        backup.save(second)
        let loaded = try await backup.load()
        XCTAssertEqual(loaded, second, "the backup equals the configuration of the later save")
        XCTAssertEqual(secrets.writes, 2, "both saves ran, in order")
        let file = try String(contentsOf: backup.fileURL, encoding: .utf8)
        XCTAssertTrue(file.contains("MATCH,节点选择"))
        XCTAssertFalse(file.contains("MATCH,DIRECT"))
    }

    func testALoadWaitsForSavesQueuedBeforeIt() async throws {
        let (backup, _, dir) = makeBackup(delay: 0.1)
        defer { try? FileManager.default.removeItem(at: dir) }
        let saved = configuration(links: "vless://a@example.com:443#a", rules: "MATCH,DIRECT")
        backup.save(saved)
        let loaded = try await backup.load()
        XCTAssertEqual(loaded, saved, "a load right after a queued save sees it")
    }

    func testAFailedWriteNeverReachesTheCaller() async throws {
        let (backup, secrets, dir) = makeBackup(delay: 0)
        defer { try? FileManager.default.removeItem(at: dir) }
        secrets.failsWrites = true
        backup.save(configuration(links: "vless://a@example.com:443#a", rules: "MATCH,DIRECT"))
        backup.flush()
        // The next save still runs: one failure does not wedge the queue.
        secrets.failsWrites = false
        let later = configuration(links: "vless://b@example.com:443#b", rules: "MATCH,DIRECT")
        backup.save(later)
        let loaded = try await backup.load()
        XCTAssertEqual(loaded, later)
    }

    func testALoadThatCannotReadThrowsThroughTheQueue() async {
        struct Locked: Error {}
        final class Throwing: SecretStore, @unchecked Sendable {
            func read() throws -> String? { throw Locked() }
            func write(_ value: String?) throws {}
        }
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("approute-queued-backup-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let backup = QueuedConfigurationBackup(ConfigurationBackup(fileURL: dir.appendingPathComponent("configuration.json"), secrets: Throwing()))
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try? Data("{\"rules\":\"\",\"appPolicies\":[],\"routingPaused\":false,\"controllerPort\":9090,\"controllerSecret\":\"x\"}".utf8)
            .write(to: backup.fileURL)
        do {
            _ = try await backup.load()
            XCTFail("an unreadable Keychain must not look like no backup")
        } catch {
            XCTAssertTrue(error is Locked)
        }
    }
}

/// PERF4: pages read `isConnected` / `isCoreServing`, which change once per start or stop; a press or an intermediate status
/// leaves a view that read only those untouched.
@MainActor
final class RunStateTests: XCTestCase {
    func testDerivedFlagsFollowTheStatusAndTheRuntime() {
        let state = RunState()
        XCTAssertFalse(state.isConnected)
        XCTAssertFalse(state.isCoreServing)

        state.proxyStatus = .connecting
        state.refreshDerived()
        XCTAssertFalse(state.isConnected)

        state.proxyStatus = .connected
        state.refreshDerived()
        XCTAssertTrue(state.isConnected)
        XCTAssertTrue(state.isCoreServing, "no answer from the extension yet counts as serving, as before")

        state.runtimeStatus = ExtensionRuntimeStatus(coreRunning: false, paused: false, coreError: "x", coreStarting: false)
        state.refreshDerived()
        XCTAssertTrue(state.isConnected)
        XCTAssertFalse(state.isCoreServing)

        state.runtimeStatus = ExtensionRuntimeStatus(coreRunning: true, paused: false, coreError: nil, coreStarting: true)
        state.refreshDerived()
        XCTAssertFalse(state.isCoreServing, "a core that is still starting cannot be asked yet")

        state.runtimeStatus = ExtensionRuntimeStatus(coreRunning: true, paused: false, coreError: nil, coreStarting: false)
        state.proxyStatus = .disconnected
        state.refreshDerived()
        XCTAssertFalse(state.isConnected)
        XCTAssertFalse(state.isCoreServing)
    }

    func testTheUntrackedMirrorsAlwaysHoldTheCurrentValues() {
        let state = RunState()
        state.proxyStatus = .connected
        state.refreshDerived()
        XCTAssertTrue(state.isConnectedNow)
        XCTAssertTrue(state.isCoreServingNow)
        state.proxyStatus = .disconnecting
        state.refreshDerived()
        XCTAssertFalse(state.isConnectedNow)
        XCTAssertFalse(state.isCoreServingNow)
    }

    /// Whether `read` is invalidated by `change`, the way a view body is.
    private func invalidates(read: @escaping () -> Void, by change: () -> Void) -> Bool {
        final class Flag: @unchecked Sendable { var fired = false }
        let flag = Flag()
        withObservationTracking(read, onChange: { flag.fired = true })
        change()
        return flag.fired
    }

    func testAPressAndIntermediateStatusesLeaveAPageThatReadsTheFlagsAlone() {
        let state = RunState()
        let readsFlags = { _ = state.isConnected; _ = state.isCoreServing }
        XCTAssertFalse(invalidates(read: readsFlags) { state.intent = true }, "the press")
        XCTAssertFalse(invalidates(read: readsFlags) {
            state.proxyStatus = .connecting
            state.refreshDerived()
        }, "disconnected to connecting")
        XCTAssertTrue(invalidates(read: readsFlags) {
            state.proxyStatus = .connected
            state.refreshDerived()
        }, "connected is the one change a page shows")
    }

    func testAHiddenPageReadsWithoutSubscribing() {
        let state = RunState()
        XCTAssertFalse(invalidates(read: { _ = state.isConnectedNow; _ = state.isCoreServingNow }) {
            state.proxyStatus = .connected
            state.refreshDerived()
        })
    }

    func testTheSwitchAndTheStatusLineDoReadTheIntent() {
        let state = RunState()
        XCTAssertTrue(invalidates(read: { _ = state.intent }) { state.intent = true })
        XCTAssertTrue(invalidates(read: { _ = state.proxyStatus }) { state.proxyStatus = .connecting })
    }
}
