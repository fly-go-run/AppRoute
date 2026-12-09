import SystemExtensions
import XCTest

// MARK: Config edits apply live (PolicySync) and the restart fallback

@MainActor
private final class Sink {
    var log: [String] = []
    var restarts: [[AppPolicy]] = []
    var reports: [String] = []
    var statuses: [ExtensionRuntimeStatus] = []
    var delivery = PolicySync.Delivery.now
    var nodesReply: Data? = Sink.ok
    var routingReply: Data? = Sink.ok
    var configurationReply: Data? = Sink.ok
    /// What the last `applyConfiguration` carried: links, rules, profile.
    var configuration: (links: String, rules: String, profile: RoutingProfile?)?
    var profile: RoutingProfile?

    static let ok = try? JSONEncoder().encode(ProviderReply(ok: true, error: nil))
    static func coreDown() -> Data? {
        try? JSONEncoder().encode(ProviderReply(ok: false, error: "内核未运行，节点将在下次启动时生效",
                                                status: ExtensionRuntimeStatus(coreRunning: false, paused: false, coreError: "内核未能启动")))
    }
    static func ruleError() -> Data? {
        try? JSONEncoder().encode(ProviderReply(ok: false, error: "第 3 行规则无效",
                                                status: ExtensionRuntimeStatus(coreRunning: true, paused: false)))
    }

    func sync(policies: [AppPolicy] = []) -> PolicySync {
        PolicySync(persisted: policies, hooks: .init(
            save: { _, _ in "MATCH,DIRECT" },
            delivery: { [self] in delivery },
            currentRules: { "MATCH,DIRECT" },
            send: { [self] _, _ in log.append("rules"); return routingReply },
            sendPaused: { _ in Sink.ok },
            rollback: { _ in }, rollbackPaused: { _ in },
            applied: { _ in },
            report: { [self] in reports.append($0) },
            sendNodes: { [self] _ in log.append("nodes"); return nodesReply },
            currentShareLinks: { "vless://x@example.com:443#a" },
            sendConfiguration: { [self] _, links, rules, profile in
                log.append("configuration"); configuration = (links, rules, profile); return configurationReply
            },
            currentProfile: { [self] in profile },
            statusReported: { [self] in statuses.append($0) },
            requestRestart: { [self] in restarts.append($0) }))
    }
}

@MainActor
final class ConfigurationApplyTests: XCTestCase {
    private func strict() -> AppPolicy {
        AppPolicy(match: .bundle(identifier: "a", path: "/A.app"), displayName: "A", action: .proxy(target: "AI"), strict: true)
    }

    func testChangingBothNodesAndRulesInOneSaveIsOneApplyConfiguration() async {
        let sink = Sink()
        sink.profile = DefaultProfile.make().profile
        let sync = sink.sync(policies: [strict()])
        sync.submitConfiguration(rulesChanged: true, nodesChanged: true)
        await sync.waitUntilIdle()
        XCTAssertEqual(sink.log, ["configuration"], "one message, no restart")
        XCTAssertEqual(sink.configuration?.links, "vless://x@example.com:443#a")
        XCTAssertEqual(sink.configuration?.rules, "MATCH,DIRECT")
        XCTAssertEqual(sink.configuration?.profile, sink.profile)
        XCTAssertTrue(sink.restarts.isEmpty)
        XCTAssertTrue(sink.reports.isEmpty)
    }

    func testAProfileChangeAloneGoesAsApplyConfiguration() async {
        let sink = Sink()
        let sync = sink.sync()
        sync.submitConfiguration(rulesChanged: false, nodesChanged: false, profileChanged: true)
        await sync.waitUntilIdle()
        XCTAssertEqual(sink.log, ["configuration"])
    }

    /// A node renamed together with the apps that use it: the new names and the new policy targets reach the core in one message.
    func testAPolicyChangeInTheSameSaveGoesAsApplyConfiguration() async {
        let sink = Sink()
        let sync = sink.sync(policies: [strict()])
        sync.submitConfiguration(rulesChanged: false, nodesChanged: true, policiesChanged: true)
        await sync.waitUntilIdle()
        XCTAssertEqual(sink.log, ["configuration"], "not a nodes message followed by (or without) the policies")
    }

    /// The migration finishes while an on-demand start is still connecting (it read the old configuration): with no app
    /// policies nothing else would be sent, and `connected()` would otherwise send at most the rules.
    func testAMigrationSubmittedWhileConnectingIsSentOnceAsOneApplyConfigurationWhenConnected() async {
        let sink = Sink()
        sink.delivery = .later
        sink.profile = DefaultProfile.make().profile
        let sync = sink.sync()
        sync.submitConfiguration(rulesChanged: true, nodesChanged: false, profileChanged: true)
        await sync.waitUntilIdle()
        XCTAssertTrue(sink.log.isEmpty)
        XCTAssertTrue(sync.unsentConfiguration)
        sink.delivery = .now
        sync.connected()
        await sync.waitUntilIdle()
        XCTAssertEqual(sink.log, ["configuration"], "exactly one message, and no applyRouting that would fail on the old core")
        XCTAssertEqual(sink.configuration?.profile, sink.profile)
        XCTAssertFalse(sync.unsentConfiguration)
        sync.connected()
        await sync.waitUntilIdle()
        XCTAssertEqual(sink.log, ["configuration"], "not sent again")
    }

    func testMigrationWaitsThroughConnectedOldProcessAndActivationUntilMatchingBuildReplies() async {
        let sink = Sink()
        var state = ExtensionState.checking
        var runningBuild: String? = nil
        func updateDelivery() {
            sink.delivery = state.canSendMessages(embeddedBuild: "new", runningBuild: runningBuild) ? .now : .later
        }
        updateDelivery()
        sink.profile = DefaultProfile.make().profile
        let sync = sink.sync()
        sync.submitConfiguration(rulesChanged: true, nodesChanged: false, profileChanged: true)
        await sync.waitUntilIdle()
        for nextState in [ExtensionState.checking, .replacing, .activated] {
            state = nextState
            runningBuild = "old"
            updateDelivery()
            sync.connected() // A connected notification does not identify which process is answering.
            await sync.waitUntilIdle()
            XCTAssertTrue(sink.log.isEmpty)
            XCTAssertTrue(sync.unsentConfiguration)
        }
        runningBuild = "new"
        updateDelivery()
        sync.connected()
        await sync.waitUntilIdle()
        XCTAssertEqual(sink.log, ["configuration"])
        XCTAssertEqual(sink.configuration?.profile, sink.profile)
        XCTAssertFalse(sync.unsentConfiguration)
        XCTAssertTrue(sink.reports.isEmpty)
    }

    func testRejectedConfigurationKeepsTheWholeUpdateUntilRetrySucceeds() async {
        let sink = Sink()
        sink.configurationReply = try? JSONEncoder().encode(ProviderReply(ok: false, error: "无法识别的消息"))
        let sync = sink.sync()
        sync.submitConfiguration(rulesChanged: true, nodesChanged: true, profileChanged: true)
        await sync.waitUntilIdle()
        XCTAssertTrue(sync.unsentConfiguration)
        XCTAssertEqual(sink.reports.count, 1)
        sink.configurationReply = Sink.ok
        sync.connected()
        await sync.waitUntilIdle()
        XCTAssertEqual(sink.log, ["configuration", "configuration"])
        XCTAssertFalse(sync.unsentConfiguration)
        sync.connected()
        await sync.waitUntilIdle()
        XCTAssertEqual(sink.log.count, 2)
    }

    func testUnansweredConfigurationAndRejectedNodesRemainPending() async {
        let sink = Sink()
        sink.configurationReply = nil
        let sync = sink.sync()
        sync.submitConfiguration(rulesChanged: true, nodesChanged: true)
        await sync.waitUntilIdle()
        XCTAssertTrue(sync.unsentConfiguration)
        sink.configurationReply = Sink.ok
        sync.connected()
        await sync.waitUntilIdle()
        XCTAssertFalse(sync.unsentConfiguration)
        sink.nodesReply = Sink.ruleError()
        sync.submitConfiguration(rulesChanged: false, nodesChanged: true)
        await sync.waitUntilIdle()
        XCTAssertTrue(sync.unsentNodes)
        sink.nodesReply = Sink.ok
        sync.connected()
        await sync.waitUntilIdle()
        XCTAssertFalse(sync.unsentNodes)
        XCTAssertEqual(sink.log, ["configuration", "configuration", "nodes", "nodes"])
    }

    func testApplyConfigurationWithTheCoreDownAsksForARestart() async {
        let sink = Sink()
        sink.configurationReply = Sink.coreDown()
        let policies = [strict()]
        let sync = sink.sync(policies: policies)
        sync.submitConfiguration(rulesChanged: true, nodesChanged: true)
        await sync.waitUntilIdle()
        XCTAssertEqual(sink.restarts, [policies], "one core retry request: the extension starts the core again, capture and enforcement stay")
        XCTAssertTrue(sink.reports.isEmpty)
    }

    func testARefusedApplyConfigurationIsReportedAndKeptSaved() async {
        let sink = Sink()
        sink.configurationReply = Sink.ruleError()
        let sync = sink.sync()
        sync.submitConfiguration(rulesChanged: true, nodesChanged: true)
        await sync.waitUntilIdle()
        XCTAssertTrue(sink.restarts.isEmpty)
        XCTAssertEqual(sink.reports.count, 1)
    }

    func testOnlyWhatChangedIsSent() async {
        let sink = Sink()
        let sync = sink.sync()
        sync.submitConfiguration(rulesChanged: true, nodesChanged: false)
        sync.submitConfiguration(rulesChanged: false, nodesChanged: true)
        await sync.waitUntilIdle()
        XCTAssertEqual(sink.log, ["rules", "nodes"])
    }

    func testCoreNotRunningAsksForARestartOnceInsteadOfReporting() async {
        let sink = Sink()
        sink.nodesReply = Sink.coreDown()
        let policies = [strict()]
        let sync = sink.sync(policies: policies)
        sync.submitConfiguration(rulesChanged: false, nodesChanged: true)
        await sync.waitUntilIdle()
        XCTAssertEqual(sink.log, ["nodes"])
        XCTAssertEqual(sink.restarts, [policies])
        XCTAssertTrue(sink.reports.isEmpty)
        XCTAssertEqual(sink.statuses.first?.coreRunning, false)
    }

    func testRulesRefusedWithCoreDownAlsoAsksForARestart() async {
        let sink = Sink()
        sink.routingReply = Sink.coreDown()
        let sync = sink.sync()
        sync.submitConfiguration(rulesChanged: true, nodesChanged: false)
        await sync.waitUntilIdle()
        XCTAssertEqual(sink.restarts.count, 1)
    }

    func testABadRuleLineWithTheCoreRunningIsReportedNotRestarted() async {
        let sink = Sink()
        sink.routingReply = Sink.ruleError()
        let sync = sink.sync()
        sync.submitConfiguration(rulesChanged: true, nodesChanged: false)
        await sync.waitUntilIdle()
        XCTAssertTrue(sink.restarts.isEmpty)
        XCTAssertEqual(sink.reports.count, 1)
        XCTAssertTrue(sink.reports[0].contains("第 3 行规则无效"))
    }

    func testWhileStartingTheEditWaitsForConnectedAndNotRunningSendsNothing() async {
        let sink = Sink()
        sink.delivery = .later
        let sync = sink.sync()
        sync.submitConfiguration(rulesChanged: true, nodesChanged: true)
        await sync.waitUntilIdle()
        XCTAssertTrue(sink.log.isEmpty)
        XCTAssertTrue(sync.unsentConfiguration)
        sink.delivery = .now
        sync.connected()
        await sync.waitUntilIdle()
        XCTAssertEqual(sink.log, ["configuration"], "what was saved together goes out together")
        XCTAssertFalse(sync.unsent || sync.unsentNodes || sync.unsentConfiguration)
        XCTAssertTrue(sink.restarts.isEmpty)

        let stopped = Sink()
        stopped.delivery = .never
        let other = stopped.sync()
        other.submitConfiguration(rulesChanged: true, nodesChanged: true)
        await other.waitUntilIdle()
        XCTAssertTrue(stopped.log.isEmpty && stopped.restarts.isEmpty)
    }


    func testMessagesAndStatusInReplies() throws {
        guard case let .applyNodes(links) = try JSONDecoder().decode(ProviderMessage.self, from: ProviderExchange.nodesRequest(shareLinks: "a")) else {
            return XCTFail("wrong message")
        }
        XCTAssertEqual(links, "a")
        guard case .queryStatus = try JSONDecoder().decode(ProviderMessage.self, from: ProviderExchange.statusRequest()) else {
            return XCTFail("wrong message")
        }
        let status = ExtensionRuntimeStatus(coreRunning: false, paused: false, coreError: "内核未能启动", missingTargets: ["g"])
        let data = try JSONEncoder().encode(ProviderReply(ok: true, error: nil, status: status))
        XCTAssertEqual(ProviderExchange.interpret(data).status, status)
        XCTAssertFalse(ProviderExchange.interpret(data).cannotApply)
    }
}

// MARK: Status text

final class RuntimeStatusTextTests: XCTestCase {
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
}

// MARK: Backup and restore

private final class MemorySecrets: SecretStore {
    var value: String?
    var readFails = false
    struct Locked: Error {}
    func read() throws -> String? {
        if readFails { throw Locked() }
        return value
    }
    func write(_ value: String?) throws { self.value = value }
}

final class ConfigurationBackupTests: XCTestCase {
    private func makeBackup() -> (ConfigurationBackup, MemorySecrets, URL) {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("approute-backup-\(UUID().uuidString)")
        let secrets = MemorySecrets()
        return (ConfigurationBackup(fileURL: dir.appendingPathComponent("configuration.json"), secrets: secrets), secrets, dir)
    }

    private func sample() -> ProxyConfiguration {
        let policy = AppPolicy(match: .bundle(identifier: "com.example.app", path: "/Applications/Example.app"),
                               displayName: "Example", action: .proxy(target: "AI"), strict: true)
        return ProxyConfiguration(providerConfiguration: [
            CoreConfigurationKey.shareLinks: "vless://secret@example.com:443#a",
            CoreConfigurationKey.rules: "MATCH,DIRECT",
            CoreConfigurationKey.appPolicies: AppPolicyCoding.encode([policy]),
            CoreConfigurationKey.routingPaused: true,
            CoreConfigurationKey.controllerSecret: "s3cret",
        ])
    }

    func testRoundTripKeepsEverythingAndLinksOnlyInTheSecretStore() throws {
        let (backup, secrets, dir) = makeBackup()
        defer { try? FileManager.default.removeItem(at: dir) }
        XCTAssertNil(try backup.load())
        let config = sample()
        try backup.save(config)
        XCTAssertEqual(try backup.load(), config)
        XCTAssertEqual(secrets.value, config.shareLinks)
        let json = try String(contentsOf: backup.fileURL, encoding: .utf8)
        XCTAssertFalse(json.contains("vless://"), "share links must not be in the file")
        let permissions = try FileManager.default.attributesOfItem(atPath: backup.fileURL.path)[.posixPermissions] as? Int
        XCTAssertEqual(permissions, 0o600)
    }

    func testTheOutboundModeSurvivesTheBackupAndAnOldBackupRestoresAsRule() throws {
        let (backup, _, dir) = makeBackup()
        defer { try? FileManager.default.removeItem(at: dir) }
        for mode in [OutboundMode.global, .direct] {
            var config = sample()
            config.outboundMode = mode
            try backup.save(config)
            XCTAssertEqual(try backup.load()?.outboundMode, mode)
            XCTAssertEqual(try backup.load(), config)
        }
        // 规则 is written as no field at all, and a backup from before the mode existed reads the same way.
        try backup.save(sample())
        let json = try String(contentsOf: backup.fileURL, encoding: .utf8)
        XCTAssertFalse(json.contains("outboundMode"))
        XCTAssertEqual(try backup.load()?.outboundMode, .rule)
        let old = #"{"rules":"MATCH,DIRECT","appPolicies":[],"routingPaused":false,"controllerPort":19190,"controllerSecret":"s"}"#
        try old.write(to: backup.fileURL, atomically: true, encoding: .utf8)
        XCTAssertEqual(try backup.load()?.outboundMode, .rule)
    }

    func testClearingTheLinksRemovesTheSecret() throws {
        let (backup, secrets, dir) = makeBackup()
        defer { try? FileManager.default.removeItem(at: dir) }
        var config = sample()
        try backup.save(config)
        config.shareLinks = ""
        try backup.save(config)
        XCTAssertNil(secrets.value)
        XCTAssertEqual(try backup.load()?.shareLinks, "")
    }

    func testAnUnreadableSecretStoreIsAnErrorNotEmptyLinksAndNothingIsDeleted() throws {
        let (backup, secrets, dir) = makeBackup()
        defer { try? FileManager.default.removeItem(at: dir) }
        try backup.save(sample())
        secrets.readFails = true
        XCTAssertThrowsError(try backup.load())
        XCTAssertNotNil(secrets.value, "a failed read never removes the stored links")
    }

    func testRestoreWhenTheSystemHasNoConfigurationAndABackupExists() {
        let backup = sample()
        XCTAssertEqual(ConfigurationRestore.decision(stored: nil, backup: backup), .restore(backup))
        XCTAssertEqual(ConfigurationRestore.decision(stored: [:], backup: backup), .restore(backup))
        XCTAssertEqual(ConfigurationRestore.decision(stored: [CoreConfigurationKey.controllerSecret: "x"], backup: backup),
                       .restore(backup))
    }

    func testNoRestoreWhenTheSystemHasAConfigurationOrThereIsNoBackup() {
        let stored: [String: Any] = [CoreConfigurationKey.shareLinks: "", CoreConfigurationKey.rules: ""]
        XCTAssertEqual(ConfigurationRestore.decision(stored: stored, backup: sample()), .keep)
        XCTAssertEqual(ConfigurationRestore.decision(stored: sample().providerConfiguration, backup: sample()), .keep)
        XCTAssertEqual(ConfigurationRestore.decision(stored: nil, backup: nil), .keep)
    }
}

// MARK: Extension update without the activation page

final class ExtensionUpdateTests: XCTestCase {
    private let embedded = (build: "2", short: "0.1.0")

    private func entry(_ build: String, enabled: Bool = false, waiting: Bool = false, uninstalling: Bool = false) -> ExtensionProperties {
        ExtensionProperties(bundleVersion: build, bundleShortVersion: "0.1.0", isEnabled: enabled,
                            isAwaitingUserApproval: waiting, isUninstalling: uninstalling)
    }

    func testAutoReplaceOnlyWhenAnOlderVersionIsEnabled() {
        XCTAssertTrue(ExtensionStateResolver.shouldAutoReplace(found: [entry("1", enabled: true)], embedded: embedded))
        XCTAssertTrue(ExtensionStateResolver.shouldAutoReplace(found: [entry("1", enabled: true), entry("2")], embedded: embedded))
    }

    func testNoAutoReplaceForFreshInstallCurrentOrPendingVersions() {
        XCTAssertFalse(ExtensionStateResolver.shouldAutoReplace(found: [], embedded: embedded))
        XCTAssertFalse(ExtensionStateResolver.shouldAutoReplace(found: [entry("1")], embedded: embedded))
        XCTAssertFalse(ExtensionStateResolver.shouldAutoReplace(found: [entry("1", uninstalling: true)], embedded: embedded))
        XCTAssertFalse(ExtensionStateResolver.shouldAutoReplace(found: [entry("2", enabled: true)], embedded: embedded))
        XCTAssertFalse(ExtensionStateResolver.shouldAutoReplace(found: [entry("1", enabled: true), entry("2", waiting: true)], embedded: embedded))
        XCTAssertFalse(ExtensionStateResolver.shouldAutoReplace(found: [entry("1", enabled: true)], embedded: nil))
    }

    func testReplacingKeepsThePagesAndOfferNoSecondRequest() {
        XCTAssertTrue(ExtensionState.replacing.isReady)
        XCTAssertFalse(ExtensionState.replacing.canRequestActivation)
        XCTAssertNotNil(ExtensionState.replacing.statusLine)
    }

    private func systemError(_ code: OSSystemExtensionError.Code) -> NSError {
        NSError(domain: OSSystemExtensionErrorDomain, code: code.rawValue,
                userInfo: [NSLocalizedDescriptionKey: "system text"])
    }

    func testCommonFailuresBecomeOneSentence() {
        XCTAssertEqual(ExtensionActivationError.classify(systemError(.unsupportedParentBundleLocation)),
                       .failed("AppRoute 需要放在「应用程序」文件夹中"))
        XCTAssertEqual(ExtensionActivationError.classify(systemError(.forbiddenBySystemPolicy)),
                       .failed("系统策略禁止安装系统扩展"))
        XCTAssertEqual(ExtensionActivationError.classify(systemError(.codeSignatureInvalid)), .failed("system text"))
        XCTAssertEqual(ExtensionActivationError.classify(NSError(domain: "other", code: 3, userInfo: [NSLocalizedDescriptionKey: "x"])),
                       .failed("x"))
    }

    func testCancelIsNotAFailure() {
        XCTAssertEqual(ExtensionActivationError.classify(systemError(.requestCanceled)), .canceled)
    }
}
