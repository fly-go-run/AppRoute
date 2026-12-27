import SystemExtensions
import XCTest

final class ExtensionStateTests: XCTestCase {
    private let embedded = (build: "7", short: "0.1.0")

    private func props(build: String = "7", short: String = "0.1.0", enabled: Bool = false,
                       waiting: Bool = false, uninstalling: Bool = false) -> ExtensionProperties {
        ExtensionProperties(bundleVersion: build, bundleShortVersion: short, isEnabled: enabled,
                            isAwaitingUserApproval: waiting, isUninstalling: uninstalling)
    }

    func testMessagesWaitForTheMatchingProcessEvenAfterActivationCompletes() throws {
        // The old build remains connected while sysextd registers its replacement.
        let old = try JSONDecoder().decode(ExtensionRuntimeStatus.self,
            from: Data(#"{"coreRunning":true,"paused":false,"missingTargets":[]}"#.utf8))
        XCTAssertNil(old.extensionBuild)
        for state in [ExtensionState.checking, .replacing, .activated, .needsReboot] {
            XCTAssertFalse(state.canSendMessages(embeddedBuild: "8", runningBuild: old.extensionBuild))
            XCTAssertFalse(state.canSendMessages(embeddedBuild: "8", runningBuild: "7"))
        }
        XCTAssertFalse(ExtensionState.replacing.canSendMessages(embeddedBuild: "8", runningBuild: "8"))
        XCTAssertTrue(ExtensionState.activated.canSendMessages(embeddedBuild: "8", runningBuild: "8"))
        XCTAssertFalse(ExtensionState.activated.canSendMessages(embeddedBuild: nil, runningBuild: nil))

        let current = ExtensionRuntimeStatus(coreRunning: true, paused: false, extensionBuild: "8")
        let reply = ProviderReply(ok: true, error: nil, status: current)
        let decoded = ProviderExchange.interpret(try JSONEncoder().encode(reply))
        XCTAssertEqual(decoded.status?.extensionBuild, "8")
    }

    func testNothingInstalledNeedsActivation() {
        XCTAssertEqual(ExtensionStateResolver.resolve(found: [], embedded: embedded), .notActivated)
    }

    func testEnabledMatchingVersionIsActivated() {
        XCTAssertEqual(ExtensionStateResolver.resolve(found: [props(enabled: true)], embedded: embedded), .activated)
    }

    func testAwaitingApprovalIsReportedAsSuch() {
        XCTAssertEqual(ExtensionStateResolver.resolve(found: [props(waiting: true)], embedded: embedded), .awaitingApproval)
    }

    func testSwitchedOffInSystemSettingsIsDisabled() {
        // The system still knows this version but it is neither enabled nor waiting: the owner turned it off.
        let state = ExtensionStateResolver.resolve(found: [props()], embedded: embedded)
        XCTAssertEqual(state, .disabled)
        XCTAssertFalse(state.isReady)
        XCTAssertFalse(state.canRequestActivation, "only the owner can turn it on again, in System Settings")
        XCTAssertEqual(state.statusLine, "系统扩展已关闭")
        XCTAssertEqual(state.settingsLine, "已关闭")
        XCTAssertEqual(ExtensionStateResolver.resolve(found: [props(), props(enabled: true)], embedded: embedded), .activated)
        XCTAssertEqual(ExtensionStateResolver.resolve(found: [props(uninstalling: true)], embedded: embedded), .notActivated)
    }

    func testOlderEnabledBuildDoesNotCountSoTheUserCanReplaceIt() {
        let old = props(build: "6", enabled: true)
        XCTAssertEqual(ExtensionStateResolver.resolve(found: [old], embedded: embedded), .notActivated)
        XCTAssertEqual(ExtensionStateResolver.resolve(found: [old, props(enabled: true)], embedded: embedded), .activated)
        XCTAssertEqual(ExtensionStateResolver.resolve(found: [props(short: "0.0.9", enabled: true)], embedded: embedded), .notActivated)
    }

    func testUninstallingEntryIsNotActive() {
        XCTAssertEqual(ExtensionStateResolver.resolve(found: [props(enabled: true, uninstalling: true)], embedded: embedded), .notActivated)
        XCTAssertEqual(ExtensionStateResolver.resolve(found: [props(waiting: true, uninstalling: true)], embedded: embedded), .notActivated)
    }

    func testUnknownEmbeddedVersionAcceptsAnyEntry() {
        XCTAssertEqual(ExtensionStateResolver.resolve(found: [props(build: "1", enabled: true)], embedded: nil), .activated)
    }

    func testReadinessAndWhatTheViewOffers() {
        XCTAssertTrue(ExtensionState.activated.isReady)
        XCTAssertTrue(ExtensionState.needsReboot.isReady)
        for state in [ExtensionState.checking, .notActivated, .requesting, .awaitingApproval, .failed("x")] {
            XCTAssertFalse(state.isReady)
        }
        XCTAssertTrue(ExtensionState.notActivated.canRequestActivation)
        XCTAssertTrue(ExtensionState.failed("x").canRequestActivation)
        for state in [ExtensionState.checking, .requesting, .awaitingApproval, .activated] {
            XCTAssertFalse(state.canRequestActivation)
        }
    }

    func testRunningProxyOnlyStandsInUntilTheLookupAnswers() {
        // Lookup still pending: a running proxy proves the extension works, so the pages show.
        XCTAssertTrue(ExtensionState.checking.isUsable(proxyRunning: true))
        XCTAssertFalse(ExtensionState.checking.isUsable(proxyRunning: false))
        // Confirmed mismatch (older build still running after an install): activation must stay reachable.
        let confirmed = ExtensionStateResolver.resolve(found: [props(build: "6", enabled: true)], embedded: embedded)
        XCTAssertEqual(confirmed, .notActivated)
        XCTAssertFalse(confirmed.isUsable(proxyRunning: true))
        XCTAssertTrue(confirmed.canRequestActivation)
        XCTAssertFalse(ExtensionState.awaitingApproval.isUsable(proxyRunning: true))
        XCTAssertTrue(ExtensionState.activated.isUsable(proxyRunning: false))
    }

    func testStatusLineOnlyWhenTheUserIsNeeded() {
        XCTAssertNil(ExtensionState.activated.statusLine)
        XCTAssertNil(ExtensionState.checking.statusLine)
        XCTAssertEqual(ExtensionState.notActivated.statusLine, "需要激活系统扩展")
        XCTAssertEqual(ExtensionState.awaitingApproval.statusLine, "等待批准")
        XCTAssertEqual(ExtensionState.failed("x").statusLine, "激活失败")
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
