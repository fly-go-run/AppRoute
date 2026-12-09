import Foundation
import XCTest

final class AppIdentifiersAndExtensionTests: XCTestCase {
    func testResolveMacAppBundleID() {
        XCTAssertEqual(AppIdentifiers.resolveMacAppBundleID(from: "org.approute.AppRoute"), "org.approute.AppRoute")
        XCTAssertEqual(AppIdentifiers.resolveMacAppBundleID(from: "com.example.AppRoute.TransparentProxy"), "com.example.AppRoute")
        XCTAssertEqual(AppIdentifiers.resolveMacAppBundleID(from: "com.example.AppRoute.iOS"), "com.example.AppRoute")
        XCTAssertEqual(AppIdentifiers.resolveMacAppBundleID(from: "com.example.AppRoute.iOS.PacketTunnel"), "com.example.AppRoute")
        XCTAssertEqual(AppIdentifiers.resolveMacAppBundleID(from: "com.example.AppRoute.Tests"), "com.example.AppRoute")
        XCTAssertEqual(AppIdentifiers.resolveMacAppBundleID(from: "com.apple.dt.xctest.tool"), "org.approute.AppRoute")
        XCTAssertEqual(AppIdentifiers.resolveMacAppBundleID(from: nil), "org.approute.AppRoute")
        XCTAssertEqual(AppIdentifiers.resolveMacAppBundleID(from: ""), "org.approute.AppRoute")
    }

    func testExtensionDeactivationStateProperties() {
        XCTAssertFalse(ExtensionState.deactivating.isReady)
        XCTAssertFalse(ExtensionState.deactivating.canRequestActivation)
        XCTAssertFalse(ExtensionState.deactivating.canDeactivate)
        XCTAssertEqual(ExtensionState.deactivating.settingsLine, "正在移除…")
        XCTAssertEqual(ExtensionState.deactivating.statusLine, "正在移除系统扩展…")

        XCTAssertTrue(ExtensionState.activated.canDeactivate)
        XCTAssertTrue(ExtensionState.disabled.canDeactivate)
        XCTAssertTrue(ExtensionState.awaitingApproval.canDeactivate)
        XCTAssertTrue(ExtensionState.needsReboot.canDeactivate)
        XCTAssertFalse(ExtensionState.notActivated.canDeactivate)
        XCTAssertFalse(ExtensionState.checking.canDeactivate)
        XCTAssertFalse(ExtensionState.requesting.canDeactivate)
        XCTAssertFalse(ExtensionState.replacing.canDeactivate)
        XCTAssertFalse(ExtensionState.failed("err").canDeactivate)
    }

    func testDeactivatingProducesNoBlockingProblem() {
        var input = ProblemInputs()
        input.extensionState = .deactivating
        input.proxyRunning = false
        XCTAssertTrue(Problems.compute(input).isEmpty)
    }

    func testAppLocationCheck() {
        XCTAssertTrue(AppLocationCheck.isInApplicationsFolder(URL(fileURLWithPath: "/Applications/AppRoute.app")))
        XCTAssertTrue(AppLocationCheck.isInApplicationsFolder(URL(fileURLWithPath: "/Applications/Utilities/AppRoute.app")))
        XCTAssertFalse(AppLocationCheck.isInApplicationsFolder(URL(fileURLWithPath: "/Users/alice/Downloads/AppRoute.app")))
        XCTAssertFalse(AppLocationCheck.isInApplicationsFolder(URL(fileURLWithPath: "/Volumes/AppRoute/AppRoute.app")))
        XCTAssertFalse(AppLocationCheck.isInApplicationsFolder(URL(fileURLWithPath: "/Users/alice/Applications/AppRoute.app")))
    }
}
