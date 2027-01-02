import Foundation
import XCTest

final class AppIdentifiersAndExtensionTests: XCTestCase {
    func testResolveMacAppBundleID() {
        XCTAssertEqual(AppIdentifiers.resolveMacAppBundleID(from: "top.recodex.Rabbo"), "top.recodex.Rabbo")
        XCTAssertEqual(AppIdentifiers.resolveMacAppBundleID(from: "com.example.Rabbo.TransparentProxy"), "com.example.Rabbo")
        XCTAssertEqual(AppIdentifiers.resolveMacAppBundleID(from: "com.example.Rabbo.iOS"), "com.example.Rabbo")
        XCTAssertEqual(AppIdentifiers.resolveMacAppBundleID(from: "com.example.Rabbo.iOS.PacketTunnel"), "com.example.Rabbo")
        XCTAssertEqual(AppIdentifiers.resolveMacAppBundleID(from: "com.example.Rabbo.Tests"), "com.example.Rabbo")
        XCTAssertEqual(AppIdentifiers.resolveMacAppBundleID(from: "com.apple.dt.xctest.tool"), "top.recodex.Rabbo")
        XCTAssertEqual(AppIdentifiers.resolveMacAppBundleID(from: nil), "top.recodex.Rabbo")
        XCTAssertEqual(AppIdentifiers.resolveMacAppBundleID(from: ""), "top.recodex.Rabbo")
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
        XCTAssertTrue(AppLocationCheck.isInApplicationsFolder(URL(fileURLWithPath: "/Applications/Rabbo.app")))
        XCTAssertTrue(AppLocationCheck.isInApplicationsFolder(URL(fileURLWithPath: "/Applications/Utilities/Rabbo.app")))
        XCTAssertFalse(AppLocationCheck.isInApplicationsFolder(URL(fileURLWithPath: "/Users/alice/Downloads/Rabbo.app")))
        XCTAssertFalse(AppLocationCheck.isInApplicationsFolder(URL(fileURLWithPath: "/Volumes/Rabbo/Rabbo.app")))
        XCTAssertFalse(AppLocationCheck.isInApplicationsFolder(URL(fileURLWithPath: "/Users/alice/Applications/Rabbo.app")))
    }
}
