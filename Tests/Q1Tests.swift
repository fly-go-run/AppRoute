import CoreServices
import XCTest

final class ControllerClientCacheTests: XCTestCase {
    func testSamePortAndSecretReuseOneClient() {
        let made = CallCounter()
        let cache = ControllerClientCache { port, secret in
            made.increment()
            return ControllerClient(port: port, secret: secret) { _ in throw URLError(.cancelled) }
        }
        for _ in 0..<20 { _ = cache.client(port: 19190, secret: "s") }
        XCTAssertEqual(made.value, 1)
    }

    func testChangedPortOrSecretBuildsANewClient() {
        let made = CallCounter()
        let cache = ControllerClientCache { port, secret in
            made.increment()
            return ControllerClient(port: port, secret: secret) { _ in throw URLError(.cancelled) }
        }
        _ = cache.client(port: 19190, secret: "a")
        let changed = cache.client(port: 19191, secret: "a")
        XCTAssertEqual(changed.port, 19191)
        let rotated = cache.client(port: 19191, secret: "b")
        XCTAssertEqual(rotated.secret, "b")
        XCTAssertEqual(made.value, 3)
    }
}

private final class CallCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    func increment() { lock.lock(); count += 1; lock.unlock() }
    var value: Int { lock.lock(); defer { lock.unlock() }; return count }
}

final class LogFileAccessTests: XCTestCase {
    private func mode(_ url: URL) throws -> mode_t {
        var st = stat()
        XCTAssertEqual(stat(url.path, &st), 0)
        return st.st_mode & 0o777
    }

    func testRestrictsAFileAnEarlierVersionCreatedAs0644() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("q1-\(UUID().uuidString).jsonl")
        FileManager.default.createFile(atPath: url.path, contents: Data("x".utf8), attributes: [.posixPermissions: 0o644])
        defer { try? FileManager.default.removeItem(at: url) }
        // The test process is not root, so it can only give the file to a group it is in: its own.
        LogFileAccess.restrict(url, group: getegid())
        XCTAssertEqual(try mode(url), 0o640)
        var st = stat()
        XCTAssertEqual(stat(url.path, &st), 0)
        XCTAssertEqual(st.st_gid, getegid())
    }

    func testMissingFileIsLeftAlone() {
        LogFileAccess.restrict(URL(fileURLWithPath: "/nonexistent/AppRoute/flows.jsonl"))
    }

    func testTheAdminGroupIsGid80() {
        XCTAssertEqual(LogFileAccess.adminGroup, 80)
        XCTAssertEqual(LogFileAccess.mode, 0o640)
    }
}

final class LoginLaunchTests: XCTestCase {
    func testLoginItemEventStartsMenuBarOnly() {
        XCTAssertTrue(LoginLaunch.startsMenuBarOnly(propData: OSType(keyAELaunchedAsLogInItem), simulated: false))
    }

    func testNormalLaunchOpensTheWindow() {
        XCTAssertFalse(LoginLaunch.startsMenuBarOnly(propData: nil, simulated: false))
        XCTAssertFalse(LoginLaunch.startsMenuBarOnly(propData: OSType(keyAELaunchedAsServiceItem), simulated: false))
    }

    func testSimulationFlagStartsMenuBarOnly() {
        XCTAssertTrue(LoginLaunch.startsMenuBarOnly(propData: nil, simulated: true))
    }

    func testReadsPropDataFromTheEvent() {
        let event = NSAppleEventDescriptor(eventClass: AEEventClass(kCoreEventClass), eventID: AEEventID(kAEOpenApplication),
                                           targetDescriptor: nil, returnID: AEReturnID(kAutoGenerateReturnID),
                                           transactionID: AETransactionID(kAnyTransactionID))
        XCTAssertNil(LoginLaunch.propData(of: event))
        event.setParam(NSAppleEventDescriptor(enumCode: OSType(keyAELaunchedAsLogInItem)), forKeyword: AEKeyword(keyAEPropData))
        XCTAssertEqual(LoginLaunch.propData(of: event), OSType(keyAELaunchedAsLogInItem))
        XCTAssertTrue(LoginLaunch.isLoginItemEvent(propData: LoginLaunch.propData(of: event)))
    }
}
