import Darwin
import XCTest
import os

/// AG1: the socket itself. Every path is in its own short folder under /tmp; nothing here touches the real one.
final class AgentServerTests: XCTestCase {
    private var directory = ""
    private var path: String { directory + "/a.sock" }

    override func setUpWithError() throws {
        directory = "/tmp/ag1-" + UUID().uuidString.prefix(8)
        try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    }

    override func tearDownWithError() throws { try? FileManager.default.removeItem(atPath: directory) }

    private func server(limits: AgentServer.Limits = .init(), handler: @escaping AgentServer.Handler = { _ in .success(["served": true]) }) throws -> AgentServer {
        let server = AgentServer(path: path, limits: limits, handler: handler)
        try server.start()
        return server
    }

    private func ask(_ command: String, _ args: [String: AgentJSON] = [:]) -> Result<AgentReply, AgentFailure> {
        AgentClient.ask(AgentRequest(command: command, args: args), at: path, timeout: 10)
    }

    /// Sends raw bytes and reads one line.
    private func raw(_ text: String, timeout: TimeInterval = 5) throws -> AgentSocket.Line {
        let fd = try AgentSocket.connect(to: path)
        defer { close(fd) }
        AgentSocket.write(text, to: fd, timeout: timeout)
        return AgentSocket.readLine(from: fd, limit: 1 << 20, timeout: timeout)
    }

    private func code(of line: AgentSocket.Line) -> String? {
        guard case let .line(data) = line else { return nil }
        return AgentJSON(parsing: data)?["error"]?["code"]?.stringValue
    }

    func testAnswersOneLineAndIsPrivate() throws {
        let server = try server()
        defer { server.stop() }
        XCTAssertEqual(try ask("status").get().line, #"{"ok":true,"data":{"served":true}}"#)
        var info = stat()
        XCTAssertEqual(lstat(path, &info), 0)
        XCTAssertEqual(info.st_mode & 0o777, 0o600)
        XCTAssertEqual(info.st_mode & S_IFMT, S_IFSOCK)
    }

    func testBadInputIsAnsweredNotDropped() throws {
        let server = try server()
        defer { server.stop() }
        XCTAssertEqual(code(of: try raw("nope")), "bad_request")
        XCTAssertEqual(code(of: try raw(String(repeating: "x", count: 70 * 1024))), "bad_request")
        XCTAssertEqual(code(of: try raw(#"{"v":9,"command":"status"}"#)), "version_mismatch")
        XCTAssertEqual(code(of: try raw(#"{"v":1,"command":"reboot"}"#)), "unknown_command")
    }

    func testALiveSocketIsNotTakenAndAStaleOneIs() throws {
        let first = try server()
        let second = AgentServer(path: path) { _ in .success(["second": true]) }
        XCTAssertThrowsError(try second.start()) { XCTAssertEqual($0 as? AgentServer.StartFailure, .alreadyServed) }
        second.stop()
        XCTAssertEqual(try ask("status").get().json["data"]?["served"], true, "the refused instance must not remove the file")
        first.stop()
        XCTAssertFalse(FileManager.default.fileExists(atPath: path))

        // What a crash leaves: a socket file nobody listens on.
        let stale = try AgentSocket.make()
        try AgentSocket.withAddress(path) { XCTAssertEqual(Darwin.bind(stale, $0, $1), 0) }
        close(stale)
        XCTAssertEqual(AgentClient.ask(AgentRequest(command: "status"), at: path), .failure(AgentClient.notRunning))
        try second.start()
        defer { second.stop() }
        XCTAssertEqual(try ask("status").get().json["data"]?["second"], true)
    }

    func testAnotherFileAtThePathIsKept() throws {
        try Data("mine".utf8).write(to: URL(fileURLWithPath: path))
        XCTAssertThrowsError(try server()) { XCTAssertEqual($0 as? AgentServer.StartFailure, .notASocket) }
        XCTAssertEqual(try String(contentsOfFile: path, encoding: .utf8), "mine")
    }

    func testStopLeavesAFileItDidNotMake() throws {
        let first = try server()
        unlink(path)
        let second = try server()
        defer { second.stop() }
        first.stop()
        XCTAssertNoThrow(try ask("status").get())
    }

    func testAPathThatDoesNotFitFailsClearly() {
        let long = directory + "/" + String(repeating: "x", count: 104)
        let server = AgentServer(path: long) { _ in .success([:]) }
        XCTAssertThrowsError(try server.start()) { XCTAssertEqual($0 as? AgentServer.StartFailure, .pathTooLong(bytes: long.utf8.count)) }
        XCTAssertThrowsError(try AgentSocket.connect(to: long)) { XCTAssertEqual($0 as? AgentSocket.Failure, .pathTooLong(bytes: long.utf8.count)) }
    }

    /// `why` waits for the network for up to 20 s: `status` must still be answered, and no more than the limit may wait at once.
    func testSlowCommandsAreBoundedAndNeverHoldTheOthers() throws {
        let gate = DispatchSemaphore(value: 0)
        let started = DispatchSemaphore(value: 0)
        let server = try server(limits: .init(connections: 8, slow: 2)) { query in
            guard query.isSlow else { return .success([:]) }
            started.signal()
            await withCheckedContinuation { continuation in
                DispatchQueue.global().async { gate.wait(); continuation.resume() }
            }
            return .success(["slow": true])
        }
        defer { server.stop() }
        let path = path
        let finished = expectation(description: "slow answers")
        finished.expectedFulfillmentCount = 2
        for _ in 0..<2 {
            Thread.detachNewThread {
                let reply = AgentClient.ask(AgentRequest(command: "why", args: ["target": "a.com"]), at: path, timeout: 20)
                if (try? reply.get())?.json["ok"] == true { finished.fulfill() }
            }
        }
        for _ in 0..<2 { XCTAssertEqual(started.wait(timeout: .now() + 5), .success) }
        XCTAssertNoThrow(try ask("status").get())
        XCTAssertEqual(try ask("why", ["target": "b.com"]).get().json["error"]?["code"], "busy")
        gate.signal()
        gate.signal()
        wait(for: [finished], timeout: 5)
        gate.signal()
        XCTAssertEqual(try ask("why", ["target": "c.com"]).get().json["ok"], true, "the places are given back")
    }

    func testIdleConnectionsAreBoundedAndClosed() throws {
        let server = try server(limits: .init(connections: 2, slow: 1, idle: 0.5))
        defer { server.stop() }
        let idle = try (0..<2).map { _ in try AgentSocket.connect(to: path) }
        defer { idle.forEach { close($0) } }
        Thread.sleep(forTimeInterval: 0.2)
        XCTAssertEqual(try ask("status").get().json["error"]?["code"], "busy")
        XCTAssertEqual(AgentSocket.readLine(from: idle[0], limit: 100, timeout: 3), .closed, "a silent peer is dropped")
        XCTAssertEqual(AgentSocket.readLine(from: idle[1], limit: 100, timeout: 3), .closed)
        Thread.sleep(forTimeInterval: 0.1)
        XCTAssertEqual(try ask("status").get().json["ok"], true)
    }

    func testAPeerThatLeavesEarlyHarmsNothing() throws {
        let server = try server { _ in
            try? await Task.sleep(for: .milliseconds(200))
            return .success(["big": .string(String(repeating: "x", count: 1 << 20))])
        }
        defer { server.stop() }
        for _ in 0..<5 {
            let fd = try AgentSocket.connect(to: path)
            AgentSocket.write(AgentRequest(command: "status").json.encoded, to: fd, timeout: 1)
            close(fd)
        }
        Thread.sleep(forTimeInterval: 0.5)
        XCTAssertEqual(try ask("status").get().json["data"]?["big"]?.stringValue?.count, 1 << 20, "a long answer arrives whole")
    }

    func testLinesInPiecesAndWithoutANewline() throws {
        var pair: [Int32] = [0, 0]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair), 0)
        pair.forEach(AgentSocket.prepare)
        _ = Darwin.write(pair[0], "ab", 2)
        _ = Darwin.write(pair[0], "c\nrest", 6)
        XCTAssertEqual(AgentSocket.readLine(from: pair[1], limit: 10, timeout: 1), .line(Data("abc".utf8)))
        XCTAssertEqual(AgentSocket.readLine(from: pair[1], limit: 10, timeout: 0.1), .timedOut)
        _ = Darwin.write(pair[0], "tail", 4)
        close(pair[0])
        XCTAssertEqual(AgentSocket.readLine(from: pair[1], limit: 10, timeout: 1), .line(Data("tail".utf8)))
        XCTAssertEqual(AgentSocket.readLine(from: pair[1], limit: 10, timeout: 1), .closed)
        close(pair[1])
    }
}
