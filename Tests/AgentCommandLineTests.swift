import XCTest

/// AG1: the arguments of `rabbo`, the request line, exit codes and how the app is started.
final class AgentCommandLineTests: XCTestCase {
    private func request(_ arguments: String...) throws -> AgentRequest {
        guard case let .ask(request) = try AgentCommandLine(arguments).action else { throw AgentFailure.badRequest("not a request") }
        return request
    }

    private func failure(_ arguments: String...) -> AgentFailure.Code? {
        do { _ = try AgentCommandLine(arguments) } catch { return error.code }
        return nil
    }

    func testArgumentsBecomeARequest() throws {
        XCTAssertEqual(try request("status"), AgentRequest(command: "status"))
        XCTAssertEqual(try request("why", "example.com:8443", "--app", "Google Chrome", "--udp"),
                       AgentRequest(command: "why", args: ["target": "example.com:8443", "app": "Google Chrome", "udp": true]))
        XCTAssertEqual(try request("--limit=3", "connections", "--host", "github"), AgentRequest(command: "connections", args: ["limit": 3, "host": "github"]))
        XCTAssertEqual(try request("test", "--", "-香港"), AgentRequest(command: "test", args: ["name": "-香港"]))
    }

    func testLocalCommandsAndText() throws {
        XCTAssertEqual(try AgentCommandLine([]).action, .help)
        XCTAssertEqual(try AgentCommandLine(["-h"]).action, .help)
        XCTAssertEqual(try AgentCommandLine(["nodes", "--help"]).action, .help)
        XCTAssertEqual(try AgentCommandLine(["--version"]).action, .version)
        XCTAssertEqual(try AgentCommandLine(["guide"]).action, .guide)
        XCTAssertTrue(try AgentCommandLine(["status", "--text"]).isText)
        XCTAssertFalse(try AgentCommandLine(["test", "--", "--text"]).isText)
    }

    func testWrongUsageIsRefusedBeforeTheAppIsAsked() {
        XCTAssertEqual(failure("bogus"), .unknownCommand)
        XCTAssertEqual(failure("rule"), .unknownCommand)
        XCTAssertEqual(failure("rule", "drop"), .unknownCommand)
        for arguments in [["why"], ["test"], ["test", " "], ["test", "a", "b"], ["status", "x"], ["status", "--udp"], ["why", "a.com", "--limit", "3"],
                          ["log", "--limit"], ["log", "--limit", "0"], ["log", "--limit", "1001"], ["log", "--limit", "many"],
                          ["log", "--limit", "1", "--limit", "2"], ["why", "a.com", "--udp=yes"], ["status", "-x"], ["status", "--nope"], ["--limit", "3"],
                          ["mode", "off"], ["use", "节点选择"], ["rule", "move", "DOMAIN,a.com,DIRECT"], ["rule", "move", "DOMAIN,a.com,DIRECT", "0"],
                          ["rule", "add", "DOMAIN,a.com,DIRECT", "--window", "29"], ["rule", "add", "DOMAIN,a.com,DIRECT", "--window", "601"],
                          ["app", "set", "Safari", "off"], ["app", "set", "Safari", "proxy", "--strict"], ["keep"], ["keep", "c1", "--yes"]] {
            XCTAssertThrowsError(try AgentCommandLine(arguments), "\(arguments)") { XCTAssertEqual(($0 as? AgentFailure)?.code, .badRequest, "\(arguments)") }
        }
    }

    /// A link pasted in the wrong place must not come back out into an agent's transcript.
    func testErrorsDoNotRepeatWhatWasTyped() {
        for arguments in [["vless://secret@host"], ["status", "--url=https://a/secret"], ["status", "secret"], ["log", "--limit", "secret"]] {
            XCTAssertThrowsError(try AgentCommandLine(arguments)) {
                XCTAssertFalse(AgentResponse.failure($0 as! AgentFailure).json.encoded.contains("secret"), "\(arguments)")
            }
        }
    }

    func testWriteCommands() throws {
        XCTAssertEqual(try request("rule", "add", "DOMAIN-SUFFIX,a.com,AI", "--at", "2", "--dry-run", "--no-wait", "--window=60"),
                       AgentRequest(command: "rule add", args: ["rule": "DOMAIN-SUFFIX,a.com,AI", "at": 2, "dry-run": true, "no-wait": true, "window": 60]))
        XCTAssertEqual(try AgentQuery(request("rule", "move", "DOMAIN,a.com,AI", "3")), .write(.moveRule("DOMAIN,a.com,AI", to: 3), .init()))
        XCTAssertEqual(try AgentQuery(request("keep", "c1", "--verify", "a.com", "--verify", "b.com:8443")), .keep("c1", verify: ["a.com", "b.com:8443"]))
        XCTAssertEqual(try AgentQuery(request("app", "set", "Safari", "proxy", "--target", "AI", "--strict", "on")),
                       .write(.setApp("Safari", policy: "proxy", target: "AI", strict: true), .init()))
        // Nothing skips the owner's yes, whatever it is called.
        for command in AgentCommand.all {
            for word in ["yes", "force", "confirm", "allow", "no-confirm", "no-window"] { XCTAssertFalse(command.known.contains(word), command.name) }
        }
        // Each one that changes something can be tried first.
        for command in AgentCommand.all where command.changesSomething { XCTAssertTrue(command.known.isSuperset(of: ["dry-run", "window", "no-wait"]), command.name) }
        XCTAssertEqual(Set(AgentCommand.all.filter { !$0.changesSomething && !$0.isLocal }.map(\.name)),
                       ["status", "nodes", "groups", "rules", "subs", "apps", "connections", "log", "test", "why", "sub refresh", "ruleset refresh", "keep", "revert"])
    }

    func testAddressesComeFromStandardInputOnly() throws {
        func line(_ arguments: [String], input: String) throws -> AgentCommandLine.Action { try AgentCommandLine(arguments, input: { () throws(AgentFailure) in input }).action }
        guard case let .ask(request) = try line(["sub", "add", "--name", "A"], input: "https://a.example/secret") else { return XCTFail("no request") }
        let query = try AgentQuery(request)
        XCTAssertEqual(query, .write(.addSubscription(.init(value: "https://a.example/secret"), name: "A", interval: nil), .init()))
        XCTAssertFalse("\(query)".contains("secret"))
        XCTAssertFalse(String(reflecting: query).contains("secret"))
        XCTAssertEqual(failure("sub", "add"), .badRequest, "nothing was piped in")
        XCTAssertEqual(failure("sub", "add", "https://a.example/secret"), .badRequest)
        XCTAssertEqual(failure("sub", "edit", "A", "--url=https://a.example/secret"), .badRequest)
        // Without --url standard input is left alone.
        XCTAssertEqual(try line(["sub", "edit", "A", "--name", "B"], input: "ignored"), .ask(AgentRequest(command: "sub edit", args: ["sub": "A", "name": "B"])))
    }

    // MARK: The line on the socket

    private func query(_ line: String) throws -> AgentQuery { try AgentQuery(AgentRequest(line: Data(line.utf8))) }

    private func code(_ line: String) -> AgentFailure.Code? {
        do { _ = try query(line) } catch { return (error as? AgentFailure)?.code }
        return nil
    }

    func testRequestLineRoundTrips() throws {
        let request = try request("why", "a.com", "--udp")
        XCTAssertEqual(request.json.encoded, #"{"v":1,"command":"why","args":{"target":"a.com","udp":true}}"#)
        XCTAssertEqual(try AgentRequest(line: Data(request.json.encoded.utf8)), request)
        XCTAssertEqual(try query(#"{"v":1,"command":"why","args":{"target":"a.com"}}"#), .why(target: "a.com", app: nil, udp: false))
        XCTAssertEqual(try query(#"{"v":1,"command":"log"}"#), .log(limit: 50))
        XCTAssertEqual(try query(#"{"v":1,"command":"connections","args":{"limit":7}}"#), .connections(app: nil, host: nil, limit: 7))
    }

    func testBadLines() {
        for line in ["", "nope", "[]", "1", #"{"command":"status"}"#, #"{"v":"1","command":"status"}"#, #"{"v":1}"#, #"{"v":1,"command":"status","args":[]}"#,
                     #"{"v":1,"command":"why","args":{"target":5}}"#, #"{"v":1,"command":"why","args":{"target":"a.com","udp":"yes"}}"#,
                     #"{"v":1,"command":"log","args":{"limit":0}}"#, #"{"v":1,"command":"log","args":{"limit":"5"}}"#,
                     #"{"v":1,"command":"status","args":{"new":1}}"#] {
            XCTAssertEqual(code(line), .badRequest, line)
        }
        XCTAssertEqual(code(#"{"v":2,"command":{"new":"shape"}}"#), .versionMismatch, "the version is judged before the shape")
        XCTAssertEqual(code(#"{"v":1,"command":"reboot"}"#), .unknownCommand)
        XCTAssertEqual(code(#"{"v":1,"command":"guide"}"#), .unknownCommand, "the command line answers it, not the app")
    }

    // MARK: Output

    func testResponsesAndExitStatus() {
        XCTAssertEqual(AgentResponse.success(["a": .null]).json.encoded, #"{"ok":true,"data":{"a":null}}"#)
        XCTAssertEqual(AgentResponse.failure(.init(code: .ambiguous, message: "m", hint: nil, candidates: ["x"])).json.encoded,
                       #"{"ok":false,"error":{"code":"ambiguous","message":"m","hint":null,"candidates":["x"]}}"#)
        func status(_ code: AgentFailure.Code) -> Int32 { AgentExit.status(for: AgentResponse.failure(.init(code: code, message: "", hint: nil)).json) }
        XCTAssertEqual(AgentExit.status(for: AgentResponse.success([:]).json), 0)
        XCTAssertEqual([.notFound, .ambiguous, .busy, .versionMismatch].map(status), [1, 1, 1, 1])
        XCTAssertEqual([.invalidRule, .conflict, .declined, .verifyFailed].map(status), [1, 1, 1, 1])
        XCTAssertEqual(status(.needsConfirmation), 4)
        XCTAssertEqual([.badRequest, .unknownCommand].map(status), [2, 2])
        XCTAssertEqual([.notRunning, .sandboxBlocked, .noResponse].map(status), [3, 3, 3])
        XCTAssertEqual(AgentExit.status(for: AgentJSON(parsing: Data(#"{"ok":false,"error":{"code":"from_the_future"}}"#.utf8))!), 1)
    }

    func testJSONStaysOnOneLineAndRoundTrips() throws {
        let value: AgentJSON = ["text": "a\n\"b\"\\\u{1}\u{2028}中🇭🇰", "n": .int(-5), "list": .array([true, .null, .double(1.5)])]
        XCTAssertFalse(value.encoded.contains { $0.isNewline })
        let parsed = try XCTUnwrap(AgentJSON(parsing: Data(value.encoded.utf8)))
        XCTAssertEqual(parsed["text"], value["text"])
        XCTAssertEqual(parsed["n"], .int(-5))
        XCTAssertEqual(parsed["list"], value["list"])
        XCTAssertNotNil(try JSONSerialization.jsonObject(with: Data(value.encoded.utf8)))
    }

    func testTextOutputReadsEveryShape() {
        let list = AgentResponse.success(["live": true, "items": .array([["name": "香港", "source": "manual", "type": "VLESS", "delayMs": 86]]), "total": 2]).json
        XCTAssertEqual(AgentTextOutput.render(list, command: "nodes"), "香港\tmanual\tVLESS\t86 ms\n共 2")
        XCTAssertEqual(AgentTextOutput.render(AgentResponse.failure(.init(code: .ambiguous, message: "重名", hint: "再试", candidates: ["a"])).json, command: "test"),
                       "重名\n再试\n  a")
        XCTAssertTrue(AgentTextOutput.render(AgentResponse.success(AgentHelp.json).json, command: "help").contains("rabbo why <主机[:端口]> [--app <App>] [--udp]"))
        // Whatever a command answers, text is never empty and never fails.
        for command in AgentCommand.all { _ = AgentTextOutput.render(AgentResponse.success([:]).json, command: command.name) }
    }

    // MARK: Where the app is, and starting it

    func testBundleIsFoundAlsoThroughALink() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString).resolvingSymlinksInPath()
        defer { try? FileManager.default.removeItem(at: root) }
        let helpers = root.appendingPathComponent("Rabbo.app/Contents/Helpers")
        try FileManager.default.createDirectory(at: helpers, withIntermediateDirectories: true)
        let tool = helpers.appendingPathComponent("rabbo")
        try Data().write(to: tool)
        let link = root.appendingPathComponent("rabbo")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: tool)
        XCTAssertEqual(AgentBundle(executable: tool)?.url.lastPathComponent, "Rabbo.app")
        XCTAssertEqual(AgentBundle(executable: link)?.url.path, AgentBundle(executable: tool)?.url.path)
        XCTAssertNil(AgentBundle(executable: URL(fileURLWithPath: "/usr/local/bin/rabbo")))
    }

    func testSocketErrorsSayWhatIsWrong() {
        XCTAssertEqual(AgentClient.failure(for: AgentSocket.Failure.system(ENOENT)).code, .notRunning)
        XCTAssertEqual(AgentClient.failure(for: AgentSocket.Failure.system(ECONNREFUSED)).code, .notRunning)
        XCTAssertEqual(AgentClient.failure(for: AgentSocket.Failure.system(EPERM)).code, .sandboxBlocked)
        XCTAssertEqual(AgentClient.failure(for: AgentSocket.Failure.system(EACCES)).code, .sandboxBlocked)
        XCTAssertEqual(AgentClient.failure(for: AgentSocket.Failure.pathTooLong(bytes: 200)).code, .badRequest)
        XCTAssertEqual(AgentClient.failure(for: AgentSocket.Failure.system(EMFILE)).code, .noResponse)
    }

    private final class World {
        var answers: [Result<AgentReply, AgentFailure>]
        var asked: [String] = []
        var launches = 0
        var clock: TimeInterval = 0
        init(_ answers: [Result<AgentReply, AgentFailure>]) { self.answers = answers }

        func starter(running: Bool = false, launches works: Bool = true) -> AgentStarter {
            AgentStarter(ask: { self.asked.append($0.command); return self.answers.count > 1 ? self.answers.removeFirst() : self.answers[0] },
                         isRunning: { running }, launch: { self.launches += 1; return works },
                         now: { Date(timeIntervalSince1970: self.clock) }, sleep: { self.clock += 0.2 })
        }
    }

    private let gone: Result<AgentReply, AgentFailure> = .failure(AgentClient.notRunning)
    private let loading: Result<AgentReply, AgentFailure> = .success(AgentReply(.failure(.init(code: .notRunning, message: "loading", hint: nil))))
    private let fine: Result<AgentReply, AgentFailure> = .success(AgentReply(.success([:])))

    func testAppIsStartedOnceAndWaitedForUntilItsConfigurationIsRead() throws {
        let world = World([gone, gone, loading, fine, .success(AgentReply(.success(["nodes": 1])))])
        let reply = try world.starter().run(AgentRequest(command: "nodes"), canLaunch: true).get()
        XCTAssertEqual(reply.json["data"]?["nodes"], 1)
        XCTAssertEqual(world.launches, 1)
        XCTAssertEqual(world.asked, ["nodes", "status", "status", "status", "nodes"])
    }

    func testNothingIsStartedWhenAnAppAnswersOrMayNotBeReached() {
        for first in [fine, loading, .failure(.init(code: .sandboxBlocked, message: "", hint: nil)), .failure(.init(code: .noResponse, message: "", hint: nil))] {
            let world = World([first])
            XCTAssertEqual(world.starter().run(AgentRequest(command: "why"), canLaunch: true), first)
            XCTAssertEqual(world.launches, 0)
        }
        let pointed = World([gone])
        XCTAssertEqual(pointed.starter().run(AgentRequest(command: "why"), canLaunch: false), gone, "RABBO_SOCKET names one instance")
        XCTAssertEqual(pointed.launches, 0)
    }

    func testARunningAppIsWaitedForButNeverOpenedAgain() {
        let world = World([gone])
        guard case let .failure(failure) = world.starter(running: true).run(AgentRequest(command: "status"), canLaunch: true) else { return XCTFail() }
        XCTAssertEqual(failure.code, .notRunning)
        XCTAssertEqual(world.launches, 0)
        XCTAssertEqual(world.clock, 10, accuracy: 0.5)
    }

    func testAFailedStartIsReportedAtOnce() {
        let world = World([gone])
        guard case let .failure(failure) = world.starter(launches: false).run(AgentRequest(command: "status"), canLaunch: true) else { return XCTFail() }
        XCTAssertEqual(failure.code, .notRunning)
        XCTAssertEqual(world.clock, 0)
    }

    func testAgentLaunchStaysInTheMenuBar() {
        XCTAssertTrue(LoginLaunch.startsMenuBarOnly(propData: nil, arguments: ["Rabbo", AgentLaunch.flag]))
        XCTAssertTrue(LoginLaunch.startsMenuBarOnly(propData: nil, arguments: ["Rabbo", "--simulate-login-launch"]))
        XCTAssertFalse(LoginLaunch.startsMenuBarOnly(propData: nil, arguments: ["Rabbo"]))
    }
}
