import Darwin
import Foundation

/// An answer as it goes to standard output: the app's own line, whose fields stand in the contract's order, and the same read.
struct AgentReply: Equatable {
    var line: String
    var json: AgentJSON

    init?(line: Data) {
        guard let json = AgentJSON(parsing: line), json["ok"]?.boolValue != nil else { return nil }
        self.line = String(decoding: line, as: UTF8.self)
        self.json = json
    }

    init(_ response: AgentResponse) {
        json = response.json
        line = json.encoded
    }
}

/// The command line's side of the socket (AG1).
enum AgentClient {
    /// Longer than the app's slowest answer (`why`: a 20 s diagnosis, then the route alone).
    static let answerTimeout: TimeInterval = 40

    /// A change may wait two minutes for the owner, then for the core to download what it adds.
    static func timeout(for request: AgentRequest) -> TimeInterval {
        AgentCommand.named(request.command)?.changesSomething == true ? 300 : request.command == "revert" || request.command.hasSuffix(" refresh") ? 150 : answerTimeout
    }

    /// The line the app answered, or why there is none. An app that refuses at once may close before it has read the request, so a failed
    /// write still reads what it said.
    static func ask(_ request: AgentRequest, at path: String, timeout: TimeInterval = answerTimeout) -> Result<AgentReply, AgentFailure> {
        let fd: Int32
        do { fd = try AgentSocket.connect(to: path) } catch { return .failure(failure(for: error)) }
        defer { close(fd) }
        AgentSocket.write(request.json.encoded, to: fd, timeout: timeout)
        guard case let .line(data) = AgentSocket.readLine(from: fd, limit: AgentProtocol.responseLimit, timeout: timeout),
              let reply = AgentReply(line: data) else {
            return .failure(AgentFailure(code: .noResponse, message: "Rabbo 没有回答", hint: "稍后再试；一直这样时请用户重新打开 Rabbo"))
        }
        return .success(reply)
    }

    static func failure(for error: Error) -> AgentFailure {
        switch error as? AgentSocket.Failure {
        case let .pathTooLong(bytes)?:
            return .badRequest("套接字路径有 \(bytes) 字节，最多 \(AgentSocket.maximumPathBytes)", hint: "把 RABBO_SOCKET 改短")
        case let failure? where failure.isForbidden:
            return AgentFailure(code: .sandboxBlocked, message: "当前环境不允许连接 Rabbo 的本机套接字", hint: "不代表 Rabbo 没运行；请在沙盒外运行这条命令")
        case let failure? where failure.isNobodyListening: return notRunning
        default: return AgentFailure(code: .noResponse, message: "连不上 Rabbo", hint: "请用户重新打开 Rabbo")
        }
    }

    static let notRunning = AgentFailure(code: .notRunning, message: "Rabbo 没有运行", hint: "请用户打开 Rabbo")
}

/// Starts the app when nobody answers and waits for it (AG1). What touches the system is passed in, so tests drive every path.
struct AgentStarter {
    static let limit: TimeInterval = 10

    var ask: (AgentRequest) -> Result<AgentReply, AgentFailure>
    var isRunning: () -> Bool
    /// Returns whether the system took the request.
    var launch: () -> Bool
    var now: () -> Date = { Date() }
    var sleep: () -> Void = { Thread.sleep(forTimeInterval: 0.2) }

    /// `canLaunch` is false with `RABBO_SOCKET`: that names one instance, not whichever app this command line sits in.
    func run(_ request: AgentRequest, canLaunch: Bool) -> Result<AgentReply, AgentFailure> {
        let first = ask(request)
        guard case let .failure(failure) = first, failure.code == .notRunning, canLaunch else { return first }
        // A running app is never opened again: that would bring its window up. It may still be starting, so it is waited for.
        let deadline = now().addingTimeInterval(Self.limit)
        let wasRunning = isRunning()
        guard wasRunning || launch() else {
            return .failure(AgentFailure(code: .notRunning, message: "Rabbo 没有运行，也没能启动它", hint: "请用户打开 Rabbo"))
        }
        while now() < deadline {
            sleep()
            // `status` is refused only until the stored configuration is read; the real command may be refused for its own reasons.
            switch ask(AgentRequest(command: "status")) {
            case let .success(answer) where answer.json["error"]?["code"]?.stringValue == AgentFailure.Code.notRunning.rawValue: continue
            case .success: return ask(request)
            case let .failure(failure) where failure.code == .notRunning: continue
            case let .failure(failure): return .failure(failure)
            }
        }
        return .failure(AgentFailure(code: .notRunning, message: wasRunning ? "Rabbo 在运行，但没有接受命令" : "Rabbo 没有在 10 秒内就绪",
                                     hint: wasRunning ? "请用户重新打开 Rabbo" : "稍后再试"))
    }
}

/// An address or a share link on standard input.
enum AgentInput {
    static let limit = 32 * 1024

    static func read() throws(AgentFailure) -> String {
        // Nothing is piped in: waiting for a person to type would hang an agent.
        guard isatty(STDIN_FILENO) == 0 else { throw AgentCommandLine.noInput }
        let data = (try? FileHandle.standardInput.read(upToCount: limit + 1)) ?? Data()
        guard data.count <= limit else { throw .badRequest("标准输入超过 32 KiB", hint: nil) }
        let text = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { throw AgentCommandLine.noInput }
        return text
    }
}
