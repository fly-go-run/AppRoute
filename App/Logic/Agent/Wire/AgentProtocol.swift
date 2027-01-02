import Foundation

/// What `rabbo` and the app say to each other (AG1, `docs/specs/AG1-agent-access.md`, 第 1 步约定). Compiled into both, so the
/// command line, the app and the tests read one definition of every command, argument and error.
enum AgentProtocol {
    static let version = 1
    static let requestLimit = 64 * 1024
    /// Far above the longest list; only stops a broken peer from filling the command line's memory.
    static let responseLimit = 16 * 1024 * 1024
    static let defaultLimit = 50
    static let maximumLimit = 1000
}

/// Why a command was refused or failed. `code` is fixed and documented in SKILL.md; `message` is for people; `hint` is the next step.
struct AgentFailure: Error, Equatable, Sendable {
    enum Code: String, CaseIterable, Sendable {
        case notRunning = "not_running"
        case notFound = "not_found"
        case ambiguous
        case busy
        case badRequest = "bad_request"
        case unknownCommand = "unknown_command"
        case versionMismatch = "version_mismatch"
        /// The caller's own sandbox refused the socket: Rabbo may be running fine.
        case sandboxBlocked = "sandbox_blocked"
        /// Rabbo or its extension took the request and did not answer it.
        case noResponse = "no_response"
    }

    var code: Code
    var message: String
    var hint: String?
    /// Only for `ambiguous`: each can be given back as the argument.
    var candidates: [String] = []

    static func badRequest(_ message: String, hint: String? = "运行 rabbo help 查看用法") -> AgentFailure {
        AgentFailure(code: .badRequest, message: message, hint: hint)
    }
}

enum AgentResponse: Equatable, Sendable {
    case success(AgentJSON)
    case failure(AgentFailure)

    /// The object on standard output.
    var json: AgentJSON {
        switch self {
        case let .success(data): return ["ok": true, "data": data]
        case let .failure(failure):
            var error: [AgentJSON.Member] = [
                .init(key: "code", value: .string(failure.code.rawValue)),
                .init(key: "message", value: .string(failure.message)),
                .init(key: "hint", value: .text(failure.hint)),
            ]
            if !failure.candidates.isEmpty { error.append(.init(key: "candidates", value: .strings(failure.candidates))) }
            return ["ok": false, "error": .object(error)]
        }
    }
}

/// One command: what `help` prints and what the parser and the app accept.
struct AgentCommand: Equatable, Sendable {
    struct Option: Equatable, Sendable {
        /// Without the dashes; the same word is the argument's name on the wire.
        var name: String
        /// nil for a switch.
        var placeholder: String?
    }

    var name: String
    /// The argument without a flag: its name on the wire and how the usage line calls it.
    var argument: Option?
    var options: [Option] = []
    var summary: String
    /// Answered by the command line alone.
    var isLocal = false

    private static let app = Option(name: "app", placeholder: "App")
    private static let limit = Option(name: "limit", placeholder: "条数")

    static let all: [AgentCommand] = [
        AgentCommand(name: "guide", summary: "给 Agent 的完整说明", isLocal: true),
        AgentCommand(name: "help", summary: "命令列表", isLocal: true),
        AgentCommand(name: "version", summary: "版本", isLocal: true),
        AgentCommand(name: "status", summary: "开关、内核、网络、默认出口和问题"),
        AgentCommand(name: "nodes", summary: "节点和延迟"),
        AgentCommand(name: "groups", summary: "策略组、当前选择和成员"),
        AgentCommand(name: "rules", summary: "自定义规则和规则集"),
        AgentCommand(name: "subs", summary: "订阅"),
        AgentCommand(name: "apps", summary: "设过策略的应用"),
        AgentCommand(name: "connections", options: [app, Option(name: "host", placeholder: "主机"), limit], summary: "当前连接"),
        AgentCommand(name: "log", options: [limit], summary: "事件记录"),
        AgentCommand(name: "test", argument: Option(name: "name", placeholder: "节点或组"), summary: "测延迟"),
        AgentCommand(name: "why", argument: Option(name: "target", placeholder: "主机[:端口]"), options: [app, Option(name: "udp")],
                     summary: "这个目标怎么走、哪一步失败"),
    ]

    static func named(_ name: String) -> AgentCommand? { all.first { $0.name == name } }

    var usage: String {
        (["rabbo", name] + [argument.map { "<\($0.placeholder ?? $0.name)>" }].compactMap { $0 }
            + options.map { option in "[--\(option.name)" + (option.placeholder.map { " <\($0)>" } ?? "") + "]" }).joined(separator: " ")
    }
}

/// A request line: `{"v":1,"command":"why","args":{…}}`.
struct AgentRequest: Equatable, Sendable {
    var command: String
    var args: [String: AgentJSON] = [:]

    var json: AgentJSON {
        ["v": .number(AgentProtocol.version), "command": .string(command),
         "args": .object(args.sorted { $0.key < $1.key }.map { AgentJSON.Member(key: $0.key, value: $0.value) })]
    }

    init(command: String, args: [String: AgentJSON] = [:]) {
        self.command = command
        self.args = args
    }

    /// The version is read before anything else: a newer command line may well send a shape this app does not know.
    init(line: Data) throws(AgentFailure) {
        guard let json = AgentJSON(parsing: line), case .object = json else { throw .badRequest("请求不是 JSON 对象") }
        guard let version = json["v"]?.intValue else { throw .badRequest("请求缺少版本号 v") }
        guard version == AgentProtocol.version else {
            throw AgentFailure(code: .versionMismatch, message: "命令行和 App 的版本不一致", hint: "使用当前 Rabbo.app 里的 rabbo，或重新打开 Rabbo")
        }
        guard let command = json["command"]?.stringValue else { throw .badRequest("请求缺少 command") }
        self.command = command
        switch json["args"] {
        case nil, .null?: args = [:]
        case let .object(members)?: args = Dictionary(members.map { ($0.key, $0.value) }, uniquingKeysWith: { first, _ in first })
        default: throw .badRequest("args 不是对象")
        }
    }
}

/// A request whose command exists and whose arguments are valid. The command line makes one before it connects, the app makes it again
/// from the line it received.
enum AgentQuery: Equatable, Sendable {
    case status, nodes, groups, rules, subs, apps
    case connections(app: String?, host: String?, limit: Int)
    case log(limit: Int)
    case test(name: String)
    case why(target: String, app: String?, udp: Bool)

    init(_ request: AgentRequest) throws(AgentFailure) {
        guard let command = AgentCommand.named(request.command), !command.isLocal else {
            throw AgentFailure(code: .unknownCommand, message: "没有这个命令", hint: "运行 rabbo help 查看命令")
        }
        // An argument this version does not know must not be dropped: the answer would be to another question.
        let known = Set(command.options.map(\.name) + [command.argument?.name].compactMap { $0 })
        guard known.isSuperset(of: request.args.keys) else { throw .badRequest("\(command.name) 有不认识的参数", hint: command.usage) }

        func text(_ name: String) throws(AgentFailure) -> String? {
            guard let value = request.args[name] else { return nil }
            let text = value.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            guard !text.isEmpty else { throw .badRequest("\(name) 不能为空", hint: command.usage) }
            return text
        }
        func required(_ name: String) throws(AgentFailure) -> String {
            guard let value = try text(name) else { throw .badRequest("缺少参数", hint: command.usage) }
            return value
        }
        func limit() throws(AgentFailure) -> Int {
            guard let value = request.args["limit"] else { return AgentProtocol.defaultLimit }
            guard let number = value.intValue, (1...AgentProtocol.maximumLimit).contains(number) else {
                throw .badRequest("--limit 应为 1 到 \(AgentProtocol.maximumLimit)", hint: command.usage)
            }
            return number
        }
        func flag(_ name: String) throws(AgentFailure) -> Bool {
            guard let value = request.args[name] else { return false }
            guard let flag = value.boolValue else { throw .badRequest("\(name) 应为 true 或 false", hint: command.usage) }
            return flag
        }

        switch command.name {
        case "status": self = .status
        case "nodes": self = .nodes
        case "groups": self = .groups
        case "rules": self = .rules
        case "subs": self = .subs
        case "apps": self = .apps
        case "connections": self = .connections(app: try text("app"), host: try text("host"), limit: try limit())
        case "log": self = .log(limit: try limit())
        case "test": self = .test(name: try required("name"))
        case "why": self = .why(target: try required("target"), app: try text("app"), udp: try flag("udp"))
        default: throw AgentFailure(code: .unknownCommand, message: "没有这个命令", hint: "运行 rabbo help 查看命令")
        }
    }
}
