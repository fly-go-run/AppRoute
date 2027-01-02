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
        /// The rule, name, address or whole configuration cannot be used.
        case invalidRule = "invalid_rule"
        /// Somebody else changed the same thing since.
        case conflict
        /// The owner has not answered yet.
        case needsConfirmation = "needs_confirmation"
        /// The owner said no, or nothing in time.
        case declined
        /// `keep`: the new way does not work. The change is still waiting.
        case verifyFailed = "verify_failed"
    }

    var code: Code
    var message: String
    var hint: String?
    /// Only for `ambiguous`: each can be given back as the argument.
    var candidates: [String] = []
    /// The change it is about, by the id `keep` and `revert` take.
    var change: String?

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
            if let change = failure.change { error.append(.init(key: "change", value: .string(change))) }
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
        /// The only values it takes.
        var values: [String] = []
        /// A whole number in this range.
        var range: ClosedRange<Int>?
        /// May be given several times.
        var isList = false
    }

    /// Where an address or a share link comes from: never the command line, which the shell history and the process list keep.
    enum Input: Equatable, Sendable { case always, withURL }

    /// One word, or two: `rule add`.
    var name: String
    /// The arguments without a flag: their names on the wire and how the usage line calls them.
    var arguments: [Option] = []
    var options: [Option] = []
    var input: Input?
    var summary: String
    /// Answered by the command line alone.
    var isLocal = false
    var changesSomething = false

    private static let app = Option(name: "app", placeholder: "App")
    private static let limit = Option(name: "limit", placeholder: "条数", range: 1...AgentProtocol.maximumLimit)
    private static let target = Option(name: "target", placeholder: "节点或组")
    private static let label = Option(name: "name", placeholder: "名称")
    private static let interval = Option(name: "interval", placeholder: "秒", range: 3600...2_592_000)
    private static let url = Option(name: "url")
    private static let groupType = Option(name: "type", placeholder: "select|url-test|fallback", values: ["select", "url-test", "fallback"])
    private static let setType = Option(name: "type", placeholder: "domain|ipcidr|classical", values: ["domain", "ipcidr", "classical"])
    private static let setFormat = Option(name: "format", placeholder: "yaml|text|mrs|list", values: ["yaml", "text", "mrs", "list"])
    private static let changeID = Option(name: "change", placeholder: "改动")
    static let windows = 30...600
    private static let window = Option(name: "window", placeholder: "秒", range: windows)

    /// A command that changes the configuration: a dry run, a window and the owner's yes are the same for each.
    private static func change(_ name: String, _ arguments: [Option], _ options: [Option] = [], input: Input? = nil, summary: String) -> AgentCommand {
        AgentCommand(name: name, arguments: arguments, options: options + [Option(name: "dry-run"), window, Option(name: "no-wait")],
                     input: input, summary: summary, changesSomething: true)
    }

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
        AgentCommand(name: "test", arguments: [Option(name: "name", placeholder: "节点或组")], summary: "测延迟"),
        AgentCommand(name: "why", arguments: [Option(name: "target", placeholder: "主机[:端口]")], options: [app, Option(name: "udp")],
                     summary: "这个目标怎么走、哪一步失败"),
        change("use", [Option(name: "group", placeholder: "组"), Option(name: "member", placeholder: "节点或组")], summary: "在策略组里选一个节点"),
        change("mode", [Option(name: "mode", placeholder: "rule|global|direct", values: ["rule", "global", "direct"])], summary: "出站模式"),
        change("rule add", [Option(name: "rule", placeholder: "规则")], [Option(name: "at", placeholder: "位置", range: 1...100_000)], summary: "加一条自定义规则，默认放最前"),
        change("rule remove", [Option(name: "rule", placeholder: "规则")], summary: "删一条自定义规则"),
        change("rule move", [Option(name: "rule", placeholder: "规则"), Option(name: "at", placeholder: "位置", range: 1...100_000)], summary: "移动一条自定义规则"),
        change("group add", [label], [groupType, Option(name: "member", placeholder: "节点或组", isList: true)], summary: "加策略组"),
        change("group edit", [label], [groupType, Option(name: "add", placeholder: "节点或组", isList: true), Option(name: "drop", placeholder: "节点或组", isList: true)], summary: "改策略组的成员或类型"),
        change("group remove", [label], summary: "删策略组"),
        change("app set", [Option(name: "app", placeholder: "App"), Option(name: "policy", placeholder: "follow|direct|proxy|block", values: ["follow", "direct", "proxy", "block"])],
               [target, Option(name: "strict", placeholder: "on|off", values: ["on", "off"])], summary: "应用策略"),
        change("node add", [], input: .always, summary: "从标准输入的分享链接加节点"),
        change("node rename", [Option(name: "node", placeholder: "节点"), label], summary: "重命名节点"),
        change("node remove", [Option(name: "node", placeholder: "节点")], summary: "删节点"),
        change("sub add", [], [label, interval], input: .always, summary: "从标准输入的地址加订阅"),
        change("sub edit", [Option(name: "sub", placeholder: "订阅")], [label, interval, url], input: .withURL, summary: "改订阅；--url 从标准输入读新地址"),
        AgentCommand(name: "sub refresh", arguments: [Option(name: "sub", placeholder: "订阅")], summary: "更新订阅"),
        change("sub remove", [Option(name: "sub", placeholder: "订阅")], summary: "删订阅"),
        change("ruleset add", [label], [target, setType, setFormat], input: .always, summary: "从标准输入的地址加规则集"),
        change("ruleset edit", [label], [target, setType, setFormat, url], input: .withURL, summary: "改规则集；--url 从标准输入读新地址"),
        AgentCommand(name: "ruleset refresh", arguments: [label], summary: "更新规则集"),
        change("ruleset remove", [label], summary: "删规则集"),
        AgentCommand(name: "keep", arguments: [changeID], options: [Option(name: "verify", placeholder: "主机[:端口]", isList: true)], summary: "新连接检查通过后保留改动"),
        AgentCommand(name: "revert", arguments: [changeID], summary: "撤回还没保留的改动"),
        change("undo", [changeID], summary: "撤销已保留的改动"),
    ]

    static func named(_ name: String) -> AgentCommand? { all.first { $0.name == name } }

    var usage: String {
        func form(_ option: Option) -> String {
            guard let placeholder = option.placeholder else { return "" }
            return option.values.isEmpty ? "<\(placeholder)>" : placeholder
        }
        return (["rabbo", name] + arguments.map(form) + options.map { option in
            "[" + ["--" + option.name, form(option)].filter { !$0.isEmpty }.joined(separator: " ") + "]" + (option.isList ? "…" : "")
        }).joined(separator: " ") + (input == .always ? " < 地址" : "")
    }

    /// The names of everything it takes on the wire.
    var known: Set<String> { Set((arguments + options).map(\.name) + (input == nil ? [] : [AgentSecret.field])) }
}

/// A share link or an address read from standard input. Never in a message, a log or an answer.
struct AgentSecret: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    static let field = "url"
    var value: String
    var description: String { "<redacted>" }
    var debugDescription: String { description }
}

/// The commands that change the configuration, with names as they were typed.
enum AgentWrite: Equatable, Sendable {
    case use(group: String, member: String)
    case mode(String)
    case addRule(String, at: Int)
    case removeRule(String)
    case moveRule(String, to: Int)
    case addGroup(String, type: String, members: [String])
    case editGroup(String, type: String?, add: [String], drop: [String])
    case removeGroup(String)
    case setApp(String, policy: String, target: String?, strict: Bool?)
    case addNode(AgentSecret)
    case renameNode(String, to: String)
    case removeNode(String)
    case addSubscription(AgentSecret, name: String?, interval: Int?)
    case editSubscription(String, url: AgentSecret?, name: String?, interval: Int?)
    case removeSubscription(String)
    case addRuleSet(String, url: AgentSecret, target: String?, type: String?, format: String?)
    case editRuleSet(String, url: AgentSecret?, target: String?, type: String?, format: String?)
    case removeRuleSet(String)
    case undo(String)
}

struct AgentWriteOptions: Equatable, Sendable {
    var isDryRun = false
    /// Seconds.
    var window = 180
    var waits = true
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
    case write(AgentWrite, AgentWriteOptions)
    case refreshSubscription(String)
    case refreshRuleSet(String)
    case keep(String, verify: [String])
    case revert(String)

    init(_ request: AgentRequest) throws(AgentFailure) {
        guard let command = AgentCommand.named(request.command), !command.isLocal else {
            throw AgentFailure(code: .unknownCommand, message: "没有这个命令", hint: "运行 rabbo help 查看命令")
        }
        // An argument this version does not know must not be dropped: the answer would be to another question.
        guard command.known.isSuperset(of: request.args.keys) else { throw .badRequest("\(command.name) 有不认识的参数", hint: command.usage) }

        func option(_ name: String) -> AgentCommand.Option? { (command.arguments + command.options).first { $0.name == name } }
        func text(_ name: String) throws(AgentFailure) -> String? {
            guard let value = request.args[name] else { return nil }
            let text = value.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            guard !text.isEmpty else { throw .badRequest("\(name) 不能为空", hint: command.usage) }
            if let values = option(name)?.values, !values.isEmpty, !values.contains(text) {
                throw .badRequest("\(name) 只能是 \(values.joined(separator: "、"))", hint: command.usage)
            }
            return text
        }
        func required(_ name: String) throws(AgentFailure) -> String {
            guard let value = try text(name) else { throw .badRequest("缺少参数", hint: command.usage) }
            return value
        }
        func number(_ name: String) throws(AgentFailure) -> Int? {
            guard let value = request.args[name] else { return nil }
            let range = option(name)?.range ?? 0...Int.max
            guard let number = value.intValue, range.contains(number) else {
                throw .badRequest("\(name) 应为 \(range.lowerBound) 到 \(range.upperBound)", hint: command.usage)
            }
            return number
        }
        func list(_ name: String) throws(AgentFailure) -> [String] {
            guard let value = request.args[name] else { return [] }
            let items = (value.arrayValue ?? []).map { $0.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "" }
            guard !items.isEmpty, !items.contains(""), items.count <= 64 else { throw .badRequest("\(name) 无效", hint: command.usage) }
            return items
        }
        func secret() throws(AgentFailure) -> AgentSecret? { try text(AgentSecret.field).map(AgentSecret.init(value:)) }
        func address() throws(AgentFailure) -> AgentSecret {
            guard let secret = try secret() else { throw .badRequest("从标准输入读取地址", hint: command.usage) }
            return secret
        }
        func flag(_ name: String) throws(AgentFailure) -> Bool {
            guard let value = request.args[name] else { return false }
            guard let flag = value.boolValue else { throw .badRequest("\(name) 应为 true 或 false", hint: command.usage) }
            return flag
        }

        if command.changesSomething {
            let options = AgentWriteOptions(isDryRun: try flag("dry-run"), window: try number("window") ?? AgentWriteOptions().window, waits: try !flag("no-wait"))
            let write: AgentWrite = switch command.name {
            case "use": .use(group: try required("group"), member: try required("member"))
            case "mode": .mode(try required("mode"))
            case "rule add": .addRule(try required("rule"), at: try number("at") ?? 1)
            case "rule remove": .removeRule(try required("rule"))
            case "rule move":
                if let position = try number("at") { .moveRule(try required("rule"), to: position) } else { throw .badRequest("缺少参数", hint: command.usage) }
            case "group add": .addGroup(try required("name"), type: try text("type") ?? "select", members: try list("member"))
            case "group edit": .editGroup(try required("name"), type: try text("type"), add: try list("add"), drop: try list("drop"))
            case "group remove": .removeGroup(try required("name"))
            case "app set": .setApp(try required("app"), policy: try required("policy"), target: try text("target"), strict: try text("strict").map { $0 == "on" })
            case "node add": .addNode(try address())
            case "node rename": .renameNode(try required("node"), to: try required("name"))
            case "node remove": .removeNode(try required("node"))
            case "sub add": .addSubscription(try address(), name: try text("name"), interval: try number("interval"))
            case "sub edit": .editSubscription(try required("sub"), url: try secret(), name: try text("name"), interval: try number("interval"))
            case "sub remove": .removeSubscription(try required("sub"))
            case "ruleset add": .addRuleSet(try required("name"), url: try address(), target: try text("target"), type: try text("type"), format: try text("format"))
            case "ruleset edit": .editRuleSet(try required("name"), url: try secret(), target: try text("target"), type: try text("type"), format: try text("format"))
            case "ruleset remove": .removeRuleSet(try required("name"))
            case "undo": .undo(try required("change"))
            default: throw AgentFailure(code: .unknownCommand, message: "没有这个命令", hint: "运行 rabbo help 查看命令")
            }
            self = .write(write, options)
            return
        }
        let limit = try number("limit") ?? AgentProtocol.defaultLimit
        switch command.name {
        case "status": self = .status
        case "nodes": self = .nodes
        case "groups": self = .groups
        case "rules": self = .rules
        case "subs": self = .subs
        case "apps": self = .apps
        case "connections": self = .connections(app: try text("app"), host: try text("host"), limit: limit)
        case "log": self = .log(limit: limit)
        case "test": self = .test(name: try required("name"))
        case "why": self = .why(target: try required("target"), app: try text("app"), udp: try flag("udp"))
        case "sub refresh": self = .refreshSubscription(try required("sub"))
        case "ruleset refresh": self = .refreshRuleSet(try required("name"))
        case "keep": self = .keep(try required("change"), verify: try list("verify"))
        case "revert": self = .revert(try required("change"))
        default: throw AgentFailure(code: .unknownCommand, message: "没有这个命令", hint: "运行 rabbo help 查看命令")
        }
    }
}
