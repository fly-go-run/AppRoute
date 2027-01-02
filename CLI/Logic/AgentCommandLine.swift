import Foundation

/// The arguments of `rabbo` (AG1). Options may stand anywhere; after `--` everything is an argument, for a name that starts with a dash.
/// No error repeats what was typed: it may be a pasted link, and agents keep logs.
struct AgentCommandLine: Equatable {
    enum Action: Equatable {
        /// Answered without the app.
        case guide, help, version
        case ask(AgentRequest)
    }

    var action: Action
    /// `--text`: for people instead of JSON.
    var isText: Bool

    /// Also valid when parsing fails, so the error comes out in the form that was asked for.
    static func wantsText(_ arguments: [String]) -> Bool { arguments.prefix { $0 != "--" }.contains("--text") }

    static let noInput = AgentFailure.badRequest("地址要从标准输入读取", hint: "例如 pbpaste | rabbo sub add，或把地址写进文件后用 < 读入")

    /// `input` reads standard input, for the commands that take an address; it is not asked for any other.
    init(_ arguments: [String], input: () throws(AgentFailure) -> String = { () throws(AgentFailure) in throw Self.noInput }) throws(AgentFailure) {
        var words: [String] = []
        var flags: [(name: String, value: String?)] = []
        var index = 0
        isText = Self.wantsText(arguments)
        while index < arguments.count {
            let argument = arguments[index]
            index += 1
            if argument == "--" {
                words += arguments[index...]
                break
            }
            guard argument.hasPrefix("-"), argument != "-" else {
                words.append(argument)
                continue
            }
            if argument == "--text" { continue }
            if argument == "--help" || argument == "-h" {
                action = .help
                return
            }
            if argument == "--version" {
                action = .version
                return
            }
            guard argument.hasPrefix("--") else { throw .badRequest("有不认识的选项") }
            let parts = argument.dropFirst(2).split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
            let name = parts[0]
            // Which command it is may come later, so a flag is known by any of them first; the command checks it again below.
            guard let option = AgentCommand.all.flatMap(\.options).first(where: { $0.name == name }) else {
                throw .badRequest("有不认识的选项")
            }
            if option.placeholder == nil {
                guard parts.count == 1 else { throw .badRequest("--\(name) 不带值") }
                flags.append((name, nil))
            } else if parts.count == 2 {
                flags.append((name, parts[1]))
            } else {
                guard index < arguments.count else { throw .badRequest("--\(name) 缺少值") }
                flags.append((name, arguments[index]))
                index += 1
            }
        }

        guard let name = words.first else {
            guard flags.isEmpty else { throw .badRequest("缺少命令") }
            action = .help
            return
        }
        let pair = words.prefix(2).joined(separator: " ")
        guard let command = AgentCommand.named(words.count > 1 ? pair : name) ?? AgentCommand.named(name) else {
            let related = AgentCommand.all.filter { $0.name.hasPrefix(name + " ") }.map(\.name)
            throw AgentFailure(code: .unknownCommand, message: "没有这个命令",
                               hint: related.isEmpty ? "运行 rabbo help 查看命令" : "可用：" + related.joined(separator: "、"))
        }
        words.removeFirst(command.name.contains(" ") ? 2 : 1)
        guard words.count <= command.arguments.count else { throw .badRequest("参数太多，带空格的名称要加引号", hint: command.usage) }
        // A number that is none stays text: the check below refuses it with the option's own words.
        func value(_ text: String, for option: AgentCommand.Option) -> AgentJSON {
            option.range == nil ? .string(text) : Int64(text).map { .int($0) } ?? .string(text)
        }
        var args: [String: AgentJSON] = [:]
        for (argument, word) in zip(command.arguments, words) { args[argument.name] = value(word, for: argument) }
        for flag in flags {
            guard let option = command.options.first(where: { $0.name == flag.name }) else { throw .badRequest("\(command.name) 没有 --\(flag.name)", hint: command.usage) }
            if option.isList {
                args[flag.name] = .array((args[flag.name]?.arrayValue ?? []) + [.string(flag.value ?? "")])
                continue
            }
            guard args[flag.name] == nil else { throw .badRequest("--\(flag.name) 重复", hint: command.usage) }
            args[flag.name] = flag.value.map { value($0, for: option) } ?? true
        }
        if command.input == .always || command.input == .withURL && args[AgentSecret.field] != nil { args[AgentSecret.field] = .string(try input()) }
        switch command.name {
        case "guide": action = .guide
        case "help": action = .help
        case "version": action = .version
        default:
            let request = AgentRequest(command: command.name, args: args)
            _ = try AgentQuery(request)
            action = .ask(request)
        }
    }
}

extension AgentFailure.Code {
    /// 1 refused or failed, 2 wrong usage, 3 Rabbo cannot be reached, 4 waiting for the owner.
    var exitStatus: Int32 {
        switch self {
        case .badRequest, .unknownCommand: 2
        case .notRunning, .sandboxBlocked, .noResponse: 3
        case .needsConfirmation: 4
        case .notFound, .ambiguous, .busy, .versionMismatch, .invalidRule, .conflict, .declined, .verifyFailed: 1
        }
    }
}

enum AgentExit {
    /// The status for an answer as it arrived. A code this command line does not know is a failure like any other.
    static func status(for response: AgentJSON) -> Int32 {
        if response["ok"]?.boolValue == true { return 0 }
        return response["error"]?["code"]?.stringValue.flatMap(AgentFailure.Code.init(rawValue:))?.exitStatus ?? 1
    }
}

enum AgentHelp {
    static var json: AgentJSON {
        ["commands": .list(AgentCommand.all.map { ["name": .string($0.name), "usage": .string($0.usage), "summary": .string($0.summary)] }),
         "options": .list([["name": "--text", "summary": "输出给人看的文字"]])]
    }
}
