import Foundation
import CryptoKit

extension RouteModule {
    /// An edit to the source (including a download or rollback) invalidates approval.
    var httpDigest: String {
        var hash = SHA256()
        hash.update(data: Data(text.utf8))
        for (url, script) in (scripts ?? [:]).sorted(by: { $0.key < $1.key }) {
            hash.update(data: Data(("\0" + url + "\0" + script).utf8))
        }
        if let overrides, !overrides.isEmpty {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
            hash.update(data: Data("\0\0arguments\0".utf8))
            hash.update(data: (try? encoder.encode(overrides)) ?? Data())
        }
        return Data(hash.finalize()).base64EncodedString()
    }
}

/// Runtime-only representation for the Rust core. Source lines and update URLs stay in the editor.
struct HTTPModule: Codable, Equatable, Sendable {
    var http: [String] = []
    var https: [String] = []
    var rules: [Action] = []

    var jobs: [Job] = []
    var networkHosts: [String] = []

    struct Job: Codable, Equatable, Sendable {
        var name: String
        var script: String
        var argument = ""
        var cron = ""
        var interval = 0
        var title = ""
        var content = ""
        var webView = false
        func webKey(hosts: [String]) -> String {
            let data = [name, argument, script, hosts.joined(separator: ",")].joined(separator: "\0")
            return SHA256.hash(data: Data(data.utf8)).map { String(format: "%02x", $0) }.joined()
        }
    }

    struct Action: Codable, Equatable, Sendable {
        var pattern: String
        var action: String
        var response = false
        var argument = ""
        var value = ""
        var body = false
        var name = ""
    }

    var scriptCount: Int { rules.filter { $0.action == "script" }.count }
    var summary: String {
        var lines = rules.isEmpty ? [String]() : [String(localized: "\(rules.count) 条 HTTP 操作，经本地代理端口")]
        if !http.isEmpty { lines.append("HTTP  \(http.joined(separator: ", "))") }
        if !https.isEmpty { lines.append(String(localized: "HTTPS 调试  \(https.joined(separator: ", "))")) }
        if scriptCount > 0 { lines.append(String(localized: "\(scriptCount) 个脚本可读取并修改匹配的内容")) }
        if !networkHosts.isEmpty { lines.append(String(localized: "允许任务收发 HTTPS 数据  \(networkHosts.joined(separator: ", "))")) }
        if jobs.contains(where: \.webView) { lines.append(String(localized: "前台运行 WebView 脚本")) }
        if !jobs.isEmpty { lines.append(String(localized: "任务与面板  \(jobs.map(\.name).joined(separator: ", "))")) }
        return lines.joined(separator: "\n")
    }

    struct Parser {
        static let sections: Set<String> = ["[rabbo]", "[mitm]", "[url rewrite]", "[header rewrite]",
                                            "[body rewrite]", "[map local]", "[script]", "[script source]", "[panel]"]
        private var panels: [(String, [String:String])] = []
        private var current: String?
        private var first = 0
        private var empty = false
        private var module = HTTPModule()
        private var scripts: [String: String] = [:]

        mutating func enter(_ section: String, line: Int, into result: inout RouteModule.Parsed) {
            if empty { result.issue(first, "HTTP 区段缺少内容") }
            current = Self.sections.contains(section) ? section : nil
            empty = current != nil
            first = line
        }

        mutating func add(_ line: String, number: Int, into result: inout RouteModule.Parsed) {
            guard let section = current else { return }
            empty = false
            guard !line.contains("{{{"), line.utf8.count <= 32768 else {
                result.issue(number, "不支持模板变量或超过 32 KB 的单行内容")
                return
            }
            switch section {
            case "[rabbo]", "[mitm]":
                let tls = section == "[mitm]"
                if !tls, let (key, value) = Self.pair(line), key.lowercased() == "network-hosts" {
                    let hosts = value.components(separatedBy: ",").map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
                    guard hosts.count + module.networkHosts.count <= 8, hosts.allSatisfy({ host in
                        ModuleValue.isValid(domain: host) && host.contains(".") && !host.contains("_")
                            && host.split(separator: ".").last?.contains(where: \.isLetter) == true
                            && ![".local",".localhost",".internal"].contains(where: host.hasSuffix)
                    }) else { result.issue(number, "联网任务最多允许 8 个明确的公网域名"); return }
                    module.networkHosts += hosts
                    return
                }
                guard let (key, raw) = Self.pair(line), key.lowercased() == (tls ? "hostname" : "http-hosts") else {
                    result.issue(number, "仅支持 hostname 或 http-hosts 指定的域名，不接受证书或私钥")
                    return
                }
                let names = (raw.hasPrefix("%APPEND%") ? String(raw.dropFirst(8)) : raw)
                    .components(separatedBy: ",").map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
                guard names.allSatisfy({ ModuleValue.isValid(domain: $0) && !$0.contains("_")
                    && (!tls || !ModuleValue.isIPAddress($0)) && $0.split(separator: ".").allSatisfy { $0.count <= 63 } }) else {
                    result.issue(number, "需逐项填写完整主机名，不能使用通配符、端口或排除项")
                    return
                }
                if tls { module.https += names } else { module.http += names }
            case "[script source]":
                guard let (name, code) = Self.pair(line), !name.isEmpty, !code.isEmpty, scripts[name] == nil else {
                    result.issue(number, "脚本名称重复或内容为空")
                    return
                }
                scripts[name] = code
            case "[panel]", "[script]":
                guard let (name, options) = Self.pair(line), !name.isEmpty, name.utf8.count <= 128,
                      let f = Self.options(options) else { result.issue(number, "脚本或面板格式无效"); return }
                let keys = Set(f.keys)
                if section == "[panel]" {
                    guard keys.isSubset(of: ["script-name","title","content","update-interval","style","icon","icon-color"]),
                          let interval = Int(f["update-interval"] ?? "0"), (0...86400).contains(interval) else {
                        result.issue(number, "面板参数无效"); return
                    }
                    panels.append((name, f))
                    return
                }
                guard keys.isSubset(of: ["type","script-path","argument","pattern","requires-body","cronexp","timeout","script-update-interval","max-size","engine"]),
                      ["auto","jsc","webview"].contains(f["engine"] ?? "auto"),
                      let path = f["script-path"], let type = f["type"],
                      (f["argument"] ?? "").utf8.count <= 4096 else { result.issue(number, "不支持的脚本参数"); return }
                let browser = f["engine"] == "webview"
                if browser && type != "generic" { result.issue(number, "WebView 仅支持前台 generic 任务"); return }
                switch type {
                case "generic", "cron":
                    let cron = f["cronexp"] ?? ""
                    guard (type == "cron") == !cron.isEmpty, f["pattern"] == nil,
                          !module.jobs.contains(where: { $0.name == name }) else {
                        result.issue(number, "任务名称重复或 cronexp 无效"); return
                    }
                    module.jobs.append(Job(name: name, script: path, argument: f["argument"] ?? "", cron: cron, webView: browser))
                case "http-request", "http-response":
                    guard let pattern = f["pattern"], !pattern.isEmpty, pattern.utf8.count <= 1024,
                          (try? NSRegularExpression(pattern: pattern)) != nil, f["cronexp"] == nil,
                          ["true","false","0","1"].contains(f["requires-body"] ?? "0") else {
                        result.issue(number,"脚本匹配条件无效"); return
                    }
                    module.rules.append(Action(pattern: pattern, action: "script", response: type == "http-response",
                        argument: f["argument"] ?? "", value: path, body: ["true","1"].contains(f["requires-body"] ?? "0"), name: name))
                default: result.issue(number, "暂不支持该脚本类型")
                }
            default:
                guard let rule = Self.action(section, line), !rule.pattern.isEmpty,
                      rule.pattern.utf8.count <= 1024, rule.argument.utf8.count <= 1024,
                      (try? NSRegularExpression(pattern: rule.pattern)) != nil else {
                    result.issue(number, "不支持此 HTTP 操作或正则表达式")
                    return
                }
                module.rules.append(rule)
            }
        }

        mutating func finish(_ result: inout RouteModule.Parsed, cached: [String:String]) {
            if empty { result.issue(first, "HTTP 区段缺少内容") }
            var linked = Set<String>()
            for (name, f) in panels {
                let index: Int
                if let ref = f["script-name"] {
                    guard let i = module.jobs.firstIndex(where: { $0.name == ref && $0.cron.isEmpty }),
                          linked.insert(ref).inserted else { result.problems.append("面板需要独立的 generic 脚本"); return }
                    index = i
                    module.jobs[i].interval = Int(f["update-interval"] ?? "0") ?? 0
                } else {
                    guard f["title"] != nil || f["content"] != nil else { result.problems.append("面板缺少内容"); return }
                    index = module.jobs.count
                    module.jobs.append(Job(name: name, script: ""))
                }
                module.jobs[index].title = f["title"] ?? name
                module.jobs[index].content = f["content"] ?? ""
            }
            if !module.networkHosts.isEmpty && module.jobs.isEmpty { result.problems.append("network-hosts 仅用于独立任务") }
            guard !module.rules.isEmpty || !module.jobs.isEmpty || !scripts.isEmpty || !module.http.isEmpty || !module.https.isEmpty else { return }
            guard (!module.rules.isEmpty || !module.jobs.isEmpty), module.rules.count <= 128, module.jobs.count <= 32 else {
                result.problems.append("需要有效的 HTTP 操作或任务，最多 128 条操作和 32 个任务"); return
            }
            // Infer only literal, anchored plain HTTP hosts. Never expand the TLS scope.
            if module.http.isEmpty {
                for rule in module.rules where rule.pattern.hasPrefix("^http://") {
                    let rest = rule.pattern.dropFirst(8)
                    guard let slash = rest.firstIndex(of: "/") else { continue }
                    let raw = rest[..<slash].lowercased()
                    let host = raw.replacingOccurrences(of: "\\.", with: ".")
                    guard ModuleValue.isValid(domain: host), !host.contains("_"),
                          raw == host.replacingOccurrences(of: ".", with: "\\.") else { continue }
                    if !module.http.contains(host) { module.http.append(host) }
                }
            }
            if module.rules.isEmpty && (!module.http.isEmpty || !module.https.isEmpty) {
                result.problems.append("指定主机后需要至少一条 HTTP 操作")
            }
            if !module.rules.isEmpty && !(1...32).contains(module.http.count + module.https.count) {
                result.problems.append("在 [Rabbo] 添加 http-hosts，或在 [MITM] 添加 hostname，最多 32 个主机")
            }
            var used = Set<String>(), size = 0
            func resolve(_ path: String) -> String {
                if path.hasPrefix("inline:") {
                    let name = String(path.dropFirst(7))
                    used.insert(name)
                    if let source = scripts[name] { size += source.utf8.count; return source }
                } else if RouteModule.address(path) != nil {
                    if !result.scriptURLs.contains(path) { result.scriptURLs.append(path) }
                    if let source = cached[path], !source.isEmpty { size += source.utf8.count; return source }
                }
                if result.problems.count < 8 { result.problems.append("请提供内联源码或下载并审阅 HTTPS 脚本") }
                return ""
            }
            for i in module.rules.indices where module.rules[i].action == "script" {
                module.rules[i].value = resolve(module.rules[i].value)
            }
            for i in module.jobs.indices {
                module.jobs[i].script = module.jobs[i].script.isEmpty ? "$done({})" : resolve(module.jobs[i].script)
            }
            if size > RouteModule.byteLimit || result.scriptURLs.count > 8 { result.problems.append("脚本最多 8 个下载地址，展开后不超过 256 KB") }
            if used.count != scripts.count { result.problems.append("存在未使用的脚本源码") }
            result.http = module
        }

        private static func options(_ value: String) -> [String:String]? {
            var result = [String:String](), token = ""
            var quoted = false
            for c in value + "," {
                if c == "\"" && !token.hasSuffix("\\") { quoted.toggle() }
                if c == "," && !quoted {
                    guard let (k, raw) = pair(token), !k.isEmpty, !raw.isEmpty, result[k] == nil else { return nil }
                    result[k] = raw.count >= 2 && raw.first == "\"" && raw.last == "\"" ? String(raw.dropFirst().dropLast()) : raw
                    token = ""
                } else { token.append(c) }
            }
            return quoted ? nil : result
        }

        private static func pair(_ value: String) -> (String, String)? {
            guard let split = value.firstIndex(of: "=") else { return nil }
            return (value[..<split].trimmingCharacters(in: .whitespaces),
                    value[value.index(after: split)...].trimmingCharacters(in: .whitespaces))
        }

        /// Split on whitespace outside quotes, keeping regular expression backslashes.
        private static func tokens(_ line: String) -> [String]? {
            var words = [String](), word = ""
            var quoted = false, escaping = false, started = false
            for c in line {
                if escaping {
                    if c != "\"" && c != "\\" { word.append("\\") }
                    word.append(c)
                    escaping = false
                } else if c == "\\" && quoted { escaping = true }
                else if c == "\"" { quoted.toggle(); started = true }
                else if c.isWhitespace && !quoted {
                    if started { words.append(word); word = ""; started = false }
                } else { started = true; word.append(c) }
            }
            if started { words.append(word) }
            return quoted || escaping ? nil : words
        }

        private static func fields(_ words: [String], allowed: Set<String>) -> [String: String]? {
            var result = [String: String]()
            for word in words {
                guard let (key, value) = pair(word), allowed.contains(key), result[key] == nil else { return nil }
                result[key] = value
            }
            return result
        }

        private static func action(_ section: String, _ line: String) -> Action? {
            guard var words = tokens(line), words.count >= 2 else { return nil }
            if section == "[url rewrite]" {
                guard words.count == 2 || words.count == 3 else { return nil }
                let op = words.count == 3 ? words[2].lowercased() : (words[1].hasPrefix("reject") ? words[1] : "header")
                if ["reject-200", "reject-dict", "reject-array"].contains(op) {
                    return Action(pattern: words[0], action: "local", argument: "200",
                                  value: op == "reject-dict" ? "{}" : (op == "reject-array" ? "[]" : ""))
                }
                guard ["301","302","307","308","header","reject"].contains(op) else { return nil }
                return Action(pattern: words[0], action: op, value: words[1])
            }
            if section == "[map local]" {
                guard let f = fields(Array(words.dropFirst()), allowed: ["data-type","data","status-code"]),
                      f["data-type"] == "text", let data = f["data"],
                      let status = Int(f["status-code"] ?? "200"), (200...599).contains(status) else { return nil }
                return Action(pattern: words[0], action: "local", argument: String(status), value: data)
            }
            let response = words[0] == "http-response"
            if response || words[0] == "http-request" { words.removeFirst() }
            else if section != "[header rewrite]" { return nil }
            guard words.count >= 3 else { return nil }
            if section == "[body rewrite]" {
                guard words.count == 3, !words[1].isEmpty, (try? NSRegularExpression(pattern: words[1])) != nil else { return nil }
                return Action(pattern: words[0], action: "replace", response: response, argument: words[1], value: words[2], body: true)
            }
            guard section == "[header rewrite]", ["header-del","header-add","header-replace"].contains(words[1]),
                  words.count == (words[1] == "header-del" ? 3 : 4),
                  words[2].range(of: #"^[a-zA-Z0-9_-]+$"#, options: .regularExpression) != nil,
                  !["host","content-length","transfer-encoding","connection","upgrade","proxy-authorization","proxy-authenticate",
                    "proxy-connection","keep-alive","te","trailer","authorization","cookie","set-cookie","content-encoding",
                    "x-rabbo-debug","expect"].contains(words[2].lowercased()) else { return nil }
            return Action(pattern: words[0], action: words[1], response: response, argument: words[2], value: words.count == 4 ? words[3] : "")
        }
    }
}
