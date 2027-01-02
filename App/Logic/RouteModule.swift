import Foundation
import Security

/// A private, device-local source. Both the text and the update URL can contain secrets.
struct RouteModule: Identifiable, Codable, Equatable, Sendable {
    var id = UUID()
    var enabled = false
    var approvedHTTPDigest: String?
    var text: String
    var url: String?
    var bindings: [String: String] = [:]
    var previous: Revision?
    var scripts: [String:String]?
    var overrides: [String:String]?
    var parsed: Parsed { Self.parse(text, scripts: scripts ?? [:], overrides: overrides ?? [:]) }

    mutating func prune(_ parsed: Parsed) {
        let wasApproved = approvedHTTPDigest == httpDigest
        overrides = overrides?.filter { parsed.defaults[$0.key] != nil }
        scripts = scripts?.filter { parsed.scriptURLs.contains($0.key) }
        bindings = bindings.filter { parsed.targets.contains($0.key) }
        if wasApproved { approvedHTTPDigest = httpDigest }
    }

    struct Revision: Codable, Equatable, Sendable {
        var text: String
        var url: String?
        var bindings: [String: String]
        var scripts: [String:String]?
        var overrides: [String:String]?
    }

    var revision: Revision { Revision(text: text, url: url, bindings: bindings, scripts: scripts, overrides: overrides) }

    /// Only compare identical predicates. Different suffixes, CIDRs and rule sets can also overlap.
    static func overlap(in draft: Parsed, excluding id: UUID, modules: [RouteModule], base: String) -> Int {
        func key(_ type: String, _ value: String) -> String { type.uppercased() + "," + value.lowercased() }
        var existing = Set<String>()
        for module in modules where module.enabled && module.id != id {
            for rule in module.parsed.rules { existing.insert(key(rule.type, rule.value)) }
        }
        for row in base.split(whereSeparator: \.isNewline) {
            let fields = row.split(separator: ",", maxSplits: 2)
            guard fields.count == 3 else { continue }
            existing.insert(key(fields[0].trimmingCharacters(in: .whitespaces), fields[1].trimmingCharacters(in: .whitespaces)))
        }
        return draft.rules.filter { !existing.insert(key($0.type, $0.value)).inserted }.count
    }

    mutating func restorePrevious() {
        guard let previous else { return }
        self.previous = revision
        scripts = previous.scripts
        overrides = previous.overrides
        (text, url, bindings) = (previous.text, previous.url, previous.bindings)
    }

    static let byteLimit = 256 * 1024

    static func address(_ raw: String) -> URL? {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.contains(where: { $0.isWhitespace || $0.isNewline }),
              let c = URLComponents(string: value), c.scheme?.lowercased() == "https",
              c.host?.isEmpty == false, c.user == nil, c.password == nil, c.fragment == nil else { return nil }
        return c.url
    }

    struct Rule: Equatable {
        var line: Int
        var type: String
        var value: String
        var target: String
        var noResolve: Bool
        var remote: Bool { ["RULE-SET", "DOMAIN-SET"].contains(type) && RouteModule.address(value) != nil }
    }

    struct Parsed {
        var name = String(localized: "未命名模块")
        var detail = ""
        var version = ""
        var defaults = [String:String]()
        var argumentHelp = ""
        var rules: [Rule] = []
        var problems: [String] = []
        var http: HTTPModule?
        var scriptURLs: [String] = []
        var targets: [String] {
            Set(rules.map(\.target)).subtracting(["DIRECT", "REJECT"]).sorted()
        }
        var dependencies: [String] { Set(rules.filter(\.remote).map(\.value)).sorted() }

        mutating func issue(_ number: Int, _ message: String) {
            if problems.count < 8 { problems.append("第 \(number) 行 · \(message)") }
        }
    }

    static func parse(_ raw: String, scripts: [String:String] = [:], overrides: [String:String] = [:]) -> Parsed {
        var result = Parsed()
        guard raw.utf8.count <= byteLimit else {
            result.problems = ["模块超过 256 KB"]
            return result
        }
        var web = HTTPModule.Parser()
        var arguments: [String:String] = [:]
        var section = ""
        var text = raw
        if text.first == "\u{feff}" { text.removeFirst() }
        for (index, input) in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).enumerated() {
            let n = index + 1
            var line = input.trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }
            if line.utf8.contains(0) { result.issue(n, "内容包含无效字符"); continue }
            if line.hasPrefix("#!") {
                let pair = line.dropFirst(2).split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                let key = pair[0].trimmingCharacters(in: .whitespaces).lowercased()
                let value = pair.count == 2 ? pair[1].trimmingCharacters(in: .whitespaces) : ""
                switch key {
                case "name": if !value.isEmpty { result.name = String(value.prefix(80)) }
                case "desc": result.detail = String(value.prefix(300))
                case "version": result.version = String(value.prefix(60))
                case "author", "date", "icon", "category", "homepage", "tag", "update-url": break
                case "arguments":
                    for entry in value.components(separatedBy: ",") {
                        let fields = entry.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
                        let name = fields[0].trimmingCharacters(in: .whitespaces)
                        let fallback = fields.count == 2 ? fields[1].trimmingCharacters(in: .whitespaces) : ""
                        let chosen = overrides[name] ?? fallback
                        guard !name.isEmpty, name.count <= 64, arguments.count < 32, arguments[name] == nil,
                              chosen.utf8.count <= 1024, !chosen.contains("{{{"), !chosen.contains(where: \.isNewline),
                              !chosen.utf8.contains(0) else { result.issue(n, "模块参数格式无效"); continue }
                        result.defaults[name] = fallback
                        arguments[name] = chosen
                    }
                case "arguments-desc": result.argumentHelp = String(value.prefix(500)).replacingOccurrences(of: "\\n", with: "\n")
                case "author-url", "icon-url": break
                #if os(iOS)
                case "system" where value.lowercased() == "ios": break
                #else
                case "system" where ["mac", "macos"].contains(value.lowercased()): break
                #endif
                default: result.issue(n, "不支持此参数或平台限制")
                }
                continue
            }
            if line.hasPrefix("#") || line.hasPrefix(";") || line.hasPrefix("//") { continue }
            if line.contains("{{{") {
                for (key, value) in arguments {
                    if line.utf8.count > 32768 || value.contains("{{{") { result.issue(n,"不支持嵌套参数"); break }
                    line = line.replacingOccurrences(of: "{{{" + key + "}}}", with: value)
                }
                if line.contains("{{{") || line.utf8.count > 32768 { result.issue(n, "未定义的参数或展开内容过长"); continue }
            }
            if line.hasPrefix("[") && line.hasSuffix("]") {
                section = line.lowercased()
                web.enter(section, line: n, into: &result)
                if section != "[rule]" && !HTTPModule.Parser.sections.contains(section) { result.issue(n, "暂不支持 \(line.prefix(45))") }
                continue
            }
            guard section == "[rule]" else {
                web.add(line, number: n, into: &result)
                if section.isEmpty { result.issue(n, "请在规则前添加 [Rule]") }
                continue
            }
            if let rule = parseRule(line, n) { result.rules.append(rule) }
            else { result.issue(n, "规则类型、匹配值或选项不支持") }
        }
        if result.targets.count > 32 || result.dependencies.count > 12 {
            result.problems.append("单个模块最多绑定 32 个策略组和 12 个远程规则集")
        }
        web.finish(&result, cached: scripts)
        if result.rules.isEmpty && result.http == nil { result.problems.append("没有可用的分流或 HTTP 操作") }
        return result
    }

    private static func parseRule(_ line: String, _ number: Int) -> Rule? {
        guard !line.contains("{{"), line.utf8.count <= 4096, line.rangeOfCharacter(from: .controlCharacters) == nil else { return nil }
        let fields = line.components(separatedBy: ",").map { $0.trimmingCharacters(in: .whitespaces) }
        guard (3...4).contains(fields.count), !fields[2].isEmpty else { return nil }
        let type = fields[0].uppercased()
        let noResolve = fields.count == 4
        if noResolve && (!["IP-CIDR", "IP-CIDR6", "RULE-SET"].contains(type) || fields[3].lowercased() != "no-resolve") { return nil }
        let kind: ModuleValue.Kind
        var value = fields[1]
        switch type {
        case "DOMAIN": kind = .domain
        case "DOMAIN-SUFFIX":
            guard !value.hasPrefix("*"), !value.hasPrefix(".") else { return nil }
            kind = .domainSuffix
        case "DOMAIN-KEYWORD": kind = .keyword
        case "IP-CIDR", "IP-CIDR6": kind = .ipCIDR
        case "DOMAIN-SET":
            guard address(value) != nil else { return nil }
            return Rule(line: number, type: type, value: value, target: fields[2], noResolve: false)
        case "RULE-SET":
            guard address(value) != nil || (!value.isEmpty && value.count <= 64 && !value.contains(where: \.isWhitespace) && !value.contains(":") && !value.contains("/")) else { return nil }
            return Rule(line: number, type: type, value: value, target: fields[2], noResolve: noResolve)
        default: return nil
        }
        guard let normalized = ModuleValue.normalised(kind: kind, value: value), normalized.type == type else { return nil }
        value = normalized.value
        return Rule(line: number, type: type, value: value, target: fields[2], noResolve: noResolve)
    }
}

/// Only generated rules cross the policy boundary. Never copy comments or section headers from the source.
struct ModuleProjection {
    var rules: String
    var profile: RoutingProfile?
    var urls: [String: String]
    var problem: String?
    var http: [HTTPModule] = []

    static func groups(_ profile: RoutingProfile?) -> [String] {
        let names = [CoreDefaults.selectGroup, CoreDefaults.autoGroup] + (profile?.groups.map(\.name) ?? [])
        return Set(names.filter { ([CoreDefaults.selectGroup, CoreDefaults.autoGroup].contains($0) || RoutingProfile.isValidGroupName($0)) && !$0.contains(",") && !$0.contains(where: \.isNewline) && !["DIRECT", "REJECT"].contains($0) }).sorted()
    }

    #if os(macOS)
    init(_ config: ProxyConfiguration) {
        self.init(modules: config.modules, rules: config.rules, profile: config.profile,
                  urls: config.secretURLs, localSources: config.localSources)
    }
    #endif

    var payload: String? {
        guard !http.isEmpty, problem == nil else { return nil }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return (try? encoder.encode(http)).map { String(decoding: $0, as: UTF8.self) }
    }

    init(modules: [RouteModule], rules base: String, profile original: RoutingProfile?,
         urls originalURLs: [String:String], localSources: [String:String]) {
        rules = base
        profile = original
        urls = originalURLs
        urls.removeValue(forKey: CoreConfigurationKey.httpModulePayload)
        guard !modules.isEmpty else { return }
        guard modules.count <= 128 else { problem = "最多保存 128 个模块"; return }
        let groups = Set(Self.groups(profile))
        let localSets = Set(profile?.ruleSets.map(\.name) ?? [])
        var lines = [String]()
        var total = 0
        var ids = Set<UUID>()
        var dependencies = 0
        for module in modules {
            total += module.overrides?.values.reduce(0) { $0 + $1.utf8.count } ?? 0
            total += module.previous?.overrides?.values.reduce(0) { $0 + $1.utf8.count } ?? 0
            total += module.scripts?.values.reduce(0) { $0 + $1.utf8.count } ?? 0
            total += module.previous?.scripts?.values.reduce(0) { $0 + $1.utf8.count } ?? 0
            total += module.text.utf8.count + (module.previous?.text.utf8.count ?? 0)
            guard total <= 1024 * 1024, ids.insert(module.id).inserted else {
                problem = "模块内容合计超过 1 MB 或标识重复"
                return
            }
            guard module.enabled else { continue }
            let parsed = module.parsed
            if let issue = parsed.problems.first {
                problem = "「\(parsed.name)」\(issue)"
                return
            }
            if let web = parsed.http {
                guard module.approvedHTTPDigest == module.httpDigest else {
                    problem = "请确认本版模块的访问范围与脚本"
                    return
                }
                http.append(web)
                guard http.reduce(0, { $0 + $1.jobs.count }) <= 32, http.reduce(0, { $0 + $1.rules.count }) <= 128, Set(http.flatMap(\.https)).count <= 32 else {
                    problem = "启用的模块合计最多 128 条 HTTP 操作、32 个任务和 32 个 HTTPS 主机"
                    return
                }
            }
            var remote = [String: String]()
            for rule in parsed.rules {
                let target: String
                if rule.target == "DIRECT" || rule.target == "REJECT" {
                    target = rule.target
                } else {
                    target = module.bindings[rule.target] ?? rule.target
                    guard groups.contains(target) else {
                        problem = "「\(parsed.name)」第 \(rule.line) 行需要绑定已有策略组"
                        return
                    }
                }
                var value = rule.value
                if rule.remote {
                    let key = rule.type + "," + value
                    if let name = remote[key] {
                        value = name
                    } else {
                        let name = "mod-\(module.id.uuidString.lowercased())-\(rule.line)"
                        dependencies += 1
                        guard dependencies <= 12, profile != nil, urls[name] == nil, localSources[name] == nil,
                              !localSets.contains(name) else {
                            problem = "远程规则集超过 12 个、名称冲突或缺少路由配置"
                            return
                        }
                        urls[name] = value
                        remote[key] = name
                        profile?.ruleSets.append(.init(name: name, url: "secret:" + name, behavior: rule.type == "DOMAIN-SET" ? .domain : .classical, format: .text))
                        value = name
                    }
                } else if rule.type == "RULE-SET", !localSets.contains(value) {
                    problem = "「\(parsed.name)」第 \(rule.line) 行引用了不存在的规则集"
                    return
                }
                lines.append("# Rabbo module \(module.id.uuidString):\(rule.line)")
                let type = rule.remote ? "RULE-SET" : rule.type
                lines.append("\(type),\(value),\(target)" + (rule.noResolve ? ",no-resolve" : ""))
            }
        }
        if !lines.isEmpty { rules = lines.joined(separator: "\n") + "\n" + rules }
    }
}

#if os(macOS)
extension ProxyConfiguration {
    var moduleProjection: ModuleProjection { ModuleProjection(self) }

    var runtimeCopy: ProxyConfiguration {
        guard !modules.isEmpty else { return self }
        var copy = self
        let projection = moduleProjection
        copy.modules = []
        // Invalid candidates are refused before persistence. Avoid a partial rule list
        // even when a stored snapshot from an older version can no longer compile.
        if projection.problem != nil { copy.rules = "MATCH,REJECT"; return copy }
        copy.rules = projection.rules
        copy.profile = projection.profile
        copy.secretURLs = projection.urls
        copy.compiledHTTP = projection.payload
        return copy
    }
}

extension ProxyConfiguration {
    /// Translate core line numbers back to the editor, which never contains the module prefix.
    func moduleAdjustedError(_ message: String) -> String {
        guard modules.contains(where: \.enabled), outboundMode == .rule,
              let line = RulesDocument.coreLineNumber(in: message) else { return message }
        let policyLines = RulesDocument.coreLineOffset(policies: policies)
        guard line > policyLines else { return message }
        var index = line - policyLines - 1
        for module in modules where module.enabled {
            let parsed = module.parsed
            if index / 2 < parsed.rules.count {
                return "模块「\(parsed.name)」第 \(parsed.rules[index / 2].line) 行无效"
            }
            index -= 2 * parsed.rules.count
        }
        return message.replacingOccurrences(of: "第 \(line) 行规则无效", with: "第 \(index + policyLines + 1) 行规则无效")
    }

    func moduleLabel(for source: String?) -> String? {
        guard let parts = source?.split(separator: ":"), parts.count == 2,
              let id = UUID(uuidString: String(parts[0])), let line = Int(parts[1]),
              let module = modules.first(where: { $0.id == id && $0.enabled }) else { return nil }
        let parsed = module.parsed
        guard parsed.rules.contains(where: { $0.line == line }) else { return nil }
        return String(localized: "\(parsed.name) · 第 \(line) 行")
    }
}

#endif

/// Downloads only the requested source. Reject redirects, ambient cookies and credentials.
final class ModuleDownload: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    enum Failure: LocalizedError {
        case address, response, content
        var errorDescription: String? {
            switch self {
            case .address: return "请填写 HTTPS 模块直链"
            case .response: return "下载失败，请确认链接直接返回模块文本，无需登录或跳转"
            case .content: return "请使用不超过 256 KB 的 UTF-8 文本文件"
            }
        }
    }

    static func fetch(_ address: String) async throws -> String {
        guard let url = RouteModule.address(address) else { throw Failure.address }
        return try await read(url, limit: RouteModule.byteLimit)
    }

    static func scripts(_ addresses: [String]) async throws -> [String:String] {
        guard addresses.count <= 8 else { throw Failure.content }
        var files = [String:String]()
        var remaining = RouteModule.byteLimit
        for address in addresses {
            try Task.checkCancellation()
            let code = try await fetch(address)
            remaining -= code.utf8.count
            guard remaining >= 0 else { throw Failure.content }
            files[address] = code
        }
        return files
    }

    static func debugCertificate(port: Int) async throws -> Data {
        guard (1024...65535).contains(port),
              let url = URL(string: "http://127.0.0.1:\(port)/.well-known/rabbo-debug.pem") else { throw Failure.address }
        let pem = try await read(url, limit: 16384)
        let lines = pem.split(whereSeparator: \.isNewline)
        guard lines.count >= 3, lines.first == "-----BEGIN CERTIFICATE-----", lines.last == "-----END CERTIFICATE-----",
              let der = Data(base64Encoded: lines.dropFirst().dropLast().joined()),
              let cert = SecCertificateCreateWithData(nil, der as CFData),
              SecCertificateCopySubjectSummary(cert) as String? == "Rabbo local debug" else { throw Failure.content }
        return Data(pem.utf8)
    }

    private static func read(_ url: URL, limit: Int) async throws -> String {
        let options = URLSessionConfiguration.ephemeral
        if url.host == "127.0.0.1" { options.connectionProxyDictionary = [:] }
        options.httpCookieStorage = nil
        options.urlCredentialStorage = nil
        options.timeoutIntervalForResource = 30
        let session = URLSession(configuration: options, delegate: ModuleDownload(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let (bytes, response) = try await session.bytes(from: url)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else { throw Failure.response }
        guard response.expectedContentLength <= limit else { throw Failure.content }
        var data = Data()
        for try await byte in bytes {
            guard data.count < limit else { throw Failure.content }
            data.append(byte)
        }
        return try decode(data)
    }

    static func file(_ url: URL) throws -> String {
        let scope = url.startAccessingSecurityScopedResource()
        defer { if scope { url.stopAccessingSecurityScopedResource() } }
        guard try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true else { throw Failure.content }
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        return try decode(handle.read(upToCount: RouteModule.byteLimit + 1) ?? Data())
    }

    static func decode(_ data: Data) throws -> String {
        guard !data.isEmpty, data.count <= RouteModule.byteLimit, !data.contains(0),
              let text = String(data: data, encoding: .utf8) else { throw Failure.content }
        return text
    }
}

enum ModuleValue {
    enum Kind { case domain, domainSuffix, keyword, ipCIDR }
    static func isValid(domain: String) -> Bool {
        !domain.isEmpty && domain.utf8.count <= 253 &&
        domain.split(separator: ".", omittingEmptySubsequences: false).allSatisfy {
            (1...63).contains($0.count) && $0.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || "-_".contains($0)) }
        }
    }
    static func isIPAddress(_ name: String) -> Bool {
        name.contains(":") || name.split(separator: ".").allSatisfy { Int($0) != nil }
    }
    static func normalised(kind: Kind, value: String) -> (type: String, value: String)? {
        switch kind {
        case .domain, .domainSuffix:
            guard isValid(domain: value), !isIPAddress(value) else { return nil }
            return (kind == .domain ? "DOMAIN" : "DOMAIN-SUFFIX", value.lowercased())
        case .keyword:
            guard (1...63).contains(value.count), value.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "-_.".contains($0)) }) else { return nil }
            return ("DOMAIN-KEYWORD", value.lowercased())
        case .ipCIDR:
            let fields = value.components(separatedBy: "/")
            guard fields.count <= 2 else { return nil }
            let host = fields[0], v6 = host.contains(":")
            var ip = in6_addr()
            let max = v6 ? 128 : 32
            guard inet_pton(v6 ? AF_INET6 : AF_INET, host, &ip) == 1,
                  let bits = fields.count == 1 ? max : Int(fields[1]), (0...max).contains(bits) else { return nil }
            return (v6 ? "IP-CIDR6" : "IP-CIDR", "\(host)/\(bits)")
        }
    }
}
