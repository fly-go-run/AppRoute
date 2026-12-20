import Foundation

/// One subscription as the core last reported it (`AppRouteCoreStatus`), reduced to what the app shows and caches. Holds no
/// URL, server, credential or core text: `error` is one of `SubscriptionFailure.kinds` and `reason` one of its canonical
/// reasons (the extension drops anything else before the state leaves it).
struct SubscriptionState: Codable, Equatable, Sendable, Identifiable {
    /// A node as its source names it, with its protocol type (`vless`, `hysteria2`, ...), its server as `host:port` and a few
    /// non-secret facts of how it connects (NI1): `transport` (`tcp`, `ws`, `quic`, ...), `security` (`none`, `tls`, `reality`),
    /// `sni` and `flow`. A state cached before NI1 has none of them.
    struct Node: Codable, Equatable, Sendable {
        var name: String
        var type: String
        var server: String?
        var transport: String?
        var security: String?
        var sni: String?
        var flow: String?

        init(name: String, type: String, server: String? = nil, transport: String? = nil, security: String? = nil, sni: String? = nil,
             flow: String? = nil) {
            self.name = name
            self.type = type
            self.server = server
            self.transport = transport
            self.security = security
            self.sni = sni
            self.flow = flow
        }
    }

    /// A node that changed its name in an update and kept its server (R1), by the source's own names.
    struct Rename: Codable, Equatable, Sendable {
        var from: String
        var to: String

        init(from: String, to: String) {
            self.from = from
            self.to = to
        }
    }

    var id: String
    var nodes: Int
    /// Bytes used and in total, and the expiry (unix seconds), when the server reports them.
    var used: Int64?
    var total: Int64?
    var expire: Int64?
    /// Unix milliseconds of the last successful refresh (or of the cache file).
    var updatedAt: Int64?
    var error: String?
    var reason: String?
    /// Nodes left out because their name repeats one of the same source.
    var duplicates: Int?
    var nodeList: [Node]
    /// The renames the core found since it started, oldest names first (R1); nil when there are none. The app moves what points at
    /// a `from` that no node has any more (`NodeRenames`).
    var renames: [Rename]?

    init(id: String, nodes: Int, used: Int64? = nil, total: Int64? = nil, expire: Int64? = nil, updatedAt: Int64? = nil,
         error: String? = nil, reason: String? = nil, duplicates: Int? = nil, nodeList: [Node] = [], renames: [Rename]? = nil) {
        self.id = id
        self.nodes = nodes
        self.used = used
        self.total = total
        self.expire = expire
        self.updatedAt = updatedAt
        self.error = error
        self.reason = reason
        self.duplicates = duplicates
        self.nodeList = nodeList
        self.renames = renames
    }

    private enum Keys: String, CodingKey { case id, nodes, used, total, expire, updatedAt, error, reason, duplicates, nodeList, renames }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: Keys.self)
        id = try c.decode(String.self, forKey: .id)
        nodes = try c.decodeIfPresent(Int.self, forKey: .nodes) ?? 0
        used = try c.decodeIfPresent(Int64.self, forKey: .used)
        total = try c.decodeIfPresent(Int64.self, forKey: .total)
        expire = try c.decodeIfPresent(Int64.self, forKey: .expire)
        updatedAt = try c.decodeIfPresent(Int64.self, forKey: .updatedAt)
        error = try c.decodeIfPresent(String.self, forKey: .error)
        reason = try c.decodeIfPresent(String.self, forKey: .reason)
        duplicates = try c.decodeIfPresent(Int.self, forKey: .duplicates)
        nodeList = try c.decodeIfPresent([Node].self, forKey: .nodeList) ?? []
        renames = try c.decodeIfPresent([Rename].self, forKey: .renames)
    }

    /// The extension's copy of a state read from the core: only fixed kinds and canonical reasons survive, the list is bounded.
    func sanitized() -> SubscriptionState {
        var copy = self
        copy.error = error.flatMap { SubscriptionFailure.kinds.contains($0) ? $0 : nil }
        copy.reason = reason.flatMap(SubscriptionFailure.canonicalReason(_:))
        copy.nodeList = Array(nodeList.prefix(Self.nodeLimit)).map {
            Node(name: String($0.name.prefix(200)), type: String($0.type.prefix(32)), server: $0.server.flatMap(Self.hostPort(_:)),
                 transport: $0.transport.flatMap { Self.fact($0, limit: 32) }, security: $0.security.flatMap { Self.fact($0, limit: 32) },
                 sni: $0.sni.flatMap { Self.fact($0, limit: 253) }, flow: $0.flow.flatMap { Self.fact($0, limit: 32) })
        }
        // A name longer than a node name can be is not one of ours: the pair is dropped, never cut (a cut name would match another node).
        copy.renames = renames.flatMap { list in
            let kept = list.prefix(Self.renameLimit).filter { !$0.from.isEmpty && !$0.to.isEmpty && $0.from.count <= 200 && $0.to.count <= 200 }
            return kept.isEmpty ? nil : Array(kept)
        }
        return copy
    }

    private static let nodeLimit = 5000
    private static let renameLimit = 2000

    /// A connection fact (transport, security, server name, flow) as one short word: a value that is long or looks like a URL,
    /// userinfo, a query or a sentence is not one of ours and is dropped, never cut.
    private static func fact(_ text: String, limit: Int) -> String? {
        guard !text.isEmpty, text.count <= limit, !text.contains(where: { $0.isWhitespace || "/@?#\\".contains($0) }) else { return nil }
        return text
    }

    /// A server as `host:port` only: anything that looks like a URL, userinfo or a query is dropped.
    private static func hostPort(_ text: String) -> String? {
        guard !text.isEmpty, text.count <= 260, !text.contains(where: { "/@?#\\ \n\t".contains($0) }) else { return nil }
        return text
    }
}

/// The subscription failures the core reports, and their text. The core's messages are fixed English sentences (some carry
/// an HTTP status or a count); only those are passed on, as canonical reasons, so nothing a download or a parser quoted
/// (a URL, a link, a server) reaches the app, a log or the screen.
enum SubscriptionFailure {
    static let kinds: Set<String> = ["download", "parse", "apply", "cache", "no-url", "duplicate-name"]

    /// A subscription's id: the profile validates it the same way (`core/engine/subscriptions.go`).
    static func isValidID(_ id: String) -> Bool {
        (1...32).contains(id.count) && id.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_" || $0 == "-") }
    }

    /// The fixed form of a core reason, or nil when it is none of the known ones.
    static func canonicalReason(_ text: String) -> String? {
        if text.contains("timed out") { return "the download timed out" }
        if let range = text.range(of: #"the server answered \d{3}"#, options: .regularExpression) { return String(text[range]) }
        if text.contains("returned nothing") { return "the server returned nothing" }
        if text.contains("download was cancelled") { return "the download was cancelled" }
        if text.contains("download failed") { return "the download failed" }
        if text.contains("has no URL") { return "the subscription has no URL" }
        if text.contains("invalid URL") { return "the subscription has an invalid URL" }
        if text.contains("proxy-providers") { return "the configuration has proxy-providers but no proxies" }
        if text.contains("no usable proxies") { return "the subscription has no usable proxies" }
        if text.contains("is empty") { return "the subscription is empty" }
        if text.contains("cache could not be written") { return "the subscription cache could not be written" }
        if text.contains("no longer part of") { return "the subscription is no longer part of the running configuration" }
        if text.contains("could not be applied") { return "the new nodes could not be applied" }
        if text.contains("repeated name") { return "nodes with a repeated name were left out" }
        return nil
    }

    /// `subscription <id>: <reason>` (or `subscription <id> has ...`), the core's text for a failed add or refresh.
    static func parse(message: String) -> (id: String, reason: String?)? {
        guard let match = message.firstMatch(of: messagePattern) else { return nil }
        let id = String(match.1)
        return (id, canonicalReason(String(match.0)))
    }

    /// The message that may leave the extension for a failed add or refresh: `subscription <id>: <canonical reason>`, or nil
    /// when the core's text is not a subscription failure (the caller then uses its generic text).
    static func redacted(_ message: String) -> String? {
        guard let parsed = parse(message: message) else { return nil }
        return "subscription \(parsed.id): \(parsed.reason ?? "the subscription could not be fetched")"
    }

    /// Chinese text for the 订阅 row and the sheet: the reason when it is known, else the kind's.
    static func text(kind: String?, reason: String?) -> String {
        switch reason.flatMap(canonicalReason(_:)) {
        case "the download timed out"?: return "下载超时"
        case let reason? where reason.hasPrefix("the server answered "): return "下载失败，服务器返回 \(reason.dropFirst("the server answered ".count))"
        case "the subscription has no URL"?: return "缺少地址"
        case "the subscription has an invalid URL"?: return "地址无效"
        case "the configuration has proxy-providers but no proxies"?: return "这是完整配置文件，暂不支持"
        case "the subscription has no usable proxies"?: return "没有可用节点"
        case "the subscription is empty"?: return "订阅内容为空"
        case "the subscription cache could not be written"?: return "无法保存订阅缓存"
        case "the subscription is no longer part of the running configuration"?: return "订阅已不在当前配置中"
        case "the new nodes could not be applied"?: return "节点未能应用"
        default: break
        }
        switch kind {
        case "download": return "下载失败"
        case "parse": return "无法解析"
        case "apply": return "节点未能应用"
        case "cache": return "无法保存订阅缓存"
        case "no-url": return "缺少地址"
        default: return "更新失败"
        }
    }

    /// Replaces each `subscription <id>: ...` in a failure message with the Chinese text and the subscription's display name.
    static func localized(_ message: String, names: [String: String]) -> String {
        if let ruleSet = RuleSetFailure.localized(message) { return ruleSet }
        guard let match = message.firstMatch(of: messagePattern) else { return message }
        let name = names[String(match.1)] ?? "订阅"
        var result = message
        result.replaceSubrange(match.range, with: "订阅「\(name)」：\(text(kind: nil, reason: canonicalReason(String(match.0))))")
        return result
    }

    private static var messagePattern: Regex<(Substring, Substring, Substring)> { /subscription ([A-Za-z0-9_-]{1,32})(?::| has| is) ?(.*)/ }
}

/// Private app-to-extension request. The response is never part of status or its cache.
struct SubscriptionNodeRequest: Codable, Sendable {
    let subscriptionNode: String
}
