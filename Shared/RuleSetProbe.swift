import Foundation

/// What the core made of a rule set the owner is about to add by address (`AppRouteCoreProbeRuleSet`, RS1): its format and
/// behavior as detected (or as the owner corrected them), how many entries it holds and, for a Shadowrocket / Surge list, what
/// reading it left out. It never holds the address.
struct RuleSetProbe: Codable, Equatable, Sendable {
    var format: RoutingProfile.RuleSet.Format
    var behavior: RoutingProfile.RuleSet.Behavior
    var entries: Int
    var skipped: Int? = nil
    var skippedCount: Int { skipped ?? ((list?.unsupported ?? 0) + (list?.notMeaningful ?? 0)) }
    /// The one policy a list's lines carry (`REJECT`), upper-cased; nil when none.
    var policy: String?
    var list: ListReport?

    struct ListReport: Codable, Equatable, Sendable {
        var entries: Int
        var withPolicy: Int
        var policies: [String]
        var unsupported: Int
        var notMeaningful: Int
        var optionsDropped: Int
        /// The first lines that were changed or left out.
        var samples: [String]

        init(entries: Int = 0, withPolicy: Int = 0, policies: [String] = [], unsupported: Int = 0, notMeaningful: Int = 0,
             optionsDropped: Int = 0, samples: [String] = []) {
            self.entries = entries
            self.withPolicy = withPolicy
            self.policies = policies
            self.unsupported = unsupported
            self.notMeaningful = notMeaningful
            self.optionsDropped = optionsDropped
            self.samples = samples
        }

        private enum CodingKeys: String, CodingKey { case entries, withPolicy, policies, unsupported, notMeaningful, optionsDropped, samples }

        /// The core leaves a zero out of the JSON.
        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            entries = try c.decodeIfPresent(Int.self, forKey: .entries) ?? 0
            withPolicy = try c.decodeIfPresent(Int.self, forKey: .withPolicy) ?? 0
            policies = try c.decodeIfPresent([String].self, forKey: .policies) ?? []
            unsupported = try c.decodeIfPresent(Int.self, forKey: .unsupported) ?? 0
            notMeaningful = try c.decodeIfPresent(Int.self, forKey: .notMeaningful) ?? 0
            optionsDropped = try c.decodeIfPresent(Int.self, forKey: .optionsDropped) ?? 0
            samples = try c.decodeIfPresent([String].self, forKey: .samples) ?? []
        }
    }

    init(format: RoutingProfile.RuleSet.Format, behavior: RoutingProfile.RuleSet.Behavior, entries: Int, policy: String? = nil,
         list: ListReport? = nil, skipped: Int? = nil) {
        self.format = format
        self.behavior = behavior
        self.entries = entries
        self.policy = policy
        self.list = list
        self.skipped = skipped
    }

    static func decode(_ json: String) -> RuleSetProbe? {
        try? JSONDecoder().decode(RuleSetProbe.self, from: Data(json.utf8))
    }
}

/// Why reading a rule set by address failed. The core's reasons are fixed English sentences that quote neither the address nor
/// the content; only a canonical form of those leaves the extension, and the app turns it into text.
enum RuleSetProbeFailure {
    private static let known: [(canonical: String, text: String)] = [
        ("the address returned a web page, not a rule set", "返回的是网页，不是规则集"),
        ("the rule set has no usable entries", "没有可用的条目"),
        ("the content is not a rule set of the chosen type", "内容不是这个类型的规则集"),
        ("the rule set has too many entries", "条目超过 200 万"),
        ("the list carries different policies", "列表里的规则带有不同的策略"),
        ("the address is not a web address", "网址无效"),
        ("the rule set has rules that need external data", "规则里有需要地理数据的类型"),
        ("the core is not running", "内核未运行"),
        ("the download timed out", "下载超时"),
        ("the download is larger than the size limit", "文件超过 64 MB"),
        ("the download failed", "下载失败"),
    ]

    static let generic = "the rule set could not be read"

    /// The canonical sentence the core's message contains, else a generic one.
    static func redacted(_ message: String) -> String {
        if let range = message.range(of: #"the server answered \d{3}"#, options: .regularExpression) { return String(message[range]) }
        if message.contains("download was cancelled") { return "the download failed" }
        return known.first { message.contains($0.canonical) }?.canonical ?? generic
    }

    static func text(for message: String) -> String {
        if let range = message.range(of: #"the server answered \d{3}"#, options: .regularExpression) {
            return "服务器返回 \(message[range].suffix(3))"
        }
        return known.first { message.contains($0.canonical) }?.text ?? "无法读取这个规则集"
    }
}
