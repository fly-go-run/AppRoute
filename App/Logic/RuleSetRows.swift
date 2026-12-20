import Foundation

/// What a 规则集 row on the 规则 page says: a readable name and its target. Size and age are a tooltip (every row
/// has them, so they are no news); a row that needs attention gets one grey word beside its target and the reason as its tooltip.
struct RuleSetRow: Identifiable, Equatable, Sendable {
    var id: String { name }
    /// The set's name in the profile and in the rule line.
    let name: String
    let title: String
    let target: String
    /// `1234 条，2 天前更新`; nil until the core has reported the set.
    let help: String?
    /// The reason (`下载失败，用的是上次的数据` / `解析失败` / `配置里没有这个规则集`), shown as a tooltip; nil when all is well.
    let problem: String?
    /// The one word beside the icon: `无效` for a set the profile lacks, `无法更新` when the core could not refresh it.
    var word: String? { problem == nil ? nil : (updateFailed ? "无法更新" : "无效") }
    /// The core could not refresh it: what 重试 tries again.
    let updateFailed: Bool
    var skipped: Int = 0
    /// The rules the core loaded; nil until it has reported the set.
    var ruleCount: Int? = nil
    /// The one grey fact under the title (MW1): `22 条`. The set's own name and its age are the tooltip.
    var countText: String? { ruleCount.map { "\($0) 条" } }
    /// The word beside the target for a set that loads but not whole; the reason is `skippedNote`, its tooltip.
    var skippedWord: String? { skipped > 0 ? Self.skippedWord(skipped) : nil }
    var skippedNote: String? { skipped > 0 ? Self.skippedNote(skipped) : nil }
    /// The same words in the row and in the add / edit sheet.
    static func skippedWord(_ count: Int) -> String { "已跳过 \(count) 行" }
    static func skippedNote(_ count: Int) -> String { "\(count) 行内核不支持，其余照常生效" }
    var problemHelp: String? {
        guard let problem else { return nil }
        return [problem, skippedNote].compactMap { $0 }.joined(separator: "\n")
    }

    static func make(sets: [RulesDocument.RuleSetLine], profile: RoutingProfile?,
                     providers: [String: RuleProvidersResponse.Provider], errors: [String: String], now: Date = Date()) -> [RuleSetRow] {
        let known = Set(profile?.ruleSets.map(\.name) ?? [])
        return sets.map { set in
            let provider = providers[set.name]
            var parts: [String] = []
            if let provider { parts.append("\(provider.ruleCount) 条") }
            if let updated = provider?.updatedAt { parts.append(age(of: updated, now: now) + "更新") }
            let unknown = !known.isEmpty && !known.contains(set.name)
            let kind = errors[set.name]
            return RuleSetRow(name: set.name, title: DefaultProfile.ruleSetTitles[set.name] ?? set.name, target: set.target,
                              help: parts.isEmpty ? nil : parts.joined(separator: "，"),
                              problem: unknown ? "配置里没有这个规则集" : problem(for: kind),
                              updateFailed: !unknown && problem(for: kind) != nil, skipped: provider?.skipped ?? 0,
                              ruleCount: provider?.ruleCount)
        }
    }

    static func problem(for kind: String?) -> String? {
        switch kind {
        case "download": return "下载失败，用的是上次的数据"
        case "parse": return "解析失败"
        case "cache": return "缓存写入失败，用的是上次的数据"
        default: return nil
        }
    }

    /// `刚刚`, `5 分钟前`, `3 小时前`, `2 天前`.
    static func age(of date: Date, now: Date) -> String {
        let seconds = max(0, Int(now.timeIntervalSince(date)))
        switch seconds {
        case ..<60: return "刚刚"
        case ..<3600: return "\(seconds / 60) 分钟前"
        case ..<86400: return "\(seconds / 3600) 小时前"
        default: return "\(seconds / 86400) 天前"
        }
    }
}
