import CoreText
import Foundation

/// A region flag for a node name, for the places that show a node (tiles, lists, 概览's exit card, the menu bar). A name that
/// already carries a flag emoji keeps it; the rest is read from the region words of `DefaultProfile.regions` (the words the
/// old region groups matched). A name with no region word gets no flag: nothing is guessed.
///
/// The same words give a node's region (`region(of:)`), which is how the 节点 page and the menu bar panel split their tiles
/// (NF1): from the name only, never from a policy group.
///
/// Taiwan shows 🇨🇳 (owner, 2026-10-08): its nodes get that flag, and a name that carries 🇹🇼 is displayed with 🇨🇳 instead. Only
/// what is displayed changes; the stored name, the rules and the core keep the original.
enum NodeFlag {
    private static let flags: [String: String] = [
        "香港节点": "🇭🇰", "台湾节点": "🇨🇳", "日本节点": "🇯🇵", "新加坡节点": "🇸🇬", "韩国节点": "🇰🇷", "美国节点": "🇺🇸",
    ]

    /// 🇹🇼 as it is written in a node name, and what is shown for it.
    private static let taiwanFlag = "🇹🇼"
    private static let shownForTaiwan = "🇨🇳"

    /// The flags this system draws. Checked once.
    private static let drawable: Set<String> = Set(flags.values.filter { isDrawn($0) })

    /// True when `flag` lays out as a single glyph in the emoji font; a pair it cannot lay out would show as two letter boxes.
    static func isDrawn(_ flag: String) -> Bool {
        let font = CTFontCreateWithName("Apple Color Emoji" as CFString, 13, nil)
        let line = CTLineCreateWithAttributedString(NSAttributedString(string: flag, attributes: [NSAttributedString.Key(kCTFontAttributeName as String): font]))
        let runs = CTLineGetGlyphRuns(line) as? [CTRun] ?? []
        return runs.reduce(0) { $0 + CTRunGetGlyphCount($1) } == 1
    }

    /// Taiwan city names the default profile's 台湾节点 filter does not list; they only pick the flag, the group is unchanged.
    private static let extraTaiwanWords = "高雄"

    private static let patterns: [(flag: String, expression: NSRegularExpression)] = DefaultProfile.regions.compactMap { region in
        guard let flag = flags[region.name], drawable.contains(flag),
              let expression = try? NSRegularExpression(pattern: region.filter + (region.name == "台湾节点" ? "|" + extraTaiwanWords : "")) else { return nil }
        return (flag, expression)
    }

    /// The regions in the order the tiles list them (the owner's; 其他 comes last, see `NodeTileSections.otherTitle`).
    static let regionOrder = ["香港", "台湾", "日本", "新加坡", "美国", "韩国"]

    /// A region's words, in the order the default profile listed them (the first match wins), labelled without the trailing 节点.
    private static let regionPatterns: [(label: String, expression: NSRegularExpression)] = DefaultProfile.regions.compactMap { region in
        guard let expression = try? NSRegularExpression(pattern: region.filter + (region.name == "台湾节点" ? "|" + extraTaiwanWords : "")) else { return nil }
        return (String(region.name.dropLast(2)), expression)
    }

    /// The region a node name says (`香港`, `日本`, ...), also when it carries a flag; nil when it names none. Case-sensitive, so
    /// `US` does not match `Russia`.
    static func region(of name: String) -> String? {
        let range = NSRange(name.startIndex..., in: name)
        return regionPatterns.first { $0.expression.firstMatch(in: name, range: range) != nil }?.label
    }

    /// nil when the name has a flag already or names no region.
    static func emoji(for name: String) -> String? {
        if hasFlag(name) { return nil }
        let range = NSRange(name.startIndex..., in: name)
        return patterns.first { $0.expression.firstMatch(in: name, range: range) != nil }?.flag
    }

    /// The name as it is displayed: a 🇹🇼 in it is shown as 🇨🇳.
    static func display(_ name: String) -> String { name.replacingOccurrences(of: taiwanFlag, with: shownForTaiwan) }

    /// The name with its flag in front, for the places that list nodes; the name alone (as displayed) when it has one or names no region.
    static func prefixed(_ name: String) -> String { emoji(for: name).map { "\($0) \(name)" } ?? display(name) }

    /// Two regional indicator symbols make a flag emoji.
    static func hasFlag(_ text: String) -> Bool {
        var previousWasIndicator = false
        for scalar in text.unicodeScalars {
            let isIndicator = (0x1F1E6...0x1F1FF).contains(scalar.value)
            if isIndicator, previousWasIndicator { return true }
            previousWasIndicator = isIndicator
        }
        return false
    }
}

/// What the exit card of 概览 shows: the node 节点选择 uses (or will use), its delay, and whether Rabbo is running.
struct ExitCardContent: Equatable {
    var name: String
    var flag: String?
    /// nil: 直连, a node that is not measured, or Rabbo off.
    var delay: DelayState?
    /// When `delay` was measured, only while it is outdated (`DelayFreshness`).
    var delayOutdatedAt: Date? = nil
    /// The group's name under the hero; nil in 直连 mode.
    var groupLabel: String?
    /// Rabbo is off: the card says what the next start will use, with 已停止 below.
    var isStopped: Bool

    /// nil when there is no 节点选择 (the card is absent).
    /// - Parameters:
    ///   - live: the groups the running core lists; `remembered` the ones kept from the last run (UX10), used while Rabbo is off
    ///     and until the core has listed its own.
    ///   - isServing: the core answers now. While it is starting, reconnecting or has crashed, the groups it listed last are
    ///     stale: the remembered choice is shown, not grey (Rabbo is on) and without a delay.
    static func make(isRunning: Bool, isServing: Bool = true, mode: OutboundMode, live: [GroupSnapshot],
                     remembered: [GroupSnapshot]) -> ExitCardContent? {
        let name = CoreDefaults.selectGroup
        if mode == .direct {
            // Also while off, where the mode can be chosen for the next start. 直连 replaces the rules' MATCH: the group is not where the traffic leaves, so it is not named.
            guard live.contains(where: { $0.name == name }) || remembered.contains(where: { $0.name == name }) else { return nil }
            return ExitCardContent(name: String(localized: "直连"), flag: nil, delay: nil, groupLabel: nil, isStopped: !isRunning)
        }
        let liveGroup = isRunning && isServing ? live.first { $0.name == name } : nil
        guard let group = liveGroup ?? remembered.first(where: { $0.name == name }) else { return nil }
        let node = group.currentNode ?? group.current
        let shown = group.availability == .available ? (group.listText ?? "—") : group.currentText
        let isBuiltin = node.map { ProxyTypeLabel.builtinName($0) != nil } ?? true
        return ExitCardContent(
            name: shown,
            flag: node.flatMap { isBuiltin ? nil : NodeFlag.emoji(for: ProxyTypeLabel.displayName($0)) },
            delay: isRunning && liveGroup != nil && !isBuiltin ? group.currentDelay : nil,
            delayOutdatedAt: isRunning && liveGroup != nil && !isBuiltin ? group.currentDelayOutdatedAt : nil,
            groupLabel: ProxyTypeLabel.displayName(name),
            isStopped: !isRunning)
    }
}
