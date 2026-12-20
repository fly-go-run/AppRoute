import Foundation

/// The built-in configuration, the main path: the shape of the owner's lazy_group (service groups, rule sets, CN direct,
/// final proxy) on mihomo `text` rule sets that we compile ourselves from v2fly, APNIC and the official Telegram / Google lists
/// (github.com/fly-go-run/approute-rules, V2-R1), so the core needs neither geosite.dat nor a GeoIP database at start and no
/// `GEOSITE` / `GEOIP` rule lines. Until V2-R1 the sets were MetaCubeX `.mrs` files (`legacyBase`, `RuleDataMigration`). Since NF1 there are no region url-test groups: regions on the
/// 节点 page come from node names (`NodeFlag.region(of:)`), and a service group holds every node itself.
extension CoreDefaults {
    /// The rules of a fresh install: the built-in default (`DefaultProfile`), which comes with its profile.
    static var rulesTemplate: String { DefaultProfile.make().rules }
}

enum DefaultProfile {
    /// Where our compiled rule sets are published (the `release` branch of approute-rules): `<base>/<geosite|geoip>/<source>.txt`.
    static let base = "https://github.com/fly-go-run/approute-rules/raw/release"
    /// The address the built-in sets had until V2-R1 (MetaCubeX meta-rules-dat, `.mrs`); a saved profile still holding one of these
    /// is moved over by `RuleDataMigration`.
    static let legacyBase = "https://github.com/MetaCubeX/meta-rules-dat/raw/meta/geo"

    /// Case-sensitive alternations as in lazy_group, so `US` does not match `Russia`. No longer groups of the default: the region
    /// words of a node's flag and region (`NodeFlag`), and the filters of region groups an older profile still has.
    static let regions: [(name: String, filter: String)] = [
        ("香港节点", "🇭🇰|HK|Hong|hong|香港|深港|沪港|京港|港"),
        ("台湾节点", "🇹🇼|TW|TWN|Taiwan|Taipei|taiwan|台湾|台灣|台北|台中|新北|彰化"),
        ("日本节点", "🇯🇵|JP|Japan|japan|Tokyo|tokyo|日本|东京|大阪|京日|苏日|沪日|上日|川日|深日|广日|日"),
        ("新加坡节点", "🇸🇬|SG|Sing|sing|新加坡|狮城|沪新|京新|深新|杭新|广新"),
        ("韩国节点", "🇰🇷|KR|Korea|korea|KOR|韩国|首尔|韩|韓|春川"),
        ("美国节点", "🇺🇸|US|USA|America|america|United States|美国|凤凰城|洛杉矶|西雅图|芝加哥|纽约|沪美|美"),
    ]

    private struct Entry {
        var kind: Kind
        /// approute-rules file name (without `.txt`); the same names MetaCubeX used, so the old address follows from it.
        var source: String
        /// Rule-set name in the profile; differs from `source` where the file name is not a clean identifier.
        var name: String
        var target: String

        enum Kind: String { case geosite, geoip }
        var behavior: RoutingProfile.RuleSet.Behavior { kind == .geosite ? .domain : .ipcidr }

        init(_ kind: Kind, _ source: String, as name: String? = nil, _ target: String) {
            self.kind = kind
            self.source = source
            self.name = "\(kind.rawValue)-\(name ?? source)"
            self.target = target
        }
    }

    /// The specific foreign-AI service groups that sit before `foreignAI` (`其他国外 AI`).
    static let claude = "Claude"
    static let openAI = "OpenAI"
    static let gemini = "Gemini"
    static let specificForeignAIGroups = [claude, openAI, gemini]

    /// The ten built-in service groups, in the order 规则 lists them. Other groups, imported or made by the owner, are never
    /// labelled as services.
    static let serviceGroups = [claude, openAI, gemini, foreignAI, "国内 AI", "流媒体", "Telegram", "谷歌服务", "微软服务", "苹果服务"]

    /// The service groups that start on DIRECT (the rest start on 节点选择 or 其他国外 AI).
    static let directServiceGroups: Set<String> = ["国内 AI", "微软服务", "苹果服务"]

    /// The catch-all foreign-AI group. Formerly 「国外 AI」 (and 「AI」 before UI6b2).
    static let foreignAI = "其他国外 AI"
    /// Previous name of `foreignAI` before Claude / OpenAI / Gemini were split out.
    static let legacyForeignAI = "国外 AI"
    private static let direct = "DIRECT"
    private static let proxy = CoreDefaults.selectGroup

    /// The default initial member of a built-in service group.
    static func defaultChoice(for serviceGroup: String) -> String {
        if directServiceGroups.contains(serviceGroup) { return direct }
        if specificForeignAIGroups.contains(serviceGroup) { return foreignAI }
        return proxy
    }

    /// 1. domain pass, 2. IP sets that need no lookup (`no-resolve`), 3. the one resolving set. Order is the match order.
    private static let domainPass: [Entry] = [
        Entry(.geosite, "private", direct),
        // Domestic AI first: it starts on DIRECT.
        Entry(.geosite, "category-ai-cn", as: "ai-cn", "国内 AI"),
        // Specific foreign AI services before the catch-all `geosite-ai` (`category-ai-!cn`), so users can route Claude,
        // OpenAI and Gemini independently while every other foreign AI still falls into 其他国外 AI.
        Entry(.geosite, "anthropic", Self.claude),
        Entry(.geosite, "openai", Self.openAI),
        Entry(.geosite, "google-deepmind", as: "gemini", Self.gemini),
        Entry(.geosite, "category-ai-!cn", as: "ai", Self.foreignAI),
        Entry(.geosite, "youtube", "流媒体"), Entry(.geosite, "netflix", "流媒体"), Entry(.geosite, "disney", "流媒体"),
        Entry(.geosite, "hbo", "流媒体"), Entry(.geosite, "spotify", "流媒体"),
        Entry(.geosite, "telegram", "Telegram"),
        Entry(.geosite, "google", "谷歌服务"),
        // GitHub before Microsoft: every GitHub domain is also in geosite-microsoft, which would send it to 微软服务.
        Entry(.geosite, "github", proxy),
        Entry(.geosite, "microsoft", "微软服务"),
        Entry(.geosite, "apple", "苹果服务"),
        Entry(.geosite, "geolocation-!cn", as: "global", proxy),
        Entry(.geosite, "cn", direct),
    ]
    private static let noResolveIPs: [Entry] = [
        Entry(.geoip, "private", direct),
        Entry(.geoip, "telegram", "Telegram"),
        Entry(.geoip, "google", "谷歌服务"),
    ]
    private static let resolvingIPs: [Entry] = [Entry(.geoip, "cn", direct)]

    /// The built-in sets of V2-R1 and earlier: the old MetaCubeX address of each and the address that replaces it. Netflix's IP set
    /// has no replacement (no usable source; the domains alone route Netflix): the set and its rule are removed.
    static let legacyRuleSetMoves: [(old: String, new: String?)] = (domainPass + noResolveIPs + resolvingIPs).map {
        (url(base: legacyBase, $0, ext: "mrs"), url(base: base, $0, ext: "txt"))
    } + [(url(base: legacyBase, Entry(.geoip, "netflix", "流媒体"), ext: "mrs"), nil)]

    private static func url(base: String, _ entry: Entry, ext: String) -> String {
        "\(base)/\(entry.kind.rawValue)/\(entry.source).\(ext)"
    }

    /// The names of the built-in rule sets: a rule set with any other name is the owner's own (RS1).
    static let builtinRuleSetNames: Set<String> = Set((domainPass + noResolveIPs + resolvingIPs).map(\.name))

    /// What the 规则 page calls each built-in rule set (the set's own name is a file name).
    static let ruleSetTitles: [String: String] = [
        "geosite-private": "局域网域名", "geosite-ai-cn": "国内 AI",
        "geosite-anthropic": "Claude", "geosite-openai": "OpenAI", "geosite-gemini": "Gemini", "geosite-ai": "其他国外 AI",
        "geosite-youtube": "YouTube", "geosite-netflix": "Netflix", "geosite-disney": "Disney+", "geosite-hbo": "HBO",
        "geosite-spotify": "Spotify", "geosite-telegram": "Telegram 域名", "geosite-google": "谷歌服务",
        "geosite-github": "GitHub", "geosite-microsoft": "微软服务", "geosite-apple": "苹果服务",
        "geosite-global": "国外网站", "geosite-cn": "中国大陆域名",
        "geoip-private": "局域网 IP", "geoip-telegram": "Telegram IP", "geoip-google": "谷歌 IP", "geoip-cn": "中国大陆 IP",
    ]

    /// The three specific foreign-AI rule sets (used both by `make()` and by `ServiceRouting.migrateForeignAISplit`).
    static let specificForeignAIRuleSets: [(set: RoutingProfile.RuleSet, target: String)] = [
        (RoutingProfile.RuleSet(name: "geosite-anthropic", url: "\(base)/geosite/anthropic.txt", behavior: .domain, format: .text), claude),
        (RoutingProfile.RuleSet(name: "geosite-openai", url: "\(base)/geosite/openai.txt", behavior: .domain, format: .text), openAI),
        (RoutingProfile.RuleSet(name: "geosite-gemini", url: "\(base)/geosite/google-deepmind.txt", behavior: .domain, format: .text), gemini),
    ]

    /// Reconstruct the old defaults when a previous build saved rules without
    /// their profile, or a manual node already owns one of the new group names.
    static func make(legacyAI: Bool = false) -> (profile: RoutingProfile, rules: String) {
        func included(_ name: String) -> Bool { !legacyAI || !specificForeignAIGroups.contains(name) }
        func target(_ name: String) -> String { legacyAI && name == foreignAI ? legacyForeignAI : name }

        // A service group holds 节点选择, 自动选择, DIRECT and every node (`allNodesFilter`), so 规则 can point it at one node
        // directly; specific AI groups also include 其他国外 AI first so they inherit it unless customised.
        let groups = serviceGroups.filter(included).map { name in
            let startsDirect = directServiceGroups.contains(name)
            let isSpecificAI = specificForeignAIGroups.contains(name)
            let members: [String]
            let initial: String
            if startsDirect {
                members = [direct, proxy, CoreDefaults.autoGroup]
                initial = direct
            } else if isSpecificAI {
                members = [foreignAI, proxy, CoreDefaults.autoGroup, direct]
                initial = foreignAI
            } else {
                members = [proxy, CoreDefaults.autoGroup, direct]
                initial = proxy
            }
            return RoutingProfile.Group(name: target(name), type: .select, members: members, initial: initial, filter: RoutingProfile.allNodesFilter)
        }

        let domains = domainPass.filter { included($0.target) }
        let entries = domains + noResolveIPs + resolvingIPs
        let ruleSets = entries.map {
            RoutingProfile.RuleSet(name: $0.name, url: url(base: base, $0, ext: "txt"), behavior: $0.behavior, format: .text)
        }

        var rules = ["# AppRoute 内置默认规则"]
        rules += domains.map { "RULE-SET,\($0.name),\(target($0.target))" }
        rules += noResolveIPs.map { "RULE-SET,\($0.name),\($0.target),no-resolve" }
        // Not no-resolve: a domain that matched nothing above is resolved once here and judged by IP.
        rules += resolvingIPs.map { "RULE-SET,\($0.name),\($0.target)" }
        rules.append("MATCH,\(proxy)")

        let profile = RoutingProfile(groups: groups, ruleSets: ruleSets, systemDNSDomains: ["+.apple.com", "+.icloud.com"])
        return (profile, rules.joined(separator: "\n") + "\n")
    }

    static func usesLegacyForeignAI(_ rules: String) -> Bool {
        let lines = rules.components(separatedBy: .newlines)
        guard !lines.contains(where: { line in
            specificForeignAIRuleSets.contains { ruleSetTarget(in: line, setName: $0.set.name) != nil }
        }) else { return false }
        return lines.contains { line in
            if let target = ruleSetTarget(in: line, setName: "geosite-ai") { return target != foreignAI }
            return renamingRuleTarget(in: line, from: legacyForeignAI, to: foreignAI) != nil
        }
    }

    /// Splits a saved profile's built-in 「国外 AI」 group into Claude, OpenAI, Gemini + 「其他国外 AI」. Shared by macOS and iOS.
    ///
    /// - When `rules` has no `RULE-SET,geosite-ai,…` line (e.g. an imported Clash config replaced the rules), only renames
    ///   「国外 AI」 → 「其他国外 AI」 without inserting unused groups or rule sets.
    /// - When the owner customised the `RULE-SET,geosite-ai,<target>` target (e.g. `REJECT` or `DIRECT`), the newly inserted
    ///   Claude / OpenAI / Gemini rule lines preserve that exact target so custom routing is never bypassed.
    static func splitForeignAI(profile: RoutingProfile, rules: String, shareLinks: String) -> (profile: RoutingProfile, rules: String)? {
        // A build that renamed the group without its parents may already have
        // saved the new profile. Repair only dangling references, never a real node.
        if let current = profile.groups.first(where: { $0.name == foreignAI && $0.type == .select }),
           current.filter == RoutingProfile.allNodesFilter,
           !profile.groups.contains(where: { $0.name == legacyForeignAI }),
           !profile.localSources.contains(where: { $0.groups.contains(foreignAI) }),
           profile.groups.contains(where: { $0.members.contains(legacyForeignAI) }),
           !ShareLinks.containsNode(namedAnyOf: [legacyForeignAI], in: shareLinks) {
            var repaired = profile
            renameMemberReferences(in: &repaired)
            return (repaired, rules)
        }
        guard let foreignIndex = profile.groups.firstIndex(where: { $0.name == legacyForeignAI && $0.type == .select }),
              !profile.localSources.contains(where: { $0.groups.contains(legacyForeignAI) }),
              !profile.groups.contains(where: { $0.name == foreignAI }),
              !profile.groups.contains(where: { specificForeignAIGroups.contains($0.name) }) else {
            return nil
        }
        let normalized = rules.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
        let lines = normalized.components(separatedBy: "\n")
        let hasGeositeAIRule = lines.contains { ruleSetTarget(in: $0, setName: "geosite-ai") != nil }

        let introduced = hasGeositeAIRule ? specificForeignAIGroups + [foreignAI] : [foreignAI]
        guard !ShareLinks.containsNode(namedAnyOf: Set(introduced), in: shareLinks) else { return nil }

        var profile = profile
        profile.groups[foreignIndex].name = foreignAI
        renameMemberReferences(in: &profile)
        let existingSets = Set(profile.ruleSets.map(\.name))
        let toAdd = hasGeositeAIRule ? specificForeignAIRuleSets.filter { !existingSets.contains($0.set.name) } : []
        if hasGeositeAIRule {
            let specificGroups = specificForeignAIGroups.map { name in
                RoutingProfile.Group(
                    name: name, type: .select,
                    members: [foreignAI, proxy, CoreDefaults.autoGroup, direct],
                    initial: foreignAI,
                    filter: RoutingProfile.allNodesFilter
                )
            }
            profile.groups.insert(contentsOf: specificGroups, at: foreignIndex)
            if !toAdd.isEmpty, let aiSetIndex = profile.ruleSets.firstIndex(where: { $0.name == "geosite-ai" }) {
                profile.ruleSets.insert(contentsOf: toAdd.map(\.set), at: aiSetIndex)
            }
        }

        var out: [String] = []
        var insertedRuleLines = false
        for line in lines {
            if !insertedRuleLines, !toAdd.isEmpty, let originalTarget = ruleSetTarget(in: line, setName: "geosite-ai") {
                let usesDefaultGroup = originalTarget == legacyForeignAI
                for entry in toAdd {
                    let target = usesDefaultGroup ? entry.target : originalTarget
                    out.append("RULE-SET,\(entry.set.name),\(target)")
                }
                insertedRuleLines = true
            }
            out.append(renamingRuleTarget(in: line, from: legacyForeignAI, to: foreignAI) ?? line)
        }
        return (profile, out.joined(separator: "\n"))
    }

    private static func renameMemberReferences(in profile: inout RoutingProfile) {
        // Missing members are silently dropped by expandGroups, possibly
        // leaving DIRECT as the only remaining member of a parent group.
        for index in profile.groups.indices {
            profile.groups[index].members = profile.groups[index].members.map { $0 == legacyForeignAI ? foreignAI : $0 }
            if profile.groups[index].initial == legacyForeignAI {
                profile.groups[index].initial = foreignAI
            }
        }
    }

    private static func ruleSetTarget(in line: String, setName: String) -> String? {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty, !trimmed.hasPrefix("#") else { return nil }
        let fields = topLevelFields(line)
        guard fields.count >= 3,
              fields[0].trimmingCharacters(in: .whitespaces).uppercased() == "RULE-SET",
              fields[1].trimmingCharacters(in: .whitespaces).lowercased() == setName.lowercased() else {
            return nil
        }
        return fields[2].trimmingCharacters(in: .whitespaces)
    }

    private static func renamingRuleTarget(in line: String, from old: String, to replacement: String) -> String? {
        guard !line.trimmingCharacters(in: .whitespaces).hasPrefix("#") else { return nil }
        var fields = topLevelFields(line)
        guard let type = fields.first?.trimmingCharacters(in: .whitespaces).uppercased() else { return nil }
        let position = type == "MATCH" ? 1 : 2
        guard fields.count > position, fields[position].trimmingCharacters(in: .whitespaces) == old else { return nil }
        let field = fields[position]
        let lead = field.prefix { $0 == " " || $0 == "\t" }
        let tail = field.reversed().prefix { $0 == " " || $0 == "\t" }
        fields[position] = String(lead) + replacement + String(tail)
        return fields.joined(separator: ",")
    }

    private static func topLevelFields(_ line: String) -> [String] {
        var fields: [String] = [], current = "", depth = 0
        for character in line {
            switch character {
            case "(": depth += 1; current.append(character)
            case ")": depth = max(0, depth - 1); current.append(character)
            case "," where depth == 0: fields.append(current); current = ""
            default: current.append(character)
            }
        }
        fields.append(current)
        return fields
    }
}
