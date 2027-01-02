import Foundation

/// The built-in configuration, the main path: the shape of the owner's lazy_group (service groups, rule sets, CN direct,
/// final proxy) on mihomo `text` rule sets that we compile ourselves from v2fly, APNIC and the official Telegram / Google lists
/// (github.com/fly-go-run/rabbo-rules, V2-R1), so the core needs neither geosite.dat nor a GeoIP database at start and no
/// `GEOSITE` / `GEOIP` rule lines. Until V2-R1 the sets were MetaCubeX `.mrs` files (`legacyBase`, `RuleDataMigration`). Since NF1 there are no region url-test groups: regions on the
/// 节点 page come from node names (`NodeFlag.region(of:)`), and a service group holds every node itself.
extension CoreDefaults {
    /// The rules of a fresh install: the built-in default (`DefaultProfile`), which comes with its profile.
    static var rulesTemplate: String { DefaultProfile.make().rules }
}

enum DefaultProfile {
    /// Where our compiled rule sets are published (the `release` branch of rabbo-rules): `<base>/<geosite|geoip>/<source>.txt`.
    static let base = ProxyDefaults.base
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

    private static let entries = ProxyDefaults.routes.map { row in
        let domain = row.name.hasPrefix("geosite-")
        let path = (domain ? "geosite/" : "geoip/") + row.source
        let set = RoutingProfile.RuleSet(name: row.name, url: "\(base)/\(path).txt",
                                         behavior: domain ? .domain : .ipcidr, format: .text)
        return (set: set, target: row.target, noResolve: row.noResolve, path: path)
    }

    /// The specific foreign-AI service groups that sit before `foreignAI` (`其他国外 AI`).
    static let specificForeignAIGroups = ProxyDefaults.services.filter { $0.initial == foreignAI }.map { $0.name }

    /// The ten built-in service groups, in the order 规则 lists them. Other groups, imported or made by the owner, are never
    /// labelled as services.
    static let serviceGroups = ProxyDefaults.services.map { $0.name }
    static let directServiceGroups = Set(ProxyDefaults.services.filter { $0.initial == direct }.map { $0.name })

    /// The catch-all foreign-AI group. Formerly 「国外 AI」 (and 「AI」 before UI6b2).
    static let foreignAI = ProxyDefaults.foreignAI
    /// Previous name of `foreignAI` before Claude / OpenAI / Gemini were split out.
    static let legacyForeignAI = "国外 AI"
    private static let direct = "DIRECT"
    private static let proxy = CoreDefaults.selectGroup

    /// The default initial member of a built-in service group.
    static func defaultChoice(for serviceGroup: String) -> String {
        ProxyDefaults.services.first { $0.name == serviceGroup }?.initial ?? proxy
    }

    /// Netflix's legacy IP provider had no replacement.
    static let legacyRuleSetMoves: [(old: String, new: String?)] = entries.map {
        ("\(legacyBase)/\($0.path).mrs", $0.set.url)
    } + [("\(legacyBase)/geoip/netflix.mrs", nil)]

    static let builtinRuleSetNames = Set(entries.map { $0.set.name })
    static let ruleSetTitles = Dictionary(uniqueKeysWithValues: ProxyDefaults.routes.map { ($0.name, $0.title.inAppLanguage) })
    static let specificForeignAIRuleSets: [(set: RoutingProfile.RuleSet, target: String)] = entries
        .filter { specificForeignAIGroups.contains($0.target) }
        .map { ($0.set, $0.target) }

    /// Reconstruct the old defaults when a previous build saved rules without
    /// their profile, or a manual node already owns one of the new group names.
    static func make(legacyAI: Bool = false) -> (profile: RoutingProfile, rules: String) {
        func included(_ name: String) -> Bool { !legacyAI || !specificForeignAIGroups.contains(name) }
        func target(_ name: String) -> String { legacyAI && name == foreignAI ? legacyForeignAI : name }

        // A service group holds 节点选择, 自动选择, DIRECT and every node (`allNodesFilter`), so 规则 can point it at one node
        // directly; specific AI groups also include 其他国外 AI first so they inherit it unless customised.
        let groups = serviceGroups.filter(included).map { name in
            let initial = defaultChoice(for: name)
            let members = [initial] + [proxy, CoreDefaults.autoGroup, direct].filter { $0 != initial }
            return RoutingProfile.Group(name: target(name), type: .select, members: members, initial: initial, filter: RoutingProfile.allNodesFilter)
        }

        let routes = entries.filter { included($0.target) }
        let ruleSets = routes.map { $0.set }
        var rules = ["# Rabbo 内置默认规则"]
        rules += routes.map {
            "RULE-SET,\($0.set.name),\(target($0.target))" + ($0.noResolve ? ",no-resolve" : "")
        }
        rules.append(ProxyDefaults.matchGlobal)

        let profile = RoutingProfile(groups: groups, ruleSets: ruleSets, systemDNSDomains: ProxyDefaults.systemDNS)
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
