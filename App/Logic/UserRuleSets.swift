import Foundation

/// Rule sets the owner adds by address (RS1), as plain functions on `ProxyConfiguration` so the cascade can be tested without the
/// controller. A set is a profile entry, a `RULE-SET` line in front of the built-in ones (`RulesDocument.userRuleSets`) and its
/// address in `secretURLs` under a `secret:rs-…` reference: the address can carry a token in its query, its userinfo or its path,
/// so it never enters the profile, the rules, a log or the diagnostics.
enum UserRuleSets {
    static let idPrefix = "rs-"

    /// `secret:<id>`: how the profile names an address kept in `secretURLs` (the core reads it the same way).
    static func reference(_ id: String) -> String { "secret:" + id }

    /// What the add and edit sheets collect.
    struct Draft: Equatable {
        var url: String
        var name: String
        var behavior: RoutingProfile.RuleSet.Behavior
        var format: RoutingProfile.RuleSet.Format
        var target: String

        init(url: String, name: String, behavior: RoutingProfile.RuleSet.Behavior, format: RoutingProfile.RuleSet.Format, target: String) {
            self.url = url
            self.name = name
            self.behavior = behavior
            self.format = format
            self.target = target
        }
    }

    enum Problem: Error, Equatable {
        case invalidURL
        case invalidName
        case nameTaken
        case unknown
        /// Nothing to add it to: the rules have no built-in default part (hand-edited text, or an imported file's rules).
        case unavailable
        /// A custom rule names the set.
        case usedByRule

        var text: String {
            switch self {
            case .invalidURL: return "网址需要以 https:// 开头"
            case .invalidName: return "名称不能为空，不能含空格或逗号"
            case .nameTaken: return "名称已被使用"
            case .unknown: return "找不到这个规则集"
            case .unavailable: return "没有默认规则，无法添加"
            case .usedByRule: return "自定义规则里有一行用到了它"
            }
        }
    }

    static func isBuiltin(_ name: String) -> Bool { DefaultProfile.builtinRuleSetNames.contains(name) }

    /// An address the core fetches a rule set from: a subscription's (`SubscriptionEdit.validURL`), HTTPS only, as the core
    /// requires of every rule set. Returns the trimmed text.
    static func validURL(_ text: String) -> String? {
        guard let url = SubscriptionEdit.validURL(text), url.lowercased().hasPrefix("https://") else { return nil }
        return url
    }

    /// A name the core accepts (no space, comma or line break) and the page can show.
    static func isValidName(_ name: String) -> Bool {
        !name.isEmpty && name.count <= 64 && name.rangeOfCharacter(from: CharacterSet(charactersIn: ", \t\r\n").union(.controlCharacters)) == nil
    }

    // MARK: Detection results

    /// The type and format menus, as the sheet words them.
    static func typeLabel(_ behavior: RoutingProfile.RuleSet.Behavior) -> String {
        switch behavior {
        case .domain: return String(localized: "域名")
        case .ipcidr: return "IP"
        case .classical: return String(localized: "规则")
        }
    }

    static func formatLabel(_ format: RoutingProfile.RuleSet.Format) -> String {
        switch format {
        case .yaml: return "YAML"
        case .text: return String(localized: "文本")
        case .mrs: return "MRS"
        case .list: return String(localized: "小火箭 .list")
        }
    }

    /// The target a list's own policy suggests (`REJECT` -> 拦截, `DIRECT` -> 直连); anything else, and no policy, starts on 节点选择.
    static func suggestedTarget(policy: String?) -> String {
        guard let policy else { return CoreDefaults.selectGroup }
        if policy.hasPrefix("REJECT") { return RoutingRules.reject }
        if policy == "DIRECT" { return RoutingRules.direct }
        return CoreDefaults.selectGroup
    }

    /// Whether an address may carry a credential: a user name or password, a query or fragment, or a path segment that looks like a
    /// token (24 or more letters, digits, `-` and `_` before the extension, or 16 or more letters and digits mixed). Such an address
    /// never lends its file name to a default name, which goes into the rules text, a cache file name, the logs and the diagnostics.
    static func mayCarryCredential(_ address: String) -> Bool {
        guard SubscriptionEdit.validURL(address) != nil, let components = URLComponents(string: address) else { return true }
        if components.user != nil || components.password != nil || components.query != nil || components.fragment != nil { return true }
        return components.path.split(separator: "/").contains { segment in
            let stem = segment.prefix { $0 != "." }
            let plain = stem.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
            if stem.count >= 24 && plain { return true }
            return stem.count >= 16 && stem.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber) }
                && stem.contains(where: \.isNumber) && stem.contains(where: \.isLetter)
        }
    }

    /// The file name of the address without its extension (`…/Advertising.list` -> `Advertising`), made into a valid name that is free
    /// (`-2`, `-3`, …). An address that may carry a credential gets the neutral `规则集` instead.
    static func suggestedName(from address: String, taken: Set<String>) -> String {
        var base = ""
        if !mayCarryCredential(address) {
            let path = URLComponents(string: address)?.path ?? ""
            base = (path as NSString).lastPathComponent
            if let dot = base.lastIndex(of: "."), dot != base.startIndex { base = String(base[..<dot]) }
            base = String(base.unicodeScalars.map { ", \t\r\n/".unicodeScalars.contains($0) || CharacterSet.controlCharacters.contains($0) ? "-" : Character($0) })
            base = base.trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        }
        if base.isEmpty { base = String(localized: "规则集|one", defaultValue: "规则集") }
        base = String(base.prefix(48))
        var name = base
        var counter = 2
        while taken.contains(name) || isBuiltin(name) {
            name = "\(base)-\(counter)"
            counter += 1
        }
        return name
    }

    /// Whether committing `candidate` makes the core download a rule set first: one the owner added that is new, or whose address,
    /// type or format changed. The commit then waits for the download (as for a new subscription), not eight seconds.
    static func needsDownload(_ candidate: ProxyConfiguration, replacing stored: ProxyConfiguration) -> Bool {
        func definition(_ set: RoutingProfile.RuleSet, in config: ProxyConfiguration) -> [String] {
            let address = secretID(of: set).flatMap { config.secretURLs[$0] } ?? set.url
            return [address, set.behavior.rawValue, set.format.rawValue]
        }
        let before = Dictionary((stored.profile?.ruleSets ?? []).map { ($0.name, definition($0, in: stored)) }, uniquingKeysWith: { first, _ in first })
        return (candidate.profile?.ruleSets ?? []).contains { set in
            !isBuiltin(set.name) && before[set.name] != definition(set, in: candidate)
        }
    }

    /// A short id nothing else uses: `rs-` and 8 lowercase letters and digits.
    static func newID(avoiding existing: Set<String>, using generator: inout some RandomNumberGenerator) -> String {
        let alphabet = Array("abcdefghijklmnopqrstuvwxyz0123456789")
        while true {
            let id = idPrefix + String((0..<8).map { _ in alphabet.randomElement(using: &generator) ?? "a" })
            if !existing.contains(id) { return id }
        }
    }

    // MARK: Reading the stored configuration

    /// The id behind a set's `secret:` address; nil for an address stored in the clear (a set from before this feature).
    static func secretID(of set: RoutingProfile.RuleSet) -> String? { ClashImport.secretID(of: set.url) }

    /// The set's address as the owner typed it, for the edit sheet.
    static func address(of name: String, in configuration: ProxyConfiguration) -> String? {
        guard let set = configuration.profile?.ruleSets.first(where: { $0.name == name }) else { return nil }
        return secretID(of: set).flatMap { configuration.secretURLs[$0] } ?? set.url
    }

    // MARK: Edits

    static func adding(_ draft: Draft, id: String, to configuration: ProxyConfiguration) -> Result<ProxyConfiguration, Problem> {
        guard let url = validURL(draft.url) else { return .failure(.invalidURL) }
        guard isValidName(draft.name) else { return .failure(.invalidName) }
        var config = configuration
        guard var profile = config.profile else { return .failure(.unavailable) }
        var document = RulesDocument(parsing: config.rules)
        guard document.hasDefault else { return .failure(.unavailable) }
        guard !isBuiltin(draft.name), !profile.ruleSets.contains(where: { $0.name == draft.name }) else { return .failure(.nameTaken) }
        profile.ruleSets.append(.init(name: draft.name, url: reference(id), behavior: draft.behavior, format: draft.format))
        document.addRuleSet(name: draft.name, target: draft.target, behavior: draft.behavior)
        config.profile = profile
        config.rules = document.text
        config.secretURLs[id] = url
        return .success(config)
    }

    /// Replaces the set called `name` with the draft: its address, type, format, name and target. A changed name must be free and
    /// no custom rule may use the old one.
    static func updating(_ name: String, with draft: Draft, in configuration: ProxyConfiguration) -> Result<ProxyConfiguration, Problem> {
        guard let url = validURL(draft.url) else { return .failure(.invalidURL) }
        guard isValidName(draft.name) else { return .failure(.invalidName) }
        var config = configuration
        guard var profile = config.profile, let index = profile.ruleSets.firstIndex(where: { $0.name == name }), !isBuiltin(name) else {
            return .failure(.unknown)
        }
        var document = RulesDocument(parsing: config.rules)
        if draft.name != name {
            guard !isBuiltin(draft.name), !profile.ruleSets.contains(where: { $0.name == draft.name }) else { return .failure(.nameTaken) }
            guard !document.customRulesUse(ruleSet: name) else { return .failure(.usedByRule) }
        }
        var set = profile.ruleSets[index]
        var generator = SystemRandomNumberGenerator()
        let id = secretID(of: set) ?? newID(avoiding: Set(config.secretURLs.keys), using: &generator)
        set.name = draft.name
        set.url = reference(id)
        set.behavior = draft.behavior
        set.format = draft.format
        profile.ruleSets[index] = set
        document.replaceRuleSet(name: name, with: draft.name, target: draft.target, behavior: draft.behavior)
        config.profile = profile
        config.rules = document.text
        config.secretURLs[id] = url
        return .success(config)
    }

    /// Takes the set, its line and its address out. Refused while a custom rule names it (the core would refuse the rules).
    static func deleting(_ name: String, from configuration: ProxyConfiguration) -> Result<ProxyConfiguration, Problem> {
        var config = configuration
        guard var profile = config.profile, let set = profile.ruleSets.first(where: { $0.name == name }), !isBuiltin(name) else {
            return .failure(.unknown)
        }
        var document = RulesDocument(parsing: config.rules)
        guard !document.customRulesUse(ruleSet: name) else { return .failure(.usedByRule) }
        document.removeRuleSet(name: name)
        profile.ruleSets.removeAll { $0.name == name }
        if let id = secretID(of: set) { config.secretURLs[id] = nil }
        config.profile = profile
        config.rules = document.text
        return .success(config)
    }

    /// The order of the owner's own sets after a drag (`List.onMove` semantics on `userRuleSets`).
    static func moving(from source: IndexSet, to destination: Int, in configuration: ProxyConfiguration) -> ProxyConfiguration {
        var config = configuration
        var document = RulesDocument(parsing: config.rules)
        document.moveUserRuleSets(from: source, to: destination)
        config.rules = document.text
        return config
    }
}
