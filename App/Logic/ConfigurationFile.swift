import CommonCrypto
import CryptoKit
import Foundation

/// What an `Rabbo 配置` file holds (MIG1, `docs/specs/MIG1-config-export-import.md`): the routing profile, rules, app policies, the
/// outbound and enhanced modes and the menu bar groups; the nodes (share links, local YAML sources) and subscription addresses
/// only when the export includes secrets, and then the file is encrypted. Not part of it: the controller port and secret,
/// pending selections, Tailscale's state (the profile's Tailscale entry stays what this Mac has), logs and the extension's state.
/// Holds credentials while `includesSecrets`: never logged or printed.
struct ConfigurationDocument: Codable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    var format = ConfigurationFile.plainFormat
    /// The major version of the layout; a file with a higher one is refused. New optional keys do not change it.
    var version = ConfigurationFile.currentVersion
    var exportedAt: Date
    var appVersion: String
    var includesSecrets: Bool
    var rules: String
    /// nil: the exporting configuration had no profile yet; an import then keeps this Mac's.
    var profile: RoutingProfile?
    var appPolicies: [AppPolicy]
    var outboundMode: OutboundMode
    var enhancedMode: Bool
    /// The 菜单栏 group choice by name; nil = never chosen (the default two).
    var menuBarGroups: [String]?
    /// Secrets, present only with `includesSecrets`.
    var shareLinks: String?
    var subscriptionURLs: [String: String]?
    var localSources: [String: String]?

    var description: String { "ConfigurationDocument(<redacted>)" }
    var debugDescription: String { description }

    init(exportedAt: Date, appVersion: String, includesSecrets: Bool, rules: String, profile: RoutingProfile?, appPolicies: [AppPolicy],
         outboundMode: OutboundMode, enhancedMode: Bool, menuBarGroups: [String]?, shareLinks: String? = nil,
         subscriptionURLs: [String: String]? = nil, localSources: [String: String]? = nil) {
        self.exportedAt = exportedAt
        self.appVersion = appVersion
        self.includesSecrets = includesSecrets
        self.rules = rules
        self.profile = profile
        self.appPolicies = appPolicies
        self.outboundMode = outboundMode
        self.enhancedMode = enhancedMode
        self.menuBarGroups = menuBarGroups
        self.shareLinks = shareLinks
        self.subscriptionURLs = subscriptionURLs
        self.localSources = localSources
    }

    /// The document for `configuration`. Without secrets the nodes and every address are left out, and so is the profile's
    /// Tailscale entry (a new Mac signs in again).
    /// `enhancedMode` is the switch itself (`EnhancedModeSwitch.isOn()`): the stored configuration only follows it at the next save, so
    /// while Rabbo is stopped it can be stale.
    static func make(from configuration: ProxyConfiguration, enhancedMode: Bool, menuBarGroups: [String]?, includeSecrets: Bool,
                     date: Date = Date(), appVersion: String) -> ConfigurationDocument {
        var profile = configuration.profile
        profile?.tailscale = nil
        return ConfigurationDocument(
            exportedAt: date, appVersion: appVersion, includesSecrets: includeSecrets, rules: configuration.rules, profile: profile,
            appPolicies: configuration.policies, outboundMode: configuration.outboundMode, enhancedMode: enhancedMode,
            menuBarGroups: menuBarGroups, shareLinks: includeSecrets ? configuration.shareLinks : nil,
            subscriptionURLs: includeSecrets ? configuration.secretURLs : nil,
            localSources: includeSecrets ? configuration.localSources : nil)
    }

    private enum CodingKeys: String, CodingKey {
        case format, version, exportedAt, appVersion, includesSecrets, rules, profile, appPolicies, outboundMode, enhancedMode,
             menuBarGroups, shareLinks, subscriptionURLs, localSources
    }

    /// Unknown keys are ignored; a key a later minor version adds and this one lacks has its default.
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        format = try c.decode(String.self, forKey: .format)
        version = try c.decode(Int.self, forKey: .version)
        exportedAt = try c.decodeIfPresent(Date.self, forKey: .exportedAt) ?? Date(timeIntervalSince1970: 0)
        appVersion = try c.decodeIfPresent(String.self, forKey: .appVersion) ?? ""
        includesSecrets = try c.decodeIfPresent(Bool.self, forKey: .includesSecrets) ?? false
        rules = try c.decode(String.self, forKey: .rules)
        profile = try c.decodeIfPresent(RoutingProfile.self, forKey: .profile)
        appPolicies = try c.decodeIfPresent([AppPolicy].self, forKey: .appPolicies) ?? []
        outboundMode = (try? c.decodeIfPresent(OutboundMode.self, forKey: .outboundMode)) ?? .rule
        enhancedMode = try c.decodeIfPresent(Bool.self, forKey: .enhancedMode) ?? false
        menuBarGroups = try c.decodeIfPresent([String].self, forKey: .menuBarGroups)
        shareLinks = try c.decodeIfPresent(String.self, forKey: .shareLinks)
        subscriptionURLs = try c.decodeIfPresent([String: String].self, forKey: .subscriptionURLs)
        localSources = try c.decodeIfPresent([String: String].self, forKey: .localSources)
    }

    /// The names of the rule sets the file lists by a `secret:` reference whose address it does not carry (a file without secrets) and
    /// this Mac does not have either: an import leaves them out together with their `RULE-SET` lines, because a reference with no
    /// address would make the core refuse the whole file. A set whose address this Mac has under the same id stays.
    func ruleSetsWithoutAddress(replacing current: ProxyConfiguration) -> [String] {
        guard !includesSecrets, let sets = profile?.ruleSets else { return [] }
        return sets.filter { set in UserRuleSets.secretID(of: set).map { current.secretURLs[$0] == nil } ?? false }.map(\.name)
    }

    /// The configuration an import would store, built on `current` (port, secret, pending choices and Tailscale stay this Mac's).
    /// A file without secrets keeps this Mac's nodes, subscriptions and local sources as they are, lists included.
    func candidate(replacing current: ProxyConfiguration) -> ProxyConfiguration {
        importPlan(replacing: current).configuration
    }

    /// Keep the menu choice in the same namespace as the imported configuration.
    func importPlan(replacing current: ProxyConfiguration) -> (configuration: ProxyConfiguration, menuBarGroups: [String]?) {
        var result = current
        result.rules = rules
        let unaddressed = Set(ruleSetsWithoutAddress(replacing: current))
        if !unaddressed.isEmpty { result.rules = RuleDataMigration.removingRuleLines(naming: unaddressed, in: rules) }
        result.policies = appPolicies
        result.outboundMode = outboundMode
        result.enhancedMode = enhancedMode
        if var incoming = profile {
            incoming.tailscale = current.profile?.tailscale
            if !includesSecrets {
                incoming.subscriptions = current.profile?.subscriptions ?? []
                incoming.localSources = current.profile?.localSources ?? []
                incoming.ruleSets.removeAll { unaddressed.contains($0.name) }
            }
            result.profile = incoming
        }
        if includesSecrets {
            result.shareLinks = shareLinks ?? ""
            result.secretURLs = subscriptionURLs ?? [:]
            result.localSources = localSources ?? [:]
        }
        guard let split = ServiceRouting.migrateForeignAISplit(result) else { return (result, menuBarGroups) }
        let chosen = menuBarGroups.map { names in
            MenuBarGroups.renamingForeignAI(names, oldNames: [DefaultProfile.legacyForeignAI]) ?? names
        }
        return (split, chosen)
    }
}

/// The two forms of the file and the code that reads and writes them. Both are JSON: the plain one is the document itself, the
/// encrypted one a small clear header (format, version, key derivation, rounds, salt) around the AES-GCM sealed document.
enum ConfigurationFile {
    static let plainFormat = "rabbo-configuration"
    static let encryptedFormat = "rabbo-configuration-encrypted"
    static let currentVersion = 1
    static let fileExtension = "rabbo"
    /// PBKDF2-SHA256 rounds a new file asks for (OWASP's 2023 figure for this PRF).
    static let rounds = 600_000
    /// What a file may ask for when it is read: a file edited to demand billions of rounds must not hang the app.
    static let acceptedRounds = 100_000...10_000_000
    /// A real configuration is far smaller; the cap only keeps a wrong file from being read whole.
    static let maxBytes = 32 * 1024 * 1024

    enum Failure: Error, Equatable, LocalizedError {
        case unreadable
        case newer
        case wrongPassword
        case passwordRequired

        var errorDescription: String? {
            switch self {
            case .unreadable: String(localized: "无法读取此文件")
            case .newer: String(localized: "此文件来自更新的 Rabbo")
            case .wrongPassword: String(localized: "密码不对")
            case .passwordRequired: String(localized: "需要设置密码")
            }
        }
    }

    static let minimumPasswordLength = 8

    /// Why the export panel refuses the password, or nil. The file is the only copy of the nodes' credentials, so a short one is refused.
    static func passwordProblem(_ password: String, confirmation: String) -> String? {
        if password.isEmpty { return String(localized: "需要设置密码") }
        if password.count < minimumPasswordLength { return String(localized: "密码至少 \(minimumPasswordLength) 个字符") }
        if password != confirmation { return String(localized: "两次输入的密码不一致") }
        return nil
    }

    struct Envelope: Codable, Equatable {
        var format: String
        var version: Int
        var kdf: String
        var rounds: Int
        var salt: String
        var sealed: String
    }

    enum Opened: Equatable {
        case document(ConfigurationDocument)
        case locked(Envelope)
    }

    private static let kdfName = "pbkdf2-sha256"

    // MARK: Writing

    /// `password` is required exactly when the document includes secrets. A document without secrets is never encrypted.
    static func encode(_ document: ConfigurationDocument, password: String?, rounds: Int = rounds, salt: Data? = nil) throws -> Data {
        let json = try documentEncoder().encode(document)
        guard document.includesSecrets else { return json }
        guard let password, !password.isEmpty else { throw Failure.passwordRequired }
        let salt = salt ?? randomBytes(16)
        let key = try deriveKey(password: password, salt: salt, rounds: rounds)
        let sealed = try AES.GCM.seal(json, using: key, authenticating: header(rounds: rounds, salt: salt))
        guard let combined = sealed.combined else { throw Failure.unreadable }
        let envelope = Envelope(format: encryptedFormat, version: currentVersion, kdf: kdfName, rounds: rounds,
                                salt: salt.base64EncodedString(), sealed: combined.base64EncodedString())
        return try envelopeEncoder().encode(envelope)
    }

    // MARK: Reading

    /// Tells the two forms apart and checks the version; the encrypted form comes back locked, to be opened with `unlock`.
    static func open(_ data: Data) throws -> Opened {
        guard data.count <= maxBytes, let head = try? JSONDecoder().decode(Head.self, from: data) else { throw Failure.unreadable }
        guard head.format == plainFormat || head.format == encryptedFormat else { throw Failure.unreadable }
        guard head.version <= currentVersion else { throw Failure.newer }
        if head.format == encryptedFormat {
            guard let envelope = try? JSONDecoder().decode(Envelope.self, from: data), envelope.kdf == kdfName,
                  acceptedRounds.contains(envelope.rounds), Data(base64Encoded: envelope.salt) != nil,
                  Data(base64Encoded: envelope.sealed) != nil else { throw Failure.unreadable }
            return .locked(envelope)
        }
        return .document(try decodeDocument(data))
    }

    /// Runs the key derivation (a few hundred milliseconds): call it off the main actor.
    static func unlock(_ envelope: Envelope, password: String) throws -> ConfigurationDocument {
        guard let salt = Data(base64Encoded: envelope.salt), let combined = Data(base64Encoded: envelope.sealed),
              acceptedRounds.contains(envelope.rounds) else { throw Failure.unreadable }
        let key = try deriveKey(password: password, salt: salt, rounds: envelope.rounds)
        let json: Data
        do {
            json = try AES.GCM.open(try AES.GCM.SealedBox(combined: combined), using: key,
                                    authenticating: header(rounds: envelope.rounds, salt: salt))
        } catch CryptoKitError.authenticationFailure {
            throw Failure.wrongPassword
        } catch {
            throw Failure.unreadable
        }
        let document = try decodeDocument(json)
        guard document.includesSecrets else { throw Failure.unreadable }
        return document
    }

    private struct Head: Decodable {
        var format: String
        var version: Int
    }

    private static func decodeDocument(_ data: Data) throws -> ConfigurationDocument {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let document = try? decoder.decode(ConfigurationDocument.self, from: data), document.format == plainFormat else {
            throw Failure.unreadable
        }
        guard document.version <= currentVersion, (document.profile?.version ?? 0) <= RoutingProfile.currentVersion else { throw Failure.newer }
        return document
    }

    // MARK: Crypto

    /// The clear header is authenticated with the sealed text, so changing the rounds or the salt makes the file unreadable
    /// rather than quietly derive another key.
    private static func header(rounds: Int, salt: Data) -> Data {
        Data("\(encryptedFormat)|\(currentVersion)|\(kdfName)|\(rounds)|".utf8) + salt
    }

    private static func deriveKey(password: String, salt: Data, rounds: Int) throws -> SymmetricKey {
        // The same password typed on another keyboard layout or composed differently must open the same file.
        let secret = Array(password.precomposedStringWithCanonicalMapping.utf8)
        var derived = [UInt8](repeating: 0, count: 32)
        let status = secret.withUnsafeBufferPointer { secretBytes in
            salt.withUnsafeBytes { saltBytes in
                CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2),
                                     UnsafeRawPointer(secretBytes.baseAddress)?.assumingMemoryBound(to: CChar.self), secretBytes.count,
                                     saltBytes.bindMemory(to: UInt8.self).baseAddress, salt.count,
                                     CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(rounds), &derived, derived.count)
            }
        }
        defer { derived = [UInt8](repeating: 0, count: derived.count) }
        guard status == kCCSuccess else { throw Failure.unreadable }
        return SymmetricKey(data: derived)
    }

    private static func randomBytes(_ count: Int) -> Data {
        var generator = SystemRandomNumberGenerator()
        return Data((0..<count).map { _ in UInt8.random(in: 0...255, using: &generator) })
    }

    private static func documentEncoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        encoder.dateEncodingStrategy = .iso8601
        return encoder
    }

    private static func envelopeEncoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return encoder
    }

    /// `Rabbo 配置 2026-10-09.rabbo`
    static func fileName(date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd"
        return String(localized: "Rabbo 配置 \(formatter.string(from: date)).\(fileExtension)")
    }
}

/// What replacing the configuration with an imported one did (`ProxyController.replaceConfiguration`).
enum ConfigurationReplaceResult: Equatable {
    /// Stored. `previous` is what it replaced, kept in memory for 撤销导入; `warning` is what the running extension objected to
    /// afterwards (the configuration stays stored).
    case replaced(previous: ProxyConfiguration, warning: String?)
    /// Nothing was stored; this is why.
    case refused(String)

    /// Whether `stored` carries everything an import sets (the commit's bookkeeping, port and secret are not the import's).
    static func holds(_ stored: ProxyConfiguration, _ candidate: ProxyConfiguration) -> Bool {
        stored.rules == candidate.rules && stored.profile == candidate.profile && stored.policies == candidate.policies
            && stored.outboundMode == candidate.outboundMode && stored.shareLinks == candidate.shareLinks
            && stored.secretURLs == candidate.secretURLs && stored.localSources == candidate.localSources
    }
}

/// What the import sheet lists before anything is replaced: one fact per row, the value trailing.
struct ConfigurationImportSummary: Equatable {
    struct Row: Equatable, Identifiable {
        var label: String
        var value: String
        var help: String?
        var id: String { label }
    }

    var rows: [Row]

    /// `currentEnhanced`: the 增强模式 row appears only when the file would change it, because switching it restarts the proxy.
    /// `current`: the configuration the file would replace; the 规则集 row appears when it would leave rule sets out for want of an address.
    static func make(_ document: ConfigurationDocument, currentEnhanced: Bool, replacing current: ProxyConfiguration? = nil) -> ConfigurationImportSummary {
        var rows: [Row] = []
        rows.append(Row(label: String(localized: "应用策略"), value: "\(document.appPolicies.count)"))
        if document.includesSecrets {
            rows.append(Row(label: String(localized: "节点"), value: "\(ShareLinks.summary(of: document.shareLinks ?? "").links + (document.localSources?.count ?? 0))"))
            rows.append(Row(label: String(localized: "订阅"), value: "\(document.profile?.subscriptions.count ?? 0)"))
        } else {
            rows.append(Row(label: String(localized: "节点和订阅地址"), value: String(localized: "不包含"), help: String(localized: "保留当前的")))
        }
        rows.append(Row(label: String(localized: "规则"), value: String(localized: "自定义 \(customRuleCount(document.rules)) 条", locale: AppLanguage.numbers)))
        if let current, case let skipped = document.ruleSetsWithoutAddress(replacing: current), !skipped.isEmpty {
            rows.append(Row(label: String(localized: "规则集"), value: String(localized: "\(skipped.count) 个不导入"), help: String(localized: "文件不含网址：\(skipped.listed)")))
        }
        rows.append(Row(label: String(localized: "出站模式"), value: document.outboundMode.title))
        if document.enhancedMode != currentEnhanced {
            rows.append(Row(label: String(localized: "增强模式"), value: document.enhancedMode ? String(localized: "开") : String(localized: "关"), help: String(localized: "切换时会重新连接")))
        }
        return ConfigurationImportSummary(rows: rows)
    }

    /// The rules the owner wrote or added from 连接 (the area above the imported and default parts); comments and blank lines do not count.
    static func customRuleCount(_ rules: String) -> Int {
        RulesDocument(parsing: rules).customRows.filter { row in
            switch row.entry {
            case .rule: true
            case let .raw(text): !text.trimmingCharacters(in: .whitespaces).hasPrefix("#")
            case .blank: false
            }
        }.count
    }
}
