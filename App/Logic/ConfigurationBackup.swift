import Foundation

/// Where the share links of the backup live (the Keychain in the app; a fake in tests).
protocol SecretStore {
    /// nil = there is no stored value. A store that cannot be read (locked, authorisation cancelled) throws: that is
    /// not the same as "no share links".
    func read() throws -> String?
    /// nil removes the stored value.
    func write(_ value: String?) throws
}

/// A copy of the configuration outside the NE preferences, so removing the proxy configuration in System Settings does
/// not lose the nodes, rules and policies. Share links (credentials) go to the secret store, the rest is JSON in a
/// private file. Never logged.
struct ConfigurationBackup {
    struct Document: Codable, Equatable {
        var rules: String
        var appPolicies: [AppPolicy]
        var routingPaused: Bool
        var controllerPort: Int
        var controllerSecret: String
        /// The `RoutingProfile` JSON; absent in a backup written before the profile existed.
        var profile: String?
        /// `OutboundMode`; absent (the default 规则, or a backup written before the mode existed) restores as 规则.
        var outboundMode: OutboundMode?
    }

    let fileURL: URL
    let secrets: SecretStore
    /// The subscription URLs (`secretURLs`) as JSON `{id: url}` in a second secret item: they carry tokens, so like the share
    /// links they never go into the file. nil in a context that has no Keychain (a test of the file alone).
    var urlSecrets: SecretStore?

    init(fileURL: URL, secrets: SecretStore, urlSecrets: SecretStore? = nil) {
        self.fileURL = fileURL
        self.secrets = secrets
        self.urlSecrets = urlSecrets
    }

    /// `~/Library/Application Support/AppRoute/configuration.json`
    static func defaultFileURL() -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
        return base.appendingPathComponent("AppRoute/configuration.json")
    }

    func save(_ configuration: ProxyConfiguration) throws {
        let document = Document(rules: configuration.rules, appPolicies: configuration.policies,
                                routingPaused: configuration.routingPaused, controllerPort: configuration.controllerPort,
                                controllerSecret: configuration.controllerSecret,
                                profile: configuration.profile.map(RoutingProfileCoding.encode),
                                outboundMode: configuration.outboundMode == .rule ? nil : configuration.outboundMode)
        let directory = fileURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        try encoder.encode(document).write(to: fileURL, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileURL.path)
        try secrets.write(configuration.shareLinks.isEmpty ? nil : configuration.shareLinks)
        try urlSecrets?.write(Self.encodeSecrets(urls: configuration.secretURLs, localSources: configuration.localSources, modules: configuration.modules))
    }

    /// The second secret item: the URLs as a flat JSON `{id: url}` (as before), or, while there are local YAML sources (their
    /// content holds node passwords), `{"urls": {...}, "localSources": {...}}`. Both forms read back.
    private struct Secrets: Codable {
        var urls: [String: String]
        var localSources: [String: String]
        var modules: [RouteModule]?
    }

    private static func encodeSecrets(urls: [String: String], localSources: [String: String], modules: [RouteModule]) -> String? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data: Data?
        if localSources.isEmpty && modules.isEmpty {
            data = urls.isEmpty ? nil : try? encoder.encode(urls)
        } else {
            data = try? encoder.encode(Secrets(urls: urls, localSources: localSources, modules: modules.isEmpty ? nil : modules))
        }
        return data.map { String(decoding: $0, as: UTF8.self) }
    }

    private static func decodeSecrets(_ text: String?) -> Secrets {
        guard let data = text.map({ Data($0.utf8) }) else { return Secrets(urls: [:], localSources: [:]) }
        if let flat = try? JSONDecoder().decode([String: String].self, from: data) { return Secrets(urls: flat, localSources: [:]) }
        if let nested = try? JSONDecoder().decode(Secrets.self, from: data) { return nested }
        return Secrets(urls: [:], localSources: [:])
    }

    /// nil when there is no backup file; throws when the share links cannot be read, so the caller neither restores a
    /// configuration without its links nor overwrites the backup.
    func load() throws -> ProxyConfiguration? {
        guard let data = try? Data(contentsOf: fileURL),
              let document = try? JSONDecoder().decode(Document.self, from: data) else { return nil }
        var stored: [String: Any] = [
            CoreConfigurationKey.shareLinks: try secrets.read() ?? "",
            CoreConfigurationKey.rules: document.rules,
            CoreConfigurationKey.appPolicies: AppPolicyCoding.encode(document.appPolicies),
            CoreConfigurationKey.routingPaused: document.routingPaused,
            CoreConfigurationKey.controllerPort: document.controllerPort,
            CoreConfigurationKey.controllerSecret: document.controllerSecret,
        ]
        if let profile = document.profile { stored[CoreConfigurationKey.profile] = profile }
        if let mode = document.outboundMode, mode != .rule { stored[CoreConfigurationKey.outboundMode] = mode.rawValue }
        var modules = [RouteModule]()
        if let urlSecrets {
            let secrets = Self.decodeSecrets(try urlSecrets.read())
            modules = secrets.modules ?? []
            if !secrets.urls.isEmpty { stored[CoreConfigurationKey.secretURLs] = secrets.urls }
            if !secrets.localSources.isEmpty { stored[CoreConfigurationKey.localSources] = secrets.localSources }
        }
        var config = ProxyConfiguration(providerConfiguration: stored)
        config.modules = modules
        return config
    }
}

/// The backup behind one serial queue, so the file and the two Keychain writes (~20 ms) never run on the main actor. The
/// configuration is captured when `save` is called, and the queue is strictly first-in-first-out: the backup always equals what
/// the extension received last, and a `load` (launch, restore) runs after every save queued before it.
final class QueuedConfigurationBackup: @unchecked Sendable {
    private let backup: ConfigurationBackup
    private let queue = DispatchQueue(label: "\(AppIdentifiers.macAppBundleID).backup", qos: .utility)

    init(_ backup: ConfigurationBackup) { self.backup = backup }

    var fileURL: URL { backup.fileURL }

    /// A failed backup never fails the save it follows (the NE preferences are the live copy), so errors are dropped like `try?`.
    func save(_ configuration: ProxyConfiguration) {
        queue.async {
            SwitchSignpost.measure("backup write") { try? self.backup.save(configuration) }
        }
    }

    func load() async throws -> ProxyConfiguration? {
        try await withCheckedThrowingContinuation { continuation in
            queue.async { continuation.resume(with: Result { try self.backup.load() }) }
        }
    }

    /// Returns once every save queued so far has finished (the app is quitting).
    func flush() { queue.sync {} }
}

/// Whether the configuration read from the NE preferences should be replaced by the backup.
enum ConfigurationRestore {
    enum Decision: Equatable {
        case keep
        case restore(ProxyConfiguration)
    }

    /// The system has no usable configuration: no manager, or one without any of the keys every save writes.
    static func isEmpty(_ stored: [String: Any]?) -> Bool {
        guard let stored else { return true }
        return stored[CoreConfigurationKey.shareLinks] == nil && stored[CoreConfigurationKey.rules] == nil
            && stored[CoreConfigurationKey.appPolicies] == nil
    }

    static func decision(stored: [String: Any]?, backup: ProxyConfiguration?) -> Decision {
        guard isEmpty(stored), let backup else { return .keep }
        return .restore(backup)
    }
}
