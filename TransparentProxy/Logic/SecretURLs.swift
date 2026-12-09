import Foundation

/// The subscription URLs (`CoreConfigurationKey.secretURLs`, by subscription id). They can carry tokens or credentials:
/// nothing here logs, prints or describes a value.
enum SecretURLs {
    /// What a provider configuration holds; anything that is not a string-to-string dictionary counts as none. The core takes one
    /// map by id: the subscription URLs, the URLs rule sets refer to, and the YAML of the local sources (IMP1,
    /// `CoreConfigurationKey.localSources`; ids are unique across kinds). The newest `secretURLs` win over a stale copy of the
    /// same id (a retry carries the app's merged map under `secretURLs`).
    static func read(_ configuration: [String: Any]) -> [String: String] {
        let sources = configuration[CoreConfigurationKey.localSources] as? [String: String] ?? [:]
        let urls = configuration[CoreConfigurationKey.secretURLs] as? [String: String] ?? [:]
        return sources.merging(urls) { _, new in new }
    }

    /// The JSON object the core takes (`AppRouteCoreStartOwned`, `AppRouteCoreApply`); "" for none.
    static func json(_ urls: [String: String]) -> String {
        guard !urls.isEmpty, let data = try? JSONSerialization.data(withJSONObject: urls, options: [.sortedKeys, .withoutEscapingSlashes]) else { return "" }
        return String(decoding: data, as: UTF8.self)
    }
}

/// The newest subscription URLs the extension knows: the provider configuration's at start, then whatever the app sends
/// with `applyConfiguration` and `retryCore`. The core's apply calls read it, so a configuration that arrives while the
/// core starts (applied once routing is switched on) carries the URLs of the same message. nil until anything is known:
/// the core then keeps the URLs it has.
final class SecretURLStore: @unchecked Sendable {
    private let lock = NSLock()
    private var urls: [String: String]?

    var current: [String: String]? {
        lock.lock()
        defer { lock.unlock() }
        return urls
    }

    func set(_ new: [String: String]?) {
        guard let new else { return }
        lock.lock()
        urls = new
        lock.unlock()
    }
}
