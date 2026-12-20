import Foundation

/// Edits of the stored configuration that a subscription operation implies, as plain functions on a `NodeDocument` (the Mac's
/// configuration, the iPhone's saved state) so both apps edit one way and the cascade can be tested without a controller. The URL goes to `secretURLs` and nowhere else.
enum SubscriptionEdit {
    static let intervals: [(seconds: Int, label: String)] = [(21600, "6 小时"), (43200, "12 小时"), (86400, "24 小时"),
        (RoutingProfile.Subscription.manualInterval, "不自动更新"),
    ]

    /// The Picker's selection for a stored interval: itself when it is one of `intervals` (including 不自动更新), else the
    /// default (a profile written by hand or by a later version).
    static func pickerValue(for interval: Int) -> Int {
        intervals.contains { $0.seconds == interval } ? interval : RoutingProfile.Subscription.defaultInterval
    }

    enum Problem: Error, Equatable {
        case emptyName
        case invalidURL
        case unknown
        /// The last node source: the core takes no configuration without a share link or a subscription.
        case lastSource

        var text: String {
            switch self {
            case .emptyName: return "不能为空"
            case .invalidURL: return "须以 http:// 或 https:// 开头"
            case .unknown: return "找不到这个订阅"
            case .lastSource: return "至少保留一个节点或订阅"
            }
        }
    }

    /// An http or https address with a host: what pasted text offers as a subscription, and whose host the UI may show
    /// (`sourceHost`). Saving takes `validURL`. Returns the trimmed text.
    static func recognizedURL(_ text: String) -> String? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let components = URLComponents(string: trimmed), let scheme = components.scheme?.lowercased(),
              scheme == "http" || scheme == "https", let host = components.host, !host.isEmpty,
              !trimmed.contains(where: { $0.isNewline }),
              !host.contains(where: { $0.isWhitespace || "/@?#\\".contains($0) }), components.url != nil else { return nil }
        return trimmed
    }

    /// A subscription address the core can fetch, the check it makes itself (`valid_subscription_url` and `check_url` in
    /// rust-core): http or https with a host, no user name, fragment, backslash or white space, a written port within 1-65535
    /// (an IPv6 host in brackets), at most 8 KiB. Returns the trimmed text.
    static func validURL(_ text: String) -> String? {
        guard let trimmed = recognizedURL(text), trimmed.utf8.count <= 8192,
              !trimmed.contains(where: { $0.isWhitespace || $0 == "#" || $0 == "\\" }),
              let scheme = trimmed.range(of: "://") else { return nil }
        let authority = trimmed[scheme.upperBound...].prefix { $0 != "/" && $0 != "?" }
        return !authority.contains("@") && validAuthority(authority) ? trimmed : nil
    }

    /// `host`, `host:port`, `[v6]` or `[v6]:port`, as the core's downloader reads it.
    private static func validAuthority(_ authority: Substring) -> Bool {
        var host = authority
        var port: Substring?
        if authority.hasPrefix("[") {
            guard let close = authority.firstIndex(of: "]") else { return false }
            host = authority[authority.index(after: authority.startIndex)..<close]
            var address = in6_addr()
            guard inet_pton(AF_INET6, String(host), &address) == 1 else { return false }
            let after = authority[authority.index(after: close)...]
            if !after.isEmpty {
                guard after.first == ":" else { return false }
                port = after.dropFirst()
            }
        } else if let colon = authority.firstIndex(of: ":") {
            host = authority[..<colon]
            port = authority[authority.index(after: colon)...]
        }
        guard !host.isEmpty else { return false }
        guard let port else { return true }
        return (1...5).contains(port.count) && port.utf8.allSatisfy { (48...57).contains($0) } && (1...65535).contains(Int(port) ?? 0)
    }

    /// The only part of a subscription address the UI can reveal. It cannot fall back to the raw string on parse failure.
    static func sourceHost(_ text: String?) -> String? {
        guard let text, let valid = recognizedURL(text) else { return nil }
        return URLComponents(string: valid)?.host
    }

    /// A short id the core accepts (`[A-Za-z0-9_-]{1,32}`) that no subscription has: 8 lowercase letters and digits.
    static func newID(avoiding existing: Set<String>, using generator: inout some RandomNumberGenerator) -> String {
        let alphabet = Array("abcdefghijklmnopqrstuvwxyz0123456789")
        while true {
            let id = String((0..<8).map { _ in alphabet.randomElement(using: &generator) ?? "a" })
            if !existing.contains(id) { return id }
        }
    }

    static func adding<D: NodeDocument>(name: String, url: String, interval: Int, id: String, to configuration: D) -> Result<D, Problem> {
        guard let address = validURL(url) else { return .failure(.invalidURL) }
        // A blank name is the address's host (never the path or query: those can hold a token).
        let typed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedName = typed.isEmpty ? (URLComponents(string: address)?.host ?? "订阅") : typed
        var result = configuration
        var profile = result.profile ?? RoutingProfile()
        profile.subscriptions.append(.init(id: id, name: trimmedName, interval: interval))
        result.profile = profile
        result.secretURLs[id] = address
        return .success(result)
    }

    /// Display name only: the id and everything that refers to the subscription's nodes stay.
    static func renaming<D: NodeDocument>(_ id: String, to name: String, in configuration: D) -> Result<D, Problem> {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return .failure(.emptyName) }
        guard var profile = configuration.profile, let index = profile.subscriptions.firstIndex(where: { $0.id == id }) else { return .failure(.unknown) }
        profile.subscriptions[index].name = trimmed
        var result = configuration
        result.profile = profile
        return .success(result)
    }

    /// A new address (and interval) for the subscription; the name and id stay.
    static func updating<D: NodeDocument>(_ id: String, url: String?, interval: Int, in configuration: D) -> Result<D, Problem> {
        guard var profile = configuration.profile, let index = profile.subscriptions.firstIndex(where: { $0.id == id }) else { return .failure(.unknown) }
        var result = configuration
        if let url {
            guard let address = validURL(url) else { return .failure(.invalidURL) }
            result.secretURLs[id] = address
        }
        profile.subscriptions[index].interval = interval
        result.profile = profile
        return .success(result)
    }

    /// 编辑…: a new name, a new address unless `url` is nil and a new interval unless `interval` is nil, in one configuration; the
    /// id and everything that refers to the subscription's nodes stay.
    static func editing<D: NodeDocument>(_ id: String, name: String, url: String?, interval: Int? = nil, in configuration: D) -> Result<D, Problem> {
        guard let stored = configuration.profile?.subscriptions.first(where: { $0.id == id })?.interval else { return .failure(.unknown) }
        return renaming(id, to: name, in: configuration).flatMap { updating(id, url: url, interval: interval ?? stored, in: $0) }
    }

    /// The configuration without the subscription and its URL. App policies, rules and chains that name its nodes are left as
    /// they are: the core reports those targets missing and blocks them (a strict app is never sent anywhere else).
    static func deleting<D: NodeDocument>(_ id: String, from configuration: D) -> Result<D, Problem> {
        guard var profile = configuration.profile, profile.subscriptions.contains(where: { $0.id == id }) else { return .failure(.unknown) }
        // Refused before anything is saved: the core would refuse a configuration without a node source and the stored copy would
        // drift from the running core.
        if profile.subscriptions.count == 1, !configuration.hasShareLinks, profile.localSources.isEmpty { return .failure(.lastSource) }
        profile.subscriptions.removeAll { $0.id == id }
        var result = configuration
        result.profile = profile
        result.secretURLs[id] = nil
        return .success(result)
    }

    /// Undoes an add that the core refused: only the added subscription and its address go, from the configuration as it is now.
    /// Whatever changed while the fetch ran (app policies, rules, other nodes) stays.
    static func rollingBack<D: NodeDocument>(_ id: String, from configuration: D) -> D {
        var result = configuration
        result.profile?.subscriptions.removeAll { $0.id == id }
        result.secretURLs[id] = nil
        return result
    }

}
