import Foundation

/// Edits of the user's rule lines (`ProxyConfiguration.rules`), which sit after the generated app-policy block:
/// the 连接 inspector's 添加规则.
enum UserRules {
    enum DomainRule: String, CaseIterable, Identifiable {
        case suffix = "DOMAIN-SUFFIX"
        case domain = "DOMAIN"

        var id: String { rawValue }
    }

    /// How far a rule reaches, from a connection's hostname.
    enum Scope: Equatable {
        /// The hostname and everything under it (DOMAIN-SUFFIX on the hostname): the default, never wider than what was seen.
        case hostAndSubdomains
        /// Only this hostname (DOMAIN).
        case exactHost
        /// The registrable domain and everything under it; offered only when it is safe (`registrableDomain`).
        case wholeSite

        var type: DomainRule { self == .exactHost ? .domain : .suffix }
    }

    /// Second-level labels that sit under a two-letter country code (`co.uk`, `com.cn`, `ac.jp`): the registrable
    /// domain then has three labels. A short built-in list instead of the full public-suffix list.
    private static let secondLevel: Set<String> = ["com", "net", "org", "gov", "edu", "ac", "co", "or", "ne", "go"]

    /// Suffixes under which unrelated people get their own subdomain: a rule for the "registrable" domain
    /// (`github.io`) would cover every one of them. Never offered as a wider scope.
    private static let privateSuffixes: Set<String> = [
        "github.io", "gitlab.io", "vercel.app", "pages.dev", "workers.dev", "netlify.app", "herokuapp.com",
        "cloudfront.net", "appspot.com", "blogspot.com", "azurewebsites.net", "web.app", "firebaseapp.com",
        "amazonaws.com", "s3.amazonaws.com", "myshopify.com", "wordpress.com", "onrender.com", "fly.dev",
        "surge.sh", "glitch.me", "repl.co", "ngrok.io", "trycloudflare.com",
    ]

    /// `api.anthropic.com` -> `anthropic.com`; nil for an IP address, a single label, something that is no hostname,
    /// and when that would be a public or private suffix (`alice.github.io` has no safe wider domain).
    static func registrableDomain(of host: String) -> String? {
        let host = host.trimmingCharacters(in: CharacterSet(charactersIn: ". ")).lowercased()
        guard isValid(domain: host), !isIPAddress(host) else { return nil }
        let labels = host.split(separator: ".").map(String.init)
        guard labels.count >= 2 else { return nil }
        let countryCode = labels[labels.count - 1].count == 2
        // `co.uk` itself is a public suffix, not a site.
        if labels.count == 2, countryCode, secondLevel.contains(labels[0]) { return nil }
        let site: String
        if labels.count >= 3, countryCode, secondLevel.contains(labels[labels.count - 2]) {
            site = labels.suffix(3).joined(separator: ".")
        } else {
            site = labels.suffix(2).joined(separator: ".")
        }
        guard !privateSuffixes.contains(site), !privateSuffixes.contains(where: { site.hasSuffix("." + $0) }) else { return nil }
        return site
    }

    /// The scopes to offer for `host`, narrowest default first. The wider site is only there when it is safe and
    /// actually wider than the hostname.
    static func scopes(for host: String) -> [Scope] {
        guard value(for: .hostAndSubdomains, host: host) != nil else { return [] }
        var scopes: [Scope] = [.hostAndSubdomains, .exactHost]
        if value(for: .wholeSite, host: host) != nil { scopes.append(.wholeSite) }
        return scopes
    }

    /// The domain value a scope starts with; nil when the host cannot carry a rule (an IP address) or, for `wholeSite`,
    /// when there is no safe wider domain or it is the hostname itself.
    static func value(for scope: Scope, host: String) -> String? {
        let host = host.trimmingCharacters(in: CharacterSet(charactersIn: ". ")).lowercased()
        guard isValid(domain: host), !isIPAddress(host) else { return nil }
        switch scope {
        case .hostAndSubdomains, .exactHost: return host
        case .wholeSite:
            guard let site = registrableDomain(of: host), site != host else { return nil }
            return site
        }
    }

    static func isIPAddress(_ host: String) -> Bool {
        host.contains(":") || host.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { Int($0) != nil }
    }

    /// Letters, digits, `-` and `_` in dot-separated labels: nothing that could end the rule line or add a field.
    static func isValid(domain: String) -> Bool {
        guard !domain.isEmpty, domain.count <= 253 else { return false }
        return domain.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
            !label.isEmpty && label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
        }
    }

    /// `DOMAIN-SUFFIX,anthropic.com,AI`. `target` is `DIRECT`, `REJECT` or the name of a group or node; nil when
    /// the line could not be written safely (a comma or newline in a name, the core's hidden fallback groups).
    static func line(type: DomainRule, domain: String, target: String) -> String? {
        let domain = domain.trimmingCharacters(in: .whitespaces).lowercased()
        guard isValid(domain: domain) else { return nil }
        let builtin = target == RoutingRules.direct || target == RoutingRules.reject
        guard builtin || AppList.isExpressible(target: target) else { return nil }
        return "\(type.rawValue),\(domain),\(target)"
    }

    /// The rules with `line` as the first line, so it wins over everything after it, in the owner's own rules and in the
    /// rule sets. Lines that already say something about the same type and value are removed first (a REJECT added
    /// after a DIRECT replaces it instead of sitting below it); a line that is already first stays as it is. The
    /// generated app-policy block is not part of this text (it is composed in front of it), so a new line can never
    /// land inside it.
    static func inserting(_ line: String, into rules: String) -> String {
        var lines = rules.components(separatedBy: "\n")
        if let first = lines.first(where: { !$0.trimmingCharacters(in: .whitespaces).isEmpty }),
           first.trimmingCharacters(in: .whitespaces) == line { return rules }
        if let added = key(of: line) {
            lines.removeAll { key(of: $0) == added }
        }
        let rest = lines.joined(separator: "\n")
        return rest.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? line + "\n" : line + "\n" + rest
    }

    /// Type and value of a rule line (`DOMAIN-SUFFIX,example.com,AI` -> DOMAIN-SUFFIX, example.com); nil for comments
    /// and anything that is not `type,value,...`.
    private static func key(of line: String) -> [String]? {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard !trimmed.hasPrefix("#") else { return nil }
        let fields = trimmed.split(separator: ",", omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
        guard fields.count >= 3, !fields[0].isEmpty, !fields[1].isEmpty else { return nil }
        return [fields[0].uppercased(), fields[1].lowercased()]
    }
}
