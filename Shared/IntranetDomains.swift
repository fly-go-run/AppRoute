import Foundation
import Network

/// Office intranet names (IN1, `docs/specs/IN1-intranet-and-split-dns.md`). The built-in habitual suffixes and the owner's own
/// (`RoutingProfile.intranetDomains`) get the core's built-in 内网域名 rules (DIRECT for non-strict flows), the address the system
/// resolved for an intranet DIRECT dial, and plaintext DNS forwarding to the resolver the app chose. Suffixes match on a label
/// boundary. `rust-core/src/builtin.rs` has the same lists and rules; a test reads that file.
enum IntranetDomains {
    /// Habitual internal suffixes public DNS does not answer. Only `internal` is reserved for private use (ICANN, 2024).
    static let builtin = ProxyDefaults.intranet

    static let header = "# 内网域名（由 Rabbo 内置）"
    static let footer = "# 内网域名结束"

    /// Why a suffix was refused. The text is the field error in the sheet.
    enum Problem: Error, Equatable, Sendable {
        case empty, address, syntax, label, tooLong, duplicate

        var message: String {
            switch self {
            case .empty: String(localized: "输入域名")
            case .address: String(localized: "不能是 IP 地址")
            case .syntax: String(localized: "只写域名，不带协议、端口或路径")
            case .label: String(localized: "域名格式不对")
            case .tooLong: String(localized: "域名太长")
            case .duplicate: String(localized: "已经在列表中")
            }
        }
    }

    /// The stored form: lowercased, IDNA ASCII, without a trailing dot and without a leading `*.` or `.`.
    static func normalize(_ input: String) -> Result<String, Problem> {
        var text = input.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if text.hasPrefix("*.") { text.removeFirst(2) }
        if text.hasPrefix(".") { text.removeFirst() }
        if text.hasSuffix(".") { text.removeLast() }
        guard !text.isEmpty else { return .failure(.empty) }
        if text.contains(where: { "/:?#@*\\ \t".contains($0) }) {
            return .failure(isAddress(text.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))) ? .address : .syntax)
        }
        if isAddress(text) { return .failure(.address) }
        if !text.unicodeScalars.allSatisfy(\.isASCII) {
            var components = URLComponents()
            components.scheme = "https"
            components.host = text
            guard let ascii = components.encodedHost, !ascii.isEmpty else { return .failure(.label) }
            text = ascii.lowercased()
        }
        guard text.utf8.count <= 253 else { return .failure(.tooLong) }
        var allNumeric = true
        for label in text.split(separator: ".", omittingEmptySubsequences: false) {
            guard !label.isEmpty, label.utf8.count <= 63, label.first != "-", label.last != "-" else { return .failure(.label) }
            for byte in label.utf8 {
                guard (byte >= 0x61 && byte <= 0x7A) || (byte >= 0x30 && byte <= 0x39) || byte == 0x2D || byte == 0x5F else {
                    return .failure(.label)
                }
                if byte < 0x30 || byte > 0x39 { allNumeric = false }
            }
        }
        if allNumeric { return .failure(.address) }
        return .success(text)
    }

    /// `normalize`, and refused when it is already a built-in suffix or in `existing`.
    static func validate(_ input: String, existing: [String]) -> Result<String, Problem> {
        switch normalize(input) {
        case let .success(name):
            return builtin.contains(name) || existing.contains(name) ? .failure(.duplicate) : .success(name)
        case let .failure(problem):
            return .failure(problem)
        }
    }

    private static func isAddress(_ text: String) -> Bool {
        IPv4Address(text) != nil || IPv6Address(text) != nil
    }

    // MARK: matching

    static func clean(_ name: String) -> String {
        var name = name.lowercased()
        while name.hasSuffix(".") { name.removeLast() }
        return name
    }

    /// `name` is `suffix` or a subdomain of it. Both already clean.
    static func isUnder(_ name: String, _ suffix: String) -> Bool {
        !suffix.isEmpty && (name == suffix || name.hasSuffix("." + suffix))
    }

    /// The name is under a built-in or one of the owner's suffixes.
    static func isIntranet(_ name: String, user: [String]) -> Bool {
        let name = clean(name)
        return (builtin + user).contains { isUnder(name, $0) }
    }

    /// Suffixes in effect: the built-in ones, then the owner's.
    static func effective(user: [String]) -> [String] { builtin + user }

    // MARK: rules

    /// One rule per suffix, as the core writes them (rust-core/src/builtin.rs): DIRECT for a non-strict flow.
    static func rules(user: [String]) -> [String] {
        effective(user: user).map { "AND,((DOMAIN-SUFFIX,\($0)),(IN-NAME,rabbo)),DIRECT" }
    }

    static func block(user: [String]) -> [String] { [header] + rules(user: user) + [footer] }

    // MARK: profile

    /// The owner's suffixes in a profile JSON (empty when there is none).
    static func user(profile: String?) -> [String] {
        RoutingProfileCoding.decode(profile)?.intranetDomains ?? []
    }
}
