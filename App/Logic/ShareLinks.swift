import Foundation

/// Light-weight inspection of the share-link editor's text. Real parsing happens in the core; this only
/// tells the owner how many lines look like proxy links, so a bad paste is noticed before saving.
enum ShareLinks {
    /// Schemes listed in `CoreConfigurationKey.shareLinks`. `http` / `https` are proxy links to the core too, but a lone
    /// http(s) URL pasted by hand is a subscription address (AN1), so they are not share links here.
    static let knownSchemes: Set<String> = ["vless", "hysteria2", "hy2", "ss", "trojan", "vmess", "tuic",
                                            "anytls", "socks", "socks5", "socks5h"]

    /// One spelling per protocol: `hy2` is `hysteria2`, `socks` and `socks5h` are `socks5` (the core reads them alike).
    static func canonicalScheme(_ scheme: String) -> String {
        switch scheme.lowercased() {
        case "hy2": return "hysteria2"
        case "socks", "socks5h": return "socks5"
        case let other: return other
        }
    }

    struct Summary: Equatable {
        /// Lines that look like `scheme://...` with a known scheme.
        var links: Int
        /// Non-blank lines that do not.
        var others: Int
    }

    static func summary(of text: String) -> Summary {
        var summary = Summary(links: 0, others: 0)
        for line in text.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty { continue }
            if looksLikeLink(trimmed) { summary.links += 1 } else { summary.others += 1 }
        }
        return summary
    }

    static func looksLikeLink(_ line: String) -> Bool {
        guard let range = line.range(of: "://") else { return false }
        let scheme = line[line.startIndex..<range.lowerBound].lowercased()
        return knownSchemes.contains(scheme) && range.upperBound < line.endIndex
    }
}
