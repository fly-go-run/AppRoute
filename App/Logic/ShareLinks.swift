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

    /// Names that could be displaced by a new group. Shared by macOS and iOS,
    /// including the Shadowrocket links whose display name lives in the query.
    static func containsNode(namedAnyOf names: Set<String>, in text: String) -> Bool {
        text.components(separatedBy: .newlines).contains { raw in
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard !line.hasPrefix("#"), let separator = line.range(of: "://") else { return false }
            let body = line[separator.upperBound...]
            let main = body.prefix { $0 != "#" }
            if line[..<separator.lowerBound].lowercased() == "vmess", !main.contains("?"), !main.contains("@") {
                var base64 = main.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
                base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
                if let data = Data(base64Encoded: base64),
                   let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                   let name = json["ps"] as? String {
                    return names.contains(name.trimmingCharacters(in: .whitespacesAndNewlines))
                }
            }
            if let hash = body.firstIndex(of: "#"), body.index(after: hash) != body.endIndex {
                let fragment = String(body[body.index(after: hash)...])
                return names.contains((fragment.removingPercentEncoding ?? fragment).trimmingCharacters(in: .whitespacesAndNewlines))
            }
            guard let query = main.firstIndex(of: "?") else { return false }
            for pair in main[main.index(after: query)...].split(separator: "&") {
                let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                guard parts.count == 2, parts[0].removingPercentEncoding == "remarks" else { continue }
                let value = parts[1].replacingOccurrences(of: "+", with: " ").removingPercentEncoding
                return names.contains(value?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "")
            }
            return false
        }
    }
}
