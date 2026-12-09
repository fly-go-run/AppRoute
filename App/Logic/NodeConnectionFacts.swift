import Foundation

/// How the node inspector words a node's transport and security, once for a manual node (read from its link) and a
/// subscription node (reported by the core in its own words), so both show the same labels (NI1).
enum NodeConnectionFacts {
    static let tls = "TLS"
    static let reality = "Reality"
    static let quic = "QUIC"

    /// The 传输 label of a transport word (`ws` -> `WebSocket`); an unknown word is shown upper case.
    static func transportLabel(_ raw: String) -> String {
        switch raw.lowercased() {
        case "tcp": return "TCP"
        case "ws": return "WebSocket"
        case "grpc": return "gRPC"
        case "h2", "http": return "HTTP/2"
        case "httpupgrade": return "HTTPUpgrade"
        case "xhttp", "splithttp": return "XHTTP"
        case "kcp": return "mKCP"
        case "quic": return quic
        default: return raw.uppercased()
        }
    }

    /// The 安全 label of the core's `security` (`tls`, `reality`); `none` and anything else show nothing.
    static func securityLabel(reported raw: String?) -> String? {
        switch raw?.lowercased() {
        case "tls": return tls
        case "reality": return reality
        default: return nil
        }
    }

    /// The core's `transport`, worded like a link's; nil when it reports none.
    static func transportLabel(reported raw: String?) -> String? {
        guard let raw, !raw.isEmpty else { return nil }
        return transportLabel(raw)
    }

    /// The 协议 of a table row or tile: the protocol, with `Reality` after it when the node uses it.
    static func protocolLabel(_ base: String, security: String?) -> String {
        security == reality ? base + " " + reality : base
    }

    /// The inspector's 协议: 安全 says Reality there, so the protocol is not repeated with it.
    static func inspectorProtocol(_ label: String, security: String?) -> String {
        security == reality && label.hasSuffix(" " + reality) ? String(label.dropLast(reality.count + 1)) : label
    }

    /// Whether the SNI row says anything the 服务器 row does not.
    static func showsSNI(_ sni: String?, server: String) -> Bool {
        guard let sni, !sni.isEmpty else { return false }
        return sni.caseInsensitiveCompare(server) != .orderedSame
    }
}

/// The position of a node row in the 全部节点 table, whose group rows (the source headers, shown beside subscriptions) count as rows.
enum TableRowOrder {
    /// `manual` and `sections` are the node ids of each group in the table's order; headers exist when there is any subscription
    /// section, for the manual group only when it has nodes (as the table builds them).
    static func index(of id: String, manual: [String], sections: [[String]]) -> Int? {
        var index = 0
        if sections.isEmpty {
            return manual.firstIndex(of: id)
        }
        if !manual.isEmpty {
            index += 1
            if let at = manual.firstIndex(of: id) { return index + at }
            index += manual.count
        }
        for rows in sections where !rows.isEmpty {
            index += 1
            if let at = rows.firstIndex(of: id) { return index + at }
            index += rows.count
        }
        return nil
    }
}
