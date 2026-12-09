import Foundation

/// What a link the system handed to the app asks for (LNK1). Holds credentials (node links, a subscription address with a
/// token), so it never prints them; the only log line the app writes about a link is its kind.
enum LinkImport: Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    /// Share-link lines for `AddNodesSheet`, newline-separated.
    case nodes(String)
    /// A subscription address (empty when the link carried none) and the name to suggest.
    case subscription(address: String, name: String?)

    /// A web page can open a link, so input is bounded before anything reads it.
    static let maxBytes = 64 * 1024
    static let maxNameLength = 100

    var description: String {
        switch self {
        case .nodes: return "LinkImport.nodes"
        case .subscription: return "LinkImport.subscription"
        }
    }
    var debugDescription: String { description }

    /// The only text the app logs about a link.
    var logKind: String {
        switch self {
        case .nodes: return "nodes"
        case .subscription: return "subscription"
        }
    }

    static let scheme = "approute"

    /// nil for a URL AppRoute does not handle (another scheme, an unknown `approute://` action).
    static func parse(_ url: URL) -> LinkImport? {
        guard let scheme = url.scheme?.lowercased() else { return nil }
        if scheme == Self.scheme { return parseAction(url) }
        // A share link is the line itself; the sheet parses it and marks it 无法解析 when its body is no good.
        guard ShareLinks.knownSchemes.contains(scheme) else { return nil }
        return .nodes(capped(url.absoluteString))
    }

    private static func parseAction(_ url: URL) -> LinkImport? {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false), let action = components.host?.lowercased() else {
            return nil
        }
        let items = components.queryItems ?? []
        switch action {
        case "add-subscription":
            // An address over the cap cannot be a real one, and a cut one would look valid: leave the field empty instead.
            let address = items.first { $0.name == "url" }?.value?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let name = items.first { $0.name == "name" }?.value?.trimmingCharacters(in: .whitespacesAndNewlines)
            return .subscription(address: address.utf8.count > maxBytes ? "" : address,
                                 name: name.flatMap { $0.isEmpty ? nil : String($0.prefix(maxNameLength)) })
        case "add-nodes":
            let links = items.filter { $0.name == "links" }.compactMap(\.value).joined(separator: "\n")
            return .nodes(capped(links))
        default:
            return nil
        }
    }

    /// Keeps whole lines up to `maxBytes`; the line that crosses the cap is dropped entirely, because a cut link (a port
    /// `:443` cut to `:44`) can still parse and would add a node that points somewhere else.
    static func capped(_ text: String) -> String {
        guard text.utf8.count > maxBytes else { return text }
        var kept: [Substring] = []
        var bytes = 0
        for line in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline) {
            let next = bytes + line.utf8.count + (kept.isEmpty ? 0 : 1)
            if next > maxBytes { break }
            kept.append(line)
            bytes = next
        }
        return kept.joined(separator: "\n")
    }
}

/// What to do with the next waiting link, given which sheets are open.
enum LinkImportAction: Equatable {
    case showNodes
    /// The new lines join the add sheet that is already open.
    case joinNodes
    case showSubscription
    /// Another sheet is open: the link stays queued until it closes.
    case wait

    struct Sheets: Equatable {
        /// 添加节点… is open (not 替换链接…).
        var addNodesOpen = false
        /// Any other sheet: 替换链接…, a subscription, a Clash preview, or one of a page's own.
        var otherOpen = false
    }

    static func next(for link: LinkImport, sheets: Sheets) -> LinkImportAction {
        switch link {
        case .nodes:
            if sheets.otherOpen { return .wait }
            return sheets.addNodesOpen ? .joinNodes : .showNodes
        case .subscription:
            return sheets.addNodesOpen || sheets.otherOpen ? .wait : .showSubscription
        }
    }
}
