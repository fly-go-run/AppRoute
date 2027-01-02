import SwiftUI

/// The sidebar pages that work today, in sidebar order. A page appears here only once it is usable (no placeholders).
enum Page: String, CaseIterable, Identifiable {
    case overview
    case nodes
    case apps
    case connections
    case rules

    var id: String { rawValue }

    /// The order the window keeps the pages in, which is not the sidebar order: with 节点与策略组 first, AppKit inserts the
    /// search field into the toolbar twice and the app traps at launch ("already contains an item with the identifier
    /// com.apple.SwiftUI.search"). Its toolbar content has to come after 应用's.
    static let stackOrder: [Page] = [.overview, .apps, .connections, .nodes, .rules]

    /// The sidebar's name, which is also the window's title.
    var title: String {
        switch self {
        case .overview: return String(localized: "概览")
        case .nodes: return String(localized: "节点")
        case .apps: return String(localized: "应用")
        case .connections: return String(localized: "连接")
        case .rules: return String(localized: "规则")
        }
    }

    var symbol: String {
        switch self {
        case .overview: return "chart.bar.xaxis"
        case .nodes: return "globe"
        case .apps: return "square.grid.2x2"
        case .connections: return "arrow.left.arrow.right"
        case .rules: return "list.bullet"
        }
    }

    /// With ⌘: ⌘1 selects the first page.
    var shortcut: KeyEquivalent {
        switch self {
        case .overview: return "1"
        case .nodes: return "2"
        case .apps: return "3"
        case .connections: return "4"
        case .rules: return "5"
        }
    }
}

/// How the 节点 page shows its nodes: the Finder-style switch in its toolbar.
enum NodesStyle: String, CaseIterable, Identifiable {
    case tiles
    case table

    static let storageKey = "NodesStyle"

    var id: String { rawValue }

    /// An explicit request (design review) wins, then the last choice, then tiles.
    static func resolve(explicit: String?, stored: String?) -> NodesStyle {
        explicit.flatMap(NodesStyle.init(rawValue:)) ?? stored.flatMap(NodesStyle.init(rawValue:)) ?? .tiles
    }

    var title: String { self == .tiles ? String(localized: "方块") : String(localized: "全部节点") }
    var symbol: String { self == .tiles ? "square.grid.2x2" : "list.bullet" }
}

/// What the 节点 page shows.
enum NodesPageView: Equatable {
    case tiles
    case table
    case members

    /// The members of a requested group when it is listed (节点选择 itself is the tiles); else the tiles when the owner chose them
    /// and 节点选择 is listed; else the table, which works from the stored links alone.
    static func resolve(style: NodesStyle, requestedGroup: String?, listed: [String]) -> NodesPageView {
        if let requestedGroup, requestedGroup != CoreDefaults.selectGroup, listed.contains(requestedGroup) { return .members }
        return style == .tiles && listed.contains(CoreDefaults.selectGroup) ? .tiles : .table
    }
}

/// Which page the window opens on.
enum DefaultPage {
    static let storageKey = "LastPage"

    /// An explicit request (`--page`) wins, then the page last shown, then 概览. Unknown names are ignored.
    static func resolve(explicit: String?, stored: String?) -> Page {
        explicit.flatMap(Page.init(rawValue:)) ?? stored.flatMap(Page.init(rawValue:)) ?? .overview
    }
}

/// The sidebar header's status: a line only for a real problem, a spinner beside the switch for a transition. The header
/// changes height at most once per press of the switch, so a start or stop never adds and removes lines on the way.
enum SidebarStatus {
    /// The line under the switch: the extension's problem, or the core-down title. Not for 运行中 and 已停止 (the switch says
    /// both) and not for a transition (`spinnerText`).
    static func line(extensionLine: String?, routingTitle: String) -> String? {
        if let extensionLine { return extensionLine }
        return [RoutingStatus.coreDownTitle, RoutingStatus.noUsableNodeTitle].contains(routingTitle) ? routingTitle : nil
    }

    /// The word of the spinner left of the switch (its tooltip and accessibility label) while Rabbo starts, stops,
    /// reconnects or prepares its core; nil otherwise. An extension problem is the line's.
    static func spinnerText(extensionLine: String?, routingTitle: String) -> String? {
        guard extensionLine == nil, RoutingStatus.isTransitional(routingTitle) else { return nil }
        return routingTitle
    }

    /// The note under the line: only with a real problem, the same moment as its line.
    static func note(routingTitle: String, note: String?) -> String? {
        RoutingStatus.isTransitional(routingTitle) ? nil : note
    }
}

extension OutboundMode {
    /// `.help` of the 应用 page's 跟随默认 segment; nothing to say while the mode is 规则.
    var followDefaultHelp: String? { self == .rule ? nil : String(localized: "出站模式：\(title)") }

    /// The tooltip of the 不生效 badge on the headers of the sections the mode replaces; nil in 规则.
    var rulesBadgeHelp: String? { self == .rule ? nil : String(localized: "出站模式为\(title)，这些规则不生效") }
}
