import Foundation

/// What a choice in the 连接 table's context menu does; the page performs it, the table only shows it.
enum ConnectionMenuAction: Equatable {
    case copy(String)
    case showApp(id: String)
    case addRule(host: String)
    case filterApp(AppIdentity)
    case revealInFinder(path: String)
    /// 按路径添加… / 编辑路径… for a command-line tool (AP4).
    case setPath(AppList.PathOffer)
}

enum ConnectionMenuItem: Equatable {
    case action(title: String, ConnectionMenuAction)
    case separator
}

/// The right-click menu of the 连接 table: plain text, no icons. With several rows only the copy items; the rest act on
/// one connection (its app or its domain). Kept out of the view so the AppKit table can build an `NSMenu` from it.
enum ConnectionMenu {
    /// - Parameter filterIncludes: the active app filter's membership test, nil without a filter.
    static func items(for rows: [ConnectionRow], policies: [AppPolicy], canEditPolicies: Bool,
                      filterIncludes: ((AppIdentity) -> Bool)?) -> [ConnectionMenuItem] {
        let hosts = ConnectionRows.hostLines(rows)
        let endpoints = ConnectionRows.endpointLines(rows)
        let single = rows.count == 1 ? rows.first : nil
        let match = single.flatMap { AppList.policyMatch(for: $0.app, in: policies) }.flatMap { AppList.isExpressible($0) ? $0 : nil }
        let pathOffer = canEditPolicies ? single.flatMap { AppList.pathOffer(for: $0.app, in: policies) } : nil
        let ruleHost = single?.ruleHost
        let canAddRule = canEditPolicies && (ruleHost.map { !UserRules.scopes(for: $0).isEmpty } ?? false)
        let canFilter = single.map { !(filterIncludes?($0.app) ?? false) } ?? false
        let bundlePath = single.flatMap { Self.bundlePath(of: $0.app) }

        var items: [ConnectionMenuItem] = []
        if let hosts { items.append(.action(title: String(localized: "拷贝域名"), .copy(hosts))) }
        if let endpoints { items.append(.action(title: String(localized: "拷贝远端地址"), .copy(endpoints))) }
        if let single, match != nil || pathOffer != nil || canAddRule || canFilter {
            items.append(.separator)
            if let match {
                items.append(.action(title: String(localized: "更改「\(single.app.name)」的策略…"), .showApp(id: AppList.id(for: match))))
            }
            if let pathOffer { items.append(.action(title: pathOffer.title, .setPath(pathOffer))) }
            if canAddRule, let ruleHost { items.append(.action(title: String(localized: "为此域名添加规则…"), .addRule(host: ruleHost))) }
            if canFilter { items.append(.action(title: String(localized: "只看此应用"), .filterApp(single.app))) }
        }
        if let bundlePath {
            items.append(.separator)
            items.append(.action(title: String(localized: "在访达中显示应用"), .revealInFinder(path: bundlePath)))
        }
        return tidy(items)
    }

    /// Apps without a bundle (command-line tools, daemons) have nothing to show in the Finder.
    private static func bundlePath(of app: AppIdentity) -> String? {
        if case let .bundle(path) = app.kind { return path }
        return nil
    }

    /// No separator first, last or twice in a row.
    private static func tidy(_ items: [ConnectionMenuItem]) -> [ConnectionMenuItem] {
        var result: [ConnectionMenuItem] = []
        for item in items {
            if item == .separator, result.isEmpty || result.last == .separator { continue }
            result.append(item)
        }
        if result.last == .separator { result.removeLast() }
        return result
    }
}
