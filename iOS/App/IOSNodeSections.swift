import Foundation

/// The 节点 page's sections: the nodes of the main select group, one section per source (手动添加, each subscription, each
/// local source). Pure, so the review build's tests drive it without the app.
///
/// The core names a subscription or local-source node `<original name> · <source id>` (`SubscriptionNodeNames`); a name whose
/// last ` · ` suffix is no known source id is a manual node, so a share link whose own name ends in ` · x` is never cut.
enum IOSNodeSections {
    enum Kind: Equatable, Sendable {
        case manual
        case subscription
        case local
    }

    struct Source: Equatable, Sendable {
        var id: String
        var name: String
    }

    struct Section: Identifiable, Equatable, Sendable {
        /// Unique in the list: `manual`, `subscription:<id>` or `local:<id>`, so a source whose id is `manual` stays apart.
        var id: String
        var kind: Kind
        /// The subscription's or local source's id; nil for 手动添加.
        var sourceID: String?
        var title: String
        /// Member names as the core uses them, in the group's order.
        var members: [String]
    }

    static let separator = " · "
    static let manualID = "manual"
    static let manualTitle = String(localized: "手动添加")

    /// The source id of a core node name, nil for a manual node.
    static func sourceID(of name: String, knownIDs: Set<String>) -> String? {
        guard let range = name.range(of: separator, options: .backwards) else { return nil }
        let id = String(name[range.upperBound...])
        return knownIDs.contains(id) ? id : nil
    }

    /// Sections in a fixed order: 手动添加, subscriptions as stored, then local sources. A subscription or local source keeps its
    /// section while it has no nodes (its header carries 更新 and 删除); 手动添加 appears only when it has members or
    /// `keepManual` (saved share links the core has not reported, e.g. while Rabbo is off).
    static func make(members: [String], subscriptions: [Source], localSources: [Source], keepManual: Bool = false) -> [Section] {
        let known = Set(subscriptions.map(\.id) + localSources.map(\.id))
        var bySource: [String: [String]] = [:]
        var manual: [String] = []
        for name in members {
            if let id = sourceID(of: name, knownIDs: known) {
                bySource[id, default: []].append(name)
            } else {
                manual.append(name)
            }
        }
        var sections: [Section] = []
        if !manual.isEmpty || keepManual {
            sections.append(Section(id: manualID, kind: .manual, sourceID: nil, title: manualTitle, members: manual))
        }
        var seen: Set<String> = []
        for sub in subscriptions where seen.insert(sub.id).inserted {
            sections.append(Section(id: "subscription:\(sub.id)", kind: .subscription, sourceID: sub.id, title: sub.name,
                                    members: bySource[sub.id] ?? []))
        }
        for local in localSources where seen.insert(local.id).inserted {
            sections.append(Section(id: "local:\(local.id)", kind: .local, sourceID: local.id, title: local.name,
                                    members: bySource[local.id] ?? []))
        }
        return sections
    }
}
