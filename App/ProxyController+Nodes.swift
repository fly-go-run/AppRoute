import Foundation

/// What 节点与策略组 needs from the controller: the stored share links as a node list, and the save path for node edits.
extension ProxyController {
    /// The stored share-link text read as nodes; names the profile's groups hold are not available to a node.
    var nodeList: NodeList {
        cachedNodeList(for: configuration.shareLinks, profile: configuration.profile)
    }

    /// The node names the stored configuration has, for the remembered tiles (NF2); nil until it is read and in a fixture, whose
    /// remembered groups are not made from a configuration.
    var knownNodes: KnownNodes? {
        guard isConfigurationLoaded, !isFixture else { return nil }
        return KnownNodes(manual: nodeList.nodes.map(\.name), profile: configuration.profile, states: subscriptionStates)
    }

    /// The configuration is read and there is no node source yet (no share link and no subscription): the 开关 stays off until one
    /// is added. A subscription alone is enough: the core starts without nodes and fills in when its first download is through.
    var needsNodes: Bool { isConfigurationLoaded && !configuration.hasNodeSource }

    /// Saves a configuration changed by a node operation (add, rename, delete, replace) through `save`, so the running core
    /// gets nodes, policies, rules and chains in one validated step. Returns what the extension objected to or why saving
    /// failed, or nil. A policy left pointing at a missing node stays blocked (目标不存在), never direct.
    func saveNodeEdit(_ new: ProxyConfiguration) async -> String? {
        guard canEditPolicies else { return "配置尚未读取" }
        do {
            return try await save(new)
        } catch {
            return "保存失败：\(error.localizedDescription)"
        }
    }
}

// MARK: Node operations

/// Each returns what went wrong (a name the core would change, or the extension's objection to the saved configuration),
/// or nil. Saving always goes through `save`, so nodes, policies, rules and chains reach the running core in one step.
extension ProxyController {
    func renameNode(_ old: String, to new: String) async -> String? {
        switch NodeEdit.renaming(old, to: new, in: configuration) {
        case .failure(let problem): return problem.text
        case .success(let updated):
            guard updated != configuration else { return nil }
            return await saveNodeEdit(updated)
        }
    }

    func deleteNodes(_ names: Set<String>) async -> String? {
        switch NodeEdit.deleting(names, from: configuration) {
        case .failure(let refusal): return refusal.text
        case .success(let updated): return await saveNodeEdit(updated)
        }
    }

    /// Deletes one line that is no node (`NodeList.unrecognisedLines`).
    func deleteUnrecognisedLine(_ id: Int) async -> String? {
        var updated = configuration
        updated.shareLinks = nodeList.deletingUnrecognised(id)
        return await saveNodeEdit(updated)
    }

    func addNodes(_ rows: [NodeList.AddRow], chosen: Set<Int>) async -> String? {
        var updated = configuration
        updated.shareLinks = nodeList.adding(rows, chosen: chosen)
        return await saveNodeEdit(updated)
    }

    /// 编辑… saved: the node's link replaced by the form's, the node renamed when the name changed, and its 入口 set when the form
    /// offered it (`NodeEdit.editing`), in one configuration.
    func editNode(_ old: String, link: String, name: String, entry: String? = nil) async -> String? {
        switch NodeEdit.editing(old, link: link, name: name, entry: entry, in: configuration) {
        case .failure(let refusal): return refusal.text
        case .success(let updated):
            guard updated != configuration else { return nil }
            return await saveNodeEdit(updated)
        }
    }

    func replaceLink(of name: String, with row: NodeList.AddRow) async -> String? {
        guard let links = nodeList.replacingLink(of: name, with: row) else { return "无法替换这个链接" }
        var updated = configuration
        updated.shareLinks = links
        return await saveNodeEdit(updated)
    }
}
