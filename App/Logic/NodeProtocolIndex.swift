import Foundation

/// Resolve protocols once per render, shared by search and every visible table cell.
struct NodeProtocolIndex {
    private var labels: [String: String] = [:]
    private var hostPorts: [String: String] = [:]
    private var sources: [String: String] = [:]
    private var sourceIDs: [String: String] = [:]

    init(manual: NodeList, subscriptions: [SubscriptionNodeSection]) {
        for node in manual.nodes where labels[node.name] == nil {
            labels[node.name] = node.protocolLabel
            hostPorts[node.name] = node.hostPort
        }
        for section in subscriptions {
            for node in section.nodes where labels[node.id] == nil {
                labels[node.id] = node.protocolLabel
                if !node.hostPort.isEmpty { hostPorts[node.id] = node.hostPort }
                sources[node.id] = section.name
                sourceIDs[node.id] = section.id
            }
        }
    }

    /// `host:port` of a stored node, for the tile's tooltip; nil for a group member or a node the app does not store.
    func hostPort(for row: NodeRow) -> String? { hostPorts[row.name] }

    /// The subscription a node comes from; nil for a manual node.
    func source(for row: NodeRow) -> String? { sources[row.name] }

    /// The id of that subscription: two can share a name, so sections and counts go by this, never the name.
    func sourceID(for row: NodeRow) -> String? { sourceIDs[row.name] }

    func label(for row: NodeRow) -> String { labels[row.name] ?? row.protocolText }

    func filter(_ rows: [NodeRow], query: String) -> [NodeRow] {
        let needle = query.trimmingCharacters(in: .whitespaces)
        guard !needle.isEmpty else { return rows }
        return rows.filter { $0.displayName.localizedCaseInsensitiveContains(needle) || label(for: $0).localizedCaseInsensitiveContains(needle)
            || ($0.isGroup && $0.name.localizedCaseInsensitiveContains(needle)) }
    }
}
