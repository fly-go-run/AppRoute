import Foundation

/// A node is addressed by the exact name in the core and its owning provider.
/// Manual share links keep their existing editor. A copy is local YAML so
/// protocol options that have no share-link representation survive intact.
struct SourceNodeEdit: Identifiable, Sendable {
    enum Action: String, Sendable { case details, edit, rename, copy, delete }
    let id = UUID()
    let target: String
    let source: String
    let remote: Bool
    let action: Action

    init?(target: String, manual: Bool, profile: RoutingProfile?, action: Action) {
        self.target = target
        self.action = action
        if manual {
            source = ""
            remote = false
        } else {
            guard let separator = target.range(of: " · ", options: .backwards) else { return nil }
            let key = String(target[separator.upperBound...])
            let local = profile?.localSources.contains { $0.id == key } == true
            guard local || profile?.subscriptions.contains(where: { $0.id == key }) == true else { return nil }
            source = key
            remote = !local
        }
        guard action == .details || action == .copy || (!remote && !manual) else { return nil }
    }

    struct Info: Decodable {
        let fields: [String: String]
        let kind: String
        let editable: Bool
        let revision: String
    }

    struct Problem: LocalizedError {
        let code: String
        var errorDescription: String? {
            switch code {
            case "port": return String(localized: "端口须为 1 到 65535")
            case "server": return String(localized: "请输入有效的服务器地址")
            case "duplicate": return String(localized: "已存在同名节点或策略组")
            case "name": return String(localized: "名称不能为空或包含逗号、换行")
            case "referenced": return String(localized: "应用、策略组、规则或链路正在使用此节点，请先移除引用")
            case "lastSource": return String(localized: "请保留至少一个节点，或在配置菜单中管理整个来源")
            case "offline": return String(localized: "订阅缓存不可用，请连接后更新订阅再试")
            case "upstream": return String(localized: "此节点依赖同一配置中的入口，无法单独复制")
            case "missing", "stale": return String(localized: "节点已变化，请重新打开")
            case "unsupported": return String(localized: "当前版本不支持编辑此节点")
            default: return String(localized: "无法处理此节点，请检查名称和连接参数")
            }
        }
    }

    private struct Document: Encodable {
        let version = 1
        let profile: RoutingProfile
        let secrets: [String: String]
        let shareLinks: String
        let rules: String
        init(_ d: some ImportedSourceDocument) {
            profile = d.profile ?? RoutingProfile()
            secrets = d.localSources
            shareLinks = d.shareLinks
            rules = d.rules
        }
    }

    private struct Refusal: Decodable { let error: String }

    private static func run(_ op: String, _ document: some ImportedSourceDocument,
                            _ request: [String: Any], _ cached: String) throws -> Data {
        #if RABBO_DOCUMENT_ABI
        let doc = String(decoding: try JSONEncoder().encode(Document(document)), as: UTF8.self)
        let raw = String(decoding: try JSONSerialization.data(withJSONObject: request), as: UTF8.self)
        guard let reply = ar_document(op, doc, raw, "", cached, "") else { throw Problem(code: "invalid") }
        defer { ar_string_free(reply) }
        let data = Data(bytes: reply, count: strlen(reply))
        if let refusal = try? JSONDecoder().decode(Refusal.self, from: data) { throw Problem(code: refusal.error) }
        return data
        #else
        throw Problem(code: "unsupported")
        #endif
    }

    static func localNames(in document: some ImportedSourceDocument) -> [String] {
        guard !document.localSources.isEmpty, let data = try? run("localNodeNames", document, [:], "") else { return [] }
        return (try? JSONDecoder().decode([String].self, from: data)) ?? []
    }

    func read(_ document: some ImportedSourceDocument, cached: String) throws -> Info {
        let data = try Self.run("sourceNode", document, ["target": target, "id": source], cached)
        return try JSONDecoder().decode(Info.self, from: data)
    }

    private struct Result: Decodable {
        struct Updated: Decodable {
            struct Profile: Decodable { let localSources: [RoutingProfile.LocalSource] }
            let profile: Profile
            let secrets: [String: String]
        }
        let document: Updated
    }

    func applying<D: ImportedSourceDocument>(_ fields: [String: String], original: Info, to document: D, cached: String) throws -> D {
        if action == .delete && !document.references(to: [target]).isEmpty { throw Problem(code: "referenced") }
        let changes = fields.filter { original.fields[$0.key] != $0.value }
        if action == .rename && changes.isEmpty { return document }
        let request: [String: Any] = ["target": target, "id": source, "action": action.rawValue,
                                      "revision": original.revision, "fields": changes]
        let data = try Self.run("changeSourceNode", document, request, cached)
        let updated = try JSONDecoder().decode(Result.self, from: data).document
        var result = document
        var profile = document.profile ?? RoutingProfile()
        profile.localSources = updated.profile.localSources
        result.profile = profile
        result.localSources = updated.secrets
        if action == .edit || action == .rename, let name = changes["name"] {
            let new = name.trimmingCharacters(in: .whitespacesAndNewlines) + " · " + source
            result.profile = profile.renaming([target:new]).profile
            result.rules = NodeEdit.renamingRuleTargets(target, to: new, in: document.rules)
            result.policies = document.policies.map { policy in
                guard case let .proxy(old) = policy.action, old == target else { return policy }
                var renamed = policy
                renamed.action = .proxy(target: new)
                return renamed
            }
            if new != target && !result.references(to: [target]).isEmpty { throw Problem(code: "referenced") }
        }
        return result
    }
}

/// A stopped tunnel still has its old group snapshot. Reconcile local rows
/// against the saved provider, leaving subscription rows and choices alone.
@MainActor
final class LocalNodeIndex {
    private var cache: (bodies: [String:String], ids: [String], names: [String])?

    func names(in document: some ImportedSourceDocument) -> [String] {
        let ids = document.profile?.localSources.map(\.id) ?? []
        if let cache, cache.bodies == document.localSources, cache.ids == ids { return cache.names }
        let names = SourceNodeEdit.localNames(in: document)
        cache = (document.localSources, ids, names)
        return names
    }

    nonisolated static func reconcile(_ groups: [GroupSnapshot], local: [String], profile: RoutingProfile?) -> [GroupSnapshot] {
        guard !groups.isEmpty, !local.isEmpty else { return groups }
        let ids = Set(profile?.localSources.map(\.id) ?? [])
        let available = Set(local)
        func removed(_ name: String) -> Bool {
            guard let suffix = name.range(of: " · ", options: .backwards) else { return false }
            return ids.contains(String(name[suffix.upperBound...])) && !available.contains(name)
        }
        return groups.map { existing in
            var group = existing
            group.rows.removeAll { !$0.isGroup && removed($0.name) }
            if let current = group.current, removed(current) { group.current = nil }
            if let node = group.currentNode, removed(node) { group.currentNode = nil }
            let candidates = group.name == CoreDefaults.selectGroup ? local :
                profile?.groups.first { $0.name == group.name }?.members ?? []
            var shown = Set(group.rows.map(\.name))
            for name in candidates where available.contains(name) && shown.insert(name).inserted {
                group.rows.append(NodeRow(name: name, type: "", delay: .unknown, isCurrent: false, isTestable: false))
            }
            return group
        }
    }
}
