import SwiftUI

/// What 改名 says once: region groups pick their nodes by name. Only said when the profile has such groups.
private let renameFootnote = NodeEdit.renameFootnote

private extension ProxyController {
    var hasNameMatchedGroups: Bool { NodeEdit.hasNameMatchedGroups(configuration.profile) }
}

/// 支持 UDP 否: shown only when it is the exception (most nodes carry UDP).
private var noUDPRow: some View {
    LabeledContent("支持 UDP", value: String(localized: "否")).help("使用此节点的 UDP 流量会被拒绝")
}

/// 服务器, 端口, 传输, 安全, SNI and 流控 of a node, each only when known: the same rows for a manual node and a subscription node.
/// The server and the server name stay on one line, shortened in the middle, with the full text in the tooltip.
private struct NodeConnectionRows: View {
    let server: String
    let port: Int?
    let transport: String?
    let security: String?
    let sni: String?
    let flow: String?

    var body: some View {
        LabeledContent("服务器") { longValue(server) }
        if let port { LabeledContent("端口", value: String(port)) }
        if let transport { LabeledContent("传输", value: transport) }
        if let security { LabeledContent("安全", value: security) }
        // The server name is shown only when it is another name than the server's.
        if NodeConnectionFacts.showsSNI(sni, server: server), let sni { LabeledContent("SNI") { longValue(sni) } }
        if let flow { LabeledContent("流控", value: flow) }
    }

    private func longValue(_ text: String) -> some View {
        Text(text).lineLimit(1).truncationMode(.middle).help(text).textSelection(.enabled)
    }
}

/// The inspector of 全部节点 for one selected node: a name that can be edited in place, what the link says about the server,
/// and where the node is used. No credential is shown, not even masked: they stay in the link.
struct NodeInspector: View {
    let entry: NodeEntry
    let onDelete: () -> Void
    let onCopy: () -> Void
    var onRenamed: ((String) -> Void)? = nil

    @EnvironmentObject private var controller: ProxyController
    @Environment(\.pageIsActive) private var pageIsActive
    @Environment(NavigationModel.self) private var nav
    @EnvironmentObject private var nodes: NodeStore
    @State private var draft: String
    @State private var failure: String?
    @FocusState private var focused: Bool

    init(entry: NodeEntry, onDelete: @escaping () -> Void, onCopy: @escaping () -> Void, onRenamed: ((String) -> Void)? = nil) {
        self.entry = entry
        self.onDelete = onDelete
        self.onCopy = onCopy
        self.onRenamed = onRenamed
        _draft = State(initialValue: entry.name)
    }

    private var references: NodeReferences {
        NodeReferences.find([entry.name], policies: controller.configuration.policies, rulesText: controller.configuration.rules,
                            profile: controller.configuration.profile)
    }

    /// Why the name typed so far cannot be used; nothing while it is unchanged.
    private var problem: NodeNaming.Problem? {
        guard draft.trimmingCharacters(in: .whitespacesAndNewlines) != entry.name else { return nil }
        return controller.nodeList.nameProblem(draft, renaming: entry.name, needsRuleSafeName: !references.isEmpty)
    }

    var body: some View {
        let references = references
        Form {
            Section {
                TextField("名称", text: $draft)
                    .focused($focused)
                    .onSubmit(commit)
                    .disabled(!controller.canEditPolicies)
                if let message = problem?.text ?? failure {
                    // Beside the field that failed, in grey.
                    Text(message.inAppLanguage).font(.subheadline).foregroundStyle(.secondary)
                }
            } footer: {
                if focused, controller.hasNameMatchedGroups { Text(renameFootnote) }
            }
            Section {
                LabeledContent("协议", value: entry.inspectorProtocol)
                if controller.isCoreServing(visible: pageIsActive), nodes.supportsUDP(entry.name) == false { noUDPRow }
                NodeConnectionRows(server: entry.server, port: entry.port, transport: entry.transport, security: entry.security, sni: entry.sni,
                                   flow: entry.flow)
                if case let .unsupported(options)? = entry.unsupported {
                    LabeledContent("不支持", value: options.listed)
                } else if controller.isCoreServing(visible: pageIsActive) {
                    LabeledContent("延迟") { DelayText(state: nodes.delay(of: entry.name), outdatedAt: nodes.delayOutdatedAt(of: entry.name)) }
                    if let measuredAt = nodes.lastMeasuredAt(for: entry.name) {
                        LabeledContent("测速时间", value: MeasuredText.format(measuredAt))
                    }
                }
            }
            NodeQualitySection(node: entry.name)
            NodeLineSection(node: entry.name)
            ChainEntrySection(landing: entry.name).id(entry.name)
            usage(references)
        }
        .formStyle(.grouped)
        .safeAreaInset(edge: .bottom, spacing: 0) {
            InspectorActionBar {
                Button("拷贝分享链接", action: onCopy)
                Spacer(minLength: 8)
                Button("删除…", role: .destructive, action: onDelete)
                    .disabled(!controller.canEditPolicies)
            }
        }
        .onChange(of: focused) {
            // Leaving the field commits a valid name and puts the current one back otherwise.
            if !focused { if problem == nil { commit() } else { draft = entry.name; failure = nil } }
        }
        .onChange(of: draft) { failure = nil }
    }

    @ViewBuilder private func usage(_ references: NodeReferences) -> some View {
        // The landing node's own chain is the 入口 row above, when there is one.
        let paths = references.chainPaths(hidingOwnEntry: nodes.chainOptions(for: entry.name)?.isOffered == true, labels: nodes.chainLabels)
        if !(references.apps.isEmpty && references.rules.isEmpty && paths.isEmpty) { usageSection(references, paths: paths) }
    }

    private func usageSection(_ references: NodeReferences, paths: [String]) -> some View {
        Section("使用于") {
            ForEach(references.apps, id: \.id) { policy in
                ChevronRow(action: { nav.showApp(id: AppList.id(for: policy.match)) }) { Text(policy.displayName) }
            }
            ForEach(Array(references.rules.enumerated()), id: \.offset) { _, use in
                Text(Self.text(of: use))
            }
            ForEach(Array(paths.enumerated()), id: \.offset) { _, path in Text(path) }
        }
    }

    private static func text(of use: NodeReferences.RuleUse) -> String {
        switch use.place {
        case .custom(let text): return String(localized: "规则 \(text)")
        case .ruleSet(let name): return String(localized: "规则 \(DefaultProfile.ruleSetTitles[name] ?? name)")
        case .final: return String(localized: "其他流量")
        case .imported: return String(localized: "导入的规则")
        }
    }

    private func commit() {
        let new = draft.trimmingCharacters(in: .whitespacesAndNewlines)
        guard new != entry.name else { draft = entry.name; return }
        guard problem == nil else { return }
        let old = entry.name
        Task {
            if let message = await controller.renameNode(old, to: new) { failure = message } else {
                nav.selectedNodes = [new]
                onRenamed?(new)
            }
        }
    }
}

/// Subscription nodes cannot be renamed or copied as share links, but their full endpoint and latency remain inspectable.
struct SubscriptionNodeInspector: View {
    let node: SubscriptionNodeSection.Node
    @EnvironmentObject private var controller: ProxyController
    @Environment(\.pageIsActive) private var pageIsActive
    @EnvironmentObject private var nodes: NodeStore

    var body: some View {
        Form {
            Section {
                LabeledContent("名称", value: node.name).textSelection(.enabled)
                if let sourceID = SubscriptionNodeNames.split(node.id)?.id,
                   let source = SubscriptionNodeNames.subscriptionName(of: sourceID) {
                    LabeledContent("来源", value: source)
                }
                LabeledContent("协议", value: node.inspectorProtocol)
                if controller.isCoreServing(visible: pageIsActive), nodes.supportsUDP(node.id) == false { noUDPRow }
                NodeConnectionRows(server: node.server, port: node.port, transport: node.transport, security: node.security, sni: node.sni,
                                   flow: node.flow)
                if controller.isCoreServing(visible: pageIsActive) {
                    LabeledContent("延迟") { DelayText(state: nodes.delay(of: node.id), outdatedAt: nodes.delayOutdatedAt(of: node.id)) }
                    if let measuredAt = nodes.lastMeasuredAt(for: node.id) {
                        LabeledContent("测速时间", value: MeasuredText.format(measuredAt))
                    }
                }
            }
            NodeQualitySection(node: node.id)
            NodeLineSection(node: node.id)
            ChainEntrySection(landing: node.id).id(node.id)
        }
        .formStyle(.grouped)
    }
}

/// 重命名…: the same rename as the inspector's field, for the context menu and Return.
struct RenameNodeSheet: View {
    let name: String

    @EnvironmentObject private var controller: ProxyController
    @Environment(NavigationModel.self) private var nav
    @Environment(\.dismiss) private var dismiss
    @State private var draft: String
    @State private var failure: String?
    @State private var isSaving = false

    init(name: String) {
        self.name = name
        _draft = State(initialValue: name)
    }

    private var isReferenced: Bool {
        !NodeReferences.find([name], policies: controller.configuration.policies, rulesText: controller.configuration.rules,
                             profile: controller.configuration.profile).isEmpty
    }

    private var trimmed: String { draft.trimmingCharacters(in: .whitespacesAndNewlines) }

    private var problem: NodeNaming.Problem? {
        trimmed == name ? nil : controller.nodeList.nameProblem(draft, renaming: name, needsRuleSafeName: isReferenced)
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    TextField("名称", text: $draft).onSubmit(save)
                    if let message = problem?.text { Text(message.inAppLanguage).font(.caption).foregroundStyle(.red) }
                    else if let failure { Text(failure.inAppLanguage).font(.caption).foregroundStyle(.secondary) }
                } header: {
                    Text("重命名").font(.headline).foregroundStyle(.primary)
                } footer: {
                    if controller.hasNameMatchedGroups { Text(renameFootnote) }
                }
            }
            .formStyle(.grouped)
            HStack {
                Spacer()
                Button("取消", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("重命名") { save() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(isSaving || problem != nil || trimmed == name)
            }
            .padding([.horizontal, .bottom], 20)
        }
        .frame(width: 400)
        .onChange(of: draft) { failure = nil }
    }

    private func save() {
        guard problem == nil, trimmed != name, !isSaving else { return }
        isSaving = true
        let new = trimmed
        Task {
            let message = await controller.renameNode(name, to: new)
            isSaving = false
            if let message { failure = message } else {
                nav.selectedNodes = [new]
                dismiss()
            }
        }
    }
}
