import SwiftUI
import UniformTypeIdentifiers

/// 规则: Apple Calm Studio 3-segment focused workspace —
/// 1. 分流策略 (airy 2×2 core proxy service cards + quiet inline domain route tester + calm secondary/fallback strip)
/// 2. 自定义规则 (focused rule workbench with inline List / Raw text toggle)
/// 3. 规则集与内置 (system direct rules, user rule sets, and all 19 built-in rule sets organized cleanly).
struct RulesPage: View {
    @EnvironmentObject private var controller: ProxyController
    @Environment(\.pageIsActive) private var pageIsActive
    @Environment(TargetState.self) private var targetState
    @Environment(NavigationModel.self) private var nav
    @Environment(\.undoManager) private var undoManager
    @Environment(\.colorScheme) private var scheme
    @StateObject private var sets = RuleSetStore()
    let isActive: Bool

    private enum FocusTab: Hashable {
        case services
        case custom
        case sets
    }

    private enum CustomEditorMode: Hashable {
        case list
        case raw
    }

    private enum Sheet: Identifiable {
        case add
        case addHost(String)
        case addRuleSet
        case editRuleSet(String)
        case edit(Int)
        case editText(Int)
        case generated
        case intranet
        case ruleText
        case systemDirect
        case localNetwork

        var id: String {
            switch self {
            case .add: return "add"
            case let .addHost(host): return "add-host-\(host)"
            case .addRuleSet: return "add-rule-set"
            case let .editRuleSet(name): return "edit-rule-set-\(name)"
            case let .edit(id): return "edit-\(id)"
            case let .editText(id): return "text-\(id)"
            case .generated: return "generated"
            case .intranet: return "intranet"
            case .ruleText: return "rule-text"
            case .systemDirect: return "system-direct"
            case .localNetwork: return "local-network"
            }
        }
    }

    /// What the core said about the last edit; `owner` is the row it belongs to, when that can be told.
    private struct Problem {
        var message: String
        var owner: RulesDocument.Owner?
    }

    private enum RouteTestState: Equatable {
        case idle
        case invalid
        case offline
        case loading(String)
        case done(host: String, result: RoutePreviewResult)
        case failed(String)
    }

    @State private var tab: FocusTab = LaunchOptions.show == "rule-sets" ? .sets : .services
    @State private var customMode: CustomEditorMode = .list
    @State private var inlineRawText = ""
    @State private var inlineRawError: String?
    @State private var inlineRawSaving = false

    @State private var testInput = ""
    @State private var testState: RouteTestState = .idle
    @State private var testGeneration = 0

    @State private var sheet: Sheet?
    @State private var askReset = false
    @State private var problem: Problem?
    /// 删除…'s rule set, while the confirmation is up.
    @State private var deletingSet: String?
    @State private var launchActionDone = false
    /// 导入 Clash 配置…: the file picker, a file being read, and why a file could not be.
    @State private var pickFile = false
    @State private var isReading = false
    @State private var importProblem: String?
    /// The custom rules are out in another text app (RT2): their rows are read-only until it ends.
    @State private var editingExternally = false
    @State private var windowVisible = true
    @State private var visibility = WindowVisibilityFlag()
    @State private var documentCache = RulesDocumentCache()

    private var document: RulesDocument { documentCache.document(for: controller.configuration.rules) }
    private var connected: Bool { controller.isConnected(visible: pageIsActive) }
    private var intranetDomains: [String] { controller.configuration.profile?.intranetDomains ?? [] }
    /// An edit the core refused that no row owns: an alert, since nothing on the page can carry it.
    private var pageProblem: String? { problem.flatMap { $0.owner == nil ? $0.message : nil } }
    private var query: String { nav.rulesQuery }
    private var isSearching: Bool { !query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

    var body: some View {
        Group {
            if let error = controller.configurationLoadError {
                ContentUnavailableView("无法读取配置", systemImage: "doc.text", description: Text(error))
            } else if !controller.isConfigurationLoaded {
                ProgressView().controlSize(.small)
            } else {
                content(document)
            }
        }
        .trackingWindowVisibility($windowVisible, flag: visibility)
        // Polls only while this page is on screen, its window is visible and the proxy runs; cancelled otherwise.
        .task(id: PollGate(active: isActive, connected: connected, windowVisible: windowVisible)) {
            guard isActive else { return }
            guard connected else { sets.clear(); return }
            guard windowVisible else { return }
            let visibility = visibility
            while !Task.isCancelled {
                if visibility.isHidden {
                    await visibility.waitUntilVisible()
                    continue
                }
                await targetState.refresh(api: controller.controllerAPI)
                await sets.refresh(api: controller.controllerAPI)
                try? await Task.sleep(for: .seconds(3))
            }
        }
        .onChange(of: isActive, initial: true) {
            guard isActive, !launchActionDone else { return }
            launchActionDone = true
            if LaunchOptions.show == "rules-generated" { sheet = .generated }
            if LaunchOptions.show == "add-rule" { sheet = .add }
            if LaunchOptions.show == "add-rule-set" { sheet = .addRuleSet }
            if LaunchOptions.show == "edit-rule-set" { sheet = .editRuleSet("Advertising") }
            if LaunchOptions.show == "intranet" { sheet = .intranet }
            if LaunchOptions.show == "system-direct" { sheet = .systemDirect }
            if LaunchOptions.show == "local-network" { sheet = .localNetwork }
            if LaunchOptions.show == "rule-text" || LaunchOptions.show == "rule-text-external" { sheet = .ruleText }
        }
        .onChange(of: customMode) {
            if customMode == .raw {
                inlineRawText = document.customSource
                inlineRawError = nil
            }
        }
        .onChange(of: controller.configuration.rules) {
            if customMode == .raw && !inlineRawSaving {
                inlineRawText = document.customSource
            }
        }
        .sheet(item: $sheet) { sheet in
            switch sheet {
            case .add:
                AddRuleSheet(editing: nil) { rule in commit { $0.addCustom(rule) } }
            case let .addHost(host):
                AddRuleSheet(host: host)
            case .addRuleSet:
                RuleSetSheet(mode: .add, sampleURL: LaunchOptions.isFixture ? Self.sampleRuleSetURL : "")
            case let .editRuleSet(name):
                if let stored = storedRuleSet(name) { RuleSetSheet(mode: .edit(name: name), stored: stored) }
            case let .edit(id):
                AddRuleSheet(editing: rule(at: id)) { rule in commit { $0.replaceCustom(at: id, with: rule) } }
            case let .editText(id):
                RawRuleSheet(text: rawText(at: id)) { text in commit { $0.replaceCustom(at: id, text: text) } }
            case .generated:
                GeneratedConfigSheet(rules: BuiltinDirect.composed(policies: controller.configuration.policies,
                                                                   rules: controller.configuration.rules,
                                                                   tailscale: controller.configuration.profile?.tailscale?.enabled == true,
                                                                   mode: controller.outboundMode,
                                                                   intranetDomains: intranetDomains),
                                     profile: ProfileText.pretty(controller.configuration.profile))
            case .ruleText:
                RuleTextSheet(initialText: ruleTextSource, context: ruleTextContext,
                              targets: { targetState.targets(visible: true) }, editingExternally: $editingExternally,
                              showsExternalForReview: LaunchOptions.isFixture && LaunchOptions.show == "rule-text-external",
                              apply: applyRuleText)
            case .systemDirect:
                BuiltinDirectSheet(title: "登录页检测与系统服务", lines: BuiltinDirect.captiveHosts + BuiltinDirect.systemRules.map(Self.systemRuleText))
            case .localNetwork:
                BuiltinDirectSheet(title: "本地网络", lines: BuiltinDirect.localNetworkRanges.map { range in
                    range == "fc00::/7" ? "\(range)，不含 \(BuiltinDirect.localNetworkExcluded)" : range
                }, note: "端口 53 除外")
            case .intranet:
                IntranetDomainsSheet { list in
                    await controller.saveRules(controller.configuration.rules,
                                               profile: IntranetDomainList.profile(controller.configuration.profile, setting: list))
                }
            }
        }
        .fileImporter(isPresented: $pickFile, allowedContentTypes: [.yaml, .plainText]) { result in
            if case let .success(url) = result { importFile(url) }
        }
        .dropDestination(for: URL.self) { urls, _ in
            if ConfigurationImportInbox.shared.receive(urls) { return true }
            guard let url = urls.first(where: { ["yaml", "yml"].contains($0.pathExtension.lowercased()) }) else { return false }
            importFile(url)
            return true
        }
        .alert("无法保存", isPresented: Binding(get: { isActive && pageProblem != nil }, set: { if !$0 && isActive { problem = nil } })) {
            Button("好") {}
        } message: {
            Text(pageProblem ?? "")
        }
        .alert("无法导入", isPresented: Binding(get: { isActive && importProblem != nil }, set: { if !$0 && isActive { importProblem = nil } })) {
            Button("好") {}
        } message: {
            Text(importProblem ?? "")
        }
        .confirmationDialog("删除规则集「\(deletingSet ?? "")」？", isPresented: Binding(get: { deletingSet != nil }, set: { if !$0 { deletingSet = nil } })) {
            Button("删除", role: .destructive) {
                if let name = deletingSet { deleteSet(name) }
                deletingSet = nil
            }
            Button("取消", role: .cancel) { deletingSet = nil }
        }
        .confirmationDialog("恢复默认规则？", isPresented: $askReset) {
            Button("恢复默认规则", role: .destructive) { resetDefault() }
            Button("取消", role: .cancel) {}
        } message: {
            Text(resetMessage)
        }
        .toolbar {
            ToolbarItem {
                Menu {
                    Button("添加自定义规则…") { sheet = .add }
                        .disabled(!controller.canEditPolicies || editingExternally)
                    Button("以文本编辑规则…") { sheet = .ruleText }
                        .disabled(!controller.canEditPolicies || editingExternally)
                    if document.hasDefault {
                        Divider()
                        Button("添加规则集…") { sheet = .addRuleSet }
                            .disabled(!controller.canEditPolicies)
                    }
                } label: {
                    Label("添加", systemImage: "plus")
                }
                .menuIndicator(.hidden)
                .help("添加规则或规则集")
                .accessibilityHidden(!isActive)
            }
            .hidden(!isActive)
            if connected {
                ToolbarItem {
                    Button("更新规则集", systemImage: "arrow.clockwise") { updateAll() }
                        .keyboardShortcut("r", modifiers: .command)
                        .disabled(!isActive || sets.isUpdating || updatableSets(document).isEmpty)
                        .help("立即更新规则集")
                        .accessibilityHidden(!isActive)
                }
                .hidden(!isActive)
            }
            ToolbarItem {
                Menu {
                    Button("导入 Clash 配置…") { pickFile = true }
                        .disabled(!controller.canEditPolicies || isReading)
                    Divider()
                    Button("恢复默认规则…") { askReset = true }
                    Button("查看生成的配置…") { sheet = .generated }
                } label: {
                    Image(systemName: "ellipsis")
                }
                .menuIndicator(.hidden)
                .accessibilityLabel("更多")
                .accessibilityHidden(!isActive)
            }
            .hidden(!isActive)
        }
    }

    private var resetMessage: String {
        let reset = document.resetting()
        return RulesDocument.resetMessage(removed: reset.removed, changes: reset.changes)
    }

    private func matchesQuery(_ texts: String?...) -> Bool {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return true }
        return texts.compactMap { $0 }.contains { $0.localizedCaseInsensitiveContains(trimmed) }
    }

    // MARK: Main Layout

    private func content(_ document: RulesDocument) -> some View {
        let policies = controller.configuration.policies
        let allRuleSets = ruleSetRowList(document)
        let ownRuleSets = document.hasDefault ? allRuleSets.filter { !UserRuleSets.isBuiltin($0.name) } : []
        let builtinRuleSets = allRuleSets.filter { UserRuleSets.isBuiltin($0.name) }
        let matchProblem = problem.flatMap { $0.owner == .match ? $0.message : nil }
        let matchTarget = document.importedRules == nil ? document.matchTarget : nil
        let matchLabel = matchTarget.map { targetState.targets(visible: pageIsActive).closedLabel(for: $0) }
        let matchMenuContent: AnyView? = matchTarget.map { match in
            AnyView(targetPickerMenuItems(match, label: "其他流量的目标") { target in commit { $0.setMatchTarget(target) } })
        }

        return ScrollViewReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    if !isSearching {
                        topFocusBar(customCount: document.customRows.count, setsCount: ownRuleSets.count + builtinRuleSets.count)
                    }

                    if let help = controller.outboundMode.rulesBadgeHelp {
                        modeOverrideBanner(help: help)
                    }

                    if isSearching {
                        // Searching searches cleanly across every category without forcing tab switches.
                        ServiceRoutingSection(
                            query: query,
                            scopes: serviceScopes(document),
                            matchTarget: matchTarget,
                            matchLabel: matchLabel,
                            matchProblem: matchProblem,
                            matchMenuContent: matchMenuContent
                        )
                        customRulesSection(document, showHeader: true)
                        if document.hasDefault {
                            ownRuleSetsSection(ownRuleSets)
                        }
                        builtinRulesSection(document, policies: policies, builtin: builtinRuleSets)
                    } else {
                        switch tab {
                        case .services:
                            quickRouteTester
                            emptyGroupsSection(policies: policies)
                            ServiceRoutingSection(
                                scopes: serviceScopes(document),
                                matchTarget: matchTarget,
                                matchLabel: matchLabel,
                                matchProblem: matchProblem,
                                matchMenuContent: matchMenuContent
                            )
                            if !controller.importedConfigRows.isEmpty {
                                ImportedConfigsSection(rows: controller.importedConfigRows) { pickFile = true }
                            }
                            if let imported = document.importedRules {
                                importedSection(document, count: imported.count)
                            }
                        case .custom:
                            customRulesWorkbench(document)
                        case .sets:
                            systemDirectCard(policies: policies)
                            if document.hasDefault {
                                ownRuleSetsSection(ownRuleSets)
                                builtinRuleSetsCard(builtinRuleSets, failed: allRuleSets.filter(\.updateFailed))
                            } else {
                                missingDefaultSetsCard
                            }
                        }
                    }
                }
                .frame(maxWidth: 820, alignment: .leading)
                .padding(.horizontal, 24)
                .padding(.vertical, 20)
                .frame(maxWidth: .infinity)
            }
            .background(CalmTheme.canvas(scheme))
            .scrollBounceBehavior(.basedOnSize)
            .task { if LaunchOptions.isFixture && LaunchOptions.show == "rule-sets" { proxy.scrollTo("rule-sets", anchor: .top) } }
        }
    }

    private func topFocusBar(customCount: Int, setsCount: Int) -> some View {
        HStack(spacing: 12) {
            CalmSegmentedPill(
                items: [
                    .init(value: FocusTab.services, label: "分流策略"),
                    .init(value: FocusTab.custom, label: "自定义规则", count: customCount),
                    .init(value: FocusTab.sets, label: "规则集与内置", count: setsCount),
                ],
                selection: $tab
            )
            Spacer(minLength: 8)
            if controller.canEditPolicies && !editingExternally && tab != .services {
                Button {
                    sheet = tab == .sets && document.hasDefault ? .addRuleSet : .add
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "plus")
                            .font(.system(size: 11, weight: .semibold))
                        Text(tab == .sets && document.hasDefault ? "添加规则集" : "添加规则")
                            .font(.system(size: 12.5, weight: .medium))
                    }
                    .foregroundStyle(Color.accentColor)
                }
                .buttonStyle(.plain)
            }
        }
    }

    private func modeOverrideBanner(help: String) -> some View {
        HStack(spacing: 8) {
            Image(systemName: "info.circle")
                .font(.system(size: 13))
                .foregroundStyle(.secondary)
            Text(help)
                .font(.system(size: 12.5))
                .foregroundStyle(.secondary)
            Spacer()
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .surface(radius: CalmRadius.control)
    }

    // MARK: Inline Domain Route Tester

    private var quickRouteTester: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                TextField("试算域名或 IP", text: $testInput)
                    .textFieldStyle(.plain)
                    .font(.system(size: 13))
                    .onSubmit { runRouteTest() }
                if !testInput.isEmpty {
                    Button {
                        withAnimation(.easeOut(duration: 0.16)) {
                            testInput = ""
                            testState = .idle
                        }
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 12.5))
                            .foregroundStyle(.tertiary)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("清除测试输入")
                }
            }
            .padding(.horizontal, 14)
            .frame(height: 42)

            if testState != .idle {
                routeTestResultView
                    .padding(.horizontal, 12)
                    .padding(.bottom, 12)
                    .transition(.opacity.combined(with: .move(edge: .top)))
            }
        }
        .surface()
    }

    @ViewBuilder private var routeTestResultView: some View {
        switch testState {
        case .idle:
            EmptyView()
        case .invalid:
            Text("请输入有效的域名或 IP 地址（例如 claude.ai 或 10.0.0.1）")
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 4)
        case .offline:
            Text("启动代理后可实时试算域名命中规则与最终出口。")
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 4)
        case let .loading(host):
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text("正在试算 \(host)…")
                    .font(.system(size: 12.5))
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(CalmTheme.elevatedFill(scheme), in: RoundedRectangle(cornerRadius: CalmRadius.control, style: .continuous))
        case let .failed(host):
            Text("无法试算 \(host)，请确认代理内核正在运行。")
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 4)
        case let .done(host, result):
            let summary = Self.formatPreviewSummary(result)
            HStack(spacing: 10) {
                Text(host)
                    .font(.system(size: 12.5, weight: .semibold, design: .monospaced))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Image(systemName: "arrow.right")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(.tertiary)
                Text(summary.rule)
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundStyle(summary.tint)
                    .lineLimit(1)
                Image(systemName: "arrow.right")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(.tertiary)
                Text(summary.exit)
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 8)
                if controller.canEditPolicies && !editingExternally {
                    Button {
                        sheet = .addHost(host)
                    } label: {
                        HStack(spacing: 2) {
                            Text("覆盖此域名")
                            Image(systemName: "chevron.right").font(.system(size: 9.5, weight: .semibold))
                        }
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(Color.accentColor)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .background(CalmTheme.elevatedFill(scheme), in: RoundedRectangle(cornerRadius: CalmRadius.control, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: CalmRadius.control, style: .continuous)
                    .strokeBorder(CalmTheme.accentBorder(scheme), lineWidth: 0.5)
            )
        }
    }

    private func runRouteTest() {
        let trimmed = testInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            withAnimation(.easeOut(duration: 0.15)) { testState = .idle }
            return
        }
        guard let parsed = RoutePreviewQuery.parse(trimmed) else {
            withAnimation(.easeOut(duration: 0.15)) { testState = .invalid }
            return
        }
        let serving = controller.isCoreServing(visible: pageIsActive)
        guard serving || LaunchOptions.isFixture else {
            withAnimation(.easeOut(duration: 0.15)) { testState = .offline }
            return
        }
        testGeneration += 1
        let mine = testGeneration
        let host = parsed.host
        let port = parsed.port ?? 443
        withAnimation(.easeOut(duration: 0.15)) { testState = .loading(host) }
        let request = RoutePreviewChain.request(host: host, port: port, network: .tcp, app: PreviewApps.other)
        Task {
            let result = await controller.previewRoute(request)
            guard mine == testGeneration else { return }
            withAnimation(.easeOut(duration: 0.18)) {
                if let result {
                    testState = .done(host: host, result: result)
                } else {
                    testState = .failed(host)
                }
            }
        }
    }

    private static func formatPreviewSummary(_ result: RoutePreviewResult) -> (rule: String, exit: String, tint: Color) {
        if result.handling == .direct {
            let reason = result.reason == FlowReason.localNetwork ? "内置本地网络直连" : "系统直连"
            return (reason, "直连", CalmTheme.positive)
        }
        let ruleText: String = {
            let kind = result.rule ?? ""
            let payload = result.rulePayload ?? ""
            if kind == "RuleSet", !payload.isEmpty {
                return "规则集 · \(DefaultProfile.ruleSetTitles[payload] ?? payload)"
            }
            if kind == "Match" { return "兜底规则" }
            if !kind.isEmpty && !payload.isEmpty { return "\(kind) · \(payload)" }
            if !kind.isEmpty { return kind }
            return "规则匹配"
        }()
        let lastHop = result.chain?.last ?? ""
        let exitText: String = {
            switch lastHop {
            case RoutingRules.direct, "":
                return result.outcome == "reject" ? "拦截" : (result.outcome == "direct" ? "直连" : "默认出口")
            case RoutingRules.reject:
                return "拦截"
            default:
                return NodeFlag.prefixed(SubscriptionNodeNames.displayName(lastHop))
            }
        }()
        let tint: Color = {
            if result.outcome == "reject" || lastHop == RoutingRules.reject { return CalmTheme.caution }
            if result.outcome == "direct" || lastHop == RoutingRules.direct { return CalmTheme.positive }
            return .accentColor
        }()
        return (ruleText, exitText, tint)
    }

    // MARK: Empty Groups & Imported

    @ViewBuilder private func emptyGroupsSection(policies: [AppPolicy]) -> some View {
        let groups = document.referencedEmptyGroups(controller.groupIssues, policies: policies,
                                                   selected: targetState.selected(visible: pageIsActive))
        if !groups.isEmpty {
            VStack(alignment: .leading, spacing: 8) {
                Text("没有节点的策略组")
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 4)
                VStack(spacing: 0) {
                    ForEach(Array(groups.enumerated()), id: \.element) { index, name in
                        if index > 0 { CalmDivider(inset: 16) }
                        ChevronRow(action: { nav.showGroup(name) }, trailing: {
                            StatusBadge(word: "没有节点", help: "「\(name)」没有节点，流量会被拦截", blocksTraffic: true)
                        }, label: { Text(name).font(.system(size: 13.5)) })
                        .padding(.horizontal, 16)
                        .frame(minHeight: 42)
                    }
                }
                .surface()
            }
        }
    }

    private func importedSection(_ document: RulesDocument, count: Int) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            modeHeader("导入的规则").padding(.horizontal, 4)
            VStack(spacing: 0) {
                HStack(spacing: 12) {
                    RuleRowIcon(systemName: "doc.plaintext")
                    Text("规则").font(.system(size: 13.5, weight: .medium))
                    Spacer(minLength: 8)
                    if let problem, problem.owner == .imported { invalidBadge(problem.message) }
                    Text("\(count) 条").font(.system(size: 13)).foregroundStyle(.secondary).monospacedDigit()
                }
                .padding(.horizontal, 16)
                .frame(minHeight: 44)
                if let match = document.importedMatchTarget {
                    CalmDivider(inset: 46)
                    HStack(spacing: 12) {
                        RuleRowIcon(systemName: "arrow.triangle.branch")
                        Text("未命中任何规则时").font(.system(size: 13.5, weight: .medium))
                        Spacer(minLength: 8)
                        Text(Self.targetText(match)).font(.system(size: 13)).foregroundStyle(.secondary)
                    }
                    .padding(.horizontal, 16)
                    .frame(minHeight: 44)
                }
            }
            .surface(radius: CalmRadius.hero)
        }
    }

    // MARK: Tab 2 — Custom Rules Workbench (Inline List / Raw Text Toggle)

    private func customRulesWorkbench(_ document: RulesDocument) -> some View {
        let rows = document.customRows
        let isDirty = inlineRawText != document.customSource
        return VStack(alignment: .leading, spacing: 0) {
            // Workbench Header Strip
            HStack(spacing: 10) {
                CalmSegmentedPill(
                    items: [
                        .init(value: CustomEditorMode.list, label: "列表"),
                        .init(value: CustomEditorMode.raw, label: "纯文本"),
                    ],
                    selection: $customMode
                )
                Spacer(minLength: 8)
                if customMode == .raw {
                    if isDirty {
                        Button("恢复") {
                            inlineRawText = document.customSource
                            inlineRawError = nil
                        }
                        .buttonStyle(.plain)
                        .font(.system(size: 12.5))
                        .foregroundStyle(.secondary)
                    }
                    Button {
                        saveInlineRawText()
                    } label: {
                        Text(inlineRawSaving ? "应用中…" : "应用")
                            .font(.system(size: 12.5, weight: .medium))
                            .foregroundStyle(isDirty ? Color.white : Color.secondary)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 5)
                            .background(isDirty ? Color.accentColor : CalmTheme.pillTrack(scheme),
                                        in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    }
                    .buttonStyle(.plain)
                    .disabled(!isDirty || inlineRawSaving || !controller.canEditPolicies || editingExternally)
                } else if controller.canEditPolicies && !editingExternally {
                    Button("在外部编辑器打开…") { sheet = .ruleText }
                        .buttonStyle(.plain)
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)

            CalmDivider(inset: 0)

            if customMode == .list {
                if rows.isEmpty {
                    VStack(spacing: 10) {
                        Image(systemName: "line.3.horizontal.decrease.circle")
                            .font(.system(size: 26, weight: .light))
                            .foregroundStyle(.tertiary)
                        Text("还没有自定义规则")
                            .font(.system(size: 14, weight: .medium))
                            .foregroundStyle(.primary)
                        Text("自定义规则优先级高于内置分流，可针对特定域名、IP 或进程单独指定出口。")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .frame(maxWidth: 360)
                        if controller.canEditPolicies && !editingExternally {
                            HStack(spacing: 10) {
                                Button("添加自定义规则…") { sheet = .add }
                                    .buttonStyle(.borderedProminent)
                                    .controlSize(.regular)
                                Button("以文本编辑") { customMode = .raw }
                                    .buttonStyle(.bordered)
                                    .controlSize(.regular)
                            }
                            .padding(.top, 4)
                        }
                    }
                    .padding(.vertical, 44)
                    .padding(.horizontal, 20)
                    .frame(maxWidth: .infinity)
                } else {
                    LazyVStack(spacing: 0) {
                        ForEach(Array(rows.enumerated()), id: \.element.id) { index, row in
                            if index > 0 { CalmDivider(inset: 16) }
                            customRow(row, rows: rows, position: index)
                        }
                    }
                }
            } else {
                VStack(alignment: .leading, spacing: 10) {
                    TextEditor(text: $inlineRawText)
                        .font(.system(size: 12.5, design: .monospaced))
                        .scrollContentBackground(.hidden)
                        .frame(minHeight: 240)
                        .padding(12)
                        .background(CalmTheme.elevatedFill(scheme), in: RoundedRectangle(cornerRadius: CalmRadius.control, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: CalmRadius.control, style: .continuous)
                                .strokeBorder(CalmTheme.cardBorder(scheme), lineWidth: 0.5)
                        )
                        .disabled(!controller.canEditPolicies || editingExternally)

                    HStack {
                        if let inlineRawError {
                            Text(inlineRawError)
                                .font(.system(size: 12))
                                .foregroundStyle(CalmTheme.caution)
                        } else {
                            Text("每行一条规则，如 DOMAIN-SUFFIX,example.com,DIRECT · 支持 ⌘Z 撤销")
                                .font(.system(size: 11.5))
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("在独立窗口编辑…") { sheet = .ruleText }
                            .buttonStyle(.plain)
                            .font(.system(size: 12))
                            .foregroundStyle(Color.accentColor)
                    }
                }
                .padding(16)
            }
        }
        .surface(radius: CalmRadius.hero)
    }

    private func saveInlineRawText() {
        guard !inlineRawSaving else { return }
        inlineRawSaving = true
        inlineRawError = nil
        let source = inlineRawText
        Task {
            let outcome = await applyRuleText(source)
            inlineRawSaving = false
            switch outcome {
            case .applied, .unchanged:
                inlineRawError = nil
            case let .refused(refusal):
                inlineRawError = refusal.message
            }
        }
    }

    private func customRulesSection(_ document: RulesDocument, showHeader: Bool) -> some View {
        let rows = document.customRows.filter { row in
            switch row.entry {
            case let .rule(rule):
                return matchesQuery(rule.value, rule.type, rule.target, rule.note, Self.cleanMatchValue(rule))
            case let .raw(text), let .blank(text):
                return matchesQuery(text, RawRuleSummary(line: text)?.match, RawRuleSummary(line: text)?.target)
            }
        }
        return Group {
            if !rows.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    if showHeader {
                        modeHeader("自定义规则").padding(.horizontal, 4)
                    }
                    LazyVStack(spacing: 0) {
                        ForEach(Array(rows.enumerated()), id: \.element.id) { index, row in
                            if index > 0 { CalmDivider(inset: 16) }
                            customRow(row, rows: document.customRows)
                        }
                    }
                    .surface(radius: CalmRadius.hero)
                }
            }
        }
    }

    // MARK: Tab 3 — System Direct, User Rule Sets, Built-in Rule Sets

    private func systemDirectCard(policies: [AppPolicy]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("应用与内置直连")
                .font(.system(size: 12.5, weight: .semibold))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 4)
            VStack(spacing: 0) {
                if !policies.isEmpty {
                    RuleActionRow(title: "应用策略", subtitle: "按应用单独指定的联网方式优先级最高", icon: "app.badge", value: "\(policies.count) 个应用") {
                        nav.page = .apps
                    }
                    CalmDivider(inset: 48)
                }
                RuleActionRow(title: "登录页检测与系统服务", subtitle: "Wi-Fi 认证页与 macOS 必要系统服务", icon: "wifi", value: "\(BuiltinDirect.count) 条") {
                    sheet = .systemDirect
                }
                CalmDivider(inset: 48)
                RuleActionRow(title: "本地网络", subtitle: "局域网与保留网段直接连通", icon: "network", value: "\(BuiltinDirect.localNetworkRanges.count) 条") {
                    sheet = .localNetwork
                }
                CalmDivider(inset: 48)
                RuleActionRow(title: "内网域名", subtitle: "公司或私有域名后缀直连", icon: "building.2", value: IntranetDomainList.countText(user: intranetDomains)) {
                    sheet = .intranet
                }
            }
            .surface(radius: CalmRadius.hero)
        }
    }

    private func ownRuleSetsSection(_ own: [RuleSetRow]) -> some View {
        let filtered = own.filter { matchesQuery($0.title, $0.name, $0.target, $0.help) }
        return Group {
            if !isSearching || !filtered.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        modeHeader("我的规则集").id("rule-sets")
                        if !own.isEmpty {
                            Text("\(filtered.count) 个")
                                .font(.system(size: 11.5))
                                .foregroundStyle(.tertiary)
                                .monospacedDigit()
                        }
                        Spacer(minLength: 8)
                        if controller.canEditPolicies {
                            Button {
                                sheet = .addRuleSet
                            } label: {
                                HStack(spacing: 3) {
                                    Image(systemName: "plus").font(.system(size: 11, weight: .semibold))
                                    Text("添加")
                                }
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(Color.accentColor)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, 4)

                    if filtered.isEmpty {
                        RuleActionRow(title: "添加远程规则集…", subtitle: "支持 mihomo / Surge / Clash 规则集 URL", icon: "tray.and.arrow.down") {
                            sheet = .addRuleSet
                        }
                        .surface(radius: CalmRadius.hero)
                    } else {
                        VStack(spacing: 0) {
                            ForEach(Array(filtered.enumerated()), id: \.element.id) { index, row in
                                if index > 0 { CalmDivider(inset: 16) }
                                ruleSetRow(row, ownPosition: own.firstIndex(where: { $0.id == row.id }), ownCount: own.count)
                            }
                        }
                        .surface(radius: CalmRadius.hero)
                    }
                }
            }
        }
    }

    private func builtinRuleSetsCard(_ builtin: [RuleSetRow], failed: [RuleSetRow]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text("内置规则集")
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(.secondary)
                Text("\(builtin.count) 个")
                    .font(.system(size: 11.5))
                    .foregroundStyle(.tertiary)
                    .monospacedDigit()
                Spacer(minLength: 8)
                if !failed.isEmpty {
                    Text("\(failed.count) 个更新失败")
                        .font(.system(size: 12))
                        .foregroundStyle(CalmTheme.caution)
                    Button("重试") { retry(failed.map(\.name)) }
                        .buttonStyle(.plain)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(Color.accentColor)
                        .disabled(sets.isUpdating || !connected)
                }
                if connected {
                    Button {
                        updateAll()
                    } label: {
                        HStack(spacing: 3) {
                            Image(systemName: "arrow.clockwise").font(.system(size: 11, weight: .semibold))
                            Text(sets.isUpdating ? "更新中…" : "更新全部")
                        }
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(Color.accentColor)
                    }
                    .buttonStyle(.plain)
                    .disabled(sets.isUpdating || updatableSets(document).isEmpty)
                }
            }
            .padding(.horizontal, 4)

            VStack(spacing: 0) {
                ForEach(Array(builtin.enumerated()), id: \.element.id) { index, row in
                    if index > 0 { CalmDivider(inset: 16) }
                    ruleSetRow(row, ownPosition: nil, ownCount: 0)
                }
            }
            .surface(radius: CalmRadius.hero)
        }
    }

    private var missingDefaultSetsCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            modeHeader("规则集").padding(.horizontal, 4)
            HStack(spacing: 12) {
                RuleRowIcon(systemName: "arrow.uturn.backward.circle")
                Text("没有找到默认规则集").font(.system(size: 13.5)).foregroundStyle(.secondary)
                Spacer()
                Button("恢复默认规则…") { askReset = true }
                    .buttonStyle(.plain)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(Color.accentColor)
            }
            .padding(.horizontal, 16)
            .frame(minHeight: 46)
            .surface(radius: CalmRadius.hero)
        }
    }

    /// Search-mode subset of built-in rules.
    @ViewBuilder private func builtinRulesSection(_ document: RulesDocument, policies: [AppPolicy], builtin: [RuleSetRow]) -> some View {
        let filtered = builtin.filter { matchesQuery($0.title, $0.name, $0.target, $0.help) }
        if !filtered.isEmpty {
            builtinRuleSetsCard(filtered, failed: [])
        }
    }

    private func modeHeader(_ title: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(title)
                .font(.system(size: 12.5, weight: .semibold))
                .foregroundStyle(.secondary)
            if let help = controller.outboundMode.rulesBadgeHelp {
                StatusBadge(word: "不生效", help: help).font(.caption).fontWeight(.regular)
            }
        }
    }

    // MARK: Row Views

    private static func targetText(_ target: String) -> String {
        switch target {
        case RoutingRules.direct: return "直连"
        case RoutingRules.reject: return "拦截"
        default: return SubscriptionNodeNames.displayName(target)
        }
    }

    private func updatableSets(_ document: RulesDocument) -> [String] {
        if document.hasDefault { return document.ruleSets.map(\.name) }
        return document.importedRules == nil ? [] : controller.localSources.flatMap(\.ruleSets)
    }

    private func importFile(_ url: URL) {
        guard !isReading else { return }
        isReading = true
        Task {
            let result = await controller.readClashFile(at: url)
            isReading = false
            switch result {
            case .success(let draft): nav.clashImport = draft
            case .failure(let error): importProblem = error.text
            }
        }
    }

    private static func systemRuleText(_ line: String) -> String {
        guard let rule = RulesDocument.Rule(line: line) else { return line }
        return rule.type == "DOMAIN-SUFFIX" ? "*." + rule.value : rule.value
    }

    private func customRow(_ row: RulesDocument.CustomRow, rows: [RulesDocument.CustomRow], position: Int? = nil) -> some View {
        let position = position ?? rows.firstIndex { $0.id == row.id } ?? 0
        let edit = { sheet = isRule(row.entry) ? .edit(row.id) : .editText(row.id) }
        let owned = problem.flatMap { $0.owner == .custom(id: row.id) ? $0.message : nil }
        return HStack(spacing: 12) {
            Group {
                switch row.entry {
                case let .rule(rule):
                    VStack(alignment: .leading, spacing: 2) {
                        Text(Self.cleanMatchValue(rule))
                            .font(.system(size: 13.5, weight: .medium))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Text(rule.type)
                            .font(.system(size: 10.5, weight: .medium, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    .help([rule.note, rule.line].compactMap { $0 }.joined(separator: "\n"))
                case let .raw(text), let .blank(text):
                    let summary = RawRuleSummary(line: text)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(summary?.match ?? text)
                            .font(summary == nil ? .system(.callout, design: .monospaced) : .system(size: 13.5, weight: .medium))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Text(Self.rawRuleType(text))
                            .font(.system(size: 10.5, weight: .medium, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    .help(text)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .contentShape(Rectangle())
            .onTapGesture(count: 2, perform: edit)
            if let owned { invalidBadge(owned) }
            switch row.entry {
            case let .rule(rule):
                if let issue = targetState.targets(visible: pageIsActive).targetIssue(for: rule.target, emptyGroups: Set(controller.groupIssues)) {
                    StatusBadge(word: issue.word, help: targetState.targets(visible: pageIsActive).targetNote(for: rule.target, emptyGroups: Set(controller.groupIssues)) ?? issue.word,
                                blocksTraffic: true)
                } else if BuiltinDirect.isShadowedByLocalNetwork(rule) {
                    StatusBadge(word: "被内置规则接管", help: "本地网络的流量由内置规则直连，这条规则不会生效")
                } else if BuiltinDirect.isShadowedByIntranet(rule, user: intranetDomains) {
                    StatusBadge(word: "被内置规则接管", help: "内网域名由内置规则直连，这条规则只对严格模式的应用生效")
                }
                targetPicker(rule.target, label: "\(rule.matchText) 的目标") { target in
                    if let changed = rule.with(target: target) { commit { $0.replaceCustom(at: row.id, with: changed) } }
                }
            case let .raw(text):
                if let summary = RawRuleSummary(line: text) {
                    Text(Self.targetText(summary.target))
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(Self.targetColor(summary.target))
                        .padding(.trailing, 14)
                }
            case .blank:
                EmptyView()
            }
        }
        .padding(.horizontal, 16)
        .frame(minHeight: 50)
        .disabled(editingExternally)
        .help(editingExternally ? "编辑期间只读" : "")
        .contextMenu {
            Button("编辑…", action: edit)
            Button("上移") { commit { $0.moveCustom(from: [position], to: position - 1) } }.disabled(position == 0)
            Button("下移") { commit { $0.moveCustom(from: [position], to: position + 2) } }.disabled(position == rows.count - 1)
            Divider()
            Button("删除", role: .destructive) { commit { $0.deleteCustom(at: row.id) } }
        }
    }

    private func isRule(_ entry: RulesDocument.Entry) -> Bool {
        if case .rule = entry { return true }
        return false
    }

    /// Each service group's line under its name, from the rule sets pointed at it: the services they name (流媒体: YouTube ·
    /// Netflix …), or, when the only set is the group's own namesake, how many rules route there.
    private func serviceScopes(_ document: RulesDocument) -> [String: String] {
        var byTarget: [String: [RulesDocument.RuleSetLine]] = [:]
        for set in document.ruleSets { byTarget[set.target, default: []].append(set) }
        return byTarget.compactMapValues { lines in
            guard let target = lines.first?.target else { return nil }
            let names = lines.compactMap { DefaultProfile.ruleSetTitles[$0.name] ?? $0.name }
                .filter { !$0.contains("IP") && !$0.hasPrefix(target) && !target.hasPrefix($0) }
            if !names.isEmpty { return names.joined(separator: " · ") }
            let count = lines.compactMap { sets.providers[$0.name]?.ruleCount }.reduce(0, +)
            return count > 0 ? "\(count) 条规则" : nil
        }
    }

    private func ruleSetRowList(_ document: RulesDocument) -> [RuleSetRow] {
        guard document.hasDefault else { return [] }
        return RuleSetRow.make(sets: document.ruleSets, profile: controller.configuration.profile,
                               providers: sets.providers, errors: controller.ruleSetErrors)
    }

    @ViewBuilder private func ruleSetRow(_ row: RuleSetRow, ownPosition: Int?, ownCount: Int) -> some View {
        let trailing = HStack(spacing: 6) {
            if let problem, problem.owner == .ruleSet(name: row.name) {
                invalidBadge(problem.message)
            } else if let status = row.problemHelp {
                StatusBadge(word: row.word, help: status)
            } else if let word = row.skippedWord, let note = row.skippedNote {
                StatusBadge(word: word, help: note)
            }
            targetPicker(row.target, label: "\(row.title) 的目标") { target in commit { $0.setRuleSetTarget(name: row.name, to: target) } }
        }
        let subtitle: String = {
            if let help = row.help {
                return ownPosition != nil ? help : "\(row.name) · \(help)"
            }
            return ownPosition != nil ? "RULE-SET" : row.name
        }()
        let titleBlock = VStack(alignment: .leading, spacing: 2) {
            Text(row.title)
                .font(.system(size: 13.5, weight: .medium))
                .foregroundStyle(.primary)
                .lineLimit(1)
            Text(subtitle)
                .font(.system(size: 11, design: row.help == nil ? .monospaced : .default))
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .help(row.help ?? "")

        if let position = ownPosition {
            let edit = { sheet = .editRuleSet(row.name) }
            HStack(spacing: 12) {
                titleBlock
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentShape(Rectangle())
                    .onTapGesture(count: 2, perform: edit)
                trailing
            }
            .padding(.horizontal, 16)
            .frame(minHeight: 50)
            .accessibilityElement(children: .contain)
            .accessibilityAction(named: "编辑…", edit)
            .contextMenu {
                Button("编辑…", action: edit)
                Button("更新") { retry([row.name]) }.disabled(sets.isUpdating || !connected)
                Button("上移") { moveOwnSets(from: [position], to: position - 1) }.disabled(position == 0)
                Button("下移") { moveOwnSets(from: [position], to: position + 2) }.disabled(position == ownCount - 1)
                Divider()
                Button("删除…", role: .destructive) { deletingSet = row.name }
            }
        } else {
            HStack(spacing: 12) {
                titleBlock
                Spacer(minLength: 8)
                trailing
            }
            .padding(.horizontal, 16)
            .frame(minHeight: 48)
            .accessibilityElement(children: .contain)
        }
    }

    private func invalidBadge(_ message: String) -> some View {
        StatusBadge(word: "无效", help: message)
    }

    private static func rawRuleType(_ line: String) -> String {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        if let comma = trimmed.firstIndex(of: ",") {
            let head = trimmed[..<comma].trimmingCharacters(in: .whitespaces)
            if !head.isEmpty { return head.uppercased() }
        }
        return "RAW"
    }

    private static func targetColor(_ target: String) -> Color {
        switch target {
        case RoutingRules.direct: return .secondary
        case RoutingRules.reject: return CalmTheme.caution
        default: return .primary
        }
    }

    private static func cleanMatchValue(_ rule: RulesDocument.Rule) -> String {
        switch rule.type {
        case "DOMAIN-SUFFIX": return "*." + rule.value
        default: return rule.value
        }
    }

    @ViewBuilder private func targetPickerMenuItems(_ target: String, label: String, set: @escaping @Sendable @MainActor (String) -> Void) -> some View {
        let stored = target == RoutingRules.direct || target == RoutingRules.reject ? nil : target
        let options = targetState.targets(visible: pageIsActive).options(including: stored)
        Picker(label, selection: Binding(get: { target }, set: { set($0) })) {
            Text("直连").tag(RoutingRules.direct)
            Text("拦截").tag(RoutingRules.reject)
            if !options.groups.isEmpty {
                Section("策略组") { ForEach(options.groups) { Text($0.label).tag($0.name) } }
            }
            if !options.nodes.isEmpty {
                Section("单个节点") { ForEach(options.nodes) { Text($0.label).tag($0.name) } }
            }
        }
        .pickerStyle(.inline)
        .labelsHidden()
    }

    @ViewBuilder private func targetPicker(_ target: String, label: String, plain: Bool = true, set: @escaping @Sendable @MainActor (String) -> Void) -> some View {
        let stored = target == RoutingRules.direct || target == RoutingRules.reject ? nil : target
        let options = targetState.targets(visible: pageIsActive).options(including: stored)
        let picker = Picker(label, selection: Binding(get: { target }, set: { set($0) })) {
            Text("直连").tag(RoutingRules.direct)
            Text("拦截").tag(RoutingRules.reject)
            if !options.groups.isEmpty {
                Section("策略组") { ForEach(options.groups) { Text($0.label).tag($0.name) } }
            }
            if !options.nodes.isEmpty {
                Section("单个节点") { ForEach(options.nodes) { Text($0.label).tag($0.name) } }
            }
        }
        if plain {
            Menu {
                picker.pickerStyle(.inline).labelsHidden()
            } label: {
                HStack(spacing: 5) {
                    Text(targetState.targets(visible: pageIsActive).closedLabel(for: target))
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(Self.targetColor(target))
                    Image(systemName: "chevron.up.chevron.down").font(.system(size: 9, weight: .semibold)).foregroundStyle(.tertiary)
                }
                .contentShape(Rectangle())
            }
            .menuStyle(.button)
            .buttonStyle(.plain)
            .menuIndicator(.hidden)
            .focusable()
            .contentShape(.focusEffect, RoundedRectangle(cornerRadius: 6, style: .continuous))
            .fixedSize()
            .accessibilityLabel(label)
        } else {
            picker.labelsHidden().fixedSize()
        }
    }

    // MARK: Actions

    private func rule(at id: Int) -> RulesDocument.Rule? {
        if case let .rule(rule)? = document.custom[safe: id] { return rule }
        return nil
    }

    private func rawText(at id: Int) -> String {
        if case let .raw(text)? = document.custom[safe: id] { return text }
        return ""
    }

    private var ruleTextSource: String {
        let source = document.customSource
        guard LaunchOptions.isFixture, LaunchOptions.show == "rule-text" else { return source }
        return source + "\nDOMAIN-SUFFIX,notion.so,Proxy\nDOMAIN-SUFFIX,openai.com,公司代理,force-remote-dns"
    }

    private func ruleTextContext() -> RuleText.Context {
        let listed = ConfigurationCheck.listedTargets(in: controller.configuration)
        let current = targetState.targets(visible: true)
        let live = Set(current.groups.map(\.name) + current.nodes.map(\.name))
        return RuleText.Context(targets: listed.names.union(live), complete: listed.complete || !live.isEmpty,
                                ruleSets: controller.configuration.profile.map { Set($0.ruleSets.map(\.name)) })
    }

    private func applyRuleText(_ source: String) async -> RuleTextSheet.Outcome {
        let policies = controller.configuration.policies
        switch await controller.commitCustomRules(source: source) {
        case .unchanged:
            return .unchanged
        case let .refused(message):
            let lineCount = RuleText.normalised(source).components(separatedBy: "\n").count
            return .refused(RuleText.refusal(message, coreLineOffset: RulesDocument.coreLineOffset(policies: policies), lineCount: lineCount))
        case let .committed(previous, current, warning):
            registerUndo(from: previous, to: current)
            if let warning {
                let edited = document
                problem = Problem(message: warning, owner: RulesDocument.coreLineNumber(in: warning)
                    .flatMap { edited.owner(ofCoreLine: $0, policies: policies) })
            }
            return .applied
        }
    }

    private func registerUndo(from previous: String, to current: String) {
        guard let undoManager else { return }
        RuleTextUndo.register(controller: controller, in: undoManager, undoing: previous, redoing: current)
    }

    private func commit(_ edit: (inout RulesDocument) -> Void) {
        var edited = document
        edit(&edited)
        save(edited, profile: nil)
    }

    private func resetDefault() {
        var edited = document
        edited = edited.resetting().document
        save(edited, profile: RulesDocument.resettingProfile(controller.configuration.profile, keeping: Set(document.userRuleSetNames)))
    }

    private func save(_ edited: RulesDocument, profile: RoutingProfile?) {
        guard edited.text != controller.configuration.rules || profile != nil else { return }
        let policies = controller.configuration.policies
        Task {
            let outcome = await controller.saveRules(edited.text, profile: profile)
            problem = outcome.map { message in
                Problem(message: message, owner: RulesDocument.coreLineNumber(in: message)
                    .flatMap { edited.owner(ofCoreLine: $0, policies: policies) })
            }
        }
    }

    private func storedRuleSet(_ name: String) -> (url: String, set: RoutingProfile.RuleSet, target: String, entries: Int?)? {
        guard let set = controller.configuration.profile?.ruleSets.first(where: { $0.name == name }),
              let line = document.ruleSets.first(where: { $0.name == name }),
              let url = controller.ruleSetAddress(of: name) else { return nil }
        return (url, set, line.target, sets.providers[name]?.ruleCount)
    }

    private func moveOwnSets(from source: IndexSet, to destination: Int) {
        Task {
            if let message = await controller.moveUserRuleSets(from: source, to: destination) { problem = Problem(message: message, owner: nil) }
        }
    }

    private func deleteSet(_ name: String) {
        Task {
            if let message = await controller.deleteRuleSet(name) { problem = Problem(message: message, owner: nil) }
        }
    }

    private static let sampleRuleSetURL = "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/Hijacking/Hijacking.list"

    private func retry(_ names: [String]) {
        Task {
            await sets.updateAll(names, api: controller.controllerAPI)
            await controller.refreshStatus()
        }
    }

    private func updateAll() {
        let names = updatableSets(document)
        guard !names.isEmpty else { return }
        Task {
            await sets.updateAll(names, api: controller.controllerAPI)
            await controller.refreshStatus()
        }
    }
}

@MainActor
private final class RulesDocumentCache {
    private var source: String?
    private var cached: RulesDocument?

    func document(for rules: String) -> RulesDocument {
        if source == rules, let cached { return cached }
        let parsed = RulesDocument(parsing: rules)
        source = rules
        cached = parsed
        return parsed
    }
}

@MainActor
private enum RuleTextUndo {
    static func register(controller: ProxyController, in manager: UndoManager, undoing restoring: String, redoing other: String) {
        manager.registerUndo(withTarget: controller) { controller in
            MainActor.assumeIsolated {
                Task { _ = await controller.commitCustomRules(source: restoring) }
                register(controller: controller, in: manager, undoing: other, redoing: restoring)
            }
        }
        manager.setActionName("自定义规则")
    }
}

private extension Array {
    subscript(safe index: Int) -> Element? { indices.contains(index) ? self[index] : nil }
}

private struct RawRuleSheet: View {
    @State var text: String
    let save: (String) -> Void
    @Environment(\.dismiss) private var dismiss

    init(text: String, save: @escaping (String) -> Void) {
        _text = State(initialValue: text)
        self.save = save
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                TextField("规则", text: $text, axis: .vertical)
                    .font(.system(.body, design: .monospaced))
                    .autocorrectionDisabled()
                    .lineLimit(1...3)
            }
            .formStyle(.grouped)
            HStack {
                Spacer()
                Button("取消", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("保存") { save(text); dismiss() }.keyboardShortcut(.defaultAction)
            }
            .padding([.horizontal, .bottom], 20)
        }
        .frame(width: 460)
    }
}

private struct BuiltinDirectSheet: View {
    let title: String
    let lines: [String]
    var note: String?
    @Environment(\.dismiss) private var dismiss

    private var idealHeight: CGFloat { min(640, 150 + CGFloat(lines.count) * 17.5 + (note == nil ? 0 : 30)) }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    Text(lines.joined(separator: "\n"))
                        .font(.system(.callout, design: .monospaced))
                        .lineSpacing(3)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    if let note { Text(note).foregroundStyle(.secondary) }
                } header: {
                    Text(title).font(.headline).foregroundStyle(.primary)
                }
            }
            .formStyle(.grouped)
            HStack {
                Spacer()
                Button("完成") { dismiss() }.keyboardShortcut(.defaultAction)
            }
            .padding([.horizontal, .bottom], 20)
        }
        .frame(minWidth: 400, idealWidth: 440, maxWidth: .infinity, minHeight: 280, idealHeight: idealHeight, maxHeight: .infinity)
    }
}

private struct GeneratedConfigSheet: View {
    let rules: String
    let profile: String
    @Environment(\.dismiss) private var dismiss
    @State private var part = 0

    private var shown: String { part == 0 ? rules : profile }

    var body: some View {
        VStack(spacing: 12) {
            Text("生成的配置").font(.headline).frame(maxWidth: .infinity, alignment: .leading)
            Picker("内容", selection: $part) {
                Text("规则").tag(0)
                Text("策略组与规则集").tag(1)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .fixedSize()
            ScrollView {
                Text(shown)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
            }
            .background(Color(nsColor: .textBackgroundColor))
            .overlay(RoundedRectangle(cornerRadius: 4).stroke(.separator))
            HStack {
                Spacer()
                Button("拷贝") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(shown, forType: .string)
                }
                Button("完成") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(16)
        .frame(width: 800, height: 520)
    }
}
