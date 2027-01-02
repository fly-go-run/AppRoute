import SwiftUI
import UniformTypeIdentifiers

/// 规则: service routing and route previews, custom rules, and rule sets.
struct RulesPage: View {
    @EnvironmentObject private var controller: ProxyController
    @Environment(\.pageIsActive) private var pageIsActive
    @Environment(TargetState.self) private var targetState
    @Environment(NavigationModel.self) private var nav
    @Environment(\.undoManager) private var undoManager
    @Environment(\.colorScheme) private var scheme
    @StateObject private var sets = RuleSetStore()
    let isActive: Bool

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
                ContentUnavailableView("无法读取配置", systemImage: "doc.text", description: Text(error.inAppLanguage))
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
            if ["modules", "module-editor", "http-editor"].contains(LaunchOptions.show ?? "") { nav.rulesTab = .modules }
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
        .onChange(of: controller.configuration.modules) { testGeneration += 1; testState = .idle }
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
                                                                   rules: controller.configuration.runtimeCopy.rules,
                                                                   tailscale: controller.configuration.profile?.tailscale?.enabled == true,
                                                                   mode: controller.outboundMode,
                                                                   intranetDomains: intranetDomains),
                                     profile: ProfileText.pretty(controller.configuration.runtimeCopy.profile))
            case .ruleText:
                RuleTextSheet(initialText: ruleTextSource, context: ruleTextContext,
                              targets: { targetState.targets(visible: true) }, editingExternally: $editingExternally,
                              showsExternalForReview: LaunchOptions.isFixture && LaunchOptions.show == "rule-text-external",
                              apply: applyRuleText)
            case .systemDirect:
                BuiltinDirectSheet(title: String(localized: "登录页检测与系统服务"), lines: BuiltinDirect.captiveHosts + BuiltinDirect.systemRules.map(Self.systemRuleText))
            case .localNetwork:
                BuiltinDirectSheet(title: String(localized: "本地网络"), lines: BuiltinDirect.localNetworkRanges.map { range in
                    range == "fc00::/7" ? String(localized: "\(range)，不含 \(BuiltinDirect.localNetworkExcluded)") : range
                }, note: String(localized: "端口 53 除外"))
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
            Text(pageProblem?.inAppLanguage ?? "")
        }
        .alert("无法导入", isPresented: Binding(get: { isActive && importProblem != nil }, set: { if !$0 && isActive { importProblem = nil } })) {
            Button("好") {}
        } message: {
            Text(importProblem?.inAppLanguage ?? "")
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
            AnyView(targetPickerMenuItems(match, label: String(localized: "其他流量的目标")) { target in commit { $0.setMatchTarget(target) } })
        }

        return ScrollViewReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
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
                        switch nav.rulesTab {
                        case .services:
                            quickRouteTester
                            emptyGroupsSection(policies: policies)
                            ServiceRoutingSection(
                                scopes: serviceScopes(document),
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
                            VStack(alignment: .leading, spacing: 8) {
                                customRulesWorkbench(document)
                                // 添加… under its list (UX4); the empty list has its own button.
                                if customMode == .list, !document.customRows.isEmpty, controller.canEditPolicies && !editingExternally {
                                    Button("添加…") { sheet = .add }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                }
                            }
                        case .modules:
                            quickRouteTester
                            RouteModulesView()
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
                .padding(.horizontal, 20)
                .padding(.vertical, 20)
                .frame(maxWidth: .infinity)
            }
            .background(CalmTheme.canvas)
            .scrollBounceBehavior(.basedOnSize)
            .task {
                guard LaunchOptions.isFixture else { return }
                if LaunchOptions.show == "rule-sets" { proxy.scrollTo("rule-sets", anchor: .top) }
                if LaunchOptions.show == "rule-sets-end" {
                    // The rows lay out first; then the 内置规则集 footer is brought to the bottom edge.
                    try? await Task.sleep(for: .milliseconds(300))
                    proxy.scrollTo("rule-sets-end", anchor: .bottom)
                }
            }
            // A row of 概览's 常用分流: its service row into view, marked for a moment (`ServiceRow`), then the mark is cleared.
            .task(id: ServiceFocus(name: nav.serviceRoutingFocus, isActive: isActive)) {
                guard isActive, let name = nav.serviceRoutingFocus else { return }
                // The page may have been built by this very switch: let its rows lay out first.
                try? await Task.sleep(for: .milliseconds(150))
                guard !Task.isCancelled else { return }
                withAnimation(.easeOut(duration: 0.2)) { proxy.scrollTo(ServiceRoutingSection.rowID(name), anchor: .center) }
                try? await Task.sleep(for: .seconds(1.6))
                guard !Task.isCancelled, nav.serviceRoutingFocus == name else { return }
                withAnimation(.easeOut(duration: 0.4)) { nav.serviceRoutingFocus = nil }
            }
            // Leaving the page drops a request still pending, so the mark does not stay and the next visit does not scroll.
            .onChange(of: isActive) { if !isActive { nav.serviceRoutingFocus = nil } }
        }
    }

    private struct ServiceFocus: Equatable {
        var name: String?
        var isActive: Bool
    }

    private func topFocusBar(customCount: Int, setsCount: Int) -> some View {
        @Bindable var nav = nav
        return HStack(spacing: 12) {
            CalmSegmentedPill(
                items: [
                    .init(value: NavigationModel.RulesTab.services, label: String(localized: "分流策略")),
                    .init(value: NavigationModel.RulesTab.custom, label: String(localized: "自定义规则"), count: customCount),
                    .init(value: NavigationModel.RulesTab.sets, label: String(localized: "规则集与内置"), count: setsCount),
                    .init(value: NavigationModel.RulesTab.modules, label: String(localized: "模块"), count: controller.configuration.modules.count),
                ],
                selection: $nav.rulesTab
            )
            // Adding is the toolbar's + and each list's 添加… (UX4), not a blue word here.
            Spacer(minLength: 8)
        }
    }

    private func modeOverrideBanner(help: String) -> some View {
        HStack(spacing: 8) {
            Image(systemName: "info.circle")
                .font(.system(size: 13))
                .foregroundStyle(.secondary)
            Text(help)
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
            Spacer()
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .surface()
    }

    // MARK: Inline Domain Route Tester

    private var quickRouteTester: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 12.5, weight: .regular))
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                TextField("试算域名或 IP", text: $testInput)
                    .textFieldStyle(.plain)
                    .font(.system(size: 13))
                    .onSubmit { runRouteTest() }
                    .task {
                        // Design review (`--route-test <text>`): that text, tried once the core state has settled.
                        guard LaunchOptions.isFixture, let text = LaunchOptions.routeTest, testInput.isEmpty else { return }
                        try? await Task.sleep(for: .seconds(1))
                        testInput = text
                        runRouteTest()
                    }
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
            .padding(.horizontal, 12)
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
            Text("域名或 IP 格式无效")
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 4)
        case .offline:
            Text("已停止")
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 4)
        case let .loading(host):
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text("正在试算 \(host)…")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(CalmTheme.elevatedFill(scheme), in: RoundedRectangle(cornerRadius: Surface.cornerRadius, style: .continuous))
        case .failed:
            Text("内核没有响应")
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 4)
        case let .done(host, result):
            let summary = Self.formatPreviewSummary(result)
            HStack(spacing: 8) {
                Text(host)
                    .font(.system(size: 12, weight: .semibold, design: .monospaced))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Image(systemName: "arrow.right")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(.tertiary)
                Text(controller.configuration.moduleLabel(for: result.moduleSource) ?? summary.rule)
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                Image(systemName: "arrow.right")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(.tertiary)
                Text(summary.exit)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 8)
                if controller.canEditPolicies && !editingExternally {
                    Button(result.moduleSource == nil ? "覆盖此域名…" : "查看模块") {
                        if result.moduleSource != nil { nav.rulesTab = .modules }
                        else { sheet = .addHost(host) }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(CalmTheme.elevatedFill(scheme), in: RoundedRectangle(cornerRadius: Surface.cornerRadius, style: .continuous))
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
        // Only the core answers: switched off says 已停止; switched on with no core answering is the core's failure, not a stop.
        guard controller.isCoreServing(visible: pageIsActive) else {
            withAnimation(.easeOut(duration: 0.15)) { testState = controller.isRoutingOn ? .failed(parsed.host) : .offline }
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

    /// The matched rule and the exit, in the text colours: only delay is coloured (MW1).
    private static func formatPreviewSummary(_ result: RoutePreviewResult) -> (rule: String, exit: String) {
        if result.handling == .direct {
            let reason = result.reason == FlowReason.localNetwork ? String(localized: "内置本地网络直连") : String(localized: "系统直连")
            return (reason, String(localized: "直连"))
        }
        let ruleText: String = {
            let kind = result.rule ?? ""
            let payload = result.rulePayload ?? ""
            if kind == "RuleSet", !payload.isEmpty {
                return String(localized: "规则集 · \(DefaultProfile.ruleSetTitles[payload] ?? payload)")
            }
            if kind == "Match" { return String(localized: "兜底规则") }
            if !kind.isEmpty && !payload.isEmpty { return "\(kind) · \(payload)" }
            if !kind.isEmpty { return kind }
            return String(localized: "规则匹配")
        }()
        let lastHop = result.chain?.last ?? ""
        let exitText: String = {
            switch lastHop {
            case RoutingRules.direct, "":
                return result.outcome == "reject" ? String(localized: "拦截") : (result.outcome == "direct" ? String(localized: "直连") : String(localized: "默认出口"))
            case RoutingRules.reject:
                return String(localized: "拦截")
            default:
                return NodeFlag.prefixed(ProxyTypeLabel.displayName(lastHop))
            }
        }()
        return (ruleText, exitText)
    }

    // MARK: Empty Groups & Imported

    @ViewBuilder private func emptyGroupsSection(policies: [AppPolicy]) -> some View {
        let groups = document.referencedEmptyGroups(controller.groupIssues, policies: policies,
                                                   selected: targetState.selected(visible: pageIsActive))
        if !groups.isEmpty {
            VStack(alignment: .leading, spacing: 8) {
                Text("没有节点的策略组")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 4)
                VStack(spacing: 0) {
                    ForEach(Array(groups.enumerated()), id: \.element) { index, name in
                        if index > 0 { CalmDivider(inset: 12) }
                        ChevronRow(inset: 12, minHeight: 42, action: { nav.showGroup(name) }, trailing: {
                            StatusBadge(word: String(localized: "没有节点"), help: String(localized: "「\(ProxyTypeLabel.displayName(name))」没有节点，流量会被拦截"), blocksTraffic: true)
                        }, label: { Text(ProxyTypeLabel.displayName(name)).font(.system(size: 13)) })
                    }
                }
                .surface()
            }
        }
    }

    private func importedSection(_ document: RulesDocument, count: Int) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            modeHeader(String(localized: "导入的规则")).padding(.horizontal, 4)
            VStack(spacing: 0) {
                HStack(spacing: 12) {
                    RuleRowIcon(systemName: "doc.plaintext")
                    Text("规则").font(.system(size: 13))
                    Spacer(minLength: 8)
                    if let problem, problem.owner == .imported { invalidBadge(problem.message) }
                    Text("\(count) 条").font(.system(size: 13)).foregroundStyle(.secondary).monospacedDigit()
                }
                .padding(.horizontal, 12)
                .frame(minHeight: 44)
                if let match = document.importedMatchTarget {
                    CalmDivider(inset: 44)
                    HStack(spacing: 12) {
                        RuleRowIcon(systemName: "arrow.triangle.branch")
                        Text("未命中任何规则时").font(.system(size: 13))
                        Spacer(minLength: 8)
                        Text(Self.targetText(match)).font(.system(size: 13)).foregroundStyle(.secondary)
                    }
                    .padding(.horizontal, 12)
                    .frame(minHeight: 44)
                }
            }
            .surface()
        }
    }

    // MARK: Tab 2 — Custom Rules Workbench (Inline List / Raw Text Toggle)

    private func customRulesWorkbench(_ document: RulesDocument) -> some View {
        let rows = document.customRows
        let isDirty = inlineRawText != document.customSource
        return VStack(alignment: .leading, spacing: 0) {
            // Workbench Header Strip
            HStack(spacing: 8) {
                CalmSegmentedPill(
                    items: [
                        .init(value: CustomEditorMode.list, label: String(localized: "列表")),
                        .init(value: CustomEditorMode.raw, label: String(localized: "纯文本")),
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
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    // The system's prominent button: no drawn shape with a radius of its own (MW1).
                    Button(inlineRawSaving ? "应用中…" : String(localized: "应用|apply", defaultValue: "应用")) {
                        saveInlineRawText()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(!isDirty || inlineRawSaving || !controller.canEditPolicies || editingExternally)
                } else if controller.canEditPolicies && !editingExternally {
                    Button("在外部编辑器打开…") { sheet = .ruleText }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 12)

            CalmDivider(inset: 0)

            if customMode == .list {
                if rows.isEmpty {
                    VStack(spacing: 8) {
                        Image(systemName: "line.3.horizontal.decrease.circle")
                            .font(.system(size: 26, weight: .light))
                            .foregroundStyle(.tertiary)
                        Text("还没有自定义规则")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(.primary)
                        Text("自定义规则优先级高于内置分流，可针对特定域名、IP 或进程单独指定出口。")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .frame(maxWidth: 360)
                        if controller.canEditPolicies && !editingExternally {
                            HStack(spacing: 8) {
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
                            if index > 0 { CalmDivider(inset: 12) }
                            customRow(row, rows: rows, position: index)
                        }
                    }
                }
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    TextEditor(text: $inlineRawText)
                        .font(.system(size: 12, design: .monospaced))
                        .scrollContentBackground(.hidden)
                        .frame(minHeight: 240)
                        .padding(12)
                        .background(CalmTheme.elevatedFill(scheme), in: RoundedRectangle(cornerRadius: Surface.cornerRadius, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: Surface.cornerRadius, style: .continuous)
                                .strokeBorder(CalmTheme.cardBorder(scheme), lineWidth: 0.5)
                        )
                        .disabled(!controller.canEditPolicies || editingExternally)

                    HStack {
                        if let inlineRawError {
                            Text(inlineRawError.inAppLanguage)
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                        } else {
                            Text("每行一条规则，如 DOMAIN-SUFFIX,example.com,DIRECT")
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("在独立窗口编辑…") { sheet = .ruleText }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                    }
                }
                .padding(12)
            }
        }
        .surface()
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
                        modeHeader(String(localized: "自定义规则")).padding(.horizontal, 4)
                    }
                    LazyVStack(spacing: 0) {
                        ForEach(Array(rows.enumerated()), id: \.element.id) { index, row in
                            if index > 0 { CalmDivider(inset: 12) }
                            customRow(row, rows: document.customRows)
                        }
                    }
                    .surface()
                }
            }
        }
    }

    // MARK: Tab 3 — System Direct, User Rule Sets, Built-in Rule Sets

    private func systemDirectCard(policies: [AppPolicy]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("应用与内置直连")
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 4)
            VStack(spacing: 0) {
                if !policies.isEmpty {
                    RuleActionRow(title: String(localized: "应用策略"), subtitle: String(localized: "按应用单独指定的联网方式优先级最高"), icon: "app.badge", value: String(localized: "\(policies.count) 个应用")) {
                        nav.page = .apps
                    }
                    CalmDivider(inset: 44)
                }
                RuleActionRow(title: String(localized: "登录页检测与系统服务"), subtitle: String(localized: "Wi-Fi 认证页与 macOS 必要系统服务"), icon: "wifi", value: String(localized: "\(BuiltinDirect.count) 条")) {
                    sheet = .systemDirect
                }
                CalmDivider(inset: 44)
                RuleActionRow(title: String(localized: "本地网络"), subtitle: String(localized: "局域网与保留网段直接连通"), icon: "network", value: String(localized: "\(BuiltinDirect.localNetworkRanges.count) 条")) {
                    sheet = .localNetwork
                }
                CalmDivider(inset: 44)
                RuleActionRow(title: String(localized: "内网域名"), subtitle: String(localized: "公司或私有域名后缀直连"), icon: "building.2", value: IntranetDomainList.countText(user: intranetDomains)) {
                    sheet = .intranet
                }
            }
            .surface()
        }
    }

    private func ownRuleSetsSection(_ own: [RuleSetRow]) -> some View {
        let filtered = own.filter { matchesQuery($0.title, $0.name, $0.target, Self.targetText($0.target), $0.help) }
        return Group {
            if !isSearching || !filtered.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        modeHeader(String(localized: "我的规则集")).id("rule-sets")
                        if !own.isEmpty {
                            Text("\(filtered.count) 个")
                                .font(.system(size: 11))
                                .foregroundStyle(.tertiary)
                                .monospacedDigit()
                        }
                    }
                    .padding(.horizontal, 4)

                    if filtered.isEmpty {
                        RuleActionRow(title: String(localized: "添加远程规则集…"), subtitle: String(localized: "支持 mihomo / Surge / Clash 规则集 URL"), icon: "tray.and.arrow.down") {
                            sheet = .addRuleSet
                        }
                        .surface()
                    } else {
                        VStack(spacing: 0) {
                            ForEach(Array(filtered.enumerated()), id: \.element.id) { index, row in
                                if index > 0 { CalmDivider(inset: 12) }
                                ruleSetRow(row, ownPosition: own.firstIndex(where: { $0.id == row.id }), ownCount: own.count)
                            }
                        }
                        .surface()
                        // 添加… under its list (UX4).
                        if controller.canEditPolicies {
                            Button("添加…") { sheet = .addRuleSet }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                        }
                    }
                }
            }
        }
    }

    private func builtinRuleSetsCard(_ builtin: [RuleSetRow], failed: [RuleSetRow]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text("内置规则集")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(.secondary)
                Text("\(builtin.count) 个")
                    .font(.system(size: 11))
                    .foregroundStyle(.tertiary)
                    .monospacedDigit()
                // Updating them all is the toolbar's ↻.
                Spacer(minLength: 8)
            }
            .padding(.horizontal, 4)

            VStack(spacing: 0) {
                ForEach(Array(builtin.enumerated()), id: \.element.id) { index, row in
                    if index > 0 { CalmDivider(inset: 12) }
                    ruleSetRow(row, ownPosition: nil, ownCount: 0)
                }
            }
            .surface()
            // The section says once, in its footer, what failed, with 重试 beside it (UX4).
            if !failed.isEmpty {
                HStack(spacing: 8) {
                    Text("\(failed.count) 个无法更新")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                    Button("重试") { retry(failed.map(\.name)) }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(sets.isUpdating || !connected)
                }
                .padding(.horizontal, 4)
            }
            Color.clear.frame(height: 0).id("rule-sets-end")
        }
    }

    private var missingDefaultSetsCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            modeHeader(String(localized: "规则集")).padding(.horizontal, 4)
            HStack(spacing: 12) {
                RuleRowIcon(systemName: "arrow.uturn.backward.circle")
                Text("没有找到默认规则集").font(.system(size: 13)).foregroundStyle(.secondary)
                Spacer()
                Button("恢复默认规则…") { askReset = true }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
            }
            .padding(.horizontal, 12)
            .frame(minHeight: 46)
            .surface()
        }
    }

    /// Search-mode subset of built-in rules.
    @ViewBuilder private func builtinRulesSection(_ document: RulesDocument, policies: [AppPolicy], builtin: [RuleSetRow]) -> some View {
        let filtered = builtin.filter { matchesQuery($0.title, $0.name, $0.target, Self.targetText($0.target), $0.help) }
        if !filtered.isEmpty {
            builtinRuleSetsCard(filtered, failed: [])
        }
    }

    private func modeHeader(_ title: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(title)
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(.secondary)
            if let help = controller.outboundMode.rulesBadgeHelp {
                StatusBadge(word: String(localized: "不生效"), help: help).font(.subheadline).fontWeight(.regular)
            }
        }
    }

    // MARK: Row Views

    private static func targetText(_ target: String) -> String {
        switch target {
        case RoutingRules.direct: return String(localized: "直连")
        case RoutingRules.reject: return String(localized: "拦截")
        default: return ProxyTypeLabel.displayName(target)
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
                    VStack(alignment: .leading, spacing: 4) {
                        Text(Self.cleanMatchValue(rule))
                            .font(.system(size: 13))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Text(RuleTypeWord.word(for: rule.type))
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    .help([rule.note, rule.line].compactMap { $0 }.joined(separator: "\n"))
                case let .raw(text), let .blank(text):
                    let summary = RawRuleSummary(line: text)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(summary?.match ?? text)
                            .font(summary == nil ? .system(.callout, design: .monospaced) : .system(size: 13))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Text(RuleTypeWord.word(for: Self.rawRuleType(text)))
                            .font(.system(size: 11))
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
                    StatusBadge(word: String(localized: "被内置规则接管"), help: String(localized: "本地网络的流量由内置规则直连，这条规则不会生效"))
                } else if BuiltinDirect.isShadowedByIntranet(rule, user: intranetDomains) {
                    StatusBadge(word: String(localized: "被内置规则接管"), help: String(localized: "内网域名由内置规则直连，这条规则只对严格模式的应用生效"))
                }
                targetPicker(rule.target, label: String(localized: "\(rule.matchText) 的目标")) { target in
                    if let changed = rule.with(target: target) { commit { $0.replaceCustom(at: row.id, with: changed) } }
                }
            case let .raw(text):
                if let summary = RawRuleSummary(line: text) {
                    Text(Self.targetText(summary.target))
                        .font(.system(size: 13))
                        .foregroundStyle(Self.targetColor(summary.target))
                        .padding(.trailing, 12)
                }
            case .blank:
                EmptyView()
            }
        }
        .padding(.horizontal, 12)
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

    /// Each service group's searchable tooltip, from the rule sets pointed at it: the services they name (流媒体: YouTube ·
    /// Netflix …), or, when the only set is the group's own namesake, how many rules route there.
    private func serviceScopes(_ document: RulesDocument) -> [String: String] {
        var byTarget: [String: [RulesDocument.RuleSetLine]] = [:]
        for set in document.ruleSets { byTarget[set.target, default: []].append(set) }
        return byTarget.compactMapValues { lines in
            guard let target = (lines.first?.target).map(ProxyTypeLabel.displayName) else { return nil }
            let names = lines.compactMap { DefaultProfile.ruleSetTitles[$0.name] ?? $0.name }
                .filter { !$0.contains("IP") && !$0.hasPrefix(target) && !target.hasPrefix($0) }
            if !names.isEmpty { return names.joined(separator: " · ") }
            let count = lines.compactMap { sets.providers[$0.name]?.ruleCount }.reduce(0, +)
            return count > 0 ? String(localized: "\(count) 条规则", locale: AppLanguage.numbers) : nil
        }
    }

    private func ruleSetRowList(_ document: RulesDocument) -> [RuleSetRow] {
        guard document.hasDefault else { return [] }
        return RuleSetRow.make(sets: document.ruleSets, profile: controller.configuration.profile,
                               providers: sets.providers, errors: controller.ruleSetErrors)
    }

    @ViewBuilder private func ruleSetRow(_ row: RuleSetRow, ownPosition: Int?, ownCount: Int) -> some View {
        let trailing = HStack(spacing: 8) {
            if let problem, problem.owner == .ruleSet(name: row.name) {
                invalidBadge(problem.message)
            } else if let status = row.problemHelp {
                StatusBadge(word: row.word, help: status)
            } else if let word = row.skippedWord, let note = row.skippedNote {
                StatusBadge(word: word, help: note)
            }
            targetPicker(row.target, label: String(localized: "\(row.title) 的目标")) { target in commit { $0.setRuleSetTarget(name: row.name, to: target) } }
        }
        // One grey fact under the title, the count; the set's own name and its age are the tooltip (MW1: no `·` or comma chains).
        let titleBlock = VStack(alignment: .leading, spacing: 4) {
            Text(row.title)
                .font(.system(size: 13))
                .foregroundStyle(.primary)
                .lineLimit(1)
            if let count = row.countText {
                Text(count)
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
                    .lineLimit(1)
            }
        }
        .help([ownPosition == nil && row.title != row.name ? row.name : nil, row.help].compactMap { $0 }.joined(separator: "\n"))

        if let position = ownPosition {
            let edit = { sheet = .editRuleSet(row.name) }
            HStack(spacing: 12) {
                titleBlock
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentShape(Rectangle())
                    .onTapGesture(count: 2, perform: edit)
                trailing
            }
            .padding(.horizontal, 12)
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
            .padding(.horizontal, 12)
            .frame(minHeight: 48)
            .accessibilityElement(children: .contain)
        }
    }

    private func invalidBadge(_ message: String) -> some View {
        StatusBadge(word: String(localized: "无效"), help: message)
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
        // 拦截 is a target like the others, not a warning (MW1).
        case RoutingRules.reject: return .primary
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
                HStack(spacing: 4) {
                    Text(targetState.targets(visible: pageIsActive).closedLabel(for: target))
                        .font(.system(size: 13))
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
                TextField(String(localized: "规则|one", defaultValue: "规则"), text: $text, axis: .vertical)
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
