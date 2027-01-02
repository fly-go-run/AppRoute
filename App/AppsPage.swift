import AppKit
import SwiftUI
import UniformTypeIdentifiers

/// Caches `AppList.sections` across the list column, detail column, divider drags, and selection changes within a frame.
@MainActor
final class AppSectionsCache {
    private struct Key: Equatable {
        var flowsID: ObjectIdentifier
        var appsVersion: UInt64
        var policies: [AppPolicy]
        var pending: [AppIdentity]
        var missingTargets: [String]
        var query: String
        var sort: AppList.Sort
    }

    private var lastKey: Key?
    private var cached: AppList.Sections?

    func sections(flows: FlowStore, controller: ProxyController, nav: NavigationModel) -> AppList.Sections {
        let key = Key(flowsID: ObjectIdentifier(flows), appsVersion: flows.appsVersion,
                      policies: controller.configuration.policies, pending: nav.pendingApps,
                      missingTargets: controller.missingTargets, query: nav.appsQuery, sort: nav.appsSort)
        if lastKey == key, let cached { return cached }
        let computed = AppList.sections(stats: flows.apps, policies: key.policies, pending: key.pending,
                                        missingTargets: key.missingTargets, query: key.query, sort: key.sort)
        lastKey = key
        cached = computed
        return computed
    }
}

/// The app the detail column shows: the selected one, the first until the user picks another.
@MainActor private func selectedEntry(_ sections: AppList.Sections, _ nav: NavigationModel) -> AppEntry? {
    sections.selected(id: nav.selectedApp)
}

/// 跟随默认 on a path entry removes its pattern, which is gone for good, so the window asks first (`nav.pathDeletion`); every other
/// choice, and 跟随默认 on an entry that has no policy yet, goes straight through.
@MainActor private func choose(_ choice: AppChoice, for entry: AppEntry, _ controller: ProxyController, _ nav: NavigationModel) {
    if choice == .followRules, entry.policy != nil, let pattern = entry.identity.pathPattern {
        nav.pathDeletion = .init(pattern: pattern, name: entry.name)
        return
    }
    controller.choose(choice, for: entry)
}

private extension ProxyController {
    func choose(_ choice: AppChoice, for entry: AppEntry) {
        setPolicies(PolicyEdit.policies(configuration.policies, choosing: choice, for: entry,
                                        defaultTarget: CoreDefaults.selectGroup))
    }

    func setProxyTarget(_ target: String, for entry: AppEntry) {
        setPolicies(PolicyEdit.policies(configuration.policies, proxyTarget: target, for: entry))
    }

    func setStrict(_ strict: Bool, for entry: AppEntry) {
        setPolicies(PolicyEdit.policies(configuration.policies, strict: strict, for: entry))
    }
}

/// + in the toolbar and dropping an .app from Finder: both add an app that has not connected yet. The + also offers a path
/// pattern (AP3) for tools that live outside an app bundle.
private struct AppAdding: ViewModifier {
    @Environment(NavigationModel.self) private var nav
    @EnvironmentObject private var controller: ProxyController
    @State private var addingPath = false
    let isActive: Bool

    func body(content: Content) -> some View {
        content
            // `.hidden` removes a kept page's item from the bar but not from the accessibility tree, hence the extra
            // `accessibilityHidden` on the items of every page.
            .toolbar {
                ToolbarItem {
                    Menu {
                        Button("添加应用…") { AppBundles.chooseFromDisk().forEach(add) }
                        Button("按路径添加…") { addingPath = true }
                    } label: {
                        Label("添加", systemImage: "plus")
                    } primaryAction: {
                        // One click still adds an app; the arrow offers the other way.
                        AppBundles.chooseFromDisk().forEach(add)
                    }
                    .help("添加应用或按路径添加")
                    .accessibilityHidden(!isActive)
                }
                .hidden(!isActive)
            }
            // Design review (`--show add-app-path`): the list replaces the empty state a moment after launch, so wait for it.
            .task(id: isActive) {
                guard isActive, LaunchOptions.isFixture, LaunchOptions.show == "add-app-path" else { return }
                try? await Task.sleep(for: .seconds(1.5))
                addingPath = true
            }
            .sheet(isPresented: $addingPath) {
                PathPatternSheet(editing: nil,
                                 existing: AppList.pathPatterns(policies: controller.configuration.policies, pending: nav.pendingApps))
            }
            .dropDestination(for: URL.self) { urls, _ in
                // A configuration file dropped here (MIG1) is for the import sheet, not an app.
                if ConfigurationImportInbox.shared.receive(urls) { return true }
                let added = urls.compactMap(AppBundles.identity(forBundleAt:))
                added.forEach(nav.addApp)
                return !added.isEmpty
            }
    }

    private func add(_ url: URL) {
        if let identity = AppBundles.identity(forBundleAt: url) { nav.addApp(identity) }
    }
}

/// Reads an .app from disk into the identity the list and the policy use.
@MainActor
enum AppBundles {
    static func chooseFromDisk() -> [URL] {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.applicationBundle]
        panel.allowsMultipleSelection = true
        panel.canChooseDirectories = false
        panel.directoryURL = URL(fileURLWithPath: "/Applications", isDirectory: true)
        panel.prompt = String(localized: "添加")
        return panel.runModal() == .OK ? panel.urls : []
    }

    static func identity(forBundleAt url: URL) -> AppIdentity? {
        guard url.pathExtension == "app", let bundle = Bundle(url: url) else { return nil }
        // The name is the file name, as for apps seen in flows, so the entry does not rename itself later.
        let name = url.deletingPathExtension().lastPathComponent
        return AppIdentity(bundlePath: url.path, bundleIdentifier: bundle.bundleIdentifier, name: name,
                           executablePath: bundle.executableURL?.path)
    }
}

/// 应用, list column: apps with a policy, then every other app that opened connections.
struct AppsList: View {
    @Environment(NavigationModel.self) private var nav
    @EnvironmentObject private var controller: ProxyController
    @Environment(\.pageIsActive) private var pageIsActive
    @Environment(TargetState.self) private var targetState
    @State private var windowVisible = true
    @State private var visibility = WindowVisibilityFlag()
    @State private var showSystemProcesses = false
    /// Entries whose app is gone, looked up when the page shows, its policies change or Rabbo comes to the front, never per row.
    @State private var notInstalled: Set<String> = []
    let isActive: Bool
    let sections: AppList.Sections

    var body: some View {
        let selected = selectedEntry(sections, nav)?.id
        let isSearching = !nav.appsQuery.trimmingCharacters(in: .whitespaces).isEmpty
        let selectedInSystem = selected.map { id in sections.system.contains { $0.id == id } } ?? false
        let showsSystem = showSystemProcesses || isSearching || selectedInSystem
        List(selection: Binding<String?>(get: { selected }, set: { nav.selectedApp = $0 })) {
            if !sections.configured.isEmpty {
                Section {
                    ForEach(sections.configured) { row($0) }
                } header: { SectionHeader(String(localized: "已设置"), style: .column) }
                .listSectionSeparator(.hidden)
            }
            if !sections.others.isEmpty {
                Section {
                    ForEach(sections.others) { row($0) }
                } header: { SectionHeader(String(localized: "其他应用"), style: .column) }
                .listSectionSeparator(.hidden)
            }
            if !sections.system.isEmpty {
                Section {
                    if showsSystem {
                        ForEach(sections.system) { row($0) }
                    }
                } header: {
                    Button {
                        withAnimation(.easeInOut(duration: 0.15)) { showSystemProcesses.toggle() }
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "chevron.right")
                                .font(.system(size: 9, weight: .semibold))
                                .foregroundStyle(.secondary)
                                .rotationEffect(.degrees(showsSystem ? 90 : 0))
                                .frame(width: 10)
                                .accessibilityHidden(true)
                            Text("系统进程")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.secondary)
                            Spacer(minLength: 8)
                            Text("\(sections.system.count)")
                                .font(.subheadline)
                                .foregroundStyle(.tertiary)
                                .monospacedDigit()
                        }
                        .padding(.top, 8)
                        .padding(.bottom, 4)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("系统进程，\(sections.system.count) 个")
                    .accessibilityValue(showsSystem ? "已展开" : "已折叠")
                }
                .listSectionSeparator(.hidden)
            }
        }
        .listStyle(.inset)
        .scrollContentBackground(.hidden)
        .background(CalmTheme.canvas)
        .listSectionSeparator(.hidden)
        .headersScrollWithRows()
        .overlay {
            if sections.isEmpty { ContentUnavailableView.search(text: nav.appsQuery) }
        }
        .toolbar {
            ToolbarItem {
                Menu {
                    Picker("排序", selection: Bindable(nav).appsSort) {
                        ForEach(AppList.Sort.allCases) { Text($0.label).tag($0) }
                    }
                } label: { Label("排序", systemImage: "arrow.up.arrow.down") }
                .help("应用排序")
                .accessibilityHidden(!isActive)
            }
            .hidden(!isActive)
        }
        .modifier(AppAdding(isActive: isActive))
        .trackingWindowVisibility($windowVisible, flag: visibility)
        // Runs only while the proxy is connected, this page is on screen and its window is visible: it feeds the 使用 menu.
        .task(id: pollGate) {
            guard pollGate.isOpen else { return }
            let visibility = visibility
            await targetState.poll(api: controller.controllerAPI, isHidden: { visibility.isHidden },
                                   waitUntilVisible: { await visibility.waitUntilVisible() })
        }
        .onAppear(perform: applyRequestedSelection)
        .onChange(of: sections.all.map(\.id), initial: true) {
            // Pin the initial object once; later traffic or sorting must never change the editing target.
            applyRequestedSelection()
        }
        .onChange(of: InstalledKey(shown: isActive && windowVisible, apps: sections.configured.map(\.id)), initial: true) { findNotInstalled() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in findNotInstalled() }
    }

    private struct InstalledKey: Equatable {
        var shown: Bool
        var apps: [String]
    }

    private func findNotInstalled() {
        guard isActive, windowVisible else { return }
        let gone = sections.configured.filter { entry in
            // A sample's apps are not this Mac's.
            if LaunchOptions.isFixture { return SampleConfiguration.notInstalled.contains(entry.identity.bundleIdentifier ?? "") }
            return entry.isNotInstalled(fileExists: FileManager.default.fileExists(atPath:),
                                        locate: { NSWorkspace.shared.urlForApplication(withBundleIdentifier: $0)?.path })
        }
        let ids = Set(gone.map(\.id))
        if ids != notInstalled { notInstalled = ids }
    }

    private var pollGate: PollGate {
        PollGate(active: isActive, connected: controller.isConnected(visible: pageIsActive), windowVisible: windowVisible)
    }

    /// One line: the icon, the name (with the strict lock), and on the trailing side one grey word, the policy; a badge takes its
    /// place where there is one. Nothing for an app without a policy.
    private func row(_ entry: AppEntry) -> some View {
        HStack(spacing: 8) {
            AppIconView(kind: entry.identity.kind, size: 22)
            Text(entry.name)
                .lineLimit(1)
                .truncationMode(.middle)
                // The name and the word share the row: a badge or a short word is whole and the name is shortened, two long ones get half each.
                .layoutPriority(1)
            if entry.isStrict {
                Image(systemName: "lock.fill")
                    .imageScale(.small)
                    .foregroundStyle(.secondary)
                    .accessibilityLabel("严格模式")
            }
            Spacer(minLength: 8)
            if notInstalled.contains(entry.id) {
                StatusBadge(word: String(localized: "未安装"), help: AppEntry.notInstalledNote)
                    .lineLimit(1)
                    .fixedSize()
            } else if entry.targetMissing {
                StatusBadge(word: String(localized: "目标已失效"), help: entry.missingTargetNote ?? "", blocksTraffic: entry.missingTargetBlocks)
                    .lineLimit(1)
                    .fixedSize()
            } else if controller.isConnected(visible: pageIsActive),
                      let warning = entry.strictDirectWarning(directGroups: targetState.directGroups(visible: pageIsActive)) {
                // The same badge as on the detail's 使用 row; `nodes` keeps the last answer of the core after it stops.
                StatusBadge(word: String(localized: "当前直连"), help: warning, blocksTraffic: true)
                    .lineLimit(1)
                    .fixedSize()
            } else if let word = entry.listWord(targetState.targets(visible: pageIsActive)) {
                // 拦截 is a policy, not a measurement: grey like the others (taste §2, MW1).
                Text(word)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .layoutPriority(1)
            }
        }
        .padding(.vertical, 4)
        .listRowSeparator(.hidden)
        // The bundle id or path is for whoever looks for it.
        .help(entry.identity.subtitle)
        .tag(entry.id)
        .contextMenu {
            if entry.canSetPolicy && controller.canEditPolicies {
                ForEach(entry.choices, id: \.self) { choice in
                    Button(choice.label) { choose(choice, for: entry, controller, nav) }
                }
            }
            if controller.canEditPolicies, let offer = AppList.pathOffer(for: entry.identity, in: controller.configuration.policies) {
                if entry.canSetPolicy { Divider() }
                Button(offer.title) { nav.showPathSheet(offer) }
            }
            if let pattern = entry.identity.pathPattern, controller.canEditPolicies {
                Divider()
                Button("编辑路径…") {
                    nav.selectedApp = entry.id
                    nav.editsPathEntry = true
                }
                Button("删除…", role: .destructive) { nav.pathDeletion = .init(pattern: pattern, name: entry.name) }
            }
        }
    }

    /// `--select <name>` (design review): matches an app by name or id, once. The list fills in steps (policies, then the
    /// sample's traffic names the apps), so a requested app not listed yet is waited for instead of settling on the first row.
    private func applyRequestedSelection() {
        guard nav.selectedApp == nil, nav.appsQuery.isEmpty else { return }
        let entries = sections.all
        if let raw = LaunchOptions.select {
            let wanted = raw.lowercased()
            if let match = entries.first(where: { $0.name.lowercased() == wanted || $0.id.lowercased() == wanted }) {
                nav.selectedApp = match.id
            }
            return
        }
        nav.selectedApp = entries.first?.id
    }
}

/// Shown instead of the list when no app has connected yet and none has a policy.
struct AppsEmptyState: View {
    @EnvironmentObject private var controller: ProxyController
    let isActive: Bool

    var body: some View {
        Group {
            if controller.needsNodes {
                // First use: the switch is disabled until there is a node, so say that instead of 打开 Rabbo.
                NoNodesView()
            } else {
                ContentUnavailableView("还没有联网的应用", systemImage: "square.grid.2x2")
            }
        }
        .modifier(AppAdding(isActive: isActive))
    }
}

/// What the detail column's live poll depends on; a new app restarts it so its flows are fetched at once.
private struct LivePollKey: Hashable {
    var gate: PollGate
    var app: String
}

/// 应用, detail column: how the selected app connects, its processes and latest connections.
struct AppDetailColumn: View {
    @EnvironmentObject private var flows: FlowStore
    @Environment(NavigationModel.self) private var nav
    @EnvironmentObject private var controller: ProxyController
    @Environment(\.pageIsActive) private var pageIsActive
    @Environment(TargetState.self) private var targetState
    /// Live chains for the latest connections, polled like 连接 does: only while this column is on screen and the proxy runs.
    @StateObject private var live = LiveConnectionsStore()
    @State private var windowVisible = true
    @State private var visibility = WindowVisibilityFlag()
    let isActive: Bool
    let entry: AppEntry?
    let sectionsCache: AppSectionsCache

    var body: some View {
        if let entry {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    // The title: icon and name, no card of its own (MW1). The bundle id or path is for whoever looks for it: the
                    // tooltip and 拷贝 Bundle ID (IA §1); the number of connections is on 全部连接, the one way to them.
                    HStack(spacing: 8) {
                        AppIconView(kind: entry.identity.kind, size: 32)
                        Text(entry.name)
                            .font(.system(size: 15, weight: .semibold))
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    .padding(.horizontal, 4)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentShape(Rectangle())
                    .help(entry.identity.subtitle)
                    .contextMenu {
                        if let bundleID = entry.identity.bundleIdentifier {
                            Button("拷贝 Bundle ID") {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(bundleID, forType: .string)
                            }
                        }
                    }
                    // Native selectable text and its accessibility context must belong to this app. Only the header
                    // carries it: giving the whole column the identity rebuilt every control on each click (PERF1).
                    .id(entry.id)

                    if entry.canSetPolicy && controller.canEditPolicies {
                        connectionCard(entry)
                    }

                    if let app = entry.stat {
                        if entry.showsProcesses {
                            VStack(alignment: .leading, spacing: 8) {
                                Text(String(localized: "进程|many", defaultValue: "进程"))
                                    .font(.system(size: 11, weight: .semibold))
                                    .foregroundStyle(.secondary)
                                    .padding(.leading, 4)
                                VStack(spacing: 0) {
                                    ForEach(Array(app.processList.enumerated()), id: \.element.name) { index, process in
                                        if index > 0 { CalmDivider(inset: 12) }
                                        HStack(spacing: 8) {
                                            Text(process.name)
                                                .font(.system(size: 13))
                                                .lineLimit(1)
                                                .truncationMode(.middle)
                                            Spacer(minLength: 8)
                                            Text("\(process.flows) 条连接")
                                                .monospacedDigit()
                                                .foregroundStyle(.secondary)
                                        }
                                        .padding(.horizontal, 12)
                                        .frame(minHeight: 40)
                                        .contentShape(Rectangle())
                                        .contextMenu {
                                            // AP4: a tool among the processes (the ones a path entry collects) can be set by its path.
                                            if controller.canEditPolicies,
                                               let identity = app.processIdentities[process.name],
                                               let offer = AppList.pathOffer(for: identity, in: controller.configuration.policies),
                                               !offer.edits(pattern: entry.identity.pathPattern) {
                                                Button(offer.title) { nav.showPathSheet(offer) }
                                            }
                                        }
                                    }
                                }
                                .surface()
                            }
                        }

                        let recent = ConnectionRows.recentRows(of: app, updates: flows.updates, snapshot: live.snapshot)
                        VStack(alignment: .leading, spacing: 8) {
                            Text("最近连接")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(.secondary)
                                .padding(.leading, 4)
                            VStack(spacing: 0) {
                                ForEach(Array(recent.enumerated()), id: \.element.id) { index, row in
                                    if index > 0 { CalmDivider(inset: 12) }
                                    let target = row.target
                                    HStack(spacing: 8) {
                                        // As the 连接 table writes it: the text face with even digits, an address in grey.
                                        Text(target.text)
                                            .font(.system(size: 13))
                                            .monospacedDigit()
                                            .foregroundStyle(target.isHostname ? .primary : .secondary)
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                        Spacer(minLength: 8)
                                        OutcomeText(outcome: row.outcome)
                                    }
                                    .padding(.horizontal, 12)
                                    .frame(minHeight: 40)
                                }
                                if !recent.isEmpty { CalmDivider(inset: 12) }
                                ChevronRow(value: app.flows > 0 ? "\(app.flows)" : nil, inset: 12, minHeight: 40,
                                           action: { nav.showConnections(for: app.identity, policies: controller.configuration.policies) }) {
                                    Text("全部连接").font(.system(size: 13))
                                }
                            }
                            .surface()
                        }
                    }
                }
                .frame(maxWidth: 740, alignment: .leading)
                .padding(.horizontal, 20)
                .padding(.vertical, 20)
                .frame(maxWidth: .infinity)
            }
            .background(CalmTheme.canvas)
            .scrollBounceBehavior(.basedOnSize)
            .frame(minWidth: 320)
            .sheet(isPresented: Bindable(nav).editsPathEntry) {
                if let pattern = entry.identity.pathPattern {
                    PathPatternSheet(editing: (pattern, entry.name),
                                     existing: AppList.pathPatterns(policies: controller.configuration.policies, pending: nav.pendingApps,
                                                                    excluding: pattern))
                }
            }
            .trackingWindowVisibility($windowVisible, flag: visibility)
            .task(id: LivePollKey(gate: pollGate, app: entry.id)) {
                let gate = pollGate
                if gate.clearsLive { live.clear(); return }
                guard gate.isOpen else { return }
                let visibility = visibility
                let cache = sectionsCache
                await live.poll(api: controller.controllerAPI, records: {
                    selectedEntry(cache.sections(flows: flows, controller: controller, nav: nav), nav)?.stat?.recent.map(\.record) ?? []
                }, isHidden: { visibility.isHidden }, waitUntilVisible: { await visibility.waitUntilVisible() })
            }
        } else {
            ContentUnavailableView("未选择应用", systemImage: "square.grid.2x2")
        }
    }

    private var pollGate: PollGate {
        PollGate(active: isActive, connected: controller.isConnected(visible: pageIsActive), windowVisible: windowVisible)
    }

    private func connectionCard(_ entry: AppEntry) -> some View {
        VStack(spacing: 0) {
            if let pattern = entry.identity.pathPattern {
                ChevronRow(inset: 12, minHeight: 44, action: { nav.editsPathEntry = true }, trailing: {
                    Text(pattern).font(.system(size: 13)).monospacedDigit().foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }, label: { Text("路径").font(.system(size: 13)) })
                .help(pattern)
                CalmDivider(inset: 12)
            }

            HStack(spacing: 12) {
                Text("联网方式").font(.system(size: 13))
                Spacer(minLength: 8)
                NeutralSegmentedControl(
                    segments: entry.choices.map { .init(value: $0, label: $0.label, help: $0 == .followRules ? controller.outboundMode.followDefaultHelp : nil) },
                    selection: Binding(get: { entry.choice }, set: { choose($0, for: entry, controller, nav) }),
                    accessibilityLabel: String(localized: "联网方式"), fillsWidth: false)
            }
            .padding(.horizontal, 12)
            .frame(minHeight: 48)

            if entry.isProtectedClient && entry.choice == .followRules {
                CalmDivider(inset: 12)
                HStack(spacing: 8) {
                    Text("隧道连接").font(.system(size: 13))
                    Spacer(minLength: 8)
                    StatusBadge(word: String(localized: "受保护"), help: FlowOutcome.protectedClientDetail)
                }
                .padding(.horizontal, 12)
                .frame(minHeight: 44)
            }

            if let target = entry.proxyTarget {
                let menu = targetState.targets(visible: pageIsActive).menuSections(including: target)
                let emptyGroups = Set(controller.groupIssues)
                let issue = entry.targetMissing ? ProxyTargets.TargetIssue.missing : targetState.targets(visible: pageIsActive).targetIssue(for: target, emptyGroups: emptyGroups)
                CalmDivider(inset: 12)
                HStack(spacing: 8) {
                    Text("使用").font(.system(size: 13))
                    Spacer(minLength: 8)
                    if let issue {
                        StatusBadge(word: issue.word, help: entry.missingTargetNote ?? targetState.targets(visible: pageIsActive).targetNote(for: target, emptyGroups: emptyGroups) ?? issue.word,
                                    blocksTraffic: entry.targetMissing ? entry.missingTargetBlocks : true)
                    } else if controller.isConnected(visible: pageIsActive),
                              let warning = entry.strictDirectWarning(directGroups: targetState.directGroups(visible: pageIsActive)) {
                        StatusBadge(word: String(localized: "当前直连"), help: warning, blocksTraffic: true)
                    } else if entry.identity.isBrowser {
                        StatusBadge(word: AppIdentity.browserFixedProxyBadge, help: AppIdentity.browserFixedProxyHelp)
                    }
                    Menu {
                        Picker("使用", selection: Binding(get: { target }, set: { controller.setProxyTarget($0, for: entry) })) {
                            Section { ForEach(menu.top) { Text($0.label).tag($0.name) } }
                            if !menu.services.isEmpty {
                                Section { ForEach(menu.services) { Text($0.label).tag($0.name) } }
                            }
                            if !menu.regions.isEmpty {
                                Section("地区") { ForEach(menu.regions) { Text($0.label).tag($0.name) } }
                            }
                            if !menu.nodes.isEmpty {
                                Section("单个节点") { ForEach(menu.nodes) { Text(NodeFlag.prefixed($0.label)).tag($0.name) } }
                            }
                        }
                        .pickerStyle(.inline)
                        .labelsHidden()
                    } label: {
                        BorderedMenuLabel(title: menu.label(of: target))
                    }
                    .menuStyle(.button)
                    .buttonStyle(.plain)
                    .menuIndicator(.hidden)
                    .focusable()
                    .contentShape(.focusEffect, Capsule())
                    .fixedSize()
                    .accessibilityLabel("使用")
                    .help(targetState.targets(visible: pageIsActive).currentNodeHelp(for: target) ?? "")
                }
                .padding(.horizontal, 12)
                .frame(minHeight: 46)

                if !entry.targetMissing {
                    CalmDivider(inset: 12)
                    HStack(alignment: .center, spacing: 12) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("严格模式").font(.system(size: 13))
                            Text(ChainRules.strictModeExplanation(isStrict: entry.isStrict, targetIsChained: controller.chainEntries[target] != nil))
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        }
                        Spacer(minLength: 8)
                        Toggle("严格模式", isOn: Binding(get: { entry.isStrict }, set: { controller.setStrict($0, for: entry) }))
                            .labelsHidden()
                            .toggleStyle(.switch)
                            .controlSize(.small)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 12)
                }
            }
        }
        .surface()
    }
}

/// The closed state of a menu that sets a value: the chosen name and the small up-down chevron in a hairline capsule.
struct BorderedMenuLabel: View {
    let title: String

    var body: some View {
        HStack(spacing: 5) {
            Text(title).lineLimit(1)
            Image(systemName: "chevron.up.chevron.down").font(.system(size: 8, weight: .semibold)).foregroundStyle(.secondary)
        }
        .padding(.horizontal, 10)
        .frame(height: 24)
        .background(Capsule().fill(Color(nsColor: .controlBackgroundColor)))
        .overlay(Capsule().strokeBorder(Color(nsColor: .separatorColor), lineWidth: 0.5))
        .contentShape(Capsule())
    }
}
