import SwiftUI

/// Opens the add-nodes sheet: a paste to start from (the sheet parses it into rows), or a node whose link is replaced.
struct AddNodesRequest: Identifiable {
    let id = UUID()
    var prefill: String?
    var replacing: String?
}

/// Opens the node form (AN2): a new node, or the manual node `editing`. `draft` is the fixture's way to open a form that is already filled.
struct NodeFormRequest: Identifiable {
    let id = UUID()
    var editing: String?
    var draft: NodeLinkForm.Draft?
}

/// Opens the subscription sheet: a new subscription, or the address and interval of an existing one.
struct SubscriptionSheetRequest: Identifiable, CustomStringConvertible, CustomDebugStringConvertible {
    let id = UUID()
    var editing: String?
    /// From a link (LNK1): the address (a secret, shown masked) and the name to suggest. Nothing is saved before 添加.
    var prefillAddress: String?
    var prefillName: String?
    var description: String { "SubscriptionSheetRequest(editing: \(editing != nil))" }
    var debugDescription: String { description }
}

/// Selection and queries that have to survive page switches and be set from other pages. `@Observable`, so a switch
/// updates only the views that read `page`; with an `ObservableObject` every page observing it was re-evaluated.
@MainActor @Observable
final class NavigationModel {
    /// The page shown; the last one is remembered for the next launch (not in a fixture run, which changes nothing stored).
    var page: Page = DefaultPage.resolve(explicit: LaunchOptions.page, stored: LaunchOptions.isFixture ? nil : UserDefaults.standard.string(forKey: DefaultPage.storageKey)) {
        didSet {
            // A view that a link asked for is a visit; leaving the page ends it.
            if page != .nodes { nodesStyleOverride = nil }
            guard !LaunchOptions.isFixture, page != oldValue else { return }
            UserDefaults.standard.set(page.rawValue, forKey: DefaultPage.storageKey)
        }
    }
    /// `AppEntry.id` of the selected app; nil means the first in the list.
    var selectedApp: String?
    var appsQuery = ""
    var connectionsQuery = ""
    /// Counts Return in the search field; 连接 runs 试算 on it when the text is a destination.
    var searchSubmitCount = 0
    var nodesQuery = ""
    var rulesQuery = ""
    enum RulesTab: Hashable { case services, custom, sets, modules }
    var rulesTab: RulesTab = switch LaunchOptions.show {
    case "rule-sets": .sets
    case "custom-rules" where LaunchOptions.isFixture: .custom
    case "rule-sets-end" where LaunchOptions.isFixture: .sets
    default: .services
    }

    /// The service group a row of 概览's 常用分流 opened: 按服务分流 brings that row into view and marks it, then clears this.
    var serviceRoutingFocus: String?

    /// 规则's 按服务分流, with `focus`'s row brought into view.
    func showServiceRouting(focus: String? = nil) {
        rulesQuery = ""
        rulesTab = .services
        serviceRoutingFocus = focus
        page = .rules
    }

    var appsSort = AppList.Sort(rawValue: UserDefaults.standard.string(forKey: "AppListSort") ?? "") ?? .name {
        didSet { UserDefaults.standard.set(appsSort.rawValue, forKey: "AppListSort") }
    }
    /// How 节点 shows the nodes: as tiles, or as the 全部节点 table; the last choice is remembered. Only the toolbar switch
    /// (`NodesStyleSwitch`) writes it, so adding a node or showing details never turns a tile page into a list for good.
    var nodesStyle: NodesStyle = NodesStyle.resolve(explicit: LaunchOptions.select == "全部节点" ? "table" : nil,
                                                    stored: LaunchOptions.isFixture ? nil : UserDefaults.standard.string(forKey: NodesStyle.storageKey)) {
        didSet {
            if oldValue != nodesStyle { nodesQuery = "" }
            guard !LaunchOptions.isFixture, nodesStyle != oldValue else { return }
            UserDefaults.standard.set(nodesStyle.rawValue, forKey: NodesStyle.storageKey)
        }
    }
    /// The view a link needs (显示详情: the table, 节点选择 from a group list: tiles) without touching the remembered `nodesStyle`;
    /// not stored, cleared when the owner leaves the page or picks a style.
    var nodesStyleOverride: NodesStyle? {
        // The query belongs to the view: kept when the view stays the same (the same style, or a group's members on screen).
        didSet { if nodesGroup == nil, (oldValue ?? nodesStyle) != effectiveNodesStyle { nodesQuery = "" } }
    }
    /// What 节点 shows now: the temporary view, else the remembered style.
    var effectiveNodesStyle: NodesStyle { nodesStyleOverride ?? nodesStyle }
    /// Whether the 全部节点 table is the visible view (its selection opens the inspector, so it is set only while it shows).
    var showsNodesTable: Bool { nodesGroup == nil && effectiveNodesStyle == .table }
    /// The group whose members 节点 shows instead of 节点选择's (自动选择, a group of the owner's); nil is the page itself.
    var nodesGroup: String? {
        // The query belongs to the view that was showing, as when each view owned its own.
        didSet { if oldValue != nodesGroup { nodesQuery = "" } }
    }
    /// 策略组…: the list of every group.
    var showsPolicyGroups = false
    /// 订阅…: the list of subscriptions with their actions (UX15).
    var showsSubscriptions = false
    /// 更新全部订阅's failure that no subscription row shows; an alert on 节点.
    var subscriptionUpdateFailure: String?
    /// The nodes selected in the 全部节点 table (by name); set after adding so the new ones are highlighted.
    var selectedNodes: Set<String> = LaunchOptions.selectNode.map { [$0] } ?? []
    /// The node shown in 节点's inspector across both 方块 and 全部节点.
    var inspectedNode: String? = LaunchOptions.selectNode
    /// Whether 节点's inspector is open; shared across 方块 and 全部节点 so switching styles preserves it.
    var showsNodeInspector = LaunchOptions.selectNode != nil
    /// 显示详情 asked for the selected node's inspector; the table takes it when it appears (it may not exist yet) and clears it.
    var opensNodeInspector = false
    var addNodes: AddNodesRequest?
    /// 添加节点… / 编辑…: the node form.
    var nodeForm: NodeFormRequest?
    var sourceNode: SourceNodeEdit?
    struct NodeRename: Identifiable { let id: String }
    var nodeRename: NodeRename?
    @ObservationIgnored private let clipboardTarget = ClipboardImportTarget()
    /// Link lines (LNK1) for the add sheet that is already open; the sheet takes them and clears this.
    var joiningLines: String?
    var subscriptionSheet: SubscriptionSheetRequest?
    /// The 事件记录 sheet (EV1): opened from 概览's 事件 card and from the 事件记录… menu command (`--show events` in a fixture run).
    var showsEvents = LaunchOptions.isFixture && LaunchOptions.show == "events"
    /// The preview of a Clash file waiting for the owner's 导入 (nothing is saved before it).
    var clashImport: ClashImportDraft?
    var connectionFilter: AppFilter?
    /// Why the extension did not apply the outbound mode picked on 节点与策略组 (an alert there); the control shows the mode in force.
    var outboundModeFailure: String?
    /// One of the sheets the main window presents is open.
    /// A change made by command that waits for a yes (AG1), once no other sheet is in the way.
    var agentQuestion: AgentConfirmation?
    var hasSheet: Bool { agentQuestion != nil || sourceNode != nil || nodeRename != nil || addNodes != nil || nodeForm != nil || subscriptionSheet != nil || clashImport != nil || showsEvents || pathSheet != nil }
    /// Apps added with + (or dropped) that have not connected and have no policy yet; they sit under 已设置
    /// with 跟随默认 until the owner picks something, and are not stored.
    private(set) var pendingApps: [AppIdentity] = []

    /// Adds an app the owner picked from disk and selects it.
    func addApp(_ identity: AppIdentity) {
        let id = identity.policyMatch.map(AppList.id(for:)) ?? identity.key
        if !pendingApps.contains(where: { $0.key == identity.key }) { pendingApps.append(identity) }
        showApp(id: id)
    }

    /// A path entry (AP3) edited: a pending one is replaced in place (the policy list is edited by the caller), and the entry stays
    /// selected under its new id.
    func replacePathEntry(old: String, pattern: String, name: String) {
        let identity = AppIdentity(pathPattern: pattern, name: name)
        if let index = pendingApps.firstIndex(where: { $0.pathPattern == old }) { pendingApps[index] = identity }
        showApp(id: AppList.id(for: .pathPattern(pattern: pattern)))
    }

    /// A path entry (AP3) the owner asked to delete; the window confirms before the policy and the row go.
    struct PathEntryDeletion: Equatable {
        var pattern: String
        var name: String
    }
    var pathDeletion: PathEntryDeletion?
    /// The edit sheet of the selected path entry is open.
    var editsPathEntry = false

    /// The path sheet opened from a process (AP4: 连接's row menu, 应用's list and 进程 rows). The window presents it, so every page
    /// can ask for it; adding or saving then shows the entry on 应用.
    struct PathSheetRequest: Identifiable {
        let id = UUID()
        var offer: AppList.PathOffer
    }
    var pathSheet: PathSheetRequest?

    func showPathSheet(_ offer: AppList.PathOffer) {
        pathSheet = PathSheetRequest(offer: offer)
    }

    /// A path entry (AP3) removed: its pending row goes too, or it would stay as an entry without a policy.
    func removePathEntry(pattern: String) {
        pendingApps.removeAll { $0.pathPattern == pattern }
        selectedApp = nil
    }

    func showApp(id: String) {
        appsQuery = ""
        selectedApp = id
        page = .apps
    }

    /// 连接 with a filter that 概览 built (a ribbon: app and exit; or the 已拦截 row).
    func showConnections(filter: AppFilter) {
        connectionFilter = filter
        page = .connections
    }

    /// A group's members. 节点选择 is the page itself and only tiles show it, so they show this once; the remembered style stays.
    func showGroup(_ name: String) {
        if name == CoreDefaults.selectGroup {
            nodesGroup = nil
            nodesStyleOverride = .tiles
        } else {
            // The override stays, so 返回 from the members goes back to the view they were opened from.
            nodesGroup = name
        }
        page = .nodes
    }

    /// 订阅… on 节点 (a problem's action, the empty states): the page, with the subscription list open.
    func showSubscriptions() {
        page = .nodes
        showsSubscriptions = true
    }

    /// 粘贴链接…: the add sheet over 节点 in whatever view it shows (from the 应用 page, the menu bar panel, or the toolbar).
    func showAddNodes(prefill: String? = nil) {
        page = .nodes
        addNodes = AddNodesRequest(prefill: prefill)
    }

    /// A paste the owner made on the 节点 page (Edit > Paste, ⌘V): its text opens the add sheet as rows. The pasteboard is read only
    /// through the paste command's providers, never by the app on its own.
    func receivePaste(_ providers: [NSItemProvider], canAddSubscription: Bool) {
        guard let provider = providers.first else { return }
        _ = provider.loadObject(ofClass: String.self) { text, _ in
            guard let text else { return }
            Task { @MainActor in self.showPasted(text, canAddSubscription: canAddSubscription) }
        }
    }

    /// Pasted text opens the add sheet; a lone subscription address opens the subscription sheet instead, as the owner meant it
    /// (when subscriptions can be edited, else the add sheet shows it as a failed row with 添加订阅…).
    func showPasted(_ text: String, canAddSubscription: Bool) {
        let lines = text.components(separatedBy: .newlines).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        if canAddSubscription, lines.count == 1, let address = SubscriptionEdit.recognizedURL(lines[0]) {
            subscriptionSheet = SubscriptionSheetRequest(prefillAddress: address)
        } else {
            showAddNodes(prefill: text)
        }
    }

    /// `+` → 粘贴链接…: a paste action started by the owner's click, whatever has the focus (a search field would take the
    /// responder chain's paste). `ClipboardImportTarget` is the responder it goes to.
    func addNodesFromClipboard(canAddSubscription: Bool) {
        clipboardTarget.canAddSubscription = canAddSubscription
        clipboardTarget.nav = self
        NSApp.sendAction(#selector(NSText.paste(_:)), to: clipboardTarget, from: nil)
    }

    /// 在连接中查看全部: switch to 连接 filtered by this app.
    func showConnections(for app: AppIdentity, policies: [AppPolicy]) {
        connectionFilter = AppList.connectionFilter(for: app, policies: policies)
        page = .connections
    }
}

/// 粘贴链接… from the menu bar panel, which lives outside the main window's environment: the request waits here until the
/// main window (opened for it if need be) takes it.
@MainActor
final class AddNodesLauncher: ObservableObject {
    static let shared = AddNodesLauncher()
    @Published var isRequested = false
}

/// Retained pages keep their last layout size while hidden. A sidebar animation or window resize should only lay out
/// the visible page, not all the cached tables, forms and inspectors alongside it.
struct KeptViewLayout: Layout {
    struct Cache {
        var sizes: [CGSize?]
    }

    func makeCache(subviews: Subviews) -> Cache {
        Cache(sizes: Array(repeating: nil, count: subviews.count))
    }

    func updateCache(_ cache: inout Cache, subviews: Subviews) {
        // Pages are inserted during warm-up. After that their order and identities stay fixed.
        if cache.sizes.count != subviews.count { cache = makeCache(subviews: subviews) }
    }

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout Cache) -> CGSize {
        proposal.replacingUnspecifiedDimensions()
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout Cache) {
        for (index, subview) in subviews.enumerated() {
            let size = subview[KeptViewActiveKey.self] ? bounds.size : (cache.sizes[index] ?? bounds.size)
            cache.sizes[index] = size
            subview.place(at: bounds.origin, anchor: .topLeading, proposal: ProposedViewSize(size))
        }
    }
}

private struct KeptViewActiveKey: LayoutValueKey {
    static let defaultValue = true
}

extension View {

    /// A page kept alive across sidebar switches, hidden and inert while another page is shown. It is moved off screen
    /// rather than made transparent: SwiftUI detaches the AppKit views of a fully transparent subtree and re-adds them
    /// (a forced layout and a redraw) when it returns, which cost about 55 ms per switch. Off screen it cannot be clicked and
    /// AppKit leaves it out of the Tab key-view loop; it is hidden from VoiceOver explicitly.
    func keptPage(isActive: Bool) -> some View {
        keptView(isActive: isActive)
            .environment(\.pageIsActive, isActive)
    }

    /// Also used for the retained views within one page, which inherit that page's activity environment.
    func keptView(isActive: Bool) -> some View {
        offset(x: isActive ? 0 : 20_000)
            .accessibilityHidden(!isActive)
            .layoutValue(key: KeptViewActiveKey.self, value: isActive)
    }
}

/// A kept page (or the kept detail of 节点) sits off screen, so a view in it that was first responder (a selected row, a
/// focused list) would keep taking arrows, space and ⌘C. Once the switch has laid out, focus is handed away from any view
/// outside the window.
@MainActor func dropFocusOffScreen() {
    Task { @MainActor in
        try? await Task.sleep(for: .milliseconds(30))
        for window in NSApp.windows {
            guard let view = window.firstResponder as? NSView, let content = window.contentView else { continue }
            if !view.convert(view.bounds, to: content).intersects(content.bounds) { window.makeFirstResponder(nil) }
        }
    }
}

private struct PageIsActiveKey: EnvironmentKey {
    static let defaultValue = true
}

extension EnvironmentValues {
    /// False inside a kept page that is not on screen: its views read the run state untracked (`ProxyController.isCoreServing(visible:)`).
    var pageIsActive: Bool {
        get { self[PageIsActiveKey.self] }
        set { self[PageIsActiveKey.self] = newValue }
    }
}

extension View {
    /// Section headers of a source-style list scroll away with the rows (Mail, Notes) instead of pinning under the toolbar, where
    /// AppKit draws a hairline below the pinned header. Only that one table property; the list's insets stay the system's.
    func headersScrollWithRows() -> some View { background(NonFloatingListHeaders()) }
}

private struct NonFloatingListHeaders: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView { NSView() }

    func updateNSView(_ view: NSView, context: Context) {
        // The scroll view is a sibling in the hosting tree and exists only after this pass.
        DispatchQueue.main.async { [weak view] in
            guard let view, let window = view.window, let content = window.contentView else { return }
            let mine = view.convert(view.bounds, to: nil)
            for scroll in Self.scrollViews(in: content) {
                guard let table = scroll.documentView as? NSTableView,
                      scroll.convert(scroll.bounds, to: nil).contains(NSPoint(x: mine.midX, y: mine.midY)) else { continue }
                if table.floatsGroupRows { table.floatsGroupRows = false }
            }
        }
    }

    private static func scrollViews(in view: NSView) -> [NSScrollView] {
        (view as? NSScrollView).map { [$0] } ?? view.subviews.flatMap(scrollViews(in:))
    }
}

/// The receiver of `+` → 粘贴链接…. macOS 15.4+ can alert when an app reads the pasteboard programmatically, except for access that is
/// user-originated and paste-related. A `paste:` action sent from the owner's click is both, so the read lives in the paste action
/// of a responder of its own; the text goes to the add sheet, or the sheet opens empty (with its PasteButton) when there is none.
@MainActor
final class ClipboardImportTarget: NSResponder {
    weak var nav: NavigationModel?
    var canAddSubscription = false

    @objc func paste(_ sender: Any?) {
        guard let nav else { return }
        if let text = NSPasteboard.general.string(forType: .string), !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            nav.showPasted(text, canAddSubscription: canAddSubscription)
        } else {
            nav.showAddNodes()
        }
    }
}
