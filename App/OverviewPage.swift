import SwiftUI

/// 概览: Apple Calm Studio dashboard — one breathing hero status card (with live sparkline & inline network check),
/// balanced two-column metric cards (today's traffic ring + active service routing snapshot), live per-exit traffic,
/// subscription quota bars, and recent events.
struct OverviewPage: View {
    let isActive: Bool

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var problems: ProblemCenter
    @Environment(NavigationModel.self) private var nav
    @Environment(\.colorScheme) private var scheme
    @State private var model = OverviewModel()
    @State private var check = NetworkCheck()
    @State private var windowVisible = true
    @State private var visibility = WindowVisibilityFlag()

    var body: some View {
        ScrollView {
            VStack(spacing: 16) { content }
                .frame(maxWidth: 820)
                .padding(.horizontal, 24)
                .padding(.vertical, 20)
                .frame(maxWidth: .infinity)
        }
        .background(CalmTheme.canvas(scheme))
        .scrollBounceBehavior(.basedOnSize)
        .background(WindowVisibility { visibility.set($0 || LaunchOptions.background); windowVisible = $0 })
        // A `--background` fixture window is placed off screen, which the system reports as not visible: review would never sample.
        .background { OverviewSampler(model: model, isActive: isActive, windowVisible: windowVisible || LaunchOptions.background, visibility: visibility) }
        .background { OverviewCheckDriver(check: check, isActive: isActive && (windowVisible || LaunchOptions.background)) }
        // The page is kept while another one shows: its item is hidden then, or it would sit in every page's toolbar.
        .toolbar {
            if !controller.needsNodes {
                ToolbarItem {
                    Button("检查网络") { check.start() }
                        .disabled(!isActive || check.isRunning)
                        .help("检查系统 DNS 和默认代理出口")
                        .accessibilityHidden(!isActive)
                }
                .hidden(!isActive)
            }
        }
    }

    @ViewBuilder private var content: some View {
        if controller.needsNodes {
            // Nothing to route through yet: one empty state with the two ways out.
            ContentUnavailableView {
                Label("还没有节点", systemImage: "network")
            } actions: {
                Button("添加订阅…") { nav.subscriptionSheet = SubscriptionSheetRequest() }
                    .buttonStyle(.borderedProminent)
                Button("添加节点…") { nav.showAddNodes() }
            }
            .controlSize(.large)
            .frame(maxWidth: .infinity, minHeight: 420)
        } else {
            let blocking = OverviewEvents.hasBlocking(problems.problems)
            OverviewHeroCard(model: model, check: check, isActive: isActive)
            // What blocks traffic is the first thing to see under the hero; a history of changes stays at the bottom.
            if blocking { OverviewEventsCard() }
            OverviewMetricsRow(isActive: isActive)
            OverviewNowCard(model: model, isActive: isActive)
            OverviewSubscriptionsCard()
            if !blocking { OverviewEventsCard() }
        }
    }
}

/// The state of 检查网络: pressed in the toolbar or hero card, shown inline until the page hides or the network changes.
@MainActor @Observable
private final class NetworkCheck {
    private(set) var isShown = false
    var checkID: UUID?
    var exitCheckID: UUID?
    var dns: OverviewDNSStatus?
    var exit: DelayState = .unknown

    var isRunning: Bool { (checkID != nil && dns == nil) || exit == .testing }

    func start() {
        isShown = true
        dns = nil
        exit = .unknown
        checkID = UUID()
        exitCheckID = checkID
    }

    func reset() {
        isShown = false
        checkID = nil
        exitCheckID = nil
        dns = nil
        exit = .unknown
    }
}

extension OverviewProbeExit {
    @MainActor fileprivate init(controller: ProxyController, nodes: NodeStore, isActive: Bool) {
        self.init(isOn: controller.isRoutingOn, isServing: controller.isCoreServing(visible: isActive),
                  mode: controller.outboundMode, groups: nodes.groups)
    }
}

/// Runs the checks `NetworkCheck.start` asks for, and ends them with the page or the network.
private struct OverviewCheckDriver: View {
    let check: NetworkCheck
    let isActive: Bool

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore

    var body: some View {
        let exit = OverviewProbeExit(controller: controller, nodes: nodes, isActive: isActive)
        let id = isActive ? check.checkID : nil
        let exitID = isActive ? check.exitCheckID : nil
        Color.clear.frame(width: 0, height: 0)
            .task(id: id) {
                guard let id else { return }
                let result = await OverviewDNSStatus.check(isFixture: LaunchOptions.isFixture)
                guard !Task.isCancelled, check.checkID == id else { return }
                check.dns = result
            }
            .task(id: exitID) {
                guard let exitID, case let .node(node) = exit else { return }
                check.exit = .testing
                let result = try? await controller.controllerAPI.delay(of: node)
                guard !Task.isCancelled, check.exitCheckID == exitID, exit == OverviewProbeExit(controller: controller, nodes: nodes, isActive: isActive) else { return }
                check.exit = result?.state ?? .failed
            }
            .onChange(of: exit) {
                check.exitCheckID = nil
                check.exit = .unknown
            }
            .onChange(of: isActive) {
                if !isActive { check.reset() }
            }
            .onChange(of: controller.sessionEvents.network) { check.reset() }
            .task {
                // Design review only (`--show network-check`): the press of 检查网络, once the page is up.
                guard LaunchOptions.isFixture, LaunchOptions.show == "network-check" else { return }
                try? await Task.sleep(for: .seconds(2))
                check.start()
            }
    }
}

/// A heading above a calm card, the way a grouped view names its sections.
struct OverviewSection<Content: View>: View {
    let title: String
    var help: String?
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(.system(size: 12.5, weight: .semibold))
                .foregroundStyle(.secondary)
                .padding(.leading, 4)
                .help(help ?? "")
            content
                .frame(maxWidth: .infinity, alignment: .leading)
                .surface()
        }
    }
}

// MARK: Sampling

/// Runs what the page does in the background: the sampling task and the exit card's group poll, both keyed on the one gate (page
/// selected, window visible, core serving), so they are cancelled the moment any of them stops being true. Not serving also clears
/// what was drawn, since it is not true any more.
private struct OverviewSampler: View {
    let model: OverviewModel
    let isActive: Bool
    let windowVisible: Bool
    let visibility: WindowVisibilityFlag

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var flows: FlowStore
    @EnvironmentObject private var nodes: NodeStore

    private var gate: OverviewGate {
        OverviewGate(active: isActive, visible: windowVisible, serving: controller.isCoreServing(visible: isActive))
    }

    var body: some View {
        Color.clear.frame(width: 0, height: 0)
            .task(id: gate) {
                let gate = gate
                guard gate.serving else { model.reset(); return }
                guard gate.isOpen else { return }
                let visibility = visibility
                await model.sample(api: controller.controllerAPI, isHidden: { visibility.isHidden },
                                   waitUntilVisible: { await visibility.waitUntilVisible() },
                                   recent: { flows.recent }, updates: { flows.updates }, apps: { flows.apps.map(\.identity) })
            }
            // The delay of the current node comes from the same group poll as 节点, run here only while this page shows.
            .task(id: gate) {
                guard gate.isOpen else { return }
                let visibility = visibility
                await nodes.poll(api: controller.controllerAPI, isHidden: { visibility.isHidden },
                                 waitUntilVisible: { await visibility.waitUntilVisible() })
            }
    }
}

// MARK: Hero Status Card

/// Breathing status hero card: natural-language status, active exit button, current network,
/// whisper-soft live throughput sparkline, and inline expandable network diagnosis.
private struct OverviewHeroCard: View {
    let model: OverviewModel
    let check: NetworkCheck
    let isActive: Bool

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    @Environment(NavigationModel.self) private var nav
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let isRunning = controller.isRoutingOn
        let isServing = controller.isCoreServing(visible: isActive)
        let exit = ExitCardContent.make(isRunning: isRunning, mode: controller.outboundMode,
                                        live: nodes.groups, remembered: nodes.remembered)
        let network = controller.sessionEvents.network
        let networkName = network?.name ?? "无网络"
        let networkSymbol = network == nil ? "wifi.slash" : (network?.isWiFi == true ? "wifi" : "network")
        let traffic = model.traffic
        let rates = isServing ? traffic.rates : nil

        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .center, spacing: 14) {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 7) {
                        Circle()
                            .fill(isRunning ? CalmTheme.positive : Color.secondary.opacity(0.55))
                            .frame(width: 8, height: 8)
                            .accessibilityHidden(true)
                        Text(statusHeadline(isRunning: isRunning, isServing: isServing))
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(.primary)
                    }

                    HStack(spacing: 6) {
                        if isRunning {
                            Text(modeText)
                                .foregroundStyle(.secondary)
                        }
                        if let exit {
                            if isRunning { dotSeparator }
                            Button {
                                nav.showGroup(CoreDefaults.selectGroup)
                            } label: {
                                HStack(spacing: 4) {
                                    if let flag = exit.flag { Text(flag) }
                                    Text(exit.name)
                                        .fontWeight(.medium)
                                        .foregroundStyle(exit.isStopped ? .secondary : .primary)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                    Image(systemName: "chevron.right")
                                        .font(.system(size: 9, weight: .semibold))
                                        .foregroundStyle(.tertiary)
                                }
                            }
                            .buttonStyle(.plain)
                            .help(exit.isStopped ? "开启后使用这个节点" : "打开节点选择")

                            if let delay = exit.delay {
                                dotSeparator
                                DelayText(state: delay)
                            }
                        }
                        if controller.sessionEvents.hasReadNetwork {
                            if isRunning || exit != nil { dotSeparator }
                            Label(networkName, systemImage: networkSymbol)
                                .labelStyle(InlineIconLabelStyle())
                                .foregroundStyle(.secondary)
                        }
                    }
                    .font(.system(size: 12.5))
                    .lineLimit(1)
                }

                Spacer(minLength: 12)

                if rates == .figures {
                    VStack(alignment: .trailing, spacing: 2) {
                        Text("↓ \(RateText.format(traffic.down))")
                            .font(.system(size: 14, weight: .semibold))
                            .monospacedDigit()
                            .foregroundStyle(.primary)
                        Text("↑ \(RateText.format(traffic.up))")
                            .font(.system(size: 11.5))
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                    }
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel("下载 \(RateText.format(traffic.down))，上传 \(RateText.format(traffic.up))")
                }

                Button {
                    withAnimation(.easeOut(duration: 0.18)) {
                        if check.isShown && !check.isRunning { check.reset() } else { check.start() }
                    }
                } label: {
                    Text(check.isRunning ? "检查中…" : (check.isShown ? "收起诊断" : "检查网络"))
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(.primary)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                        .background(CalmTheme.elevatedFill(scheme), in: RoundedRectangle(cornerRadius: CalmRadius.control, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: CalmRadius.control, style: .continuous)
                                .strokeBorder(CalmTheme.cardBorder(scheme), lineWidth: 0.5)
                        )
                        .shadow(color: CalmTheme.elevatedShadow(scheme), radius: 2, x: 0, y: 1)
                }
                .buttonStyle(.plain)
                .disabled(check.isRunning)
                .help("检查系统 DNS 和默认代理出口")
            }

            if rates == .figures {
                Sparkline(points: traffic.history)
                    .frame(height: 44)
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
            }

            if check.isShown {
                inlineHealthPanel
                    .transition(.opacity.combined(with: .move(edge: .top)))
            }
        }
        .padding(18)
        .frame(maxWidth: .infinity, alignment: .leading)
        .surface(radius: CalmRadius.hero)
    }

    private func statusHeadline(isRunning: Bool, isServing: Bool) -> String {
        guard isRunning else { return "代理已暂停，当前直连" }
        if !isServing { return "正在启动代理引擎…" }
        switch controller.outboundMode {
        case .rule: return "代理已开启"
        case .global: return "全局代理运行中"
        case .direct: return "当前已切换为全部直连"
        }
    }

    private var modeText: String {
        switch controller.outboundMode {
        case .rule: return "规则模式"
        case .global: return "全局代理"
        case .direct: return "直连模式"
        }
    }

    private var dotSeparator: some View {
        Text("·").foregroundStyle(.quaternary).accessibilityHidden(true)
    }

    private var inlineHealthPanel: some View {
        let exit = OverviewProbeExit(controller: controller, nodes: nodes, isActive: isActive)
        return HStack(spacing: 16) {
            HStack(spacing: 6) {
                Text("系统 DNS")
                    .foregroundStyle(.secondary)
                    .help("通过 macOS 解析 captive.apple.com")
                Text(check.dns?.text ?? "检查中…")
                    .fontWeight(.medium)
                    .foregroundStyle(check.dns == .resolved ? CalmTheme.positive : .primary)
            }
            Divider().frame(height: 14)
            HStack(spacing: 6) {
                Text("默认出口")
                    .foregroundStyle(.secondary)
                    .help(exit.nodeHelp)
                if case .node = exit {
                    if check.exit == .unknown {
                        Text("未检查").foregroundStyle(.secondary)
                    } else {
                        DelayText(state: check.exit)
                    }
                } else {
                    Text(exit.text).foregroundStyle(.secondary)
                }
            }
            Spacer(minLength: 0)
        }
        .font(.system(size: 12.5))
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(CalmTheme.elevatedFill(scheme), in: RoundedRectangle(cornerRadius: CalmRadius.control, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: CalmRadius.control, style: .continuous)
                .strokeBorder(CalmTheme.cardBorder(scheme), lineWidth: 0.5)
        )
    }
}

private struct InlineIconLabelStyle: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 4) {
            configuration.icon.font(.system(size: 11))
            configuration.title
        }
    }
}

// MARK: Two-Column Metrics Row (Today Traffic + Key Services Snapshot)

private struct OverviewMetricsRow: View {
    let isActive: Bool

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore

    var body: some View {
        let today = controller.todayTrafficShown
        let shown = visibleGroups(nodes, serving: controller.isCoreServing(visible: isActive))
        let serviceRows = ServiceRouting.rows(shown.groups)
        let featured = Self.featuredServices(from: serviceRows)

        if today != nil || !featured.isEmpty {
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .top, spacing: 14) {
                    if let today { OverviewTodayCard(today: today) }
                    if !featured.isEmpty { OverviewServicesSnapshotCard(rows: featured) }
                }
                VStack(spacing: 14) {
                    if let today { OverviewTodayCard(today: today) }
                    if !featured.isEmpty { OverviewServicesSnapshotCard(rows: featured) }
                }
            }
        }
    }

    /// Up to 3–4 highlighted services: customised ones first, then core proxy services.
    private static func featuredServices(from rows: [ServiceRouting.Row]) -> [ServiceRouting.Row] {
        guard !rows.isEmpty else { return [] }
        let customised = rows.filter { row in
            guard let current = row.current else { return false }
            let defaultChoice = DefaultProfile.directServiceGroups.contains(row.name) ? "DIRECT" : CoreDefaults.selectGroup
            return current != defaultChoice
        }
        var picked = Array(customised.prefix(3))
        let defaultsOrder = [DefaultProfile.foreignAI, "流媒体", "Telegram", "谷歌服务"]
        for name in defaultsOrder where picked.count < 3 {
            if let row = rows.first(where: { $0.name == name }), !picked.contains(where: { $0.id == row.id }) {
                picked.append(row)
            }
        }
        return picked
    }
}

private struct OverviewTodayCard: View {
    let today: TrafficToday

    var body: some View {
        HStack(spacing: 16) {
            VStack(alignment: .leading, spacing: 8) {
                Text("今日流量")
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundStyle(.secondary)
                BigNumber(text: ByteText.format(today.total))
                GeometryReader { geo in
                    HStack(spacing: 2) {
                        Capsule().fill(Color.accentColor)
                            .frame(width: max(0, (geo.size.width - 2) * today.proxyShare))
                        Capsule().fill(Color.secondary.opacity(0.25))
                    }
                }
                .frame(height: 5)
                .accessibilityHidden(true)
                HStack(spacing: 12) {
                    HStack(spacing: 5) {
                        Circle().fill(Color.accentColor).frame(width: 6.5, height: 6.5)
                        Text("代理 \(ByteText.format(today.proxy))")
                            .foregroundStyle(.primary)
                    }
                    HStack(spacing: 5) {
                        Circle().fill(Color.secondary.opacity(0.4)).frame(width: 6.5, height: 6.5)
                        Text("直连 \(ByteText.format(today.direct))")
                            .foregroundStyle(.secondary)
                    }
                }
                .font(.system(size: 12))
                .monospacedDigit()
                .lineLimit(1)
            }
        }
        .padding(18)
        .frame(maxWidth: .infinity, minHeight: 124, alignment: .leading)
        .surface(radius: CalmRadius.hero)
        .help("只统计经过 AppRoute 的流量，设为直连的应用和本地网络不计入\n直连 \(ByteText.format(today.direct))")
        .accessibilityElement(children: .combine)
    }
}

private struct OverviewServicesSnapshotCard: View {
    let rows: [ServiceRouting.Row]
    @Environment(NavigationModel.self) private var nav

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("常用分流")
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundStyle(.secondary)
                Spacer()
                Button {
                    nav.page = .rules
                } label: {
                    HStack(spacing: 2) {
                        Text("调整")
                        Image(systemName: "chevron.right")
                            .font(.system(size: 9.5, weight: .semibold))
                    }
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(Color.accentColor)
                }
                .buttonStyle(.plain)
            }

            VStack(spacing: 8) {
                ForEach(rows) { row in
                    HStack(spacing: 8) {
                        Text(row.name)
                            .font(.system(size: 12.5))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                        Spacer(minLength: 8)
                        Text(row.label)
                            .font(.system(size: 12.5, weight: .medium))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
            }
        }
        .padding(18)
        .frame(maxWidth: .infinity, minHeight: 124, alignment: .topLeading)
        .surface(radius: CalmRadius.hero)
    }
}

/// `1.2 MB/s` as a 26 pt number and a 13 pt unit; a text without a space is all number.
private struct BigNumber: View {
    let text: String

    var body: some View {
        let parts = text.split(separator: " ", maxSplits: 1).map(String.init)
        HStack(alignment: .lastTextBaseline, spacing: 4) {
            Text(parts[0]).font(.system(size: 26, weight: .semibold)).monospacedDigit()
            if parts.count > 1 { Text(parts[1]).font(.system(size: 13.5, weight: .medium)).foregroundStyle(.secondary) }
        }
        .lineLimit(1)
        .minimumScaleFactor(0.75)
    }
}

/// The last minute of traffic as a line over a faint fill: accent while something moved, a flat grey line on the same baseline when
/// nothing did. Nothing until there are a few points: two points are a stroke, not a history.
private struct Sparkline: View {
    let points: [RatePoint]

    nonisolated static let minimumPoints = 5

    var body: some View {
        let moved = points.map(\.rate).max() ?? 0 > 0
        // A shape, not a `Canvas`: the first `Canvas` in a process costs ~110 MB of graphics memory (PERF9 C).
        ZStack {
            if moved {
                SparklineShape(points: points, closed: true)
                    .fill(
                        LinearGradient(
                            colors: [Color.accentColor.opacity(0.14), Color.accentColor.opacity(0.0)],
                            startPoint: .top,
                            endPoint: .bottom
                        )
                    )
            }
            SparklineShape(points: points)
                .stroke(moved ? Color.accentColor.opacity(0.8) : Color.secondary.opacity(0.35),
                        style: StrokeStyle(lineWidth: 1.75, lineCap: .round, lineJoin: .round))
        }
        .accessibilityHidden(true)
    }
}

private struct SparklineShape: Shape {
    let points: [RatePoint]
    /// Closed down to the bottom edge, for the fill under the line.
    var closed = false

    func path(in rect: CGRect) -> Path {
        var path = Path()
        guard let last = points.last, points.count >= Sparkline.minimumPoints else { return path }
        let peak = points.map(\.rate).max() ?? 0
        var firstX = rect.minX
        for (index, point) in points.enumerated() {
            let age = last.at.timeIntervalSince(point.at)
            let x = rect.width * (1 - age / TrafficTracker.historySpan)
            // Zero sits at 96 % of the height whether the line is flat or not.
            let y = rect.height * (peak > 0 ? (1 - point.rate / peak) * 0.88 + 0.06 : 0.94)
            if index == 0 { path.move(to: CGPoint(x: x, y: y)); firstX = x } else { path.addLine(to: CGPoint(x: x, y: y)) }
        }
        if closed {
            path.addLine(to: CGPoint(x: rect.width, y: rect.maxY))
            path.addLine(to: CGPoint(x: firstX, y: rect.maxY))
            path.closeSubpath()
        }
        return path
    }
}

// MARK: 最近 1 分钟

/// 最近 1 分钟: a section per exit with its apps, or the one grey word that says why there is none, and the blocked count under it.
/// Absent until the first sample has arrived and while AppRoute is off.
private struct OverviewNowCard: View {
    let model: OverviewModel
    let isActive: Bool

    @EnvironmentObject private var controller: ProxyController
    @Environment(NavigationModel.self) private var nav

    var body: some View {
        let traffic = model.traffic
        if controller.isCoreServing(visible: isActive), traffic.flow != .warming {
            Group {
                if case let .flowing(list) = traffic.flow {
                    VStack(alignment: .leading, spacing: 12) {
                        ForEach(Array(list.groups.enumerated()), id: \.element.id) { index, group in
                            OverviewExitGroup(group: group, title: index == 0 ? "最近 1 分钟" : nil) { nav.showConnections(filter: $0) }
                        }
                        if let blocked = traffic.blocked {
                            blockedRow(blocked).surface()
                        }
                    }
                } else if traffic.flow == .idle {
                    // Only what was blocked.
                    if let blocked = traffic.blocked { blockedRow(blocked).surface() }
                } else {
                    OverviewSection(title: "最近 1 分钟") {
                        VStack(spacing: 0) {
                            word(traffic.flow == .unavailable ? "数据不可用" : "暂无流量")
                            if let blocked = traffic.blocked {
                                CalmDivider(inset: 16)
                                blockedRow(blocked)
                            }
                        }
                    }
                }
            }
            .transition(.opacity)
        }
    }

    private func blockedRow(_ blocked: BlockedSummary) -> some View {
        ChevronRow(value: blocked.countText, action: { nav.showConnections(filter: .blocked) }) { Text("已拦截") }
            .padding(.horizontal, 16)
            .frame(minHeight: 40)
            .help(blocked.help)
    }

    private func word(_ text: String) -> some View {
        Text(text).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 16).frame(minHeight: 40)
    }
}

/// One exit of the minute: its name and bytes in the style of a section title, then its apps on a calm card.
private struct OverviewExitGroup: View {
    let group: MinuteExitGroups.Group
    let title: String?
    let open: (AppFilter) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let title {
                Text(title).font(.system(size: 12.5, weight: .semibold)).foregroundStyle(.secondary).padding(.horizontal, 4).padding(.bottom, 4)
            }
            HStack(spacing: 6) {
                Text(group.title).font(.callout.weight(.semibold))
                Spacer(minLength: 8)
                if group.rows.count > 1 {
                    Text(ByteText.format(group.bytes)).font(.callout).foregroundStyle(.secondary).monospacedDigit()
                    Image(systemName: "chevron.right").font(.caption.weight(.semibold)).hidden().accessibilityHidden(true)
                }
            }
            .padding(.leading, 4)
            .padding(.trailing, 16)
            .accessibilityElement(children: .combine)
            VStack(spacing: 0) {
                ForEach(Array(group.rows.enumerated()), id: \.element.id) { index, row in
                    if index > 0 { CalmDivider(inset: OverviewMinuteRow.dividerInset) }
                    OverviewMinuteRow(row: row) { open($0) }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .surface()
        }
    }
}

/// One app of an exit: icon, name and its bytes through that exit, the whole row a button to 连接 filtered to the app and the exit.
private struct OverviewMinuteRow: View {
    let row: MinuteExitGroups.Row
    let open: (AppFilter) -> Void

    private static let bytesWidth: CGFloat = 72
    /// Where the divider between two rows starts: under the name, not the icon.
    static let dividerInset: CGFloat = 16 + 22 + 10

    var body: some View {
        ChevronRow(action: { open(row.filter) }, trailing: {
            Text(ByteText.format(row.bytes))
                .foregroundStyle(.secondary)
                .monospacedDigit()
                .frame(width: Self.bytesWidth, alignment: .trailing)
        }) {
            HStack(spacing: 10) {
                icon
                Text(row.title).lineLimit(1).truncationMode(.middle)
                Spacer(minLength: 8)
            }
        }
        .padding(.horizontal, 16)
        .frame(minHeight: 40)
        .help(row.help ?? "")
        .accessibilityLabel(row.accessibilityLabel)
    }

    @ViewBuilder private var icon: some View {
        if let kind = row.kind {
            AppIconView(kind: kind, size: 22)
        } else {
            RoundedRectangle(cornerRadius: 5, style: .continuous).fill(.quaternary).frame(width: 22, height: 22)
                .overlay { Image(systemName: "ellipsis").font(.system(size: 11, weight: .bold)).foregroundStyle(.secondary) }
        }
    }
}

// MARK: 订阅

/// 订阅 at full width; absent without a subscription.
private struct OverviewSubscriptionsCard: View {
    @EnvironmentObject private var controller: ProxyController

    var body: some View {
        let rows = SubscriptionRow.overviewRows(controller.subscriptionRows)
        if !rows.isEmpty { OverviewSubscriptions(rows: rows) }
    }
}

/// Calm subscription quota card with soft horizontal usage progress bar.
private struct OverviewSubscriptions: View {
    let rows: [SubscriptionRow]
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        OverviewSection(title: "订阅") {
            VStack(spacing: 0) {
                ForEach(Array(rows.enumerated()), id: \.element.id) { index, row in
                    if index > 0 { CalmDivider(inset: 16) }
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(spacing: 10) {
                            Text(row.name)
                                .font(.system(size: 13.5, weight: .medium))
                                .lineLimit(1)
                            Spacer(minLength: 8)
                            SubscriptionTrailing(row: row)
                        }
                        if let share = row.usageShare {
                            GeometryReader { geo in
                                ZStack(alignment: .leading) {
                                    Capsule()
                                        .fill(CalmTheme.pillTrack(scheme))
                                    Capsule()
                                        .fill(share >= SubscriptionStanding.nearlyUsedUpShare ? CalmTheme.caution : Color.accentColor)
                                        .frame(width: max(4, geo.size.width * share))
                                }
                            }
                            .frame(height: 5)
                            .accessibilityHidden(true)
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 12)
                    .help(row.tooltip)
                }
            }
        }
    }
}

// MARK: 事件

/// Open problems with their action, then the newest notable events of the last day.
private struct OverviewEventsCard: View {
    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var problems: ProblemCenter
    @Environment(NavigationModel.self) private var nav

    var body: some View {
        let events = controller.sessionEvents.records
        let rows = OverviewEvents.rows(problems: problems.problems, events: events, now: Date())
        if !rows.isEmpty {
            OverviewSection(title: "最近动态") {
                VStack(spacing: 0) {
                    let timeWidth = rows.contains { $0.time.map { !Calendar.current.isDateInToday($0) } ?? false } ? 88.0 : 44.0
                    ForEach(Array(rows.enumerated()), id: \.element.id) { index, row in
                        if index > 0 { CalmDivider(inset: 16) }
                        eventRow(row, timeWidth: timeWidth)
                    }
                    if !events.isEmpty {
                        CalmDivider(inset: 16)
                        ChevronRow(action: { nav.showsEvents = true }) {
                            Text("全部事件记录").font(.system(size: 13))
                        }
                        .padding(.horizontal, 16)
                        .frame(minHeight: 38)
                    }
                }
            }
        }
    }

    private func eventRow(_ row: OverviewEventRow, timeWidth: CGFloat) -> some View {
        HStack(spacing: 12) {
            Group {
                if let time = row.time {
                    Text(Self.timeText(time))
                        .font(.system(size: 12.5))
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }
            }
            .frame(width: timeWidth, alignment: .leading)
            Text(row.text)
                .font(.system(size: 13))
                .lineLimit(2)
                .help(row.help ?? "")
            Spacer(minLength: 8)
            if let action = row.action {
                Button(action.title) { perform(action) }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 7)
        .frame(minHeight: 38)
    }

    /// The time of day; `昨天` before it for an event of the last 24 hours that is not from today.
    private static func timeText(_ time: Date) -> String {
        let clock = time.formatted(.dateTime.hour().minute())
        return Calendar.current.isDateInToday(time) ? clock : "昨天 " + clock
    }

    private func perform(_ action: OverviewEventRow.Action) {
        switch action {
        case let .problem(problem):
            problems.perform(problem)
        }
    }
}
