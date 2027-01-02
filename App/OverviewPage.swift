import SwiftUI

/// 概览: where the traffic leaves from, who is using it, and anything that is not right. A centred column: three tiles (exit,
/// network, today), then the last minute by exit, the service choices, subscriptions and events, on `Surface`. Nothing here
/// repeats the sidebar's switch or mode (MW1, owner 2026-12-17: back to OV6's tiles). The page stays alive while another one
/// shows; its sampling runs only while it is on screen, the window is visible and the core serves (`OverviewSampler`).
struct OverviewPage: View {
    let isActive: Bool

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var problems: ProblemCenter
    @Environment(NavigationModel.self) private var nav
    @State private var model = OverviewModel()
    @State private var check = NetworkCheck()
    @State private var windowVisible = true
    @State private var visibility = WindowVisibilityFlag()

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                VStack(spacing: 20) { content }
                    .frame(maxWidth: 720)
                    .padding(20)
                    .frame(maxWidth: .infinity)
            }
            // A check started from the toolbar brings its result into view, wherever the page was scrolled to.
            .onChange(of: check.checkID) { _, id in
                guard id != nil else { return }
                withAnimation(.easeOut(duration: 0.2)) { proxy.scrollTo(OverviewHealthSection.scrollID) }
            }
        }
        .background(CalmTheme.canvas)
        .scrollBounceBehavior(.basedOnSize)
        .background(WindowVisibility { visibility.set($0 || LaunchOptions.background); windowVisible = $0 })
        // A `--background` fixture window is placed off screen, which the system reports as not visible: review would never sample.
        .background { OverviewSampler(model: model, isActive: isActive, windowVisible: windowVisible || LaunchOptions.background, visibility: visibility) }
        .background { OverviewCheckDriver(check: check, isActive: isActive && (windowVisible || LaunchOptions.background)) }
        // The page is kept while another one shows: its item is hidden then, or it would sit in every page's toolbar.
        .toolbar {
            if !controller.needsNodes {
                ToolbarItem {
                    Button("检查网络") { withAnimation(.easeOut(duration: 0.18)) { check.start() } }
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
                Label { Text("还没有节点") } icon: { Image(.rabbitRoundAsleep).accessibilityHidden(true) }
            } actions: {
                Button("添加订阅…") { nav.subscriptionSheet = SubscriptionSheetRequest() }
                    .buttonStyle(.borderedProminent)
                Button("粘贴链接…") { nav.showAddNodes() }
            }
            .controlSize(.large)
            .frame(maxWidth: .infinity, minHeight: 420)
        } else {
            let blocking = OverviewEvents.hasBlocking(problems.problems)
            OverviewTiles(model: model, isActive: isActive)
            OverviewWeekCard()
            // What blocks traffic is the first thing to see under the tiles; a history of changes stays at the bottom.
            if blocking { OverviewEventsCard() }
            OverviewHealthSection(check: check, isActive: isActive).id(OverviewHealthSection.scrollID)
            OverviewNowCard(model: model, isActive: isActive)
            OverviewServicesCard(isActive: isActive)
            OverviewSubscriptionsCard()
            if !blocking { OverviewEventsCard() }
        }
    }
}

/// The state of 检查网络: pressed in the toolbar, shown under the tiles until the page hides or the network changes.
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

/// 网络诊断: the two checks' results, present only after 检查网络 was pressed (OV6).
private struct OverviewHealthSection: View {
    let check: NetworkCheck
    let isActive: Bool
    static let scrollID = "network-check"

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore

    var body: some View {
        if check.isShown {
            let exit = OverviewProbeExit(controller: controller, nodes: nodes, isActive: isActive)
            OverviewSection(title: String(localized: "网络诊断")) {
                VStack(spacing: 0) {
                    HStack(spacing: 8) {
                        Text("系统 DNS").help("通过 macOS 解析 captive.apple.com")
                        Spacer(minLength: 8)
                        Text(check.dns?.text ?? String(localized: "检查中")).foregroundStyle(.secondary)
                    }
                    .padding(.horizontal, 12)
                    .frame(minHeight: 40)
                    CalmDivider(inset: 12)
                    HStack(spacing: 8) {
                        Text("默认代理出口").help(exit.nodeHelp)
                        Spacer(minLength: 8)
                        // The node is the exit tile's large value just above; the row only adds this check's delay.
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
                    .padding(.horizontal, 12)
                    .frame(minHeight: 40)
                }
            }
            .transition(.opacity)
        }
    }
}

/// A heading above a calm card, the way a grouped view names its sections.
struct OverviewSection<Content: View>: View {
    let title: String
    var help: String?
    var trailing: String?
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(title).fontWeight(.semibold)
                Spacer(minLength: 8)
                if let trailing { Text(trailing).monospacedDigit() }
            }
            .font(.system(size: 11))
            .foregroundStyle(.secondary)
            .padding(.leading, 4)
            .padding(.trailing, 12)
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
                await nodes.poll(api: controller.controllerAPI, showsExitDelay: { controller.outboundMode != .direct },
                                 isHidden: { visibility.isHidden },
                                 waitUntilVisible: { await visibility.waitUntilVisible() })
            }
    }
}

// MARK: Tiles

/// Exit, network and today as one row of equal tiles (one column when narrow); whichever is absent leaves its width to the others.
/// While Rabbo is off the network tile is absent: it is live, and nothing live is shown then (IA §0).
private struct OverviewTiles: View {
    let model: OverviewModel
    let isActive: Bool

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    @Environment(NavigationModel.self) private var nav

    var body: some View {
        let isServing = controller.isCoreServing(visible: isActive)
        let exit = ExitCardContent.make(isRunning: controller.isRoutingOn, isServing: isServing, mode: controller.outboundMode,
                                        live: nodes.groups, remembered: nodes.remembered)
        let showsNetwork = isServing && controller.sessionEvents.hasReadNetwork
        let today = controller.todayTrafficShown
        if exit != nil || showsNetwork || today != nil {
            // The row is chosen by the tiles' minimum width, never by their text: a live rate one digit longer would turn the page.
            let rowWidth = Tile.rowWidth(count: [exit != nil, showsNetwork, today != nil].count(where: \.self))
            ViewThatFits(in: .horizontal) {
                HStack(spacing: Tile.spacing) { tiles(exit, showsNetwork, today) }
                    .frame(minWidth: rowWidth, idealWidth: rowWidth, maxWidth: .infinity)
                VStack(spacing: Tile.spacing) { tiles(exit, showsNetwork, today) }
            }
        }
    }

    @ViewBuilder private func tiles(_ exit: ExitCardContent?, _ showsNetwork: Bool, _ today: TrafficToday?) -> some View {
        if let exit {
            Button { nav.showGroup(CoreDefaults.selectGroup) } label: {
                OverviewExitTile(content: exit)
                    .background(alignment: .bottomTrailing) { PeekingRabbit(isAwake: !exit.isStopped) }
            }
                .buttonStyle(SurfaceButtonStyle())
                .help(exit.isStopped && exit.groupLabel != nil ? "开启后使用 \(exit.name)" : "打开节点选择")
                .frame(minWidth: Tile.minWidth)
        }
        if showsNetwork {
            OverviewNetworkTile(model: model).frame(minWidth: Tile.minWidth)
        }
        if let today {
            OverviewTodayTile(today: today).frame(minWidth: Tile.minWidth)
        }
    }
}

/// The app icon's rabbit looking over the node tile's bottom edge: asleep while Rabbo is off (RB1).
/// Its ears end under the value's line, so a node name of any length runs above them, and the footer's words stay left of it.
private struct PeekingRabbit: View {
    let isAwake: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ZStack {
            Image(.rabbitPeekAsleep).opacity(isAwake ? 0 : 1)
            Image(.rabbitPeekAwake).opacity(isAwake ? 1 : 0)
        }
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.25), value: isAwake)
        .padding(.trailing, 4)
        .accessibilityHidden(true)
    }
}

private enum Tile {
    static let minWidth: CGFloat = 176
    static let spacing: CGFloat = 12
    static let height: CGFloat = 112
    /// The one large value of every tile; its unit and the arrow before a rate are the detail-title size.
    static let valueSize: CGFloat = 26
    static let unitSize: CGFloat = 15

    /// The narrowest row of `count` tiles.
    static func rowWidth(count: Int) -> CGFloat { CGFloat(count) * minWidth + CGFloat(max(count - 1, 0)) * spacing }
}

/// A label, one large value and a footer, each line at the same height in every tile so the three read across. Any line may be empty.
private struct TileLines<Label: View, Value: View, Footer: View>: View {
    @ViewBuilder let label: Label
    @ViewBuilder let value: Value
    @ViewBuilder let footer: Footer

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            ZStack(alignment: .leading) {
                Color.clear
                label.font(.system(size: 12)).foregroundStyle(.secondary)
            }
            .frame(height: 16)
            Spacer(minLength: 0)
            ZStack(alignment: .leading) {
                Color.clear
                value
            }
            .frame(height: 34)
            Spacer(minLength: 0)
            ZStack(alignment: .leading) {
                Color.clear
                footer.font(.system(size: 13))
            }
            .frame(height: 18)
        }
        .lineLimit(1)
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .frame(height: Tile.height)
    }
}

/// `1.2 MB/s` as a 26 pt number and its unit; a text without a space is all number.
private struct BigNumber: View {
    let text: String

    var body: some View {
        let parts = text.split(separator: " ", maxSplits: 1).map(String.init)
        HStack(alignment: .lastTextBaseline, spacing: 4) {
            Text(parts[0]).font(.system(size: Tile.valueSize, weight: .semibold)).monospacedDigit()
            if parts.count > 1 { Text(parts[1]).font(.system(size: Tile.unitSize)).foregroundStyle(.secondary) }
        }
        .lineLimit(1)
        .minimumScaleFactor(0.7)
    }
}

/// The node 节点选择 uses (or will use, while Rabbo is off: it can still be changed, so it is not grey), as the tile's one large value.
private struct OverviewExitTile: View {
    let content: ExitCardContent

    var body: some View {
        TileLines {
            HStack(spacing: 4) {
                Text(content.groupLabel ?? String(localized: "出口"))
                Image(systemName: "chevron.right").font(.system(size: 9, weight: .semibold)).foregroundStyle(.tertiary).accessibilityHidden(true)
            }
        } value: {
            HStack(spacing: 8) {
                if let flag = content.flag {
                    Text(flag).font(.system(size: Tile.valueSize))
                }
                Text(content.name)
                    .font(.system(size: Tile.valueSize, weight: .semibold))
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .minimumScaleFactor(0.7)
            }
        } footer: {
            if content.isStopped {
                StatusBadge(word: String(localized: "已停止"), help: content.groupLabel == nil ? String(localized: "开启后直连") : String(localized: "开启后使用这个节点"))
            } else if let delay = content.delay, delay != .unknown {
                DelayText(state: delay, outdatedAt: content.delayOutdatedAt)
            }
        }
    }
}

/// The network this Mac is on and the rates through Rabbo, with a minute of history drawn beside the rate. Present only while the core
/// serves.
private struct OverviewNetworkTile: View {
    let model: OverviewModel

    @EnvironmentObject private var controller: ProxyController

    var body: some View {
        let network = controller.sessionEvents.network
        let traffic = model.traffic
        let rates = traffic.rates
        TileLines {
            Label {
                Text(network?.name ?? String(localized: "无网络"))
            } icon: {
                Image(systemName: network == nil ? "wifi.slash" : (network?.isWiFi == true ? "wifi" : "network"))
            }
            .labelStyle(TileLabelStyle())
        } value: {
            switch rates {
            case .figures:
                // The minute's line on the right, inside the padding, like 今日's ring: the value on the left, the picture on the
                // right (MW1). A narrow tile gives the line up before the rate.
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 8) { rate; Spacer(minLength: 8); line(width: 96) }
                    HStack(spacing: 8) { rate; Spacer(minLength: 8); line(width: 56) }
                    HStack(spacing: 0) { rate; Spacer(minLength: 0) }
                }
            case .quiet:
                Text("暂无流量").font(.system(size: Tile.unitSize)).foregroundStyle(.secondary)
            case nil:
                EmptyView()
            }
        } footer: {
            if rates == .figures {
                Text("↑ \(RateText.format(traffic.up))")
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
                    .accessibilityLabel("上传 \(RateText.format(traffic.up))")
            }
        }
        .surface()
        .accessibilityElement(children: .contain)
    }

    private var rate: some View {
        HStack(alignment: .lastTextBaseline, spacing: 4) {
            Text("↓").font(.system(size: Tile.unitSize)).foregroundStyle(.secondary)
            BigNumber(text: RateText.format(model.traffic.down))
        }
        .fixedSize()
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("下载 \(RateText.format(model.traffic.down))")
    }

    /// Only while something moves; nothing when the minute was quiet.
    private func line(width: CGFloat) -> some View {
        Sparkline(points: model.traffic.history)
            .frame(width: width, height: 34)
            .accessibilityHidden(true)
    }
}

/// The network label's icon at the label's size, 4 pt before the name.
private struct TileLabelStyle: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 4) {
            configuration.icon
            configuration.title
        }
    }
}

/// Today's bytes through Rabbo, the same figures as on the iPhone and Android: the proxied amount, its share as a ring (代理 in
/// the accent colour, 直连 grey), the direct amount below. What is not counted is the tile's tooltip. Absent while the core does not say (never a 0 for unknown).
private struct OverviewTodayTile: View {
    let today: TrafficToday
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        TileLines {
            Text("今日代理")
        } value: {
            HStack(spacing: 8) {
                BigNumber(text: ByteText.format(today.proxy))
                Spacer(minLength: 4)
                ring
            }
        } footer: {
            if today.direct > 0 { Text("直连 \(ByteText.format(today.direct))").monospacedDigit().foregroundStyle(.secondary) }
        }
        .surface()
        .help("只统计经过 Rabbo 的流量，设为直连的应用和本地网络不计入")
        .accessibilityElement(children: .combine)
    }

    private static let ringSize: CGFloat = 36
    private static let ringWidth: CGFloat = 6.5
    /// What a round end adds, as a share of the ring: taken off both ends, so 97 % still shows its gap.
    private static let ringCap = ringWidth / 2 / (.pi * (ringSize - ringWidth))

    private var ring: some View {
        ZStack {
            Circle().inset(by: Self.ringWidth / 2).stroke(CalmTheme.ringTrack(scheme), lineWidth: Self.ringWidth)
            if today.proxyShare > 0 {
                let inset = today.proxyShare < 1 ? Self.ringCap : 0
                Circle().inset(by: Self.ringWidth / 2).trim(from: inset, to: max(inset + 0.001, today.proxyShare - inset))
                    .stroke(Color.accentColor, style: StrokeStyle(lineWidth: Self.ringWidth, lineCap: .round))
                    .rotationEffect(.degrees(-90))
            }
        }
        .frame(width: Self.ringSize, height: Self.ringSize)
        .accessibilityHidden(true)
    }
}

// MARK: 最近 7 天

/// The proxied bytes of the last seven days as bars, the week's sum beside the title. Also while Rabbo is off; absent until a day
/// before today carried traffic. Plain shapes, no chart framework, for seven bars.
private struct OverviewWeekCard: View {
    @EnvironmentObject private var controller: ProxyController

    private static let barHeight: CGFloat = 56

    var body: some View {
        if let week = controller.trafficWeek {
            OverviewSection(title: String(localized: "最近 7 天代理"), trailing: ByteText.format(week.proxy)) {
                HStack(alignment: .bottom, spacing: 0) {
                    ForEach(week.days) { day in column(day, share: week.share(of: day), isToday: day.id == week.days.last?.id) }
                }
                .padding(.horizontal, 4)
                .padding(.vertical, 12)
            }
        }
    }

    private func column(_ day: TrafficWeek.Day, share: Double, isToday: Bool) -> some View {
        VStack(spacing: 4) {
            Text(day.proxy > 0 ? ByteText.format(day.proxy) : " ").monospacedDigit().foregroundStyle(.secondary)
            Capsule()
                .fill(Color.accentColor)
                .frame(width: 18, height: day.proxy > 0 ? max(6, Self.barHeight * share) : 0)
            Text(day.label).foregroundStyle(isToday ? .primary : .secondary)
        }
        .font(.system(size: 11))
        .lineLimit(1)
        .minimumScaleFactor(0.8)
        .frame(maxWidth: .infinity, minHeight: Self.barHeight + 36, alignment: .bottom)
        .contentShape(Rectangle())
        .help(day.traffic.map { $0.direct > 0 ? "直连 \(ByteText.format($0.direct))" : "" } ?? "")
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(day.label)
        .accessibilityValue(day.proxy > 0 ? "代理 \(ByteText.format(day.proxy))" : "没有代理流量")
    }
}

// MARK: 常用分流

/// 常用分流: up to three service groups and what each uses. Each row is navigation (taste §4): it opens that group's row in 规则's
/// 按服务分流, where it is changed. Absent while there is none.
private struct OverviewServicesCard: View {
    let isActive: Bool

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    @Environment(NavigationModel.self) private var nav

    var body: some View {
        let shown = visibleGroups(nodes, serving: controller.isCoreServing(visible: isActive))
        let rows = ServiceRouting.featured(from: ServiceRouting.rows(shown.groups, profile: controller.configuration.profile))
        if !rows.isEmpty {
            OverviewSection(title: String(localized: "常用分流")) {
                VStack(spacing: 0) {
                    ForEach(Array(rows.enumerated()), id: \.element.id) { index, row in
                        if index > 0 { CalmDivider(inset: 12) }
                        ChevronRow(inset: 12, minHeight: 40, action: { nav.showServiceRouting(focus: row.name) }, trailing: {
                            Text(row.label).lineLimit(1).truncationMode(.middle)
                        }) {
                            Text(ProxyTypeLabel.displayName(row.name)).lineLimit(1)
                        }
                        .help(row.resolvedHelp ?? row.label)
                    }
                }
            }
            // Design review (`--show service-row [--select <service>]`): the press of that row (else the first), once the page is up.
            .task {
                guard isActive, LaunchOptions.isFixture, LaunchOptions.show == "service-row",
                      let row = rows.first(where: { $0.name == LaunchOptions.select }) ?? rows.first else { return }
                try? await Task.sleep(for: .seconds(2))
                nav.showServiceRouting(focus: row.name)
            }
        }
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
/// Absent until the first sample has arrived and while Rabbo is off.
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
                            OverviewExitGroup(group: group, title: index == 0 ? String(localized: "最近 1 分钟") : nil) { nav.showConnections(filter: $0) }
                        }
                        if let blocked = traffic.blocked {
                            blockedRow(blocked).surface()
                        }
                    }
                } else if traffic.flow == .idle {
                    // Only what was blocked.
                    if let blocked = traffic.blocked { blockedRow(blocked).surface() }
                } else {
                    OverviewSection(title: String(localized: "最近 1 分钟")) {
                        VStack(spacing: 0) {
                            word(traffic.flow == .unavailable ? String(localized: "数据不可用") : String(localized: "暂无流量"))
                            if let blocked = traffic.blocked {
                                CalmDivider(inset: 12)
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
        ChevronRow(value: blocked.countText, inset: 12, minHeight: 40, action: { nav.showConnections(filter: .blocked) }) { Text("已拦截") }
            .help(blocked.help)
    }

    private func word(_ text: String) -> some View {
        Text(text).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 12).frame(minHeight: 40)
    }
}

/// One exit of the minute: its name and bytes in the style of a section title, then its apps on a calm card.
private struct OverviewExitGroup: View {
    let group: MinuteExitGroups.Group
    let title: String?
    let open: (AppFilter) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let title {
                Text(title).font(.system(size: 11, weight: .semibold)).foregroundStyle(.secondary).padding(.horizontal, 4).padding(.bottom, 4)
            }
            // The exit's total sits in the rows' bytes column (a hidden chevron keeps the same trailing edge), and only when there is
            // more than one row to add up.
            HStack(spacing: 4) {
                Text(group.title).fontWeight(.semibold)
                Spacer(minLength: 8)
                if group.rows.count > 1 {
                    Text(ByteText.format(group.bytes)).foregroundStyle(.secondary).monospacedDigit()
                    Image(systemName: "chevron.right").font(.caption.weight(.semibold)).hidden().accessibilityHidden(true)
                }
            }
            .padding(.leading, 4)
            .padding(.trailing, 12)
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
    static let dividerInset: CGFloat = 12 + 22 + 8

    var body: some View {
        ChevronRow(inset: 12, minHeight: 40, action: { open(row.filter) }, trailing: {
            Text(ByteText.format(row.bytes))
                .foregroundStyle(.secondary)
                .monospacedDigit()
                .frame(width: Self.bytesWidth, alignment: .trailing)
        }) {
            HStack(spacing: 8) {
                icon
                Text(row.title).lineLimit(1).truncationMode(.middle)
                Spacer(minLength: 8)
            }
        }
        .help(row.help ?? "")
        .accessibilityLabel(row.accessibilityLabel)
    }

    @ViewBuilder private var icon: some View {
        if let kind = row.kind {
            AppIconView(kind: kind, size: 22)
        } else {
            RoundedRectangle(cornerRadius: 5, style: .continuous).fill(.quaternary).frame(width: 22, height: 22)
                .overlay { Image(systemName: "ellipsis").font(.system(size: 11, weight: .semibold)).foregroundStyle(.secondary) }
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

/// One row per subscription, the same facts as 节点's 订阅…: usage trailing as figures, an exception in its place, the expiry in the
/// tooltip. No usage bar: the figures say it, and a bar turning orange would be a second coloured value besides delay (MW1).
private struct OverviewSubscriptions: View {
    let rows: [SubscriptionRow]

    var body: some View {
        OverviewSection(title: String(localized: "订阅")) {
            VStack(spacing: 0) {
                ForEach(Array(rows.enumerated()), id: \.element.id) { index, row in
                    if index > 0 { CalmDivider(inset: 12) }
                    HStack(spacing: 8) {
                        Text(row.name).lineLimit(1)
                        Spacer(minLength: 8)
                        SubscriptionTrailing(row: row)
                    }
                    .padding(.horizontal, 12)
                    .frame(minHeight: 40)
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
            OverviewSection(title: String(localized: "最近动态")) {
                VStack(spacing: 0) {
                    let timeWidth = rows.contains { $0.time.map { !Calendar.current.isDateInToday($0) } ?? false } ? 88.0 : 44.0
                    ForEach(Array(rows.enumerated()), id: \.element.id) { index, row in
                        if index > 0 { CalmDivider(inset: 12) }
                        eventRow(row, timeWidth: timeWidth)
                    }
                    if !events.isEmpty {
                        CalmDivider(inset: 12)
                        ChevronRow(inset: 12, minHeight: 38, action: { nav.showsEvents = true }) {
                            Text("全部事件记录")
                        }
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
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }
            }
            .frame(width: timeWidth, alignment: .leading)
            Text(row.text.inAppLanguage)
                .lineLimit(2)
                .help(row.help?.inAppLanguage ?? "")
            Spacer(minLength: 8)
            if let action = row.action {
                Button(action.title) { perform(action) }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .frame(minHeight: 40)
    }

    /// The time of day; `昨天` before it for an event of the last 24 hours that is not from today.
    private static func timeText(_ time: Date) -> String {
        let clock = time.formatted(.dateTime.hour().minute())
        return Calendar.current.isDateInToday(time) ? clock : String(localized: "昨天 \(clock)")
    }

    private func perform(_ action: OverviewEventRow.Action) {
        switch action {
        case let .problem(problem):
            problems.perform(problem)
        }
    }
}
