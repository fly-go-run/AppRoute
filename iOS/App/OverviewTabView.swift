import SwiftUI

/// 概览: the switch and the mode in one card, then the exit node and, while connected, two equal tiles (rate, today's proxy
/// traffic). While off the exit tile shows what 节点选择 will use at the next start, from the groups the core listed last time
/// (IUI2), dimmed and without latency, and today's tile stays, full width, when something was counted today; a page that never
/// ran shows the status card alone. Diagnostics live in 设置 › 诊断.
struct OverviewTabView: View {
    @Bindable var manager: IOSProxyManager
    let showNodes: () -> Void
    let add: (IOSAddAction) -> Void

    private var switchIsOn: Bool {
        manager.startingVPN || manager.isRunning || manager.vpnStatus == .connecting || manager.vpnStatus == .reasserting
    }

    private var noNodes: Bool { !manager.hasNodes && !manager.tailscaleOnly }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 12) {
                    statusCard
                    if noNodes {
                        IOSAddNodeButtons(action: add)
                            .padding(.top, 28)
                    } else {
                        if manager.isRunning, !manager.tailscaleOnly, manager.state.outboundMode != .direct,
                           let group = manager.primarySelectGroup, !group.rows.isEmpty {
                            exitTile(group)
                        } else if let exit = manager.rememberedExit {
                            exitTile(label: IOSDisplay.outbound(exit.group), target: IOSDisplay.outbound(exit.target),
                                     delay: .unknown)
                        }
                        if manager.isRunning {
                            trafficTiles
                        } else if let today = manager.todayShown {
                            todayTile(today)
                        }
                    }
                    if manager.isRunning, manager.tailscaleEnabled {
                        tailscaleRow
                    }
                }
                .padding(.horizontal, 16)
                .padding(.bottom, 24)
            }
            .iosTabContentTop()
            .background(Color(.systemGroupedBackground))
            .navigationTitle("概览")
            .refreshable {
                await manager.refreshAllLive()
            }
            .onAppear {
                if manager.isRunning && manager.proxiesResponse == nil {
                    Task { await manager.refreshAllLive() }
                }
            }
        }
    }

    // MARK: - Status

    private var statusCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 1) {
                    Text(manager.statusLabel)
                        .font(.title2.weight(.semibold))
                    if let err = manager.transitionIssue ?? (manager.isTransitioning ? nil : manager.lastError) {
                        Text(err.inAppLanguage)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    } else if manager.isRunning, let since = manager.connectedDate {
                        Text(since, style: .timer)
                            .font(.subheadline.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer(minLength: 12)
                if manager.canRetryStop {
                    Button("重试停止") { Task { await manager.stopVPN() } }
                        .disabled(manager.isBusy)
                } else {
                    Toggle("Rabbo", isOn: Binding(
                        get: { switchIsOn },
                        set: { wantOn in
                            Task {
                                if wantOn {
                                    await manager.startVPN()
                                } else {
                                    await manager.stopVPN()
                                }
                            }
                        }
                    ))
                    .labelsHidden()
                    .disabled(manager.isBusy || manager.vpnStatus == .disconnecting)
                }
            }

            if !manager.tailscaleOnly {
                Picker("出站模式", selection: Binding(
                    get: { manager.state.outboundMode },
                    set: { manager.setOutboundMode($0) }
                )) {
                    Text("规则").tag(OutboundMode.rule)
                    Text("全局").tag(OutboundMode.global)
                    Text("直连").tag(OutboundMode.direct)
                }
                .pickerStyle(.segmented)
            }
        }
        .padding(16)
        .iosCard()
    }

    // MARK: - Tiles

    /// The exit: the group's name small (自动选择 when the group is on it), the node that carries traffic large, its latency
    /// when known. The whole tile opens 节点.
    private func exitTile(_ group: GroupSnapshot) -> some View {
        let viaGroup = group.current.flatMap { current in group.rows.first { $0.name == current && $0.isGroup } }
        let label = viaGroup.map(\.displayName) ?? IOSDisplay.outbound(group.name)
        return exitTile(label: label, target: IOSDisplay.outbound(group.currentNode ?? group.current ?? ""),
                        delay: group.currentDelay, isDelayOutdated: group.currentDelayOutdatedAt != nil)
    }

    /// Looks the same for the remembered exit while off: it can still be changed, so its name is not grey.
    private func exitTile(label: String, target: String, delay: DelayState, isDelayOutdated: Bool = false) -> some View {
        Button(action: showNodes) {
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text(label)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Spacer(minLength: 8)
                    Image(systemName: "chevron.right")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.tertiary)
                        .accessibilityHidden(true)
                }
                Text(target)
                    .font(.title.weight(.semibold))
                    .foregroundStyle(Color(.label))
                    .lineLimit(2)
                    .truncationMode(.middle)
                    .multilineTextAlignment(.leading)
                IOSDelayLabel(state: delay, isOutdated: isDelayOutdated)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .iosCard()
            .contentShape(RoundedRectangle(cornerRadius: 24, style: .continuous))
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isButton)
    }

    /// Side by side while both values fit on one line at the text size, else one above the other; never shrunk.
    private var trafficTiles: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .top, spacing: 12) { trafficStats }
                .fixedSize(horizontal: false, vertical: true)
            VStack(spacing: 12) { trafficStats }
        }
    }

    @ViewBuilder private var trafficStats: some View {
        stat(label: "速率", value: IOSByteFormat.rate(manager.downloadRateBytesPerSec), prefix: "↓",
             footer: "↑ \(IOSByteFormat.rate(manager.uploadRateBytesPerSec))")
        if let today = manager.todayShown { todayTile(today) }
    }

    private func todayTile(_ today: TrafficToday) -> some View {
        stat(label: "今日代理", value: IOSByteFormat.traffic(today.proxy), prefix: nil,
             footer: today.direct > 0 ? String(localized: "直连 \(IOSByteFormat.traffic(today.direct))") : nil)
    }

    /// One big value: the number large, its unit one size down; the same sizes in both tiles.
    private func stat(label: LocalizedStringKey, value: String, prefix: String?, footer: String?) -> some View {
        let parts = value.split(separator: " ", maxSplits: 1).map(String.init)
        let number = parts.first ?? value
        let unit = parts.count > 1 ? parts[1] : ""
        return VStack(alignment: .leading, spacing: 4) {
            Text(label)
                .font(.subheadline)
                .foregroundStyle(.secondary)
            (Text(prefix.map { "\($0) " } ?? "") + Text(number) + Text(unit.isEmpty ? "" : " \(unit)").font(.headline))
                .font(.title.weight(.semibold).monospacedDigit())
                .lineLimit(1)
            if let footer {
                Text(footer)
                    .font(.subheadline.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .iosCard()
        .accessibilityElement(children: .combine)
    }

    private var tailscaleRow: some View {
        NavigationLink {
            TailscaleSettingsView(manager: manager)
        } label: {
            HStack(spacing: 8) {
                Text("Tailscale")
                    .foregroundStyle(Color(.label))
                Spacer(minLength: 8)
                Text(manager.tailscaleStatus?.line ?? "")
                    .foregroundStyle(.secondary)
                Image(systemName: "chevron.right")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.tertiary)
                    .accessibilityHidden(true)
            }
            .padding(.horizontal, 16)
            .frame(maxWidth: .infinity, minHeight: 52)
            .iosCard()
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}
