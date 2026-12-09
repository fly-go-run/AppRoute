import SwiftUI

/// Reusable quiet icon for grouped system/utility rows in 规则.
struct RuleRowIcon: View {
    let systemName: String
    var color: Color = .secondary

    var body: some View {
        Image(systemName: systemName)
            .font(.system(size: 13.5, weight: .regular))
            .foregroundStyle(color)
            .frame(width: 20, height: 20, alignment: .center)
            .accessibilityHidden(true)
    }
}

/// Interactive single-line navigation / action row inside a calm card.
struct RuleActionRow: View {
    let title: String
    var subtitle: String? = nil
    let icon: String
    var value: String? = nil
    var showChevron: Bool = true
    let action: () -> Void

    @Environment(\.colorScheme) private var scheme
    @State private var hovering = false

    var body: some View {
        Button(action: action) {
            HStack(spacing: 12) {
                RuleRowIcon(systemName: icon)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.system(size: 13.5, weight: .medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    if let subtitle {
                        Text(subtitle)
                            .font(.system(size: 11.5))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer(minLength: 8)
                if let value {
                    Text(value)
                        .font(.system(size: 12.5))
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                        .lineLimit(1)
                }
                if showChevron {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 10.5, weight: .semibold))
                        .foregroundStyle(.tertiary)
                        .accessibilityHidden(true)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, subtitle == nil ? 0 : 10)
            .frame(minHeight: subtitle == nil ? 44 : 52)
            .background(hovering ? CalmTheme.rowHover(scheme) : Color.clear)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovering = $0 }
    }
}

/// 分流策略 (Apple Calm Studio):
/// - Top 4 high-frequency proxy services (国外 AI, 流媒体, Telegram, 谷歌服务) as generous 2×2 airy cards showing
///   authentic scope + live chosen exit + real latency.
/// - Secondary typically-direct services (国内 AI, 微软服务, 苹果服务) + fallback (其他未命中流量) grouped in one calm card below.
struct ServiceRoutingSection: View {
    var query: String = ""
    /// What each group carries, from the rule sets that point at it (RulesPage passes it in); a group with none shows no line.
    var scopes: [String: String] = [:]
    var matchTarget: String? = nil
    var matchLabel: String? = nil
    var matchProblem: String? = nil
    var matchMenuContent: AnyView? = nil

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    @Environment(\.pageIsActive) private var pageIsActive

    /// A card for every group that goes through a proxy (its delay matters); the direct ones stay one-line rows.
    private static func isProxied(_ row: ServiceRouting.Row) -> Bool { row.current != "DIRECT" }

    private var shown: (groups: [GroupSnapshot], isLive: Bool) {
        visibleGroups(nodes, serving: controller.isCoreServing(visible: pageIsActive))
    }

    private func matches(_ texts: String?...) -> Bool {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return true }
        return texts.compactMap { $0 }.contains { $0.localizedCaseInsensitiveContains(trimmed) }
    }

    var body: some View {
        let shown = shown
        let allRows = ServiceRouting.rows(shown.groups)
        let primaryRows = allRows.filter { Self.isProxied($0) && matches($0.name, $0.label, scopes[$0.name]) }
        let secondaryRows = allRows.filter { !Self.isProxied($0) && matches($0.name, $0.label, scopes[$0.name]) }
        let showFallback = matchMenuContent != nil && matchLabel != nil && matches("其他流量", matchLabel)

        if !primaryRows.isEmpty || !secondaryRows.isEmpty || showFallback {
            VStack(alignment: .leading, spacing: 14) {
                if !primaryRows.isEmpty {
                    LazyVGrid(
                        columns: [
                            GridItem(.flexible(minimum: 220), spacing: 14),
                            GridItem(.flexible(minimum: 220), spacing: 14),
                        ],
                        spacing: 14
                    ) {
                        ForEach(primaryRows) { row in
                            PrimaryServiceCard(
                                row: row,
                                scope: scopes[row.name],
                                isLive: shown.isLive,
                                isCustomised: Self.isCustomised(row)
                            )
                        }
                    }
                }

                if !secondaryRows.isEmpty || showFallback {
                    VStack(spacing: 0) {
                        ForEach(Array(secondaryRows.enumerated()), id: \.element.id) { index, row in
                            if index > 0 { CalmDivider(inset: 16) }
                            SecondaryServiceRow(
                                row: row,
                                scope: scopes[row.name],
                                isLive: shown.isLive,
                                isCustomised: Self.isCustomised(row)
                            )
                        }
                        if showFallback, let matchMenuContent, let matchLabel {
                            if !secondaryRows.isEmpty { CalmDivider(inset: 16) }
                            FallbackServiceRow(
                                targetLabel: matchLabel,
                                problem: matchProblem,
                                menuContent: matchMenuContent
                            )
                        }
                    }
                    .surface(radius: CalmRadius.hero)
                }

                if pageIsActive, let error = nodes.actionError {
                    Text(error)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                        .padding(.horizontal, 4)
                }
            }
        }
    }

    static func isCustomised(_ row: ServiceRouting.Row) -> Bool {
        guard let current = row.current else { return false }
        let defaultChoice = DefaultProfile.directServiceGroups.contains(row.name) ? "DIRECT" : CoreDefaults.selectGroup
        return current != defaultChoice
    }
}

/// Generous airy card for the 4 core proxy services: title + scope on top, hairline divider, chosen exit + live latency below.
private struct PrimaryServiceCard: View {
    let row: ServiceRouting.Row
    let scope: String?
    let isLive: Bool
    let isCustomised: Bool

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    @Environment(\.colorScheme) private var scheme
    @State private var hovering = false

    private static let shape = RoundedRectangle(cornerRadius: CalmRadius.hero, style: .continuous)

    var body: some View {
        let choice = Binding(get: { row.current ?? "" }, set: { member in
            guard member != row.current else { return }
            chooseMember(member, in: row.name, isLive: isLive, nodes: nodes, controller: controller)
        })
        Menu {
            Picker(row.name, selection: choice) {
                ForEach(row.menu.specials) { Text($0.label).tag($0.id) }
                ForEach(row.menu.regions) { region in
                    Section(region.title) { ForEach(region.options) { Text($0.label).tag($0.id) } }
                }
                if let current = row.current, !row.menu.specials.contains(where: { $0.id == current }),
                   !row.menu.regions.contains(where: { $0.options.contains { $0.id == current } }) {
                    Text(row.label).tag(current)
                }
            }
            .pickerStyle(.inline)
            .labelsHidden()
        } label: {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .top, spacing: 8) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(row.name)
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                        if let scope {
                            Text(scope)
                                .font(.system(size: 11.5))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.tail)
                        }
                    }
                    Spacer(minLength: 6)
                    Image(systemName: "chevron.up.chevron.down")
                        .font(.system(size: 9.5, weight: .semibold))
                        .foregroundStyle(hovering ? .secondary : .tertiary)
                        .padding(.top, 3)
                        .accessibilityHidden(true)
                }

                Rectangle()
                    .fill(CalmTheme.divider(scheme))
                    .frame(height: 0.5)

                HStack(spacing: 8) {
                    Text(row.label)
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if row.targetIsGone {
                        StatusBadge(word: "已失效", help: "「\(row.label)」已不在这个策略组里")
                    }
                    Spacer(minLength: 8)
                    trailingDetail
                }
            }
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background {
                Self.shape
                    .fill(CalmTheme.cardFill(scheme))
                    .overlay {
                        if hovering {
                            Self.shape.fill(CalmTheme.rowHover(scheme))
                        }
                    }
            }
            .overlay {
                Self.shape.strokeBorder(
                    hovering ? Color.primary.opacity(0.14) : CalmTheme.cardBorder(scheme),
                    lineWidth: 0.5
                )
            }
            .contentShape(Self.shape)
        }
        .menuStyle(.button)
        .buttonStyle(.plain)
        .menuIndicator(.hidden)
        .focusable()
        .contentShape(.focusEffect, Self.shape)
        .onHover { hovering = $0 }
        .disabled(!controller.canEditPolicies)
        .help(row.resolvedHelp ?? "")
        .accessibilityLabel("\(row.name) 的出口")
        .accessibilityValue(row.label)
    }

    @ViewBuilder private var trailingDetail: some View {
        if row.current == "DIRECT" {
            Text("本地直连")
                .font(.system(size: 11.5))
                .foregroundStyle(.secondary)
        } else if let delay = row.resolvedDelay, delay != .unknown {
            DelayText(state: delay)
                .font(.system(size: 11.5))
        } else if row.current == CoreDefaults.selectGroup {
            Text("跟随主出口")
                .font(.system(size: 11.5))
                .foregroundStyle(.secondary)
        }
    }
}

/// Calm single-line row inside the grouped secondary card for domestic/default-direct services.
private struct SecondaryServiceRow: View {
    let row: ServiceRouting.Row
    let scope: String?
    let isLive: Bool
    let isCustomised: Bool

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    @Environment(\.colorScheme) private var scheme
    @State private var hovering = false

    var body: some View {
        let choice = Binding(get: { row.current ?? "" }, set: { member in
            guard member != row.current else { return }
            chooseMember(member, in: row.name, isLive: isLive, nodes: nodes, controller: controller)
        })
        Menu {
            Picker(row.name, selection: choice) {
                ForEach(row.menu.specials) { Text($0.label).tag($0.id) }
                ForEach(row.menu.regions) { region in
                    Section(region.title) { ForEach(region.options) { Text($0.label).tag($0.id) } }
                }
                if let current = row.current, !row.menu.specials.contains(where: { $0.id == current }),
                   !row.menu.regions.contains(where: { $0.options.contains { $0.id == current } }) {
                    Text(row.label).tag(current)
                }
            }
            .pickerStyle(.inline)
            .labelsHidden()
        } label: {
            HStack(spacing: 10) {
                Text(row.name)
                    .font(.system(size: 13.5, weight: .medium))
                    .foregroundStyle(.primary)
                if let scope {
                    Text(scope)
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
                Spacer(minLength: 10)
                if row.targetIsGone {
                    StatusBadge(word: "已失效", help: "「\(row.label)」已不在这个策略组里")
                }
                HStack(spacing: 5) {
                    Text(row.label)
                        .font(.system(size: 13))
                        .foregroundStyle(isCustomised ? Color.primary : Color.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Image(systemName: "chevron.up.chevron.down")
                        .font(.system(size: 9, weight: .semibold))
                        .foregroundStyle(.tertiary)
                        .accessibilityHidden(true)
                }
            }
            .padding(.horizontal, 16)
            .frame(minHeight: 44)
            .background(hovering ? CalmTheme.rowHover(scheme) : Color.clear)
            .contentShape(Rectangle())
        }
        .menuStyle(.button)
        .buttonStyle(.plain)
        .menuIndicator(.hidden)
        .focusable()
        .contentShape(.focusEffect, Rectangle())
        .onHover { hovering = $0 }
        .disabled(!controller.canEditPolicies)
        .help(row.resolvedHelp ?? "")
        .accessibilityLabel("\(row.name) 的出口")
        .accessibilityValue(row.label)
    }
}

/// Fallback exit row (`其他未命中流量`) at the bottom of the secondary calm card.
private struct FallbackServiceRow: View {
    let targetLabel: String
    let problem: String?
    let menuContent: AnyView

    @EnvironmentObject private var controller: ProxyController
    @Environment(\.colorScheme) private var scheme
    @State private var hovering = false

    var body: some View {
        Menu {
            menuContent
        } label: {
            HStack(spacing: 10) {
                Text("其他流量")
                    .font(.system(size: 13.5, weight: .medium))
                    .foregroundStyle(.primary)
                Spacer(minLength: 10)
                if let problem {
                    StatusBadge(word: "无效", help: problem)
                }
                HStack(spacing: 5) {
                    Text(targetLabel)
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Image(systemName: "chevron.up.chevron.down")
                        .font(.system(size: 9, weight: .semibold))
                        .foregroundStyle(.tertiary)
                        .accessibilityHidden(true)
                }
            }
            .padding(.horizontal, 16)
            .frame(minHeight: 44)
            .background(hovering ? CalmTheme.rowHover(scheme) : Color.clear)
            .contentShape(Rectangle())
        }
        .menuStyle(.button)
        .buttonStyle(.plain)
        .menuIndicator(.hidden)
        .focusable()
        .contentShape(.focusEffect, Rectangle())
        .onHover { hovering = $0 }
        .disabled(!controller.canEditPolicies)
        .help("未命中任何规则时的默认出口")
        .accessibilityLabel("其他流量的目标")
        .accessibilityValue(targetLabel)
    }
}
