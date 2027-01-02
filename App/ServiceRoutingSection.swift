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
                VStack(alignment: .leading, spacing: 4) {
                    Text(title)
                        .font(.system(size: 13))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    if let subtitle {
                        Text(subtitle)
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer(minLength: 8)
                if let value {
                    Text(value)
                        .font(.system(size: 12))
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
            .padding(.horizontal, 12)
            .padding(.vertical, subtitle == nil ? 0 : 10)
            .frame(minHeight: subtitle == nil ? 44 : 52)
            .background(hovering ? CalmTheme.rowHover(scheme) : Color.clear)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovering = $0 }
    }
}

/// Fixed service order keeps the row under the pointer when the user switches to DIRECT.
struct ServiceRoutingSection: View {
    var query: String = ""
    /// Scope remains searchable and available in the tooltip.
    var scopes: [String: String] = [:]
    var matchLabel: String? = nil
    var matchProblem: String? = nil
    var matchMenuContent: AnyView? = nil

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    @Environment(\.pageIsActive) private var pageIsActive

    private var shown: (groups: [GroupSnapshot], isLive: Bool) {
        visibleGroups(nodes, serving: controller.isCoreServing(visible: pageIsActive))
    }

    private func matches(_ texts: String?...) -> Bool {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return true }
        return texts.compactMap { $0 }.contains { $0.localizedCaseInsensitiveContains(trimmed) }
    }

    /// The scroll anchor of a service's row, for 概览's 常用分流.
    static func rowID(_ name: String) -> String { "service-\(name)" }

    var body: some View {
        let shown = shown
        let allRows = ServiceRouting.rows(shown.groups, profile: controller.configuration.profile)
        let rows = allRows.filter { matches($0.name, ProxyTypeLabel.displayName($0.name), $0.label, scopes[$0.name]) }
        let showFallback = matchMenuContent != nil && matchLabel != nil && matches(String(localized: "其他流量"), matchLabel)

        if !rows.isEmpty || showFallback {
            VStack(alignment: .leading, spacing: 12) {
                if !rows.isEmpty {
                    VStack(spacing: 0) {
                        HStack(spacing: 12) {
                            Text("服务")
                            Spacer()
                            Text("出口")
                        }
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 12)
                        .frame(height: 32)
                        .accessibilityHidden(true)

                        ForEach(rows) { row in
                            CalmDivider()
                            ServiceRow(row: row, scope: scopes[row.name], isLive: shown.isLive)
                                .id(Self.rowID(row.name))
                        }
                    }
                    .surface()
                }

                if showFallback, let matchMenuContent, let matchLabel {
                    FallbackServiceRow(targetLabel: matchLabel, problem: matchProblem, menuContent: matchMenuContent)
                        .surface()
                }

                if pageIsActive, let error = nodes.actionError {
                    Text(error.inAppLanguage)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                        .padding(.horizontal, 4)
                }
            }
        }
    }
}

/// The entire row opens the exit picker.
private struct ServiceRow: View {
    let row: ServiceRouting.Row
    let scope: String?
    let isLive: Bool

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    @Environment(NavigationModel.self) private var nav
    @Environment(\.colorScheme) private var scheme
    @State private var hovering = false

    var body: some View {
        // Opened from 概览's 常用分流: the row is marked like a selection until the page clears it.
        let isFocused = nav.serviceRoutingFocus == row.name
        let choice = Binding(get: { row.current ?? "" }, set: { member in
            guard member != row.current else { return }
            chooseMember(member, in: row.name, isLive: isLive, nodes: nodes, controller: controller)
        })
        Menu {
            Picker(ProxyTypeLabel.displayName(row.name), selection: choice) {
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
            HStack(spacing: 12) {
                Text(ProxyTypeLabel.displayName(row.name)).fixedSize()
                Spacer(minLength: 0)
                if row.targetIsGone {
                    StatusBadge(word: String(localized: "已失效"), help: String(localized: "「\(row.label)」已不在这个策略组里"))
                }
                ServiceSelection(label: row.label)
            }
            .padding(.horizontal, 12)
            .frame(minHeight: 42)
            .background(isFocused ? NodeTileSelection.fill(scheme) : (hovering ? CalmTheme.rowHover(scheme) : Color.clear))
            .contentShape(Rectangle())
        }
        .menuStyle(.button)
        .buttonStyle(.plain)
        .menuIndicator(.hidden)
        .focusable()
        .contentShape(.focusEffect, Rectangle())
        .onHover { hovering = $0 }
        .disabled(!controller.canEditPolicies)
        .help([row.resolvedHelp ?? row.label, scope].compactMap { $0 }.joined(separator: "\n"))
        .accessibilityLabel("\(ProxyTypeLabel.displayName(row.name)) 的出口")
        .accessibilityValue(row.targetIsGone ? String(localized: "\(row.label)，已失效") : row.label)
    }
}

private struct ServiceSelection: View {
    let label: String

    var body: some View {
        HStack(spacing: 8) {
            Text(label).lineLimit(1).truncationMode(.middle)
            Image(systemName: "chevron.up.chevron.down")
                .font(.system(size: 10, weight: .semibold))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
        }
    }
}

/// Catch-all rule, kept separate from named services.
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
            HStack(spacing: 12) {
                Text("其他流量")
                    .foregroundStyle(.primary)
                Spacer(minLength: 10)
                if let problem {
                    StatusBadge(word: String(localized: "无效"), help: problem)
                }
                ServiceSelection(label: targetLabel)
            }
            .padding(.horizontal, 12)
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
