import SwiftUI
import UIKit

/// Colours the three apps share (`docs/design/platforms.md`). Latency values are darker than the system green and orange so
/// they keep 4.5:1 on a white card, on the selection fill and on a dark card.
enum IOSColors {
    /// The selected tile's fill and text.
    static let selectionFill = dynamic(light: 0xDBE1FF, dark: 0x2F4778)
    static let selectionText = dynamic(light: 0x003DA9, dark: 0xDBE1FF)
    /// Up to 500 ms. Light `#067035`: `#08783C` from the spec gives only 4.3:1 on the selection fill.
    static let fast = dynamic(light: 0x067035, dark: 0x71D69B)
    /// From 1000 ms and 超时. Light `#9C4600` (`#A74B00` gives 4.45:1 on the selection fill).
    static let slow = dynamic(light: 0x9C4600, dark: 0xFFB36F)
    /// Cards and tiles on the grouped background.
    static let card = Color(.secondarySystemGroupedBackground)

    private static func dynamic(light: UInt32, dark: UInt32) -> Color {
        Color(UIColor { $0.userInterfaceStyle == .dark ? rgb(dark) : rgb(light) })
    }

    private static func rgb(_ hex: UInt32) -> UIColor {
        UIColor(red: CGFloat((hex >> 16) & 0xFF) / 255, green: CGFloat((hex >> 8) & 0xFF) / 255,
                blue: CGFloat(hex & 0xFF) / 255, alpha: 1)
    }

    static func delay(ms: Int) -> Color {
        if ms <= DelayState.fastThreshold { return fast }
        if ms >= DelayState.slowThreshold { return slow }
        return Color(.label)
    }
}

/// Vertical spacing the tabs share.
enum IOSLayout {
    /// From the bottom of a tab's large title to its first card, the same on every tab (owner, 2026-12-17: between the
    /// 13 pt of a plain list and the 18 pt 节点 had; may still become 14).
    static let titleGap: CGFloat = 15
    /// What the navigation bar itself leaves below the characters of a large title before the scroll content starts
    /// (38 px at 3x on 概览 and 设置).
    private static let barBelowTitle: CGFloat = 38.0 / 3
    /// The top content margin of a tab whose scroll content starts right under its large title.
    static let contentTop: CGFloat = titleGap - barBelowTitle
    /// Between two tiles, across and down.
    static let tileSpacing: CGFloat = 10
    /// Between the sections of tiles: the compact spacing (6 pt) plus the half gap the edge rows used to carry, so a section's
    /// last tiles stay as far from the next title as before.
    static let tileSectionSpacing: CGFloat = 11
}

extension View {
    /// Puts the first card of a tab `IOSLayout.titleGap` below its large title.
    func iosTabContentTop() -> some View {
        contentMargins(.top, IOSLayout.contentTop, for: .scrollContent)
    }

    /// A plain card on the grouped background: content area only, never glass.
    func iosCard(radius: CGFloat = 24) -> some View {
        background(IOSColors.card, in: RoundedRectangle(cornerRadius: radius, style: .continuous))
    }
}

/// One member as a small card: the name (two lines at most), then its latency, or for a member that is a group the member that
/// group currently uses. The selected one is filled; nothing else marks it (no ✓, no outline).
struct IOSNodeTile: View {
    enum Detail: Equatable {
        case none
        case delay(DelayState, isOutdated: Bool)
        /// A group member: the member it currently uses.
        case member(String)
    }

    let name: String
    let detail: Detail
    let isSelected: Bool

    private var hasDetail: Bool {
        switch detail {
        case .none, .delay(.unknown, _): return false
        default: return true
        }
    }

    private var secondary: Color { isSelected ? IOSColors.selectionText.opacity(0.8) : Color(.secondaryLabel) }

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            // A long name loses its middle, where subscription names repeat least; VoiceOver reads it whole.
            Text(name)
                .font(.callout.weight(isSelected ? .semibold : .regular))
                .foregroundStyle(isSelected ? IOSColors.selectionText : Color(.label))
                .lineLimit(2)
                .truncationMode(.middle)
                .multilineTextAlignment(.leading)
                .frame(maxWidth: .infinity, alignment: .leading)
                .accessibilityLabel(Text(verbatim: name))
            if hasDetail { detailView }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        // Top-aligned always, so every name in a row starts on the same line.
        .frame(maxWidth: .infinity, minHeight: 56, maxHeight: .infinity, alignment: .topLeading)
        .background(isSelected ? IOSColors.selectionFill : IOSColors.card,
                    in: RoundedRectangle(cornerRadius: 16, style: .continuous))
        .contentShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
    }

    @ViewBuilder private var detailView: some View {
        switch detail {
        case .none:
            EmptyView()
        case .member(let member):
            Text(member)
                .font(.subheadline)
                .foregroundStyle(secondary)
                .lineLimit(1)
        case .delay(let state, let isOutdated):
            IOSDelayLabel(state: state, isOutdated: isOutdated, secondary: secondary)
        }
    }
}

/// A tile that can be picked: the whole card is the button, read by VoiceOver as one selectable item.
struct IOSSelectableTile: View {
    let tile: IOSNodeTile
    let action: (() -> Void)?

    var body: some View {
        if let action {
            Button(action: action) { tile }
                .buttonStyle(IOSTileButtonStyle())
                .accessibilityAddTraits(tile.isSelected ? .isSelected : [])
        } else {
            tile
                .accessibilityElement(children: .combine)
                .accessibilityAddTraits(tile.isSelected ? .isSelected : [])
        }
    }
}

private struct IOSTileButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .opacity(configuration.isPressed ? 0.6 : 1)
    }
}

/// Tiles as list rows: two equal-height columns, one at accessibility text sizes. Each pair is one row, so a list of hundreds of
/// nodes stays lazy; use inside a `Section` of a `List`.
struct IOSTileRows<Tile: View>: View {
    /// One per tile, unique (core names, or row indices for names that may repeat).
    let ids: [String]
    @ViewBuilder let tile: (String) -> Tile
    @Environment(\.dynamicTypeSize) private var typeSize

    private struct Chunk: Identifiable {
        var id: String { ids[0] }
        var ids: [String]
    }

    private var columns: Int { typeSize.isAccessibilitySize ? 1 : 2 }

    private var chunks: [Chunk] {
        stride(from: 0, to: ids.count, by: columns).map { Chunk(ids: Array(ids[$0..<min($0 + columns, ids.count)])) }
    }

    var body: some View {
        let last = chunks.last?.id
        ForEach(chunks) { chunk in
            HStack(alignment: .top, spacing: IOSLayout.tileSpacing) {
                ForEach(chunk.ids, id: \.self) { id in
                    tile(id)
                }
                if chunk.ids.count < columns {
                    Color.clear.frame(maxWidth: .infinity)
                        .accessibilityHidden(true)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            // The gap goes between rows only: the first and last rows sit where a plain list's rows would.
            .listRowInsets(EdgeInsets(top: 0, leading: 0, bottom: chunk.id == last ? 0 : IOSLayout.tileSpacing, trailing: 0))
            .listRowBackground(Color.clear)
            .listRowSeparator(.hidden)
        }
    }
}

/// A section title above tiles: the name one weight heavier than body text, with an optional trailing control.
struct IOSSectionTitle<Trailing: View>: View {
    let title: String
    @ViewBuilder let trailing: () -> Trailing

    var body: some View {
        HStack(spacing: 8) {
            Text(title)
                .font(.headline)
                .foregroundStyle(Color(.label))
                .lineLimit(2)
                .accessibilityAddTraits(.isHeader)
            Spacer(minLength: 8)
            trailing()
        }
        .textCase(nil)
        // Line the title up with the tiles' text rather than the list's header inset.
        .padding(.leading, -6)
    }
}

extension IOSSectionTitle where Trailing == EmptyView {
    init(_ title: String) {
        self.init(title: title) { EmptyView() }
    }
}

/// The ⋯ of a section title: a small round button, the menu's items inside.
struct IOSMoreMenu<Content: View>: View {
    @ViewBuilder let content: () -> Content

    var body: some View {
        Menu {
            content()
        } label: {
            Image(systemName: "ellipsis")
                .font(.body.weight(.semibold))
                // A fixed grey: inside a menu `.secondary` is a paler accent colour.
                .foregroundStyle(Color(.secondaryLabel))
                .frame(width: 30, height: 30)
                .background(Color(.tertiarySystemFill), in: Circle())
                .contentShape(Circle())
        }
        .accessibilityLabel("更多")
    }
}

/// The ways to add nodes, named alike on the Mac, the iPhone and Android: the 节点 page's + menu has all four, its empty page and
/// 概览's empty state the first two of `emptyChoices`.
enum IOSAddAction: Hashable {
    /// 粘贴链接…: share links pasted or typed, previewed before they are added.
    case links
    /// 添加节点…: one node by its fields (the node form shared with the Mac).
    case form
    case subscription
    case file

    /// The + menu's order.
    static let menuOrder: [IOSAddAction] = [.links, .form, .subscription, .file]

    var title: String {
        switch self {
        case .links: return String(localized: "粘贴链接…")
        case .form: return String(localized: "添加节点…")
        case .subscription: return String(localized: "添加订阅…")
        case .file: return String(localized: "从文件导入…")
        }
    }

    var symbol: String {
        switch self {
        case .links: return "doc.on.clipboard"
        case .form: return "plus"
        case .subscription: return "arrow.triangle.2.circlepath"
        case .file: return "doc"
        }
    }
}

/// Shown instead of tiles when there are no nodes: 添加订阅… (the usual way) and 粘贴链接…, as on Android, and nothing else.
struct IOSAddNodeButtons: View {
    let action: (IOSAddAction) -> Void

    var body: some View {
        VStack(spacing: 12) {
            button(.subscription).buttonStyle(.borderedProminent)
            button(.links).buttonStyle(.bordered)
        }
        .controlSize(.large)
        .frame(maxWidth: 300)
        .frame(maxWidth: .infinity)
    }

    private func button(_ add: IOSAddAction) -> some View {
        Button { action(add) } label: {
            Text(add.title)
                .fontWeight(.semibold)
                .frame(maxWidth: .infinity)
        }
    }
}
