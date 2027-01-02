import SwiftUI

/// A row's status the way System Settings shows it, in one place everywhere: on the trailing side, immediately left of the row's
/// control or value, one grey word with the reason as the tooltip. No icon and no colour (owner, 2026-10-09: restraint);
/// `blocksTraffic` stays as data for the callers' problem ordering and changes nothing here.
struct StatusBadge: View {
    var word: String?
    var help: String
    var blocksTraffic = false

    var body: some View {
        HStack(spacing: 4) {
            if let word { Text(word).foregroundStyle(.secondary) }
        }
        .help(help.inAppLanguage)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel([word, help.inAppLanguage].compactMap { $0 }.joined(separator: String(localized: "，")))
    }
}

/// A row that leads to another page or item: the whole row is the target, with a trailing value and a chevron
/// (System Settings' rows), not a blue word.
/// The row's margins and height are part of the button, so its whole area (margins included) takes the click, not only the text.
struct ChevronRow<Label: View, Trailing: View>: View {
    var value: String?
    /// The row's leading and trailing margin inside a card; 0 in a `Form`, which lays its rows out itself.
    var inset: CGFloat = 0
    var minHeight: CGFloat?
    let action: () -> Void
    /// Left of the value and the chevron: a `StatusBadge`.
    let trailing: Trailing
    let label: Label

    init(value: String? = nil, inset: CGFloat = 0, minHeight: CGFloat? = nil, action: @escaping () -> Void,
         @ViewBuilder trailing: () -> Trailing, @ViewBuilder label: () -> Label) {
        self.value = value
        self.inset = inset
        self.minHeight = minHeight
        self.action = action
        self.trailing = trailing()
        self.label = label()
    }

    var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                label
                Spacer(minLength: 8)
                trailing
                if let value { Text(value).foregroundStyle(.secondary) }
                Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.tertiary)
            }
            .padding(.horizontal, inset)
            .frame(minHeight: minHeight)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

extension ChevronRow where Trailing == EmptyView {
    init(value: String? = nil, inset: CGFloat = 0, minHeight: CGFloat? = nil, action: @escaping () -> Void,
         @ViewBuilder label: () -> Label) {
        self.init(value: value, inset: inset, minHeight: minHeight, action: action, trailing: { EmptyView() }, label: label)
    }
}

/// A node's name cell: the name and, as a caption, the entry it goes through. A chain that cannot work is a badge in the
/// delay cell (`NodeDelayCell`); where the table has no delay column it stays here.
struct NodeNameCell: View {
    let name: String
    let note: ChainRules.Note?
    var showsProblem = false
    /// Where traffic leaves by default (节点选择's node): a quiet accent checkmark after the name, this as its tooltip.
    var exitHelp: String?

    var body: some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 1) {
                Text(NodeFlag.prefixed(name)).lineLimit(1).help(name).layoutPriority(1)
                if let note, !note.isProblem {
                    Text(note.text).font(.subheadline).foregroundStyle(.secondary).lineLimit(1).help(note.help ?? "")
                }
            }
            if let exitHelp {
                Image(systemName: "checkmark").font(.caption.weight(.semibold)).foregroundStyle(Color.accentColor)
                    .help(exitHelp).accessibilityLabel(exitHelp)
            }
            if showsProblem, let note, note.isProblem {
                Spacer(minLength: 4)
                StatusBadge(word: String(localized: "链路无效"), help: note.text)
            }
        }
    }
}

/// A node's delay cell: the delay, or in its place `链路无效` when the chain cannot work (the delay would measure nothing).
struct NodeDelayCell: View {
    let state: DelayState
    var outdatedAt: Date? = nil
    let note: ChainRules.Note?

    var body: some View {
        if case .unsupported(let options) = state {
            StatusBadge(word: String(localized: "不支持"), help: String(localized: "不支持的节点选项：\(options.listed)"))
        } else if let note, note.isProblem {
            StatusBadge(word: String(localized: "链路无效"), help: note.text)
        } else {
            DelayText(state: state, outdatedAt: outdatedAt)
        }
    }
}

/// The bottom row of an inspector: actions on the leading side, the destructive one last on the trailing side. The inspector is
/// 240 to 270 pt wide, so a row of three buttons does not always fit: `more` holds the secondary actions, which stay buttons while
/// the row fits and fold into one menu when it does not.
struct InspectorActionBar<Content: View, More: View>: View {
    let content: Content
    let more: More

    init(@ViewBuilder content: () -> Content, @ViewBuilder more: () -> More) {
        self.content = content()
        self.more = more()
    }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 8) { content; more }.fixedSize(horizontal: true, vertical: false)
            HStack(spacing: 8) {
                content
                Menu { more } label: { Label("更多", systemImage: "ellipsis.circle") }
                    .menuStyle(.button)
                    .menuIndicator(.hidden)
                    .labelStyle(.iconOnly)
                    .fixedSize()
                    .help("更多操作")
            }
            .fixedSize(horizontal: true, vertical: false)
        }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(CalmTheme.paneSolid)
            .overlay(alignment: .top) { Divider() }
    }
}

extension InspectorActionBar where More == EmptyView {
    init(@ViewBuilder content: () -> Content) {
        self.init(content: content, more: { EmptyView() })
    }
}
