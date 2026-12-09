import SwiftUI

/// The header of a grouped-Form section or a card and, in the `.column` variant, of a list-column section: small (13 / 11 pt as
/// text styles, so it follows the system's text size), semibold, secondary (owner, 2026-10-08: card titles and Form headers share one look).
struct SectionHeader: View {
    enum Style { case section, column }

    @Environment(\.compactSectionHeaders) private var compact

    let title: String
    var style: Style = .section

    init(_ title: String, style: Style = .section) {
        self.title = title
        self.style = style
    }

    var body: some View {
        Text(title)
            .font(style == .section ? .body.weight(.semibold) : .subheadline.weight(.semibold))
            .foregroundStyle(.secondary)
            .textCase(nil)
            .accessibilityAddTraits(.isHeader)
            // `listSectionSpacing` does not exist on macOS: a form that asks for the mockup's tighter header gaps (about
            // 12 pt above a section, 8 pt from header to group) pulls the header in instead.
            .padding(.top, compact ? -8 : 0)
            .padding(.bottom, compact ? -6 : 0)
    }
}

private struct CompactSectionHeadersKey: EnvironmentKey {
    static let defaultValue = false
}

extension EnvironmentValues {
    var compactSectionHeaders: Bool {
        get { self[CompactSectionHeadersKey.self] }
        set { self[CompactSectionHeadersKey.self] = newValue }
    }
}

#Preview("SectionHeader") {
    VStack(alignment: .leading, spacing: 8) {
        SectionHeader("订阅")
        SectionHeader("地区", style: .column)
    }
    .padding()
}
