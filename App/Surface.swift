import SwiftUI

/// Corner radius scale for AppRoute's Apple Calm Studio design system.
enum CalmRadius {
    static let hero: CGFloat = 16
    static let card: CGFloat = 14
    static let control: CGFloat = 10
}

/// Shared color, surface, border, and semantic palette for AppRoute's Apple Calm Studio language.
/// Light mode uses crisp white window canvas + whisper-soft lifted surfaces (#F7F7F9) with hairline borders;
/// dark mode uses native dark canvas + softly lifted warm-charcoal surfaces with fine edge definition.
@MainActor
enum CalmTheme {
    static func canvas(_ scheme: ColorScheme) -> Color {
        Color(nsColor: .windowBackgroundColor)
    }

    static func cardFill(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color.white.opacity(0.055) : Color.black.opacity(0.028)
    }

    static func cardBorder(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color.white.opacity(0.09) : Color.black.opacity(0.07)
    }

    static func elevatedFill(_ scheme: ColorScheme) -> Color {
        // Over the dark track (0.07) the selected segment needs a clear step up to read as selected, not only its weight.
        scheme == .dark ? Color.white.opacity(0.17) : Color.white
    }

    static func pillTrack(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color.white.opacity(0.07) : Color.black.opacity(0.05)
    }

    static func divider(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color.white.opacity(0.08) : Color.black.opacity(0.065)
    }

    static func rowHover(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color.white.opacity(0.045) : Color.black.opacity(0.028)
    }

    static func elevatedShadow(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color.black.opacity(0.28) : Color.black.opacity(0.06)
    }

    static func accentTint(_ scheme: ColorScheme) -> Color {
        Color.accentColor.opacity(scheme == .dark ? 0.14 : 0.065)
    }

    static func accentBorder(_ scheme: ColorScheme) -> Color {
        Color.accentColor.opacity(scheme == .dark ? 0.42 : 0.30)
    }

    /// Healthy / connected / low-latency semantic accent.
    static let positive = Color.green
    static func positiveTint(_ scheme: ColorScheme) -> Color {
        Color.green.opacity(scheme == .dark ? 0.16 : 0.11)
    }

    /// Caution / high-latency / reject semantic accent (never `.red` in main UI per RestraintLintTests).
    static let caution = Color.orange
    static func cautionTint(_ scheme: ColorScheme) -> Color {
        Color.orange.opacity(scheme == .dark ? 0.16 : 0.11)
    }
}

/// Hairline inset divider matching AppRoute's Apple Calm cards.
struct CalmDivider: View {
    var inset: CGFloat = 16
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        Rectangle()
            .fill(CalmTheme.divider(scheme))
            .frame(height: 0.5)
            .padding(.leading, inset)
    }
}

/// Apple-style quiet segmented pill control (e.g., 规则's 分流策略 | 自定义规则 | 规则集与内置).
struct CalmSegmentedPill<Value: Hashable>: View {
    struct Item: Identifiable {
        let value: Value
        let label: String
        var count: Int? = nil
        var id: Value { value }
    }

    let items: [Item]
    @Binding var selection: Value
    var fillsWidth: Bool = false
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        HStack(spacing: 2) {
            ForEach(items) { item in
                let isSelected = selection == item.value
                Button {
                    withAnimation(.easeOut(duration: 0.16)) { selection = item.value }
                } label: {
                    HStack(spacing: 5) {
                        Text(item.label)
                            .font(.system(size: 12.5, weight: isSelected ? .semibold : .medium))
                            .foregroundStyle(isSelected ? .primary : .secondary)
                        if let count = item.count, count > 0 {
                            Text("\(count)")
                                .font(.system(size: 11, weight: .medium))
                                .monospacedDigit()
                                .foregroundStyle(isSelected ? .secondary : .tertiary)
                        }
                    }
                    .frame(maxWidth: fillsWidth ? .infinity : nil)
                    .padding(.horizontal, fillsWidth ? 6 : 12)
                    .padding(.vertical, 5.5)
                    .background {
                        if isSelected {
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .fill(CalmTheme.elevatedFill(scheme))
                                .shadow(color: CalmTheme.elevatedShadow(scheme), radius: 2, x: 0, y: 1)
                        }
                    }
                    .contentShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                }
                .buttonStyle(.plain)
            }
        }
        .padding(3)
        .background(CalmTheme.pillTrack(scheme), in: RoundedRectangle(cornerRadius: CalmRadius.control, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: CalmRadius.control, style: .continuous)
                .strokeBorder(CalmTheme.cardBorder(scheme), lineWidth: 0.5)
        )
    }
}

/// The one panel under every card across AppRoute (Overview, Rules, Nodes, Apps, Connections, Menu Bar):
/// subtle fill, crisp hairline border, clipped cleanly to the requested corner radius.
struct Surface: ViewModifier {
    static let cornerRadius: CGFloat = CalmRadius.card
    var radius: CGFloat = Self.cornerRadius

    @Environment(\.colorScheme) private var scheme

    /// A grouped `Form` section measures 247 over a white window and 37 over a dark one (30): subtle tint.
    static func fill(_ scheme: ColorScheme) -> Color {
        CalmTheme.cardFill(scheme)
    }

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
        content
            .background(Self.fill(scheme))
            .clipShape(shape)
            .overlay(shape.strokeBorder(CalmTheme.cardBorder(scheme), lineWidth: 0.5))
    }
}

extension View {
    func surface(radius: CGFloat = Surface.cornerRadius) -> some View {
        modifier(Surface(radius: radius))
    }
}

/// A `Surface` that is a control: it darkens a little under the pointer and more while pressed, so at rest a clickable panel
/// and a read-only one are told apart by the chevron it carries, and in use by the response.
struct SurfaceButtonStyle: ButtonStyle {
    var radius: CGFloat = Surface.cornerRadius

    func makeBody(configuration: Configuration) -> some View {
        SurfaceButtonBody(configuration: configuration, radius: radius)
    }
}

private struct SurfaceButtonBody: View {
    let configuration: ButtonStyle.Configuration
    let radius: CGFloat
    @Environment(\.colorScheme) private var scheme
    @Environment(\.isEnabled) private var isEnabled
    @State private var isHovering = false

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
        configuration.label
            .contentShape(shape)
            .background {
                shape
                    .fill(Surface.fill(scheme))
                    .overlay {
                        shape.fill(Color.primary.opacity(configuration.isPressed ? 0.075 : (isHovering && isEnabled ? 0.035 : 0)))
                    }
            }
            .overlay(shape.strokeBorder(isHovering && isEnabled ? Color.primary.opacity(0.14) : CalmTheme.cardBorder(scheme), lineWidth: 0.5))
            .onHover { isHovering = $0 }
    }
}
