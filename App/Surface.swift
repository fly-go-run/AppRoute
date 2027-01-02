import SwiftUI

/// The corner radius of every panel of the main window (`Surface`, MW1, owner 2026-12-17).
enum CalmRadius {
    static let card: CGFloat = 18
}

/// The window's palette, taken from the app icon (RB1, owner 2027-01-02): a white with a trace of blue, a blue-black in dark mode,
/// and panels, hairlines and hovers in the icon's blue at a low opacity (`IconTint`).
@MainActor
enum CalmTheme {
    static let canvas = Color(nsColor: IconTint.canvas)

    /// The sidebar and the inspectors (`paneTint`): over their own material, which still shows through.
    static func paneTint(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? tint(scheme, 0.05) : Color(red: 0xED / 255, green: 0xF5 / 255, blue: 1).opacity(0.6)
    }

    /// The same blue without the material, for a bar that content scrolls under.
    static let paneSolid = Color(nsColor: IconTint.pane)

    private static func tint(_ scheme: ColorScheme, _ opacity: Double) -> Color {
        Color(nsColor: scheme == .dark ? IconTint.dark : IconTint.light).opacity(opacity)
    }

    static func cardFill(_ scheme: ColorScheme) -> Color {
        tint(scheme, scheme == .dark ? 0.085 : 0.055)
    }

    static func cardBorder(_ scheme: ColorScheme) -> Color {
        tint(scheme, scheme == .dark ? 0.14 : 0.10)
    }

    static func elevatedFill(_ scheme: ColorScheme) -> Color {
        // Over the dark track the selected segment needs a clear step up to read as selected, not only its weight.
        scheme == .dark ? Color.white.opacity(0.17) : Color.white
    }

    static func pillTrack(_ scheme: ColorScheme) -> Color {
        tint(scheme, scheme == .dark ? 0.11 : 0.09)
    }

    static func divider(_ scheme: ColorScheme) -> Color {
        tint(scheme, scheme == .dark ? 0.13 : 0.10)
    }

    static func rowHover(_ scheme: ColorScheme) -> Color {
        tint(scheme, scheme == .dark ? 0.06 : 0.045)
    }

    /// What a clickable panel or tile adds to its fill under the pointer and while pressed.
    static func controlHover(_ scheme: ColorScheme) -> Color {
        tint(scheme, 0.06)
    }

    static func controlPress(_ scheme: ColorScheme) -> Color {
        tint(scheme, 0.13)
    }

    static func controlHoverBorder(_ scheme: ColorScheme) -> Color {
        tint(scheme, scheme == .dark ? 0.28 : 0.26)
    }

    /// The part of the overview's ring that is not proxied.
    static func ringTrack(_ scheme: ColorScheme) -> Color {
        tint(scheme, scheme == .dark ? 0.18 : 0.14)
    }

    static func elevatedShadow(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color.black.opacity(0.28) : Color.black.opacity(0.06)
    }
}

/// Hairline inset divider matching Rabbo's Apple Calm cards.
struct CalmDivider: View {
    var inset: CGFloat = 12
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
                            .font(.system(size: 12, weight: isSelected ? .semibold : .regular))
                            .foregroundStyle(isSelected ? .primary : .secondary)
                        if let count = item.count, count > 0 {
                            Text("\(count)")
                                .font(.system(size: 11))
                                .monospacedDigit()
                                .foregroundStyle(.secondary)
                        }
                    }
                    .frame(maxWidth: fillsWidth ? .infinity : nil)
                    .padding(.horizontal, fillsWidth ? 6 : 12)
                    .padding(.vertical, 5.5)
                    .background {
                        if isSelected {
                            Capsule()
                                .fill(CalmTheme.elevatedFill(scheme))
                                .shadow(color: CalmTheme.elevatedShadow(scheme), radius: 2, x: 0, y: 1)
                        }
                    }
                    .contentShape(Capsule())
                }
                .buttonStyle(.plain)
            }
        }
        .padding(3)
        .background(CalmTheme.pillTrack(scheme), in: Capsule())
        .overlay(
            Capsule()
                .strokeBorder(CalmTheme.cardBorder(scheme), lineWidth: 0.5)
        )
    }
}

/// The one panel under every card across Rabbo (Overview, Rules, Nodes, Apps, Connections, Menu Bar):
/// subtle fill, crisp hairline border, clipped cleanly to the requested corner radius.
struct Surface: ViewModifier {
    static let cornerRadius: CGFloat = CalmRadius.card
    var radius: CGFloat = Self.cornerRadius

    @Environment(\.colorScheme) private var scheme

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

/// The pale blue of the sidebar and the inspectors, the two panes beside the canvas.
private struct PaneTint: ViewModifier {
    @Environment(\.colorScheme) private var scheme

    func body(content: Content) -> some View {
        content.background { CalmTheme.paneTint(scheme).ignoresSafeArea() }
    }
}

extension View {
    func paneTint() -> some View {
        modifier(PaneTint())
    }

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
                        shape.fill(configuration.isPressed ? CalmTheme.controlPress(scheme) : (isHovering && isEnabled ? CalmTheme.controlHover(scheme) : .clear))
                    }
            }
            .overlay(shape.strokeBorder(isHovering && isEnabled ? CalmTheme.controlHoverBorder(scheme) : CalmTheme.cardBorder(scheme), lineWidth: 0.5))
            .onHover { isHovering = $0 }
    }
}
