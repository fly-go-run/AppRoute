import AppKit

/// The blue of the app icon (RB1): every neutral fill and hairline of the Mac app is this blue at a low opacity instead of grey.
enum IconTint {
    /// The icon's background, `#0063DC`; also the accent colour in light mode.
    static let light = NSColor(srgbRed: 0, green: 99 / 255, blue: 220 / 255, alpha: 1)
    /// The shade on the rabbit's fur: over a dark window the icon's own blue would only darken it.
    static let dark = NSColor(srgbRed: 158 / 255, green: 194 / 255, blue: 1, alpha: 1)

    /// The window under every page: white with a trace of the blue, a blue-black in dark mode.
    static let canvas = dynamic(light: NSColor(srgbRed: 253 / 255, green: 254 / 255, blue: 1, alpha: 1),
                                dark: NSColor(srgbRed: 24 / 255, green: 27 / 255, blue: 35 / 255, alpha: 1))

    /// The bar at the foot of an inspector: the colour the inspector has over its material.
    static let pane = dynamic(light: NSColor(srgbRed: 237 / 255, green: 242 / 255, blue: 250 / 255, alpha: 1),
                              dark: NSColor(srgbRed: 43 / 255, green: 46 / 255, blue: 54 / 255, alpha: 1))

    /// Every second row of 连接, a little fainter than a card.
    static let stripe = dynamic(light: light.withAlphaComponent(0.045), dark: dark.withAlphaComponent(0.06))

    /// Cards and tiles of the menu bar panel.
    static let panelFill = NSColor(name: nil) { appearance in
        let match = appearance.bestMatch(from: [.aqua, .darkAqua, .accessibilityHighContrastAqua, .accessibilityHighContrastDarkAqua])
        switch match {
        case .darkAqua: return dark.withAlphaComponent(0.10)
        case .accessibilityHighContrastDarkAqua: return dark.withAlphaComponent(0.20)
        case .accessibilityHighContrastAqua: return light.withAlphaComponent(0.16)
        default: return light.withAlphaComponent(0.075)
        }
    }

    static func dynamic(light: NSColor, dark: NSColor) -> NSColor {
        NSColor(name: nil) { appearance in appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? dark : light }
    }
}

/// The neutral segmented control (DS1, DS2): a pale blue track (`IconTint`) with a white pill for the selected segment (white at about 22 % in
/// dark), never the accent fill, like the mockup's `--seg` and `--seg-on`. Dynamic colours resolve with the appearance of the
/// view they are drawn in, so the look does not depend on the window being key.
enum NeutralSegmentColors {
    static let lightPill = NSColor.white
    static let darkPill = NSColor.white.withAlphaComponent(0.22)
    static let lightTrack = IconTint.light.withAlphaComponent(0.11)
    static let darkTrack = IconTint.dark.withAlphaComponent(0.13)

    static let pill = IconTint.dynamic(light: lightPill, dark: darkPill)
    static let track = IconTint.dynamic(light: lightTrack, dark: darkTrack)
}

/// The choice logic of the segmented control, apart from the view so it can be tested.
enum SegmentedSelection {
    /// The value an arrow key moves to: one step from `current` inside `values`, stopping at the ends (a radio group does not
    /// wrap). With no current value (the bound value is not among the segments) the first step lands on the nearest end.
    static func moved<Value: Equatable>(from current: Value?, by step: Int, in values: [Value]) -> Value? {
        guard !values.isEmpty else { return nil }
        guard let current, let index = values.firstIndex(of: current) else { return step < 0 ? values.last : values.first }
        return values[min(max(index + step, 0), values.count - 1)]
    }

    /// The value drawn selected: the one just chosen until the binding follows it (a change may take a moment to save), else the
    /// binding's.
    static func displayed<Value>(pending: Value?, bound: Value) -> Value { pending ?? bound }

    /// Whether the pending choice is over: the binding followed it. When the binding never does (the change was refused), the
    /// view drops it after `refusalDelay` and goes back to the bound value.
    static func isSettled<Value: Equatable>(pending: Value?, bound: Value) -> Bool { pending == nil || pending == bound }

    static var refusalDelay: Duration { .seconds(1) }
}
