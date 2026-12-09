import AppKit

/// The neutral segmented control (DS1, DS2): a grey track with a white pill for the selected segment (white at about 22 % in
/// dark), never the accent fill, like the mockup's `--seg` and `--seg-on`. Dynamic colours resolve with the appearance of the
/// view they are drawn in, so the look does not depend on the window being key.
enum NeutralSegmentColors {
    static let lightPill = NSColor.white
    static let darkPill = NSColor.white.withAlphaComponent(0.22)
    static let lightTrack = NSColor.black.withAlphaComponent(0.07)
    static let darkTrack = NSColor.white.withAlphaComponent(0.10)

    static let pill = dynamic(light: lightPill, dark: darkPill)
    static let track = dynamic(light: lightTrack, dark: darkTrack)

    private static func dynamic(light: NSColor, dark: NSColor) -> NSColor {
        NSColor(name: nil) { appearance in appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? dark : light }
    }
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
