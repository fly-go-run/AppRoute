import SwiftUI

/// A segmented control drawn as the mockup (`docs/design/mockup/v2.html` `.seg`, `.seg.full`): a grey rounded track, a white pill
/// under the selected segment that slides to the next, no separators. By default it takes the width it is given with equal
/// segments, 26 pt high (`fillsWidth` false: its own width, for a trailing control in a form row). The system's segmented
/// control cannot be drawn this way (separators, its own selected look), and SwiftUI's `Picker` always fills with the accent.
struct NeutralSegmentedControl<Value: Hashable>: View {
    struct Segment {
        let value: Value
        let label: String
        var help: String?
    }

    var segments: [Segment]
    @Binding var selection: Value
    var accessibilityLabel: String
    var fillsWidth = true
    var fontSize: CGFloat = 12.5

    /// The value just chosen: the pill moves at once (the change may take a moment to save); when the binding does not follow it,
    /// the control goes back to the binding after `refusalDelay`, so a refused change does not leave a pill on a value that is
    /// not in force.
    @State private var pending: Value?
    @Namespace private var pillSpace
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var displayed: Value { SegmentedSelection.displayed(pending: pending, bound: selection) }
    private var trackRadius: CGFloat { fillsWidth ? 13 : 9 }
    private var pillRadius: CGFloat { fillsWidth ? 11 : 7 }

    var body: some View {
        HStack(spacing: 0) {
            ForEach(segments.indices, id: \.self) { index in
                segmentView(segments[index])
            }
        }
        .padding(2)
        .frame(height: fillsWidth ? 26 : nil)
        .frame(maxWidth: fillsWidth ? .infinity : nil)
        .background(Color(nsColor: NeutralSegmentColors.track), in: RoundedRectangle(cornerRadius: trackRadius, style: .continuous))
        .fixedSize(horizontal: !fillsWidth, vertical: false)
        .animation(reduceMotion ? nil : .spring(duration: 0.28, bounce: 0.12), value: displayed)
        .opacity(isEnabled ? 1 : 0.45)
        .contentShape(.focusEffect, RoundedRectangle(cornerRadius: trackRadius, style: .continuous))
        .focusable(isEnabled)
        .onKeyPress(.leftArrow) { move(-1) }
        .onKeyPress(.rightArrow) { move(1) }
        .onChange(of: selection) { _, bound in
            if SegmentedSelection.isSettled(pending: pending, bound: bound) { pending = nil }
        }
        .task(id: pending) {
            guard pending != nil else { return }
            try? await Task.sleep(for: SegmentedSelection.refusalDelay)
            if !Task.isCancelled { pending = nil }
        }
        // VoiceOver reads a segmented choice (a radio group with the selected segment), not a row of loose buttons.
        .accessibilityRepresentation {
            Picker(accessibilityLabel, selection: Binding(get: { displayed }, set: { choose($0) })) {
                ForEach(segments.indices, id: \.self) { Text(segments[$0].label).tag(segments[$0].value) }
            }
            .pickerStyle(.segmented)
        }
    }

    private func segmentView(_ segment: Segment) -> some View {
        let isSelected = segment.value == displayed
        return Button { choose(segment.value) } label: {
            Text(segment.label)
                .font(.system(size: fontSize, weight: isSelected ? .medium : .regular))
                .foregroundStyle(.primary)
                .lineLimit(1)
                .padding(.horizontal, fillsWidth ? 0 : 12)
                .padding(.vertical, fillsWidth ? 0 : 3)
                .frame(maxWidth: fillsWidth ? .infinity : nil, maxHeight: fillsWidth ? .infinity : nil)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .focusable(false)
        .background {
            if isSelected {
                RoundedRectangle(cornerRadius: pillRadius, style: .continuous)
                    .fill(Color(nsColor: NeutralSegmentColors.pill))
                    .overlay { RoundedRectangle(cornerRadius: pillRadius, style: .continuous).strokeBorder(.black.opacity(0.05), lineWidth: 0.5) }
                    .shadow(color: .black.opacity(0.14), radius: 1, y: 1)
                    .matchedGeometryEffect(id: "pill", in: pillSpace)
            }
        }
        .help(segment.help ?? "")
    }

    private func choose(_ value: Value) {
        guard value != displayed else { return }
        pending = value
        selection = value
    }

    private func move(_ step: Int) -> KeyPress.Result {
        guard isEnabled, let next = SegmentedSelection.moved(from: displayed, by: step, in: segments.map(\.value)) else { return .ignored }
        choose(next)
        return .handled
    }
}

#Preview("NeutralSegmentedControl") {
    @Previewable @State var mode = OutboundMode.rule
    VStack(spacing: 16) {
        NeutralSegmentedControl(segments: OutboundMode.allCases.map { .init(value: $0, label: $0.title) },
                                selection: $mode, accessibilityLabel: "出站模式")
        NeutralSegmentedControl(segments: OutboundMode.allCases.map { .init(value: $0, label: $0.title) },
                                selection: $mode, accessibilityLabel: "出站模式", fillsWidth: false)
    }
    .padding()
    .frame(width: 280)
}
