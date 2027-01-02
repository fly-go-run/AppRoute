import AppKit
import SwiftUI

/// A line to bring into view and select (a diagnostic's line); `id` makes the same line asked for twice a new request.
struct RuleTextReveal: Equatable {
    var line: Int
    var id: Int
}

/// The monospaced text view of the rule text sheet: line numbers, native undo, the system's Find bar, no smart punctuation (a
/// rule must reach the core as typed). Wrapping is off, one rule is one line.
struct RuleTextEditor: NSViewRepresentable {
    @Binding var text: String
    /// Lines whose number is drawn heavier.
    var problemLines: Set<Int>
    var reveal: RuleTextReveal?

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeNSView(context: Context) -> NSScrollView {
        // TextKit 1 on purpose: the line number ruler measures lines with the layout manager.
        let textView = EditorTextView(usingTextLayoutManager: false)
        textView.isRichText = false
        textView.importsGraphics = false
        textView.allowsUndo = true
        textView.usesFindBar = true
        textView.isIncrementalSearchingEnabled = true
        textView.isAutomaticQuoteSubstitutionEnabled = false
        textView.isAutomaticDashSubstitutionEnabled = false
        textView.isAutomaticTextReplacementEnabled = false
        textView.isAutomaticSpellingCorrectionEnabled = false
        textView.isAutomaticLinkDetectionEnabled = false
        textView.isAutomaticDataDetectionEnabled = false
        textView.isAutomaticTextCompletionEnabled = false
        textView.isContinuousSpellCheckingEnabled = false
        textView.isGrammarCheckingEnabled = false
        textView.smartInsertDeleteEnabled = false
        textView.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
        textView.textColor = .labelColor
        textView.backgroundColor = .textBackgroundColor
        textView.drawsBackground = true
        textView.textContainerInset = NSSize(width: 4, height: 6)
        textView.isHorizontallyResizable = true
        textView.isVerticallyResizable = true
        textView.autoresizingMask = [.width]
        textView.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        textView.textContainer?.widthTracksTextView = false
        textView.textContainer?.containerSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        textView.string = text
        textView.delegate = context.coordinator
        textView.setAccessibilityLabel(String(localized: "自定义规则文本"))

        let scroll = NSScrollView()
        scroll.documentView = textView
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = true
        scroll.autohidesScrollers = true
        scroll.borderType = .noBorder
        scroll.drawsBackground = true
        scroll.backgroundColor = .textBackgroundColor
        let ruler = LineNumberRuler(scrollView: scroll, orientation: .verticalRuler)
        ruler.clientView = textView
        scroll.verticalRulerView = ruler
        scroll.hasVerticalRuler = true
        scroll.rulersVisible = true
        context.coordinator.textView = textView
        context.coordinator.ruler = ruler
        ruler.problemLines = problemLines
        context.coordinator.decorate(textView)
        DispatchQueue.main.async { textView.window?.makeFirstResponder(textView) }
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        context.coordinator.parent = self
        guard let textView = context.coordinator.textView else { return }
        if textView.string != text { context.coordinator.replace(text, in: textView) }
        if context.coordinator.ruler?.problemLines != problemLines {
            context.coordinator.ruler?.problemLines = problemLines
            context.coordinator.decorate(textView)
        }
        if let reveal, reveal.id != context.coordinator.revealed {
            context.coordinator.revealed = reveal.id
            context.coordinator.show(line: reveal.line, in: textView)
        }
    }

    @MainActor
    final class Coordinator: NSObject, NSTextViewDelegate {
        var parent: RuleTextEditor
        weak var textView: NSTextView?
        weak var ruler: LineNumberRuler?
        var revealed: Int?

        init(_ parent: RuleTextEditor) { self.parent = parent }

        func textDidChange(_ notification: Notification) {
            guard let textView else { return }
            if parent.text != textView.string { parent.text = textView.string }
            ruler?.needsDisplay = true
            textView.needsDisplay = true
            decorate(textView)
        }

        /// The light tint (rule type secondary, policy in the accent colour, comments tertiary) and the grey band behind a problem
        /// line, as temporary attributes: they never become part of the text. Semantic colours only. A very long text is left plain.
        func decorate(_ textView: NSTextView) {
            guard let layout = textView.layoutManager else { return }
            let text = textView.string as NSString
            let full = NSRange(location: 0, length: text.length)
            layout.removeTemporaryAttribute(.foregroundColor, forCharacterRange: full)
            layout.removeTemporaryAttribute(.backgroundColor, forCharacterRange: full)
            guard text.length <= 400_000 else { return }
            let band = NSColor.quaternaryLabelColor.withAlphaComponent(0.12)
            var location = 0
            var number = 1
            while location <= text.length {
                let newline = text.range(of: "\n", range: NSRange(location: location, length: text.length - location))
                let end = newline.location == NSNotFound ? text.length : newline.location
                let range = NSRange(location: location, length: end - location)
                if range.length > 0 {
                    let spans = RuleText.spans(of: text.substring(with: range))
                    if spans.isComment {
                        layout.addTemporaryAttribute(.foregroundColor, value: NSColor.tertiaryLabelColor, forCharacterRange: range)
                    }
                    if let type = spans.type {
                        layout.addTemporaryAttribute(.foregroundColor, value: NSColor.secondaryLabelColor,
                                                     forCharacterRange: NSRange(location: location + type.lowerBound, length: type.count))
                    }
                    if let policy = spans.policy {
                        layout.addTemporaryAttribute(.foregroundColor, value: NSColor.controlAccentColor,
                                                     forCharacterRange: NSRange(location: location + policy.lowerBound, length: policy.count))
                    }
                    if parent.problemLines.contains(number) {
                        layout.addTemporaryAttribute(.backgroundColor, value: band, forCharacterRange: range)
                    }
                }
                if newline.location == NSNotFound { break }
                location = newline.location + 1
                number += 1
            }
        }

        /// A change that came from outside (a mapped policy): only the lines that differ are replaced, through the undo-aware
        /// path, so the cursor, the scroll position and ⌘Z stay as the owner left them.
        func replace(_ new: String, in textView: NSTextView) {
            let old = textView.string as NSString
            let newText = new as NSString
            var prefix = 0
            let limit = min(old.length, newText.length)
            while prefix < limit, old.character(at: prefix) == newText.character(at: prefix) { prefix += 1 }
            var suffix = 0
            while suffix < limit - prefix, old.character(at: old.length - 1 - suffix) == newText.character(at: newText.length - 1 - suffix) { suffix += 1 }
            let range = NSRange(location: prefix, length: old.length - prefix - suffix)
            let replacement = newText.substring(with: NSRange(location: prefix, length: newText.length - prefix - suffix))
            if textView.shouldChangeText(in: range, replacementString: replacement) {
                textView.textStorage?.replaceCharacters(in: range, with: replacement)
                textView.didChangeText()
            } else {
                textView.string = new
            }
        }

        func show(line: Int, in textView: NSTextView) {
            let text = textView.string as NSString
            var current = 1
            var location = 0
            while current < line {
                let next = text.range(of: "\n", range: NSRange(location: location, length: text.length - location))
                if next.location == NSNotFound { break }
                location = next.location + 1
                current += 1
            }
            let end = text.range(of: "\n", range: NSRange(location: location, length: text.length - location))
            let length = (end.location == NSNotFound ? text.length : end.location) - location
            let range = NSRange(location: location, length: max(length, 0))
            textView.setSelectedRange(range)
            textView.scrollRangeToVisible(range)
            textView.window?.makeFirstResponder(textView)
            if length > 0 { textView.showFindIndicator(for: range) }
        }
    }
}

/// ⌘F reaches the Find bar even where the app's menu does not carry the shortcut. An empty text shows an example rule in tertiary.
private final class EditorTextView: NSTextView {
    override func draw(_ dirtyRect: NSRect) {
        super.draw(dirtyRect)
        guard string.isEmpty, let container = textContainer else { return }
        let origin = NSPoint(x: textContainerInset.width + container.lineFragmentPadding, y: textContainerInset.height)
        ("DOMAIN-SUFFIX,example.com,DIRECT" as NSString).draw(at: origin, withAttributes: [
            .font: font ?? NSFont.monospacedSystemFont(ofSize: 12, weight: .regular), .foregroundColor: NSColor.tertiaryLabelColor,
        ])
    }

    override func performKeyEquivalent(with event: NSEvent) -> Bool {
        if event.modifierFlags.intersection(.deviceIndependentFlagsMask) == .command, event.charactersIgnoringModifiers == "f" {
            let item = NSMenuItem()
            item.tag = NSTextFinder.Action.showFindInterface.rawValue
            performTextFinderAction(item)
            return true
        }
        return super.performKeyEquivalent(with: event)
    }
}

/// Notification observers that go away with their owner (a view's deinit is not isolated, so it cannot reach them itself).
private final class ObserverBag: @unchecked Sendable {
    private var tokens: [NSObjectProtocol] = []

    func add(_ token: NSObjectProtocol) { tokens.append(token) }

    func removeAll() {
        tokens.forEach(NotificationCenter.default.removeObserver)
        tokens = []
    }

    deinit { removeAll() }
}

/// Line numbers in the gutter of the text view, a problem line's number in bold.
final class LineNumberRuler: NSRulerView {
    var problemLines: Set<Int> = [] { didSet { needsDisplay = true } }
    private let font = NSFont.monospacedDigitSystemFont(ofSize: 11, weight: .regular)
    private let boldFont = NSFont.monospacedDigitSystemFont(ofSize: 11, weight: .bold)
    private let observers = ObserverBag()

    override var clientView: NSView? {
        didSet {
            observers.removeAll()
            guard let textView = clientView as? NSTextView else { return }
            observers.add(NotificationCenter.default.addObserver(forName: NSText.didChangeNotification, object: textView, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.needsDisplay = true }
            })
            if let clip = scrollView?.contentView {
                clip.postsBoundsChangedNotifications = true
                observers.add(NotificationCenter.default.addObserver(forName: NSView.boundsDidChangeNotification, object: clip, queue: .main) { [weak self] _ in
                    MainActor.assumeIsolated { self?.needsDisplay = true }
                })
            }
        }
    }

    override var isFlipped: Bool { true }

    override func drawHashMarksAndLabels(in rect: NSRect) {
        guard let textView = clientView as? NSTextView, let layout = textView.layoutManager, let container = textView.textContainer else { return }
        NSColor.textBackgroundColor.setFill()
        bounds.fill()
        let text = textView.string as NSString
        let digits = max(String(max(text.components(separatedBy: "\n").count, 1)).count, 2)
        let thickness = CGFloat(digits) * 7 + 18
        if abs(ruleThickness - thickness) > 0.5 { ruleThickness = thickness }

        let visible = textView.visibleRect
        let origin = textView.textContainerOrigin
        let glyphs = layout.glyphRange(forBoundingRect: visible, in: container)
        let firstChar = layout.characterRange(forGlyphRange: NSRange(location: glyphs.location, length: 0), actualGlyphRange: nil).location

        // The line the first visible character is on.
        var number = 1
        var scan = 0
        while scan < firstChar {
            let next = text.range(of: "\n", range: NSRange(location: scan, length: text.length - scan))
            if next.location == NSNotFound || next.location >= firstChar { break }
            scan = next.location + 1
            number += 1
        }
        func draw(_ number: Int, y: CGFloat, height: CGFloat) {
            let label = String(number) as NSString
            let attributes: [NSAttributedString.Key: Any] = [
                .font: problemLines.contains(number) ? boldFont : font,
                .foregroundColor: problemLines.contains(number) ? NSColor.labelColor : NSColor.tertiaryLabelColor,
            ]
            let size = label.size(withAttributes: attributes)
            let point = convert(NSPoint(x: 0, y: y + origin.y), from: textView)
            label.draw(at: NSPoint(x: ruleThickness - size.width - 8, y: point.y + (height - size.height) / 2), withAttributes: attributes)
        }

        var index = scan
        while index < text.length {
            let paragraph = text.paragraphRange(for: NSRange(location: index, length: 0))
            let glyph = layout.glyphIndexForCharacter(at: paragraph.location)
            let rect = layout.lineFragmentRect(forGlyphAt: glyph, effectiveRange: nil)
            if rect.minY + origin.y > visible.maxY { return }
            draw(number, y: rect.minY, height: rect.height)
            number += 1
            index = NSMaxRange(paragraph)
        }
        // The empty line after a final newline, or the only line of an empty text.
        let extra = layout.extraLineFragmentRect
        if text.length == 0 || text.hasSuffix("\n") {
            draw(number, y: extra.height > 0 ? extra.minY : 0, height: extra.height > 0 ? extra.height : (font.boundingRectForFont.height))
        }
    }
}
