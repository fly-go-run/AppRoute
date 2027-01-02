import AppKit

/// Monochrome version of the rabbit in AppIcon.icon. AppKit draws it at the menu bar's backing scale.
enum MenuBarGlyph {
    /// Keep the status item the same width in every state.
    static let size = NSSize(width: 16, height: 18)

    nonisolated(unsafe) private static var cache: [Int: NSImage] = [:]
    private static let cacheLock = NSLock()

    /// One template image per (active, badge); safe to ask for on every body evaluation.
    static func image(active: Bool, badge: Bool) -> NSImage {
        let key = (active ? 1 : 0) | (badge ? 2 : 0)
        cacheLock.lock()
        defer { cacheLock.unlock() }
        if let cached = cache[key] { return cached }
        let image = NSImage(size: size, flipped: true) { _ in
            guard let context = NSGraphicsContext.current?.cgContext else { return false }
            draw(in: context, active: active, badge: badge)
            return true
        }
        image.isTemplate = true
        image.accessibilityDescription = badge ? String(localized: "Rabbo，需要处理") : "Rabbo"
        cache[key] = image
        return image
    }

    // 16 × 18 pt, y down. The cheeks and ears share one contour so the stopped state
    // has a uniform alpha. The eyes and nose are transparent in either appearance.
    private static func rabbit() -> CGPath {
        let path = CGMutablePath()
        path.move(to: CGPoint(x: 8, y: 6))
        path.addQuadCurve(to: CGPoint(x: 9.3, y: 6.15), control: CGPoint(x: 8.65, y: 6))
        path.addCurve(to: CGPoint(x: 13.6, y: 1.1), control1: CGPoint(x: 10, y: 3.5), control2: CGPoint(x: 12, y: 0.6))
        path.addCurve(to: CGPoint(x: 12, y: 7.6), control1: CGPoint(x: 15.4, y: 1.7), control2: CGPoint(x: 14, y: 5.7))
        path.addCurve(to: CGPoint(x: 14.5, y: 12.5), control1: CGPoint(x: 13, y: 8.8), control2: CGPoint(x: 14.5, y: 10.6))
        path.addCurve(to: CGPoint(x: 8, y: 17), control1: CGPoint(x: 14.5, y: 15.5), control2: CGPoint(x: 11.6, y: 17))
        path.addCurve(to: CGPoint(x: 1.5, y: 12.5), control1: CGPoint(x: 4.4, y: 17), control2: CGPoint(x: 1.5, y: 15.5))
        path.addCurve(to: CGPoint(x: 4, y: 7.6), control1: CGPoint(x: 1.5, y: 10.6), control2: CGPoint(x: 3, y: 8.8))
        path.addCurve(to: CGPoint(x: 2.4, y: 1.1), control1: CGPoint(x: 2, y: 5.7), control2: CGPoint(x: 0.6, y: 1.7))
        path.addCurve(to: CGPoint(x: 6.7, y: 6.15), control1: CGPoint(x: 4, y: 0.6), control2: CGPoint(x: 6, y: 3.5))
        path.addQuadCurve(to: CGPoint(x: 8, y: 6), control: CGPoint(x: 7.35, y: 6))
        path.closeSubpath()
        for x in [4, 10] { path.addEllipse(in: CGRect(x: x, y: 9, width: 2, height: 2)) }
        path.move(to: CGPoint(x: 6.8, y: 11.5))
        path.addLine(to: CGPoint(x: 9.2, y: 11.5))
        path.addLine(to: CGPoint(x: 8, y: 13))
        path.closeSubpath()
        return path
    }

    private static func draw(in context: CGContext, active: Bool, badge: Bool) {
        let dot = CGRect(x: 12, y: 13.5, width: 4, height: 4)
        context.saveGState()
        if badge {
            // Leave a transparent gap around the alert even where it overlaps the cheek.
            context.addRect(CGRect(origin: .zero, size: size))
            context.addEllipse(in: dot.insetBy(dx: -1, dy: -1))
            context.clip(using: .evenOdd)
        }
        context.setFillColor(CGColor(gray: 0, alpha: active ? 1 : 0.45))
        context.addPath(rabbit())
        context.fillPath(using: .evenOdd)
        context.restoreGState()
        if badge {
            context.setFillColor(CGColor(gray: 0, alpha: 1))
            context.fillEllipse(in: dot)
        }
    }
}
