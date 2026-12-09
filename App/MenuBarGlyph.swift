import AppKit

/// The menu bar mark: the app icon's Folded Path ribbon (`docs/design/icon/gen-app-icon.py`, spec
/// `docs/specs/ICON3-folded-path.md`) simplified for menu bar size as a monochrome template image. The shape is the
/// icon's three facets (lower bar, fold, upper bar) re-drawn on a whole-point grid and must be updated with the icon.
///
/// Drawn with a drawing handler rather than a symbol so it is redrawn per backing scale; every horizontal edge lies on
/// a whole point, so it is on device pixels at 1x and 2x. `isTemplate` leaves light, dark and highlighted menu bars to
/// the system. The icon's shading becomes opacity (a template honours it as coverage). AppKit only, so the review sheet
/// script can compile it alone.
enum MenuBarGlyph {
    /// Same size in every state, so the item never shifts. The ribbon is 16 pt wide and 10 pt tall, centred vertically.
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
        image.accessibilityDescription = badge ? "AppRoute，需要处理" : "AppRoute"
        cache[key] = image
        return image
    }

    // MARK: geometry

    // Points, y down, origin at the image's top left. The bars are 3 pt thick (the weight of `battery` / `wifi`).
    private static let dimOpacity: CGFloat = 0.45
    private static let foldOpacity: CGFloat = 0.55
    private static let cornerRadius: CGFloat = 1.25
    private static let badgeCenter = CGPoint(x: 14, y: 12)
    private static let badgeRadius: CGFloat = 2

    private static func pt(_ x: CGFloat, _ y: CGFloat) -> CGPoint { CGPoint(x: x, y: y) }

    /// The upper bar: rounded right end, left end cut by the fold's top edge and the diagonal up to the bar's top.
    private static func upperBar() -> CGPath {
        let r = cornerRadius
        let path = CGMutablePath()
        path.move(to: pt(7, 6.3))
        path.addLine(to: pt(9.2, 4))
        path.addLine(to: pt(16 - r, 4))
        path.addArc(tangent1End: pt(16, 4), tangent2End: pt(16, 4 + r), radius: r)
        path.addLine(to: pt(16, 7 - r))
        path.addArc(tangent1End: pt(16, 7), tangent2End: pt(16 - r, 7), radius: r)
        path.addLine(to: pt(10, 7))
        path.closeSubpath()
        return path
    }

    /// The lower bar: rounded left end, right end a wedge under the fold's bottom edge.
    private static func lowerBar() -> CGPath {
        let r = cornerRadius
        let path = CGMutablePath()
        path.move(to: pt(r, 11))
        path.addLine(to: pt(7, 11))
        path.addLine(to: pt(10, 12))
        path.addLine(to: pt(8, 13.65))
        path.addQuadCurve(to: pt(7.3, 14), control: pt(7.6, 14))
        path.addLine(to: pt(r, 14))
        path.addArc(tangent1End: pt(0, 14), tangent2End: pt(0, 14 - r), radius: r)
        path.addLine(to: pt(0, 11 + r))
        path.addArc(tangent1End: pt(0, 11), tangent2End: pt(r, 11), radius: r)
        path.closeSubpath()
        return path
    }

    /// The fold: reaches 0.3 pt under both bars so no seam shows; the bars knock out what they cover.
    private static func fold() -> CGPath {
        let path = CGMutablePath()
        path.move(to: pt(7, 6.3))
        path.addLine(to: pt(7.6, 6.04))
        path.addLine(to: pt(10, 6.7))
        path.addLine(to: pt(10, 12))
        path.addLine(to: pt(9, 11.97))
        path.addLine(to: pt(7, 11.3))
        path.closeSubpath()
        return path
    }

    /// `context` is in points, y down, origin at the image's top left.
    private static func draw(in context: CGContext, active: Bool, badge: Bool) {
        // Everything is drawn opaque inside a layer whose composite alpha carries the stopped dimming, so the fold and
        // the bars do not add up their alpha where they touch.
        context.saveGState()
        context.setAlpha(active ? 1 : dimOpacity)
        context.beginTransparencyLayer(auxiliaryInfo: nil)
        context.setAlpha(1)
        context.setFillColor(CGColor(gray: 0, alpha: 1))
        context.saveGState()
        context.setAlpha(active ? foldOpacity : 1)
        context.addPath(fold())
        context.fillPath()
        context.restoreGState()
        let upperBar = upperBar(), lowerBar = lowerBar()
        if active {
            // The fold is translucent here, so the bars knock out what they cover; stopped, everything is one flat
            // silhouette and the bars simply overlap the fold's extension (no seam).
            context.setBlendMode(.clear)
            for bar in [upperBar, lowerBar] { context.addPath(bar); context.fillPath() }
            context.setBlendMode(.normal)
        }
        for bar in [upperBar, lowerBar] { context.addPath(bar); context.fillPath() }
        context.endTransparencyLayer()
        context.restoreGState()
        if badge {
            // Outside the dimming layer: the dot stays at full strength in the stopped state too.
            context.setFillColor(CGColor(gray: 0, alpha: 1))
            let r = badgeRadius
            context.fillEllipse(in: CGRect(x: badgeCenter.x - r, y: badgeCenter.y - r, width: 2 * r, height: 2 * r))
        }
    }
}
