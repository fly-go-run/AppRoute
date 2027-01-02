import CoreGraphics

/// The 应用 page's list column: draggable between 240 and 360 pt, never so wide that the detail column (320 pt minimum) is squeezed.
enum AppsListWidth {
    static let minimum: CGFloat = 240
    static let maximum: CGFloat = 360
    /// English names beside each other (`Google Chrome`, `Hong Kong Reality`) need more than the Chinese ones.
    static let standard: CGFloat = AppLanguage.isChinese ? 268 : 300
    static let detailMinimum: CGFloat = 320
    /// New key, not the old fixed width's or an `HSplitView` autosave: nothing an older build saved can come back.
    static let storageKey = "AppsPage.listWidth.v2"

    /// - Parameters:
    ///   - proposed: the stored or dragged width.
    ///   - available: the page's width including the 1 pt divider.
    static func clamped(_ proposed: CGFloat, available: CGFloat) -> CGFloat {
        let ceiling = max(minimum, min(maximum, available - detailMinimum - 1))
        return min(max(proposed, minimum), ceiling)
    }
}
