import CoreGraphics

/// The width arithmetic that keeps the 连接 table's columns exactly as wide as its pane. The layout is stateless:
/// every fit starts from each column's *preferred* width (its ideal, or a width the user dragged), never from the
/// widths the last fit produced, so a squeezed window does not leave squeezed columns behind.
enum ConnectionColumnFit {
    struct Column: Equatable {
        /// The preferred width.
        var width: CGFloat
        var min: CGFloat
        var max: CGFloat
    }

    /// Extra room goes to these columns in order, each up to its ceiling (and its own maximum).
    struct GrowStep: Equatable {
        var index: Int
        var ceiling: CGFloat
    }

    /// `available` is the room for the column widths alone (pane width minus spacing and padding). Returns the new
    /// widths in the order of `columns`.
    /// - Wider than the preferred sum: the `grow` steps in order, then what is left to `rest`. A column already above
    ///   its ceiling gets nothing in its step.
    /// - Narrower: the columns of `shrinkOrder` give way in order, each down to its minimum. When even the minimums
    ///   overflow, the result is the minimums (the table then scrolls rather than squeezing a column out of existence).
    static func fit(_ columns: [Column], available: CGFloat, grow: [GrowStep], rest: Int, shrinkOrder: [Int]) -> [CGFloat] {
        var widths = columns.map { Swift.min(Swift.max($0.width, $0.min), $0.max) }
        var difference = available - widths.reduce(0, +)
        if difference > 0 {
            let steps = grow + [GrowStep(index: rest, ceiling: .greatestFiniteMagnitude)]
            for step in steps where difference > 0 && widths.indices.contains(step.index) {
                let limit = Swift.min(step.ceiling, columns[step.index].max)
                let take = Swift.min(difference, Swift.max(0, limit - widths[step.index]))
                widths[step.index] += take
                difference -= take
            }
        } else if difference < 0 {
            for index in shrinkOrder where difference < 0 && widths.indices.contains(index) {
                let take = Swift.min(-difference, widths[index] - columns[index].min)
                widths[index] -= take
                difference += take
            }
        }
        return widths
    }

    /// The columns to hide so the rest fit at their minimums: `dropOrder` in order, as few as needed, never partly. `room` is
    /// the width left for the columns when that many are shown (spacing grows with the count).
    static func hidden(minimums: [(id: String, min: CGFloat)], dropOrder: [String], room: (Int) -> CGFloat) -> Set<String> {
        var hidden: Set<String> = []
        func fits() -> Bool {
            let shown = minimums.filter { !hidden.contains($0.id) }
            return shown.reduce(0) { $0 + $1.min } <= room(shown.count)
        }
        for id in dropOrder where !fits() && minimums.contains(where: { $0.id == id }) { hidden.insert(id) }
        return hidden
    }
}
