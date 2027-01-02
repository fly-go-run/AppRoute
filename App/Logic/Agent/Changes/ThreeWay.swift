import Foundation

/// Takes one change out of a list somebody else may have edited since (AG1, 撤回). `before` -> `after` is the change; `current` is the list
/// now. Everything in `current` that the change did not touch stays.
enum ThreeWay {
    /// nil: somebody edited the same lines, and theirs stay.
    static func undo<Line: Hashable>(before: [Line], after: [Line], current: [Line]) -> [Line]? {
        if current == after { return before }
        if current == before { return current }
        let ours = hunks(from: after, to: before), theirs = hunks(from: after, to: current)
        // Already taken out by hand, whatever else was edited around it.
        if ours.allSatisfy(theirs.contains) { return current }
        guard !ours.contains(where: { mine in theirs.contains { mine.collides(with: $0) } }) else { return nil }
        var result: [Line] = []
        var position = 0
        for hunk in (ours + theirs).enumerated().sorted(by: { ($0.element.range.lowerBound, $0.offset) < ($1.element.range.lowerBound, $1.offset) }).map(\.element) {
            result += after[position..<max(position, hunk.range.lowerBound)]
            result += hunk.lines
            position = max(position, hunk.range.upperBound)
        }
        return result + after[position...]
    }

    /// The lines of `from` in `range` are `lines` in the other version.
    struct Hunk<Line: Hashable>: Hashable {
        var range: Range<Int>
        var lines: [Line]

        /// Two insertions at one place both fit; lines both sides took out or replaced do not.
        func collides(with other: Hunk) -> Bool {
            switch (range.isEmpty, other.range.isEmpty) {
            case (true, true): false
            case (true, false): other.range.lowerBound < range.lowerBound && range.lowerBound < other.range.upperBound
            case (false, true): range.lowerBound < other.range.lowerBound && other.range.lowerBound < range.upperBound
            case (false, false): range.overlaps(other.range)
            }
        }
    }

    static func hunks<Line: Hashable>(from: [Line], to: [Line]) -> [Hunk<Line>] {
        var removed = Set<Int>(), inserted = Set<Int>()
        for change in to.difference(from: from) {
            switch change {
            case let .remove(offset, _, _): removed.insert(offset)
            case let .insert(offset, _, _): inserted.insert(offset)
            }
        }
        var result: [Hunk<Line>] = []
        var old = 0, new = 0
        while old < from.count || new < to.count {
            guard removed.contains(old) || inserted.contains(new) else {
                old += 1
                new += 1
                continue
            }
            let start = old, first = new
            while removed.contains(old) || inserted.contains(new) {
                if removed.contains(old) { old += 1 } else { new += 1 }
            }
            result.append(Hunk(range: start..<old, lines: Array(to[first..<new])))
        }
        return result
    }
}
