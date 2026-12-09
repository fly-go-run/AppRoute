import Foundation

/// How the 连接 table gets from the rows it shows to the rows it should show, so a 1.5 s poll does not reload every row.
enum ConnectionTableDiff: Equatable {
    /// The same rows in the same order: only the cells' contents may have changed.
    case unchanged
    /// Only rows came or went and the others kept their order. `removed` indexes the old rows, `inserted` the new ones;
    /// apply removals first, then insertions.
    case changes(removed: IndexSet, inserted: IndexSet)
    /// A re-sort, a filter change or a large change: reload.
    case reload

    /// - Parameter maxChanges: above this many removed plus inserted rows a reload is cheaper than the bookkeeping.
    static func between(old: [UUID], new: [UUID], maxChanges: Int = 200) -> ConnectionTableDiff {
        if old == new { return .unchanged }
        let oldSet = Set(old)
        let newSet = Set(new)
        // The same flow twice would make the index bookkeeping ambiguous.
        guard oldSet.count == old.count, newSet.count == new.count else { return .reload }
        var removed = IndexSet()
        var kept: [UUID] = []
        for (index, id) in old.enumerated() {
            if newSet.contains(id) { kept.append(id) } else { removed.insert(index) }
        }
        var inserted = IndexSet()
        var keptInNew: [UUID] = []
        for (index, id) in new.enumerated() {
            if oldSet.contains(id) { keptInNew.append(id) } else { inserted.insert(index) }
        }
        guard kept == keptInNew, removed.count + inserted.count <= maxChanges else { return .reload }
        return .changes(removed: removed, inserted: inserted)
    }
}
