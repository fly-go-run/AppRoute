import Foundation

enum Bounded {
    /// Runs `work` for every item with at most `limit` running at once (a sliding window, not batches).
    static func forEach<T: Sendable>(_ items: [T], limit: Int, _ work: @escaping @Sendable (T) async -> Void) async {
        await withTaskGroup(of: Void.self) { group in
            var iterator = items.makeIterator()
            var started = 0
            while started < max(1, limit), let item = iterator.next() {
                group.addTask { await work(item) }
                started += 1
            }
            while await group.next() != nil {
                if let item = iterator.next() { group.addTask { await work(item) } }
            }
        }
    }
}
