import Foundation

/// RT2: writing the owner's custom lines into the stored rules. It reads the stored text and decides what to write in one step, to be
/// run on the commit queue (`PolicySync.serial`), so an edit that follows another (an undo and a redo, an apply while another is still
/// being committed) always starts from what the one before stored and never skips because the text it saw was already stale.
enum CustomRulesCommit {
    /// What handing the new text to the commit path did.
    enum Outcome: Equatable, Sendable {
        /// Stored; `warning` is what the running extension objected to afterwards, if anything.
        case stored(warning: String?)
        /// Nothing was stored; this is why.
        case refused(String)
    }

    enum Result: Equatable, Sendable {
        /// The custom lines already are this text.
        case unchanged
        /// Stored. `previous` and `current` are the custom lines before and after, for one undo step.
        case committed(previous: String, current: String, warning: String?)
        case refused(String)
    }

    @MainActor
    static func run(source: String, stored: @MainActor () -> String, commit: @MainActor (String) async -> Outcome) async -> Result {
        let rules = stored()
        var document = RulesDocument(parsing: rules)
        let previous = document.customSource
        document.replaceCustom(source: source)
        guard document.text != rules else { return .unchanged }
        switch await commit(document.text) {
        case let .stored(warning): return .committed(previous: previous, current: document.customSource, warning: warning)
        case let .refused(reason): return .refused(reason)
        }
    }
}
