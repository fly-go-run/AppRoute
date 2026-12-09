import Foundation
import os

/// Signposts for the 开关 path (PERF4): `log stream --predicate 'subsystem == "org.approute.AppRoute" AND category == "Switch"' --signpost`,
/// or Instruments → Points of Interest. Names and timings only, never configuration contents.
enum SwitchSignpost {
    private static let signposter = OSSignposter(subsystem: AppIdentifiers.macAppBundleID, category: "Switch")

    static func event(_ name: StaticString) {
        signposter.emitEvent(name)
    }

    static func measure<T>(_ name: StaticString, _ body: () throws -> T) rethrows -> T {
        let state = signposter.beginInterval(name, id: signposter.makeSignpostID())
        defer { signposter.endInterval(name, state) }
        return try body()
    }

    /// Runs `body` on the main actor, so a step that touches the controller stays on the main actor.
    @MainActor
    static func measure<T>(_ name: StaticString, _ body: @MainActor () async throws -> T) async rethrows -> T {
        let state = signposter.beginInterval(name, id: signposter.makeSignpostID())
        defer { signposter.endInterval(name, state) }
        return try await body()
    }
}
