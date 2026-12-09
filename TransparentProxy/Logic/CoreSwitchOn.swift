import Foundation

/// What the core was started with, to tell whether the updates that arrived during the start differ from it.
struct CoreStartedWith: Equatable, Sendable {
    var shareLinks: String
    var rules: String
    /// The `RoutingProfile` JSON as stored; "" = none.
    var profile: String = ""
    /// The subscription URLs the core started with.
    var secretURLs: [String: String] = [:]
}

/// The step between "the core started" and "routing is switched on". It runs on the same serial queue as the app
/// messages, so no message is handled in between: whatever arrived while the core was starting (`RoutingState.Pending`)
/// is applied to the core first, and only then does the extension start forwarding flows to it. Nodes or the profile
/// that differ from the start go in one `apply` together with the rules (the core validates the three as a whole, so a
/// node renamed together with the rule that names it works); rules alone use `reload`.
/// A strict app listed during the start would otherwise be forwarded to a core whose start-time rules may send it
/// direct. If an update fails the core stays off (flows decided as "core unavailable": restrictive apps closed).
enum CoreSwitchOn {
    static func run(state: RoutingState, startedWith: CoreStartedWith,
                    reload: (String) throws -> [String],
                    apply: (_ shareLinks: String, _ rules: String, _ profile: String) throws -> CoreApplyResult,
                    startMissingTargets: () -> [String],
                    startGroupIssues: () -> [String] = { [] },
                    policyChanged: (RoutingState.Snapshot, RoutingState.Snapshot) -> Void) {
        let pending = state.takePending()
        let links = pending.shareLinks ?? startedWith.shareLinks
        let profile = pending.profile ?? startedWith.profile
        // The apply closure reads the newest URLs itself; here they only decide whether an apply is needed.
        let urls = pending.secretURLs ?? startedWith.secretURLs
        // The policies are already in the extension's state; the rules to hand the core are composed from them.
        let rules = pending.policies.map {
            RoutingRules.compose(policies: $0, userRules: pending.userRules ?? "", mode: pending.mode ?? .rule)
        } ?? startedWith.rules
        var missing: [String]?
        var issues: [String]?
        do {
            if links != startedWith.shareLinks || profile != startedWith.profile || urls != startedWith.secretURLs {
                let result = try apply(links, rules, profile)
                missing = result.missingTargets
                issues = result.groupIssues
            } else if rules != startedWith.rules {
                missing = try reload(rules)
            }
        } catch {
            fail(state, CoreErrorRedactor.configurationMessage(for: error.localizedDescription))
            return
        }
        let applied = missing != nil
        // The core's own view when nothing was applied; the result of the last apply otherwise.
        let targets = missing ?? startMissingTargets()
        // Before routing is switched on: a policy whose target is missing is closed from the first flow.
        let change = state.update(missingTargets: targets)
        state.setGroupIssues(issues ?? startGroupIssues())
        if applied { policyChanged(change.old, change.new) }
        state.setCoreError(nil)
        state.setCoreRunning(true)
        state.setCoreStarting(false)
    }

    /// Stay fail-closed: routing off, the core error says why. Later messages are handled as "core not running".
    private static func fail(_ state: RoutingState, _ message: String) {
        state.setCoreRunning(false)
        state.setCoreError(message)
        state.setCoreStarting(false)
    }
}
