import Foundation

/// The core publishes by itself now and then (a subscription's first download after a cold start, a refresh): the app
/// policies whose target did not exist at the switch-on may exist now, or the reverse. The extension decides some flows
/// itself from `RoutingState.missingTargets`, so without this an app that named a node of a subscription that was empty at
/// the start would stay blocked until a restart.
enum MissingTargetsSync {
    /// Takes the core's current set (not the event's payload: events are delivered later than the publish, so a newer
    /// reload could already have changed it) and the profile groups without members, and ends only the live flows whose
    /// decision changed.
    static func apply(state: RoutingState, currentMissing: () -> [String], currentGroupIssues: () -> [String],
                      policyChanged: (RoutingState.Snapshot, RoutingState.Snapshot) -> Void) {
        let change = state.update(missingTargets: currentMissing())
        state.setGroupIssues(currentGroupIssues())
        policyChanged(change.old, change.new)
    }
}
