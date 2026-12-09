import Foundation

/// What the two providers of this extension share. `NETransparentProxyProvider` and `NEDNSProxyProvider` are separate
/// objects the system creates and stops independently, in one process with one core. The transparent proxy registers
/// its routing state here while it runs; the DNS proxy reads it per query and forwards everything unchanged when
/// nothing is registered (the transparent proxy is stopped or restarting), so stopping either never strands the other.
final class EnhancedModeBridge: @unchecked Sendable {
    static let shared = EnhancedModeBridge()

    struct Registration: Sendable {
        var state: RoutingState
        var enabled: Bool
        var captureApplied: Bool
    }

    private let lock = NSLock()
    private var registration: Registration?

    /// The transparent proxy started (or restarted): its policies and routing state, and whether the app asked for
    /// enhanced mode. Capture is not applied yet: `setCaptureApplied` follows `setTunnelNetworkSettings`.
    func register(state: RoutingState, enabled: Bool) {
        lock.lock()
        registration = Registration(state: state, enabled: enabled, captureApplied: false)
        lock.unlock()
    }

    func setCaptureApplied(_ applied: Bool) {
        lock.lock()
        registration?.captureApplied = applied
        lock.unlock()
    }

    /// The transparent proxy stopped: from now on every query is forwarded.
    func unregister() {
        lock.lock()
        registration = nil
        lock.unlock()
    }

    /// DNS5: runs `work` once when the core's start ends, at once when none is in progress or nothing is registered (the
    /// transparent proxy stopped: its stop ends a start first).
    func whenCoreStartEnds(_ work: @escaping @Sendable () -> Void) {
        lock.lock()
        let state = registration?.state
        lock.unlock()
        guard let state else { return work() }
        state.whenStartEnds(work)
    }

    /// The routing snapshot and whether fakes may be issued right now; nil while no transparent proxy is registered.
    func current() -> (snapshot: RoutingState.Snapshot, issuingFakes: Bool)? {
        lock.lock()
        let registration = self.registration
        lock.unlock()
        guard let registration else { return nil }
        let snapshot = registration.state.snapshot
        return (snapshot, EnhancedModeGate.issuesFakes(enabled: registration.enabled, captureApplied: registration.captureApplied,
                                                       routing: snapshot.routing, tailscaleOnly: snapshot.tailscaleOnly))
    }
}
