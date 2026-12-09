import Foundation
import NetworkExtension
import Observation

/// The state the 开关 and the status line show, apart from `ProxyController`'s `@Published` properties. With an
/// `ObservableObject` every write redrew all four kept pages (about 450 ms for one press); Observation redraws only the views
/// that read the changed value. Pages read the two derived flags, which change once per start or stop and not with every
/// intermediate status, so a press or a `connecting` step leaves them alone (PERF4).
@MainActor @Observable
final class RunState {
    var intent: Bool?
    var proxyStatus: NEVPNStatus = .invalid
    var runtimeStatus: ExtensionRuntimeStatus?
    var onDemandWanted = false
    /// Today's bytes through the core (OV1b), kept apart from `runtimeStatus` on purpose: it changes with nearly every poll while a
    /// connection moves, and a status that differed each time would redraw everything that reads it. Only the 今日 card reads this.
    var traffic: TrafficToday?
    /// 仅 Tailscale (TS5): the tunnel runs for the tailnet node alone, so to every page AppRoute is off (not connected, no core
    /// serving). Set by the controller from the stored profile before `refreshDerived`.
    var tailscaleOnly = false
    private(set) var isConnected = false
    private(set) var isCoreServing = false
    /// The same two values, read without subscribing: a view in a kept page that is not on screen uses these, so the page is
    /// not redrawn by a start or stop it cannot show anyway; it reads the tracked ones again when it is shown.
    @ObservationIgnored private(set) var isConnectedNow = false
    @ObservationIgnored private(set) var isCoreServingNow = false

    /// Assigns only on a change: Observation does not compare.
    func setTraffic(_ value: TrafficToday?) {
        if traffic != value { traffic = value }
    }

    /// Call after `proxyStatus` or `runtimeStatus` changed. Assigns only on a change: Observation does not compare.
    func refreshDerived() {
        let connected = proxyStatus == .connected && !tailscaleOnly
        isConnectedNow = connected
        if isConnected != connected { isConnected = connected }
        let serving = connected && runtimeStatus?.coreRunning != false && runtimeStatus?.coreStarting != true
        isCoreServingNow = serving
        if isCoreServing != serving { isCoreServing = serving }
    }
}
