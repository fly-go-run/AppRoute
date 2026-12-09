import AppKit
import Foundation

/// The built-in Tailscale (TS1a): the switch lives in the stored profile, the node in the core; the state comes back with the
/// extension's status and, for the Tailscale tab, in a full status (peers).
extension ProxyController {
    /// The switch as stored. It can be changed while AppRoute is off: the node starts with the core.
    var tailscaleEnabled: Bool { configuration.profile?.tailscale?.enabled == true }

    /// What the tab and the menu bar show: the held status while the switch is on and the core serves, else nothing.
    var tailscaleStatus: TailscaleStatus? { tailscaleEnabled && isTailscaleServing ? tailscale : nil }

    /// The Tailscale switch: edits the profile and saves it through `save`, so the running core gets the node (or loses it) in
    /// place like any profile edit. Returns why it could not be applied, or nil.
    @discardableResult
    func setTailscaleEnabled(_ on: Bool) async -> String? {
        let failure = await updateTailscaleSection { $0.enabled = on }
        if isFixture { setTailscaleStatus(on ? SampleConfiguration.tailscaleStatus(LaunchOptions.tailscale) : nil) }
        if !on { setTailscaleStatus(nil) }
        return failure
    }

    /// 关闭 AppRoute 时保留 Tailscale (TS5). Returns why it could not be applied, or nil.
    func setKeepTailscaleWhenOff(_ on: Bool) async -> String? {
        await updateTailscaleSection { $0.keepWhenOff = on }
    }

    /// The inbound forwards (TS4), saved through `save` so the running core opens and closes the ports in place.
    func setTailscaleForwards(_ forwards: [RoutingProfile.Tailscale.Forward]) async -> String? {
        await updateTailscaleSection { $0.forwards = forwards }
    }

    /// The inbound forwards as stored.
    var tailscaleForwards: [RoutingProfile.Tailscale.Forward] { configuration.profile?.tailscale?.forwards ?? [] }

    /// Whether AppRoute keeps the node online when it is switched off, as stored.
    var tailscaleKeepWhenOff: Bool { configuration.profile?.tailscale?.keepWhenOff ?? false }

    /// The full status for the tab (peers included); the login link in the reply is dropped, not kept.
    func refreshTailscale() async {
        guard tailscaleEnabled, !isFixture, isTailscaleServing else { return }
        guard let status = await sendTailscale(nil)?.tailscale else { return }
        setTailscaleStatus(status)
    }

    /// 登录: asks the node for a login, waits for its link and opens it in the default browser. Returns the failure text, or nil.
    func tailscaleLogin() async -> String? {
        if isFixture { return nil } // a fixture never opens a browser
        let outcome = await TailscaleLoginFlow.run(
            start: { [self] in await run(.login) },
            status: { [self] in await sendTailscale(nil)?.tailscale },
            open: { NSWorkspace.shared.open($0) })
        switch outcome {
        case .opened: return nil
        case let .failed(text): return text
        case .noLink: return TailscaleLoginFlow.noLinkText
        }
    }

    /// 退出: logs the device out of the tailnet. Returns the failure text, or nil.
    func tailscaleLogout() async -> String? {
        if isFixture {
            setTailscaleStatus(TailscaleStatus(state: .needsLogin))
            return nil
        }
        let failure = await run(.logout)
        await refreshTailscale()
        return failure
    }

    /// 重新连接. Returns the failure text, or nil.
    func tailscaleReconnect() async -> String? {
        if isFixture { return nil }
        let failure = await run(.reconnect)
        await refreshTailscale()
        return failure
    }

    private func run(_ action: TailscaleAction) async -> String? {
        guard let outcome = await sendTailscale(action) else { return "系统扩展没有回应" }
        return outcome.error
    }
}
