import Foundation

/// A live flow the extension can end from the outside (the TCP and UDP pumps).
protocol LiveFlowHandle: AnyObject, Sendable {
    func terminate(_ kind: FlowCloseKind)
}

/// Which live flows a policy change must end. Pure, so tests pin down the table.
///
/// Both snapshots are judged under the same routing (the new one's), and by the whole closing verdict (handling and
/// reason: 禁止联网, missing target, strict mode unavailable, unidentified), not only by "closed or not". So pausing,
/// resuming and the core coming or going change neither verdict and never end a flow, while a restriction that
/// differs from the old one ends it even when the old one also closed new flows (a strict app's live flow, routing
/// paused, then the app is set to 禁止联网 or its target goes missing). A flow is ended when
/// - the new verdict closes it and differs from the old verdict, or
/// - its 代理 target changed.
/// A node switch inside a group, 直连, or a flow that stays allowed is left alone.
///
/// A UDP flow is also ended whenever its app's policy action changes (including to or from 跟随默认), and when its app has
/// just become strict: its associations (one per exit, kept for as long as
/// the app keeps sending) were dialled without the strict flag, so one through DIRECT would otherwise outlive the
/// switch and never meet the DIRECT adapter's strict check. A TCP connection is not ended by it: its one dial was
/// already made, and a new one is checked.
enum PolicyChange {
    static func closeKind(for identity: CoreIdentity, from old: RoutingState.Snapshot, to new: RoutingState.Snapshot,
                          transport: FlowDecision.Transport = .tcp) -> FlowCloseKind? {
        let routing = new.routing
        let before = old.decide(identity: identity, transport: transport, ownProcess: false, routing: routing)
        let after = new.decide(identity: identity, transport: transport, ownProcess: false, routing: routing)
        if after.action == .close, after != before { return FlowCloseCode.kind(for: after) }
        if transport == .udp {
            if after.strictExit, !before.strictExit { return .aborted }
            // A UDP flow lives as long as its app keeps sending, and what it was opened with cannot change: the direct
            // flag of a 直连 app's flow to a fake IP would send every later destination, rebuilt association and
            // post-network-change datagram direct after the app became 代理. So any change of the policy ends it.
            let from = old.policy(for: identity), to = new.policy(for: identity)
            if from?.action != to?.action || from?.usesNativeUDP != to?.usesNativeUDP { return .aborted }
        }
        if case let .proxy(oldTarget)? = old.policy(for: identity)?.action,
           case let .proxy(newTarget)? = new.policy(for: identity)?.action, oldTarget != newTarget {
            return .aborted
        }
        return nil
    }
}

/// The live TCP and UDP flows, indexed per app (by the identity the core sees), so a policy change reaches exactly the
/// flows of the apps it touches. Entries are added when a pump starts and removed when it finishes; the table cannot
/// outgrow the core's live connections, which the source-port range already caps (`SourcePortAllocator`).
final class LiveFlowRegistry: @unchecked Sendable {
    struct Killed: Equatable, Sendable {
        var flowID: UUID
        var kind: FlowCloseKind
    }

    private struct Entry {
        var flowID: UUID
        var handle: any LiveFlowHandle
        var transport: FlowDecision.Transport
    }

    private let lock = NSLock()
    private var byApp: [CoreIdentity: [UInt64: Entry]] = [:]
    private var appOfToken: [UInt64: CoreIdentity] = [:]

    var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return appOfToken.count
    }

    /// Register before the pump starts, so a pump that finishes at once cannot call `remove` first.
    func register(token: UInt64, flowID: UUID, identity: CoreIdentity, handle: any LiveFlowHandle,
                  transport: FlowDecision.Transport = .tcp) {
        lock.lock()
        defer { lock.unlock() }
        byApp[identity, default: [:]][token] = Entry(flowID: flowID, handle: handle, transport: transport)
        appOfToken[token] = identity
    }

    /// `register`, then a check against the policy state at the moment of registration: a policy change that landed
    /// between the flow's decision (made under `decidedUnder`) and now missed it, so the flow is ended here, before
    /// the caller starts its pump (a terminated pump never opens the flow). `current` is read after registering, so a
    /// change that lands after the read finds the flow in the registry.
    @discardableResult
    func register(token: UInt64, flowID: UUID, identity: CoreIdentity, handle: any LiveFlowHandle,
                  transport: FlowDecision.Transport = .tcp,
                  decidedUnder: RoutingState.Snapshot, current: () -> RoutingState.Snapshot) -> [Killed] {
        register(token: token, flowID: flowID, identity: identity, handle: handle, transport: transport)
        let now = current()
        guard now.generation != decidedUnder.generation else { return [] }
        return terminateChanged(from: decidedUnder, to: now, only: identity)
    }

    /// Ends one live flow from outside (the core refused it); a flow that already finished is not in the table.
    func terminate(token: UInt64, kind: FlowCloseKind) {
        lock.lock()
        let entry = appOfToken[token].flatMap { byApp[$0]?[token] }
        lock.unlock()
        entry?.handle.terminate(kind)
    }

    func remove(token: UInt64) {
        lock.lock()
        defer { lock.unlock() }
        guard let identity = appOfToken.removeValue(forKey: token) else { return }
        byApp[identity]?[token] = nil
        if byApp[identity]?.isEmpty == true { byApp[identity] = nil }
    }

    /// Ends the live flows whose decision changed between the two snapshots (`PolicyChange`), forgets them, and
    /// returns what was ended so the caller can record the reason. `identity` limits the check to one app (a flow
    /// that was decided just before the change and registered just after it).
    @discardableResult
    func terminateChanged(from old: RoutingState.Snapshot, to new: RoutingState.Snapshot, only identity: CoreIdentity? = nil) -> [Killed] {
        var doomed: [(token: UInt64, entry: Entry, kind: FlowCloseKind)] = []
        lock.lock()
        let apps = identity.map { [$0] } ?? Array(byApp.keys)
        for app in apps {
            guard let entries = byApp[app] else { continue }
            for (token, entry) in entries {
                if let kind = PolicyChange.closeKind(for: app, from: old, to: new, transport: entry.transport) {
                    doomed.append((token, entry, kind))
                }
            }
        }
        for item in doomed {
            if let app = appOfToken.removeValue(forKey: item.token) {
                byApp[app]?[item.token] = nil
                if byApp[app]?.isEmpty == true { byApp[app] = nil }
            }
        }
        lock.unlock()
        // Outside the lock: terminating a pump finishes it, which calls back into `remove`.
        for item in doomed { item.entry.handle.terminate(item.kind) }
        return doomed.map { Killed(flowID: $0.entry.flowID, kind: $0.kind) }
    }
}
