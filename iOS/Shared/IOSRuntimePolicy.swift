import CryptoKit
import Foundation
import Network
import NetworkExtension

enum IOSSystemDNS {
    /// A previous tunnel's virtual resolver can linger in libresolv during
    /// handover. Filter before limiting the list so the LAN DNS still fits.
    static func upstreams(_ list: String) -> [String] {
        var result: [String] = []
        for item in list.split(separator: ",") {
            let text = String(item)
            let endpoint: String
            if let v6 = IPv6Address(text), !v6.isIPv4Mapped {
                guard !v6.isLinkLocal, !v6.isMulticast, !v6.isLoopback,
                      v6 != IPv6Address("::"), v6 != IPv6Address("fd00:198:18::2") else { continue }
                endpoint = "[\(text)]:53"
            } else {
                guard let v4 = IPv4Address(text) ?? IPv6Address(text)?.asIPv4,
                      !v4.isMulticast, !v4.isLoopback, v4 != IPv4Address("0.0.0.0") else { continue }
                let bytes = v4.rawValue
                if bytes[0] == 198 && (bytes[1] == 18 || bytes[1] == 19) { continue }
                endpoint = "\(v4.debugDescription):53"
            }
            if !result.contains(endpoint) { result.append(endpoint) }
            if result.count == 4 { break }
        }
        return result
    }
}

struct IOSVPNTimeout: LocalizedError {
    var errorDescription: String? { "系统 VPN 响应超时，请重试" }
}

/// A task group would still wait for a stuck NetworkExtension callback on scope exit.
/// Only the winning result resumes the caller. Never run a tunnel command in the raced task.
@MainActor
final class IOSVPNDeadline<Value> {
    private var continuation: CheckedContinuation<Void, Never>?
    private var result: Result<Value, Error>?
    private var timer: Task<Void, Never>?

    static func run(for duration: Duration, late: @escaping @MainActor () -> Void = {},
                    operation: @escaping @MainActor () async throws -> Value) async throws -> Value {
        try Task.checkCancellation()
        let gate = IOSVPNDeadline()
        await withCheckedContinuation { continuation in
            gate.continuation = continuation
            let work = Task { @MainActor in
                let result: Result<Value, Error>
                do { result = .success(try await operation()) }
                catch { result = .failure(error) }
                guard gate.finish(result) else { late(); return }
            }
            gate.timer = Task { @MainActor in
                do { try await Task.sleep(for: duration) } catch { return }
                if gate.finish(.failure(IOSVPNTimeout())) { work.cancel() }
            }
        }
        // The manager array is MainActor-isolated, only signal readiness through the continuation.
        guard let result = gate.result else { throw IOSVPNTimeout() }
        return try result.get()
    }

    private func finish(_ result: Result<Value, Error>) -> Bool {
        guard let pending = continuation else { return false }
        continuation = nil
        timer?.cancel()
        timer = nil
        self.result = result
        pending.resume()
        return true
    }
}

/// The user can always cancel a connection attempt. A stalled stop must never turn
/// into a start because a toggle happened to look off during .disconnecting.
struct IOSVPNTransition {
    enum Goal: String { case start, stop }
    enum Outcome { case waiting, reached, failed, timedOut }
    let goal: Goal
    let deadline: ContinuousClock.Instant
    private var leftInitialState = false

    init(_ goal: Goal, now: ContinuousClock.Instant = .now) {
        self.goal = goal
        deadline = now + (goal == .start ? .seconds(20) : .seconds(8))
    }

    mutating func observe(_ status: NEVPNStatus, now: ContinuousClock.Instant = .now) -> Outcome {
        switch status {
        case .connected:
            if goal == .start { return .reached }
        case .disconnected, .invalid:
            if goal == .stop { return .reached }
            if leftInitialState { return .failed }
        case .connecting, .reasserting, .disconnecting:
            leftInitialState = true
        @unknown default: break
        }
        return now >= deadline ? .timedOut : .waiting
    }
}

/// Saving automation can supersede another preferences edit, never an explicit tunnel command.
/// A new command supersedes both kinds of older work.
struct IOSVPNIntent {
    private(set) var command: UInt64 = 0
    private(set) var preferences: UInt64 = 0
    private(set) var preparing: IOSVPNTransition.Goal?

    mutating func begin(_ goal: IOSVPNTransition.Goal) -> UInt64 {
        command &+= 1
        preferences &+= 1
        preparing = goal
        return command
    }

    mutating func finish(_ id: UInt64) {
        if command == id { preparing = nil }
    }

    mutating func editAutomation(toggle: Bool) -> UInt64 {
        if toggle { preferences &+= 1 }
        return preferences
    }
}

/// A start is already in flight before NetworkExtension publishes .connecting.
/// Keep the most recent edit until the running tunnel acknowledges it.
struct IOSLiveConfigApply {
    private var revision: UInt64 = 0
    private(set) var pending: UInt64?

    mutating func edit(status: NEVPNStatus, starting: Bool) {
        guard starting || status == .connecting || status == .reasserting || status == .connected else { return }
        revision &+= 1
        pending = revision
    }

    mutating func acknowledge(_ sent: UInt64) {
        if pending == sent { pending = nil }
    }

    mutating func disconnected(starting: Bool) {
        if !starting { pending = nil }
    }
}

/// MainActor methods can interleave at every preferences await. Keep each read / modify / save /
/// verify transaction together, including external configuration reloads.
@MainActor
final class IOSPreferenceQueue {
    private var occupied = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    func acquire() async {
        if !occupied {
            occupied = true
            return
        }
        await withCheckedContinuation { waiters.append($0) }
    }

    func release() {
        if waiters.isEmpty {
            occupied = false
        } else {
            waiters.removeFirst().resume()
        }
    }
}

enum IOSOnDemandPolicy {
    /// A background edit may maintain existing automation, but never re-arm it after a system stop.
    static func shouldArm(wanted: Bool, automation: Bool, hasRoute: Bool,
                          explicitStart: Bool, systemEnabled: Bool) -> Bool {
        wanted && automation && hasRoute && (explicitStart || systemEnabled)
    }

    /// Never trust the manager's in-memory flag after a failed save or reload.
    @MainActor
    static func disable(loadCleared: () async throws -> Bool,
                        clearAndSave: () async throws -> Void,
                        failure: (Int, Error) -> Void) async -> Bool {
        for attempt in 1...2 {
            do {
                if try await loadCleared() { return true }
                try await clearAndSave()
                if try await loadCleared() { return true }
            } catch {
                failure(attempt, error)
            }
        }
        return false
    }
}

/// Event driven. No timer or deferred GC to wake an idle tunnel.
struct IOSMemoryPressureGate {
    private var lastRun: ContinuousClock.Instant?
    private var lastAvailable: UInt64 = 0
    private var lastWasCritical = false
    private(set) var skipped = 0
    private(set) var runs = 0

    mutating func admit(now: ContinuousClock.Instant, critical: Bool, available: UInt64) -> Bool {
        if let lastRun {
            // Keep an immediate escape for escalating pressure, including the final 2 MiB.
            let escalated = critical && !lastWasCritical
            let lostHeadroom = available < lastAvailable && lastAvailable - available >= 2 * 1024 * 1024
            let low = available < 2 * 1024 * 1024
            let crossedLow = low && lastAvailable >= 2 * 1024 * 1024
            let interval: Duration = critical || low ? .milliseconds(250) : .seconds(2)
            if !escalated && !lostHeadroom && !crossedLow && lastRun.duration(to: now) < interval {
                skipped += 1
                return false
            }
        }
        lastRun = now
        lastAvailable = available
        lastWasCritical = critical
        runs += 1
        return true
    }
}

/// The reader waits indefinitely. A failed read before cancellation is terminal.
/// The input side also returns -1 for malformed packets, so only trust the reader.
struct IOSTunnelLifetime {
    private(set) var closing = false
    private(set) var readFailed = false

    mutating func failRead() -> Bool {
        guard !closing && !readFailed else { return false }
        readFailed = true
        return true
    }

    mutating func stop() { closing = true }
}

struct IOSTunnelIngress {
    // One batch at a time, bounded by 64 frames. Rust copies it before send returns.
    private var batch = Data()
    private(set) var accepted: UInt64 = 0
    private(set) var dropped: UInt64 = 0

    // Rust accepts a whole batch or none of it. Keep only the unaccepted
    // suffix of this read and never issue a second read while retrying it.
    mutating func inject(_ packets: ArraySlice<Data>, attempt: Int, mtu: Int,
                         readerFailed: () -> Bool = { false }, send: (Data) -> Int32) -> ArraySlice<Data> {
        var pending = packets
        var single = false
        while !pending.isEmpty {
            let frames = pending.prefix(single ? 1 : max(1, 64 >> attempt))
            batch.removeAll(keepingCapacity: true)
            var count = 0
            for packet in frames where !packet.isEmpty && packet.count <= mtu {
                count += 1
                batch.append(packet[packet.startIndex] >> 4)
                var size = UInt32(packet.count).littleEndian
                withUnsafeBytes(of: &size) { batch.append(contentsOf: $0) }
                batch.append(packet)
            }
            let n = count > 0 ? send(batch) : -1
            if n == 0 {
                if attempt < 5 { return pending }
                dropped += UInt64(pending.count)
                return []
            }
            if n < 0 && readerFailed() {
                dropped += UInt64(pending.count)
                return []
            }
            if n < 0 && count > 1 {
                single = true
                continue
            }
            accepted += UInt64(max(n, 0))
            dropped += UInt64(frames.count - Int(max(n, 0)))
            pending = pending.dropFirst(frames.count)
        }
        return []
    }
}

// PL2-M1: the core keeps the manual choices (`selections.v2.json` in the App Group core home), follows renamed nodes and
// keeps a choice whose group or member is missing for when it is back (D2). This App Group table only hands it the choices
// the app made while the tunnel was off (IUI2), like macOS's pendingSelections: the tunnel merges it at start and removes
// what it merged. Before PL2-M1 the tunnel kept every choice here, so the first start after the update merges them all once.
struct IOSPendingSelections {
    private let store: UserDefaults
    private let key = "rust.manualSelections.v1"

    init(store: UserDefaults) {
        self.store = store
    }

    var values: [String: String] { store.dictionary(forKey: key) as? [String: String] ?? [:] }

    // The system may reuse the tunnel's process: the table is read again for every change, so neither side loses the other's.
    func record(group: String, member: String) {
        var values = self.values
        guard values[group] != member else { return }
        values[group] = member
        store.set(values, forKey: key)
    }

    /// Hands the table to the core (`merge` answers whether it took it) and removes what it took. A choice made meanwhile
    /// stays for the next start, and so does all of it when the core did not take it.
    func settle(merge: ([String: String]) -> Bool) {
        let taken = values
        guard !taken.isEmpty, merge(taken) else { return }
        let left = values.filter { taken[$0.key] != $0.value }
        if left.isEmpty { store.removeObject(forKey: key) } else { store.set(left, forKey: key) }
    }
}

// R1, PL2-M1: the core follows a renamed subscription node (by endpoint, also across restarts), but the profile is the
// app's: it owns the stored state and its iCloud sync, so the tunnel never writes it. The tunnel leaves in this App Group
// table the moves the core follows (`nodeRenames`), and the app saves them into its profile, as macOS (RenameMover) and
// Android (keepRenames) do, so the saved profile names the new nodes and needs nothing from the core's memory.
//
// A move is only true of the nodes it was answered for: "A · s1 → B · s1" means no node is called A · s1 and B · s1 is
// one. The Mac checks that against the nodes that exist now (`NodeRenames.applying`, `existing`); the iOS app does not
// know its nodes while the tunnel is off, so each answer carries the node sources it was answered for (`sources`) and the
// app applies it only while its own sources are the same. Otherwise (a config imported or synced, a subscription added,
// replaced or given another URL since) the answer is about other nodes and is dropped; the tunnel answers for the new
// sources when it applies them (the core keeps following across restarts).
struct IOSFollowedRenames {
    private let store: UserDefaults
    private let key = "rust.nodeRenames.v2"
    /// e01dbcb4's table, moves without their sources: never applied, removed at the next settle.
    private static let unsourcedKey = "rust.nodeRenames.v1"

    init(store: UserDefaults) {
        self.store = store
    }

    struct Answer: Equatable {
        var sources: String
        /// Old node name -> new node name.
        var moves: [String: String]
    }

    var answer: Answer? {
        guard let value = store.dictionary(forKey: key), let sources = value["sources"] as? String,
              let moves = value["moves"] as? [String: String] else { return nil }
        return Answer(sources: sources, moves: moves)
    }

    var moves: [String: String] { answer?.moves ?? [:] }

    /// What decides the nodes' names: the manual share links and each node source (`subscriptions`, `localSources`) by id
    /// with its URL or file, exactly as the tunnel is given them. A digest, since URLs and files are secrets.
    static func sources(links: String, ids: [String], secrets: [String: String]) -> String {
        let canonical: [String: Any] = [
            "links": links,
            "sources": Dictionary(ids.map { ($0, secrets[$0] ?? "") }, uniquingKeysWith: { first, _ in first }),
        ]
        let data = (try? JSONSerialization.data(withJSONObject: canonical, options: [.sortedKeys])) ?? Data()
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    /// The same for the tunnel, which has the profile as JSON (`RustInput`).
    static func sources(links: String, profile: String, secrets: [String: String]) -> String {
        let fields = (try? JSONSerialization.jsonObject(with: Data(profile.utf8))) as? [String: Any] ?? [:]
        let ids = ["subscriptions", "localSources"].flatMap { key in
            (fields[key] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
        }
        return sources(links: links, ids: ids, secrets: secrets)
    }

    /// The tunnel, after a start and after every update it applies: what the core follows now, for the node sources it
    /// applied. Each answer is whole (a move from a name no node has to one that exists, stacked renames composed: A→B then
    /// B→C answers A→C and B→C), so it replaces the table, and an empty one empties it.
    func record(_ moves: [String: String], sources: String) {
        let moves = moves.filter { !$0.key.isEmpty && !$0.value.isEmpty && $0.key != $0.value }
        let next = moves.isEmpty ? nil : Answer(sources: sources, moves: moves)
        guard next != answer else { return }
        if let next {
            store.set(["sources": next.sources, "moves": next.moves], forKey: key)
        } else {
            store.removeObject(forKey: key)
        }
    }

    /// The app: moves the references of `profile` (its current one, so edits made since the tunnel recorded stay) and
    /// hands the result to `save`, which answers whether it was saved. `sources` are the app's own node sources now; an
    /// answer for other sources is removed unapplied. The table is removed once nothing is left to move, unless the tunnel
    /// replaced it meanwhile; after a failed save it stays for the next try. Answers what moved.
    @discardableResult
    func settle(_ profile: RoutingProfile?, sources: String, save: (RoutingProfile) -> Bool) -> RoutingProfile.Renamed? {
        store.removeObject(forKey: Self.unsourcedKey)
        guard let taken = answer, let profile else { return nil }
        guard taken.sources == sources else {
            if answer == taken { store.removeObject(forKey: key) }
            return nil
        }
        let renamed = profile.renaming(taken.moves)
        if renamed.count > 0, !save(renamed.profile) { return nil }
        if answer == taken { store.removeObject(forKey: key) }
        return renamed.count > 0 ? renamed : nil
    }
}

enum IOSRustProfile {
    enum Failure: Error { case invalid, tailscaleOnly }

    struct Tailnet: Equatable, Sendable {
        let hostname: String
        let only: Bool

        // Port forwards and authentication are never accepted from a profile.
        var settings: String {
            #"{"hostname":"\#(hostname)"}"#
        }
    }

    static func tailnet(_ profile: String) throws -> Tailnet? {
        guard !profile.isEmpty else { return nil }
        struct Options: Decodable {
            struct Node: Decodable {
                let enabled: Bool
                let hostname: String?
                let only: Bool?
            }
            let tailscale: Node?
        }
        guard let ts = try JSONDecoder().decode(Options.self, from: Data(profile.utf8)).tailscale,
              ts.enabled else { return nil }
        let name = ts.hostname ?? "approute-iphone"
        guard (1...63).contains(name.utf8.count), !name.hasPrefix("-"), !name.hasSuffix("-"),
              name.utf8.allSatisfy({ (97...122).contains($0) || (48...57).contains($0) || $0 == 45 })
        else { throw Failure.invalid }
        return Tailnet(hostname: name, only: ts.only == true)
    }

    // Project only the runtime copy. A Tailscale-only profile must not
    // silently become an ordinary proxy when the user updates the app.
    static func project(_ profile: String) throws -> [String: Any] {
        guard !profile.isEmpty else { return ["version": 1] }
        guard var object = try JSONSerialization.jsonObject(with: Data(profile.utf8)) as? [String: Any] else {
            throw Failure.invalid
        }
        if let ts = object["tailscale"] as? [String: Any], ts["enabled"] as? Bool == true {
            guard ts["only"] as? Bool != true else { throw Failure.tailscaleOnly }
            object.removeValue(forKey: "tailscale")
        }
        return object
    }
}

// The first path is a baseline. A missing address fingerprint while a
// physical interface is warming up is not a reason to drop its sockets.
enum IOSPathTransition {
    static func changed(from old: String?, to next: String) -> Bool {
        guard let old, !old.isEmpty, !next.isEmpty else { return false }
        let before = old.split(separator: "|", maxSplits: 1, omittingEmptySubsequences: false)
        let after = next.split(separator: "|", maxSplits: 1, omittingEmptySubsequences: false)
        if before.first != after.first { return true }
        return !old.hasSuffix("|") && !next.hasSuffix("|") && old != next
    }

    /// The Rust core's `change` level (PL2 M4) for an online path `next` ("interface|addresses"). `previous` is the path the
    /// tunnel saw last ("" offline, nil none yet), `lastOnline` the last online path. 3: another network; 2: the path moved
    /// within the same network; 0: the same network after an outage or sleep. nil: the path did not move (or this is the
    /// first one, a baseline), so only new DNS servers are worth sending.
    static func change(previous: String?, lastOnline: String?, next: String, wake: Bool) -> Int? {
        guard wake || previous != nil else { return nil }
        if !wake && previous == next { return nil }
        if changed(from: lastOnline, to: next) { return 3 }
        let reference = previous?.isEmpty == false ? previous : lastOnline
        return reference == next ? 0 : 2
    }
}

/// Rebind on the first wake and every real path change. Coalesce repeated
/// same-path wake callbacks, without suppressing recovery after a longer sleep.
struct IOSTailnetRebind {
    private var last: ContinuousClock.Instant?
    private var lastNode: UInt64 = 0

    mutating func admit(node: UInt64, change: Int?, now: ContinuousClock.Instant = .now) -> Bool {
        guard node != 0, let change else { return false }
        if change == 0, node == lastNode, let last, last.duration(to: now) < .seconds(60) { return false }
        last = now
        lastNode = node
        return true
    }
}

/// What the core was told about the path (PL2 M4). An online path reaches it after a debounce, so its level is
/// measured from the path last delivered, not the last one seen: a second callback for the same new path (new DNS
/// servers) keeps the pending return or switch instead of turning it into a DNS-only update.
struct IOSPathState {
    /// The path the core was last told: nil none yet (the first path is a baseline), "" offline.
    private(set) var delivered: String?
    /// The last online path delivered.
    private(set) var lastOnline: String?

    /// The level to send for the online path `next`; nil: only DNS servers.
    func change(to next: String, wake: Bool) -> Int? {
        IOSPathTransition.change(previous: delivered, lastOnline: lastOnline, next: next, wake: wake)
    }

    /// Offline. True when the core has not been told yet.
    mutating func offline() -> Bool {
        defer { delivered = "" }
        return delivered != ""
    }

    /// The online path `key` reached the core. A fingerprint missing while the interface warms up keeps the full one.
    mutating func deliver(_ key: String) {
        delivered = key
        if !key.hasSuffix("|") || lastOnline?.hasPrefix(key) != true { lastOnline = key }
    }
}
