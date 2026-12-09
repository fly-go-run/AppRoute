import Darwin
import Foundation

/// The range the extension last issued fake IPs from, kept in its own data so that it keeps recognising them after the
/// switch goes off. Apps hold a fake IP for as long as they hold their DNS answer, and the system may cache it, so a flow
/// to that range can still arrive after enhanced mode was turned off and the extension restarted. Such a flow must never
/// be handed to the system (it cannot reach the address) and the core must still restore the mapping it has.
struct RememberedFakeIPRange: Codable, Equatable, Sendable {
    var range: String
    /// `SystemBoot.session` when it was written: a reboot ends every DNS cache, so the memory does not outlive it. Nil in a
    /// file written before the session was recorded: that counts as a different boot.
    var bootSession: String?
}

/// What enhanced mode means for this start of the extension: issuing new fake IPs (the switch) is separate from
/// recognising and restoring the ones already out (the remembered range).
struct FakeIPResolution: Equatable, Sendable {
    /// New fake answers may be issued: the DNS proxy is registered and the core answers DNS queries.
    var issuing = false
    /// Flows to this range are never handed to the system; the core restores the domain behind them.
    var range: FakeIPRange?
    /// The range as written (what the core is given); empty when there is none.
    var rangeText = ""
    /// Write this record: the switch is on, so this is the range in use.
    var remember: RememberedFakeIPRange?
    /// Delete the record: it is from before the last reboot (or unreadable).
    var forget = false

    /// The core's `AppRouteCoreSetEnhancedMode` mode: 1 issue and restore, 2 restore only, 0 neither.
    var coreMode: Int32 { issuing ? 1 : (range != nil ? 2 : 0) }

    /// The remembered range is dropped at the first start after a reboot: DNS caches (the apps' and the system's) do not
    /// survive it, so no flow to a fake IP can still be coming. Until then it is kept, however many times the extension
    /// restarts, because the mapping the core holds is what makes those flows work. A reboot is a new boot session
    /// (`SystemBoot.session`); the clock is not consulted, since setting it by hand or a jump changes `kern.boottime` without
    /// any DNS cache going away. When the current session cannot be read the memory is kept: closing a flow is the safe error.
    static func resolve(providerConfiguration: [String: Any]?, remembered: RememberedFakeIPRange?, bootSession: String) -> FakeIPResolution {
        let enhanced = EnhancedModeConfiguration(providerConfiguration: providerConfiguration)
        if let range = enhanced.range {
            return FakeIPResolution(issuing: true, range: range, rangeText: enhanced.rangeText,
                                    remember: RememberedFakeIPRange(range: enhanced.rangeText, bootSession: bootSession))
        }
        guard let remembered else { return FakeIPResolution() }
        let sameBoot = !(remembered.bootSession ?? "").isEmpty && (bootSession.isEmpty || remembered.bootSession == bootSession)
        guard sameBoot, let range = FakeIPRange(cidr: remembered.range) else {
            return FakeIPResolution(forget: true)
        }
        return FakeIPResolution(issuing: false, range: range, rangeText: remembered.range)
    }
}

enum SystemBoot {
    /// The identifier of this boot (`kern.bootsessionuuid`): new at every boot and unaffected by clock changes; empty when
    /// it cannot be read.
    static var session: String {
        var size = 0
        guard sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0, size > 1 else { return "" }
        var buffer = [CChar](repeating: 0, count: size)
        guard sysctlbyname("kern.bootsessionuuid", &buffer, &size, nil, 0) == 0 else { return "" }
        return String(cString: buffer)
    }
}

/// The remembered range on disk, in the extension's data directory.
struct FakeIPRangeStore {
    let url: URL

    init(directory: URL) {
        url = directory.appendingPathComponent("fake-ip-range.json")
    }

    func load() -> RememberedFakeIPRange? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(RememberedFakeIPRange.self, from: data)
    }

    func save(_ record: RememberedFakeIPRange) {
        guard let data = try? JSONEncoder().encode(record) else { return }
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        try? data.write(to: url, options: .atomic)
    }

    func remove() {
        try? FileManager.default.removeItem(at: url)
    }

    /// Applies a resolution's bookkeeping: writes the record when the switch is on, deletes a stale one.
    func apply(_ resolution: FakeIPResolution) {
        if let record = resolution.remember {
            if load() != record { save(record) }
        } else if resolution.forget {
            remove()
        }
    }
}
