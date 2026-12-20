#if !APPROUTE_RUST_CORE
import Foundation

/// Thread-safe pool of `JSONDecoder` instances (Foundation does not document `JSONDecoder` as thread-safe).
/// Avoids allocating a fresh decoder on every `matchDirect` (BP1/BP2) hot-path call without serializing concurrent callers.
private final class ReusableJSONDecoder: @unchecked Sendable {
    static let shared = ReusableJSONDecoder()
    private static let maxCached = 8

    private let lock = NSLock()
    private var pool: [JSONDecoder] = []

    func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        lock.lock()
        let cached = pool.popLast()
        lock.unlock()
        let decoder = cached ?? JSONDecoder()
        defer {
            lock.lock()
            if pool.count < Self.maxCached { pool.append(decoder) }
            lock.unlock()
        }
        return try decoder.decode(type, from: data)
    }
}

extension EmbeddedCore {
    /// Replaces the running core's nodes, rules and routing profile in one validated step: everything is checked before
    /// anything is swapped, so on failure the running version stays. Returns the missing policy targets and the profile
    /// groups without members. Blocks while rule-set data is prepared and while a subscription new to the core is
    /// downloaded (20 s at most), so call it off the provider's queue. `secretURLs` replaces the core's subscription URLs;
    /// nil keeps them.
    static func apply(shareLinks: String, rules: String, profile: String, secretURLs: [String: String]? = nil) throws -> CoreApplyResult {
        var resultPointer: UnsafeMutablePointer<CChar>?
        let messagePointer: UnsafeMutablePointer<CChar>?
        if let secretURLs {
            messagePointer = AppRouteCoreApply(shareLinks, rules, profile, SecretURLs.json(secretURLs), &resultPointer)
        } else {
            messagePointer = AppRouteCoreApply(shareLinks, rules, profile, nil, &resultPointer)
        }
        let result = string(taking: resultPointer)
        if let message = string(taking: messagePointer) { throw Failure(message: message) }
        // A result that cannot be read means "nothing reported", not a failure: the swap itself succeeded.
        return CoreApplyResult.decode(result) ?? CoreApplyResult(missingTargets: missingTargets)
    }

    /// Reads a Clash configuration (`AppRouteCoreAnalyzeClash`) and returns the analysis JSON. Pure and quick (no download): the core
    /// need not be running. The failure text is the core's own fixed sentence, which quotes nothing of the file.
    static func analyzeClash(yaml: String, localID: String) throws -> String {
        var resultPointer: UnsafeMutablePointer<CChar>?
        let messagePointer = AppRouteCoreAnalyzeClash(yaml, localID, &resultPointer)
        let result = string(taking: resultPointer)
        if let message = string(taking: messagePointer) { throw Failure(message: message) }
        return result ?? ""
    }

    /// Downloads a rule set the owner is about to add (`AppRouteCoreProbeRuleSet`, RS1) and returns the reading as JSON. Blocks for
    /// the download (25 s at most), so call it off the provider's queue only if nothing else waits behind it. The failure text is
    /// the core's fixed sentence, which quotes neither the address nor the content. Never log the address.
    static func probeRuleSet(url: String, behavior: String?, format: String?) throws -> String {
        var resultPointer: UnsafeMutablePointer<CChar>?
        let messagePointer = AppRouteCoreProbeRuleSet(url, behavior ?? "", format ?? "", &resultPointer)
        let result = string(taking: resultPointer)
        if let message = string(taking: messagePointer) { throw Failure(message: message) }
        return result ?? ""
    }

    /// Where the rules would send a flow to host:port (`AppRouteCorePreviewRoute`, RT1). Dials nothing and leaves no tracker; may
    /// resolve a name if an IP rule needs it. `network` is `tcp` or `udp`, `flags` as for `openTCP`. The host is the user's: the
    /// failure text is the core's fixed sentence and the caller replaces it anyway.
    static func previewRoute(host: String, port: UInt16, network: String, identity: CoreIdentity, flags: UInt32) throws -> CorePreviewReport {
        var resultPointer: UnsafeMutablePointer<CChar>?
        let messagePointer = AppRouteCorePreviewRoute(host, Int32(port), network, identity.process, identity.processPath, identity.user,
                                                      flags, &resultPointer)
        let result = string(taking: resultPointer)
        if let message = string(taking: messagePointer) { throw Failure(message: message) }
        guard let data = result?.data(using: .utf8), let report = try? ReusableJSONDecoder.shared.decode(CorePreviewReport.self, from: data) else {
            throw Failure(message: "unreadable preview")
        }
        return report
    }

    /// BP1, BP2: do the current rules send a flow of `network` ("tcp" / "udp") to `host` (the name the app used) straight to DIRECT?
    /// Never waits and does no I/O in the core (the engine lock is only tried, no lookup, no sniffing), so it is safe on the flow path.
    /// With a `host`, `ip` is the address the system resolved for it ("" when unknown); with an empty `host`, `ip` is the destination
    /// and decides by address. nil is "no" for every reason, a busy or stopped core included; the host is the user's, nothing here logs it.
    static func matchDirect(_ question: RuleDirectAsk.Question, identity: CoreIdentity) -> CoreDirectMatch? {
        var resultPointer: UnsafeMutablePointer<CChar>?
        let yes = AppRouteCoreMatchDirect(question.host, question.ip, Int32(question.port), question.network, identity.process,
                                          identity.processPath, identity.user, &resultPointer)
        defer { if let resultPointer { AppRouteCoreFree(resultPointer) } }
        guard yes == 1 else { return nil }
        // A yes whose details are unreadable is still a yes: the rule and chain are for the record only.
        guard let resultPointer else { return CoreDirectMatch() }
        let data = Data(bytesNoCopy: resultPointer, count: strlen(resultPointer), deallocator: .none)
        return (try? ReusableJSONDecoder.shared.decode(CoreDirectMatch.self, from: data)) ?? CoreDirectMatch()
    }

    /// Goes to host:port along the route the rules pick for `identity` (`AppRouteCoreDiagnose`, DG1) and reports the steps. Dials
    /// through the matched adapter like a flow with the same flags, never falls back to DIRECT, creates no tracker and emits no event.
    /// Blocks up to `timeoutMs`, so it runs off the serial update queue. The host is the user's: nothing here logs it.
    static func diagnose(host: String, port: UInt16, identity: CoreIdentity, flags: UInt32, timeoutMs: Int) throws -> CoreDiagnosisReport {
        var resultPointer: UnsafeMutablePointer<CChar>?
        let messagePointer = AppRouteCoreDiagnose(host, Int32(port), identity.process, identity.processPath, identity.user, flags,
                                                  Int32(timeoutMs), &resultPointer)
        let result = string(taking: resultPointer)
        if let message = string(taking: messagePointer) { throw Failure(message: message) }
        guard let data = result?.data(using: .utf8), let report = try? ReusableJSONDecoder.shared.decode(CoreDiagnosisReport.self, from: data) else {
            throw Failure(message: "unreadable diagnosis")
        }
        return report
    }

    /// The profile groups the running core reports without members (from its status JSON).
    static var groupIssues: [String] {
        CoreApplyResult.decode(string(taking: AppRouteCoreStatus()))?.groupIssues ?? []
    }

    private static func string(taking pointer: UnsafeMutablePointer<CChar>?) -> String? {
        guard let pointer else { return nil }
        defer { AppRouteCoreFree(pointer) }
        return String(cString: pointer)
    }

    // MARK: Tailscale

    /// The built-in Tailscale node's full status (peers, and the login link while one is pending). nil when it cannot be read.
    /// Never log the result.
    static func tailscaleStatus() -> TailscaleStatus? {
        guard let json = string(taking: AppRouteCoreTailscaleStatus()), let data = json.data(using: .utf8) else { return nil }
        return try? ReusableJSONDecoder.shared.decode(TailscaleStatus.self, from: data)
    }

    /// Login, logout or reconnect; the failure text is the core's (no secret), the caller replaces it with a fixed one.
    static func tailscale(_ action: TailscaleAction) throws {
        let message: String?
        switch action {
        case .login: message = string(taking: AppRouteCoreTailscaleLogin())
        case .logout: message = string(taking: AppRouteCoreTailscaleLogout())
        case .reconnect: message = string(taking: AppRouteCoreTailscaleReconnect())
        }
        if let message { throw Failure(message: message) }
    }
}

#endif
