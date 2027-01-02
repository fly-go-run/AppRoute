import Foundation

struct ClashImportError: Error, Equatable {
    var text: String
}

/// Why a rule set could not be read by address, in the owner's words.
struct RuleSetProbeError: Error, Equatable {
    var text: String
}

/// Encoding of the app → extension routing message and the meaning of the reply, kept apart from
/// `NETunnelProviderSession` so it can be tested.
enum ProviderExchange {
    /// `rules` are the owner's rules only; the extension puts the app policies in front and, in 全局 or 直连, replaces the
    /// rules with the mode's one `MATCH` (`RoutingRules.compose`). The mode is always sent, never left to a default.
    static func request(policies: [AppPolicy], rules: String, mode: OutboundMode) throws -> Data {
        try JSONEncoder().encode(ProviderMessage.applyRouting(appPolicies: policies, rules: rules, mode: mode))
    }

    static func nodesRequest(shareLinks: String) throws -> Data {
        try JSONEncoder().encode(ProviderMessage.applyNodes(shareLinks: shareLinks))
    }

    static func retryRequest(configuration source: ProxyConfiguration) throws -> Data {
        let configuration = source.runtimeCopy
        return try JSONEncoder().encode(ProviderMessage.retryCore(CoreRetryRequest(
            shareLinks: configuration.shareLinks, rules: configuration.rules, appPolicies: configuration.policies,
            profile: configuration.profile.map(RoutingProfileCoding.encode) ?? "", secretURLs: configuration.transportSecrets,
            mode: configuration.outboundMode)))
    }

    /// Nodes, rules and profile in one message (`RabboCoreApply`); `profile` is the stored JSON, "" for none.
    /// `secretURLs` are the subscription URLs by id: they replace the core's (nil keeps them).
    static func configurationRequest(shareLinks: String, rules: String, profile: RoutingProfile?,
                                     policies: [AppPolicy], secretURLs: [String: String]? = nil,
                                     mode: OutboundMode) throws -> Data {
        try JSONEncoder().encode(ProviderMessage.applyConfiguration(
            shareLinks: shareLinks, rules: rules, profile: profile.map(RoutingProfileCoding.encode) ?? "", appPolicies: policies,
            secretURLs: secretURLs, mode: mode))
    }

    /// Reads a Clash file in the extension (`RabboCoreAnalyzeClash`); the message holds the file, which holds secrets.
    static func analyzeRequest(yaml: String, localID: String) throws -> Data {
        try JSONEncoder().encode(ProviderMessage.analyzeClash(yaml: yaml, localID: localID))
    }

    /// Downloads a rule set by address in the extension and has it read (`RabboCoreProbeRuleSet`). The message holds the address,
    /// which may carry a token: never log the encoded body.
    static func probeRequest(url: String, behavior: RoutingProfile.RuleSet.Behavior?, format: RoutingProfile.RuleSet.Format?) throws -> Data {
        try JSONEncoder().encode(ProviderMessage.probeRuleSet(url: url, behavior: behavior?.rawValue, format: format?.rawValue))
    }

    /// The reading in a `probeRuleSet` reply, or the Chinese reason it failed.
    static func interpretProbe(_ reply: Data?) -> Result<RuleSetProbe, RuleSetProbeError> {
        guard let reply else { return .failure(RuleSetProbeError(text: "系统扩展没有回应")) }
        guard let decoded = try? JSONDecoder().decode(ProviderReply.self, from: reply) else {
            return .failure(RuleSetProbeError(text: "无法解析系统扩展的回应"))
        }
        if decoded.ok, let payload = decoded.payload, let probe = RuleSetProbe.decode(payload) { return .success(probe) }
        return .failure(RuleSetProbeError(text: decoded.error.map(RuleSetProbeFailure.text(for:)) ?? "无法读取这个规则集"))
    }

    static func refreshRequest(id: String) throws -> Data {
        try JSONEncoder().encode(ProviderMessage.refreshSubscription(id: id))
    }

    /// Contains the host the user typed: never log the encoded body.
    static func previewRequest(_ request: RoutePreviewRequest) throws -> Data {
        try JSONEncoder().encode(ProviderMessage.previewRoute(request))
    }

    /// The preview in a `previewRoute` reply, or nil when the extension did not answer, answered an error (an older extension does
    /// not know the message) or answered without one.
    static func interpretPreview(_ reply: Data?) -> RoutePreviewResult? {
        guard let reply, let decoded = try? JSONDecoder().decode(ProviderReply.self, from: reply), decoded.ok else { return nil }
        return decoded.preview
    }

    /// Contains the host the user typed: never log the encoded body.
    static func diagnoseRequest(_ request: RoutePreviewRequest) throws -> Data {
        try JSONEncoder().encode(ProviderMessage.diagnose(request))
    }

    /// The diagnosis in a `diagnose` reply, or nil when the extension did not answer, answered an error (an older extension does not
    /// know the message) or answered without one.
    static func interpretDiagnosis(_ reply: Data?) -> DiagnosisResult? {
        guard let reply, let decoded = try? JSONDecoder().decode(ProviderReply.self, from: reply), decoded.ok else { return nil }
        return decoded.diagnosis
    }

    /// Contains the links, which are credentials: never log the encoded body.
    static func nodeTestRequest(links: [String]) throws -> Data {
        try JSONEncoder().encode(ProviderMessage.testNodes(links: links))
    }

    /// The results of a `testNodes` reply, or nil when the extension did not answer, answered an error (an older extension does not
    /// know the message, the core is not running) or answered the wrong number of results.
    static func interpretNodeTests(_ reply: Data?, count: Int) -> [NodeTestResult]? {
        guard let reply, let decoded = try? JSONDecoder().decode(ProviderReply.self, from: reply), decoded.ok,
              let results = decoded.nodeTests, results.count == count else { return nil }
        return results.sorted { $0.index < $1.index }
    }

    /// Contains the whole candidate configuration with its credentials: never log the encoded body.
    static func candidateRequest(_ configuration: ProxyConfiguration, selections: [String: String]) throws -> Data {
        let runtime = configuration.runtimeCopy
        return try JSONEncoder().encode(ProviderMessage.previewCandidate(CandidateRequest(
            shareLinks: runtime.shareLinks, rules: runtime.rules, profile: runtime.profile.map(RoutingProfileCoding.encode) ?? "",
            appPolicies: runtime.policies, secretURLs: runtime.transportSecrets, mode: runtime.outboundMode, selections: selections)))
    }

    /// nil when the extension did not answer or does not know the message (an older one); a failure is the reason the core
    /// refused the configuration.
    static func interpretCandidate(_ reply: Data?) -> Result<CandidatePreview, CandidateRefusal>? {
        guard let reply, let decoded = try? JSONDecoder().decode(ProviderReply.self, from: reply) else { return nil }
        if decoded.ok { return decoded.candidate.map { .success($0) } }
        return .failure(CandidateRefusal(text: decoded.error ?? "内核不接受这项改动"))
    }

    static func statusRequest() throws -> Data {
        try JSONEncoder().encode(ProviderMessage.queryStatus)
    }

    /// The analysis JSON of an `analyzeClash` reply, or the Chinese reason it failed. The reply holds the file's secrets: nothing
    /// here logs or keeps it.
    static func interpretAnalysis(_ reply: Data?) -> Result<String, ClashImportError> {
        guard let reply else { return .failure(ClashImportError(text: "系统扩展没有回应。重新激活或重启 Rabbo 后再试。")) }
        guard let decoded = try? JSONDecoder().decode(ProviderReply.self, from: reply) else {
            return .failure(ClashImportError(text: "无法解析系统扩展的回应"))
        }
        if decoded.ok, let payload = decoded.payload { return .success(payload) }
        return .failure(ClashImportError(text: decoded.error.map(ClashImportFailure.text(for:)) ?? "无法读取这个文件"))
    }

    /// The Tailscale node's full status, or one of its actions (the reply carries the status after it).
    static func tailscaleRequest(_ action: TailscaleAction?) throws -> Data {
        let message: ProviderMessage
        switch action {
        case nil: message = .tailscaleStatus
        case .login?: message = .tailscaleLogin
        case .logout?: message = .tailscaleLogout
        case .reconnect?: message = .tailscaleReconnect
        }
        return try JSONEncoder().encode(message)
    }

    struct Outcome: Equatable {
        /// Set when the extension did not apply the change; the saved choice stays.
        var error: String?
        var missingTargets: [String]
        /// The extension's runtime state, when the reply carried one.
        var status: ExtensionRuntimeStatus? = nil
        /// The full Tailscale status a Tailscale message carried (holds the login link while one is pending: a secret).
        var tailscale: TailscaleStatus? = nil

        /// The extension refused because its core is not running: only a restart can apply the change.
        /// A bad rule line or a failed node update (core running) is an error to show, not a reason to restart.
        var cannotApply: Bool { error != nil && status?.coreRunning == false }
    }

    static func interpret(_ reply: Data?) -> Outcome {
        guard let reply else {
            return Outcome(error: "系统扩展没有回应。重新激活或重启 Rabbo 后再试。", missingTargets: [])
        }
        guard let decoded = try? JSONDecoder().decode(ProviderReply.self, from: reply) else {
            return Outcome(error: "无法解析系统扩展的回应", missingTargets: [])
        }
        if decoded.ok { return Outcome(error: nil, missingTargets: decoded.missingTargets, status: decoded.status, tailscale: decoded.tailscale) }
        return Outcome(error: decoded.error ?? "系统扩展没有应用这次修改", missingTargets: decoded.missingTargets,
                       status: decoded.status, tailscale: decoded.tailscale)
    }
}
