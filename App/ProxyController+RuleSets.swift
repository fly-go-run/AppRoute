import Foundation

/// The owner's own rule sets (RS1): reading an address in the extension, and the edits, each through `commitEdit` (the commit
/// queue and the one validated commit path). The address travels only in `ProxyConfiguration.secretURLs` and the provider
/// messages, never in the profile, the rules, a log or a message shown to the owner.
extension ProxyController {
    /// Why a rule set cannot be read or its source changed now, in the one wording the add and edit sheets use: `内核未运行` while the
    /// switch is on, `AppRoute 已关闭` while it is off. nil when the core serves.
    var ruleSetReadingUnavailable: String? {
        return isCoreServing ? nil : (isRunning ? "内核未运行" : "AppRoute 已关闭")
    }

    /// Downloads the address through the extension's core and says what it is. `behavior` and `format` are the owner's corrections
    /// (nil = detect). Needs the core: the download goes through its update path (the node selection first, DIRECT when it is down).
    func probeRuleSet(url: String, behavior: RoutingProfile.RuleSet.Behavior?, format: RoutingProfile.RuleSet.Format?) async -> Result<RuleSetProbe, RuleSetProbeError> {
        guard let address = SubscriptionEdit.validURL(url) else { return .failure(RuleSetProbeError(text: UserRuleSets.Problem.invalidURL.text)) }
        if isFixture {
            try? await Task.sleep(for: .milliseconds(500))
            return SampleRuleSetProbe.reply(url: address, behavior: behavior, format: format)
        }
        return await askExtensionToRead(ruleSet: address, behavior: behavior, format: format)
    }

    /// 添加. The core downloads the set before it accepts the configuration (a set that cannot be downloaded or parsed refuses it, and
    /// nothing is stored), so no set is ever active without data. Returns the reason, or nil.
    func addRuleSet(_ draft: UserRuleSets.Draft) async -> String? {
        let name = draft.name
        return await commitEdit({ config in
            var generator = SystemRandomNumberGenerator()
            let id = UserRuleSets.newID(avoiding: Set(config.secretURLs.keys), using: &generator)
            return UserRuleSets.adding(draft, id: id, to: config)
        }, rollback: { config in
            if case let .success(undone) = UserRuleSets.deleting(name, from: config) { return undone }
            return config
        })
    }

    func updateRuleSet(_ name: String, with draft: UserRuleSets.Draft) async -> String? {
        await commitEdit { UserRuleSets.updating(name, with: draft, in: $0) }
    }

    func deleteRuleSet(_ name: String) async -> String? {
        await commitEdit { UserRuleSets.deleting(name, from: $0) }
    }

    /// Reorders the owner's own sets (their order is their match order).
    func moveUserRuleSets(from source: IndexSet, to destination: Int) async -> String? {
        await commitEdit { .success(UserRuleSets.moving(from: source, to: destination, in: $0)) }
    }

    /// The set's address, for the edit sheet.
    func ruleSetAddress(of name: String) -> String? { UserRuleSets.address(of: name, in: configuration) }
}
