import Foundation

/// 导入 Clash 配置…: read a file, preview what it would change, and on confirmation save the candidate through `save`, so the
/// running core gets it as one validated apply (nodes, groups, rule sets, rules; subscriptions and rule sets are downloaded
/// first). Nothing changes before the owner confirms, and a candidate the core refuses is rolled back.
extension ProxyController {
    /// An imported file as 规则 lists it: its name, and a failure only when there is one.
    struct ImportedConfigRow: Identifiable, Equatable {
        var id: String
        var name: String
        var failure: String?
    }

    var localSources: [RoutingProfile.LocalSource] { configuration.profile?.localSources ?? [] }

    var importedConfigRows: [ImportedConfigRow] {
        localSources.map { source in
            var failure: String?
            if let state = subscriptionStates[source.id], let error = state.error, error != "duplicate-name" {
                failure = SubscriptionFailure.text(kind: error, reason: state.reason)
            }
            return ImportedConfigRow(id: source.id, name: source.name, failure: failure)
        }
    }

    /// Reads a file the owner chose or dropped and returns the draft to preview, or the reason it cannot be imported.
    func readClashFile(at url: URL) async -> Result<ClashImportDraft, ClashImportError> {
        guard canEditPolicies else { return .failure(ClashImportError(text: "配置尚未读取")) }
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        guard let data = try? Data(contentsOf: url) else { return .failure(ClashImportError(text: "无法读取这个文件")) }
        guard data.count <= ClashImport.maxBytes else { return .failure(ClashImportError(text: ClashImportFailure.text(for: ClashImportFailure.tooLarge))) }
        guard let yaml = String(data: data, encoding: .utf8) else { return .failure(ClashImportError(text: "文件不是 UTF-8 文本")) }
        // The same file again keeps its source id, so every name built from it stays what apps, rules and chains refer to.
        let fileName = url.lastPathComponent
        var generator = SystemRandomNumberGenerator()
        let taken = Set(subscriptions.map(\.id) + localSources.map(\.id))
        let id = ClashImport.existingID(forFile: fileName, in: configuration) ?? SubscriptionEdit.newID(avoiding: taken, using: &generator)
        switch await analyzeClash(yaml: yaml, localID: id) {
        case .failure(let error):
            await stopIfStartedForImport()
            return .failure(error)
        case .success(let json):
            guard let analysis = ClashAnalysis.decode(json) else {
                await stopIfStartedForImport()
                return .failure(ClashImportError(text: "无法读取分析结果"))
            }
            return .success(ClashImport.draft(analysis: analysis, fileName: fileName, sourceID: id, configuration: configuration))
        }
    }

    /// 导入: saves the candidate and applies it. Returns why it did not work (and the configuration is back to what it was), or nil.
    func applyImport(_ draft: ClashImportDraft) async -> String? {
        guard canEditPolicies else { return "配置尚未读取" }
        guard draft.preview.canImport else { return draft.preview.blockers.first }
        importsInProgress += 1
        defer { importsInProgress -= 1 }
        // A retry after a failed import that stopped AppRoute again: it has to run for the apply.
        if let failure = await ensureRunningForImport() { return failure }
        // The import's fields on top of what is stored now: app policies the owner changed meanwhile stay.
        var updated = configuration
        updated.profile = draft.candidate.profile
        updated.rules = draft.candidate.rules
        updated.secretURLs = draft.candidate.secretURLs
        updated.localSources = draft.candidate.localSources
        let coreWasServing = isCoreServing
        var failure = await saveNodeEdit(updated)
        if failure == nil, !coreWasServing {
            // The core was not running (the first import has no node to start it with): the saved configuration starts it, and
            // an import it cannot start with (a rule set that cannot be fetched) is undone like a refused one.
            failure = await waitForCoreAfterImport()
        }
        guard let failure else {
            _ = importStart.release()
            return nil
        }
        _ = await saveNodeEdit(ClashImportEdit.rollingBack(draft, from: configuration))
        await stopIfStartedForImport()
        return Self.withoutNotAppliedPrefix(failure)
    }

    /// The owner closed the preview without importing: AppRoute is stopped again when this import started it.
    func cancelImport() async { await stopIfStartedForImport() }

    /// Why an imported file cannot be deleted (custom rules or chains still use its groups, or it is the last node source), or nil.
    func deletionRefusal(ofImport id: String) -> String? {
        if case let .failure(problem) = ClashImportEdit.deleting(id, from: configuration) { return problem.text }
        return nil
    }

    func deleteImport(_ id: String) async -> String? {
        switch ClashImportEdit.deleting(id, from: configuration) {
        case .failure(let problem): return problem.text
        case .success(let updated): return await saveNodeEdit(updated)
        }
    }
}
