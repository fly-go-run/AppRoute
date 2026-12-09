import SwiftUI

/// 添加规则集 and 编辑规则集 (RS1). The address is read first: the extension downloads it and says what it is (type, format, entry
/// count), and the set is added only when the core then accepts it with its first download, so no set is ever active without data.
/// The detected type and format can be corrected; a correction reads the address again. Editing keeps the stored address in memory
/// but never shows it: an empty field leaves it as it is, as in the subscription sheet.
struct RuleSetSheet: View {
    enum Mode: Equatable {
        case add
        case edit(name: String)
    }

    let mode: Mode

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    @Environment(\.dismiss) private var dismiss

    @State private var url: String
    @State private var name: String
    @State private var behavior: RoutingProfile.RuleSet.Behavior
    @State private var format: RoutingProfile.RuleSet.Format
    @State private var target: String
    /// The owner's corrections of the detection; nil = detect.
    @State private var behaviorHint: RoutingProfile.RuleSet.Behavior?
    @State private var formatHint: RoutingProfile.RuleSet.Format?
    @State private var nameTouched: Bool
    @State private var targetTouched: Bool
    @State private var reading: RuleSetProbe?
    @State private var isReading = false
    /// The fields below the address appear with the first reading and stay, so a correction that cannot be read is undone in place.
    @State private var detailsShown = false
    /// The count the core last reported for the set being edited.
    @State private var knownEntries: Int?
    @State private var readingFailure: String?
    @State private var isSaving = false
    @State private var saveFailure: String?
    /// What an edit starts from: the stored address (never shown) and the definition, to tell whether the source changed.
    private let original: (url: String, behavior: RoutingProfile.RuleSet.Behavior, format: RoutingProfile.RuleSet.Format)?

    init(mode: Mode, stored: (url: String, set: RoutingProfile.RuleSet, target: String, entries: Int?)? = nil, sampleURL: String = "") {
        self.mode = mode
        _knownEntries = State(initialValue: stored?.entries)
        if let stored {
            _url = State(initialValue: "")
            _name = State(initialValue: stored.set.name)
            _behavior = State(initialValue: stored.set.behavior)
            _format = State(initialValue: stored.set.format)
            _target = State(initialValue: stored.target)
            _nameTouched = State(initialValue: true)
            _targetTouched = State(initialValue: true)
            original = (stored.url, stored.set.behavior, stored.set.format)
        } else {
            _url = State(initialValue: sampleURL)
            _name = State(initialValue: "")
            _behavior = State(initialValue: .domain)
            _format = State(initialValue: .text)
            _target = State(initialValue: CoreDefaults.selectGroup)
            _nameTouched = State(initialValue: false)
            _targetTouched = State(initialValue: false)
            original = nil
        }
        _behaviorHint = State(initialValue: nil)
        _formatHint = State(initialValue: nil)
    }

    private var isEditing: Bool { mode != .add }
    private var editedName: String? { if case let .edit(name) = mode { return name } else { return nil } }
    private var typed: String { url.trimmingCharacters(in: .whitespacesAndNewlines) }
    /// The address the sheet works with: what was typed, else (editing) the stored one.
    private var address: String { typed.isEmpty ? (original?.url ?? "") : typed }
    private var validAddress: String? { SubscriptionEdit.validURL(address) }
    private var isPlainHTTP: Bool { address.lowercased().hasPrefix("http://") }
    private var unavailable: String? { controller.ruleSetReadingUnavailable }

    /// A new address, type or format: the extension has to read it before it is saved.
    private var sourceChanged: Bool {
        guard let original else { return true }
        return (!typed.isEmpty && typed != original.url) || behavior != original.behavior || format != original.format
    }

    private var takenNames: Set<String> {
        var names = Set(controller.configuration.profile?.ruleSets.map(\.name) ?? [])
        names.formUnion(DefaultProfile.builtinRuleSetNames)
        if let editedName { names.remove(editedName) }
        return names
    }

    private var nameProblem: String? {
        guard !name.isEmpty else { return nil }
        if !UserRuleSets.isValidName(name) { return "名称不能含空格或逗号" }
        return takenNames.contains(name) ? "名称已被使用" : nil
    }

    private var draft: UserRuleSets.Draft {
        .init(url: address, name: name, behavior: behavior, format: format, target: target)
    }

    private var showsDetails: Bool { isEditing || detailsShown }

    private var canSave: Bool {
        guard !isSaving, !isReading, validAddress != nil, UserRuleSets.isValidName(name), nameProblem == nil else { return false }
        if sourceChanged { return reading != nil && unavailable == nil }
        return true
    }

    private var targetOptions: (groups: [ProxyTargets.Option], nodes: [ProxyTargets.Option]) {
        nodes.targets.options(including: target == RoutingRules.direct || target == RoutingRules.reject ? nil : target)
    }

    /// What triggers a reading: the address and the corrections. Typing waits a moment before it asks.
    private struct ReadKey: Equatable {
        var address: String
        var behavior: RoutingProfile.RuleSet.Behavior?
        var format: RoutingProfile.RuleSet.Format?
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    addressField
                    if isEditing, let host = SubscriptionEdit.sourceHost(original?.url) { LabeledContent("当前来源", value: host) }
                    if isPlainHTTP { Text("此网址未加密").font(.callout).foregroundStyle(.secondary) }
                    if showsDetails { details }
                    statusLines
                } header: {
                    Text(isEditing ? "编辑规则集" : "添加规则集").font(.headline).foregroundStyle(.primary)
                }
            }
            .formStyle(.grouped)
            .disabled(isSaving)
            HStack {
                if isSaving { ProgressView().controlSize(.small) }
                Spacer()
                Button("取消", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(isEditing ? "保存" : "添加", action: save)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canSave)
            }
            .padding([.horizontal, .bottom], 20)
        }
        .frame(width: 460)
        .task { await nodes.refresh(api: controller.controllerAPI) }
        .task(id: ReadKey(address: address, behavior: behaviorHint, format: formatHint)) { await read() }
        .onChange(of: url) { saveFailure = nil }
    }

    /// Adding: a field that wraps a long address over up to three lines. Editing: the stored address is not shown (it can carry a
    /// token), an empty field keeps it.
    @ViewBuilder private var addressField: some View {
        if isEditing {
            SecureField("网址", text: $url, prompt: Text("留空则不更改"))
                .autocorrectionDisabled()
                .onSubmit { if canSave { save() } }
        } else {
            TextField("网址", text: $url, prompt: Text("https://"), axis: .vertical)
                .lineLimit(1...3)
                .autocorrectionDisabled()
                .onSubmit { if canSave { save() } }
        }
    }

    @ViewBuilder private var details: some View {
        Picker("类型", selection: Binding(get: { behavior }, set: { behaviorHint = $0; behavior = $0 })) {
            ForEach(RoutingProfile.RuleSet.Behavior.allCases, id: \.self) { Text(UserRuleSets.typeLabel($0)).tag($0) }
        }
        Picker("格式", selection: Binding(get: { format }, set: {
            formatHint = $0
            format = $0
            // A list is always classical lines.
            if $0 == .list { behaviorHint = .classical; behavior = .classical }
        })) {
            ForEach(RoutingProfile.RuleSet.Format.allCases, id: \.self) { Text(UserRuleSets.formatLabel($0)).tag($0) }
        }
        TextField("名称", text: Binding(get: { name }, set: { name = $0; nameTouched = true }))
            .autocorrectionDisabled()
        if let nameProblem { Text(nameProblem).font(.callout).foregroundStyle(.red) }
        Picker("用于", selection: Binding(get: { target }, set: { target = $0; targetTouched = true })) {
            Text("直连").tag(RoutingRules.direct)
            Text("拦截").tag(RoutingRules.reject)
            if !targetOptions.groups.isEmpty {
                Section("策略组") { ForEach(targetOptions.groups) { Text($0.label).tag($0.name) } }
            }
            if !targetOptions.nodes.isEmpty {
                Section("单个节点") { ForEach(targetOptions.nodes) { Text($0.label).tag($0.name) } }
            }
        }
        .help(nodes.targets.currentNodeHelp(for: target) ?? "")
    }

    /// The count is a row with the number trailing; what reading a list left out or changed is a caption, only when there is any.
    @ViewBuilder private var statusLines: some View {
        if isReading {
            HStack(spacing: 6) {
                ProgressView().controlSize(.small)
                Text("正在读取").foregroundStyle(.secondary)
            }
        } else if let reading, sourceChanged || !isEditing {
            entriesRow(reading.entries)
            if reading.skippedCount > 0 {
                note(RuleSetRow.skippedWord(reading.skippedCount),
                     help: ([RuleSetRow.skippedNote(reading.skippedCount)] + (reading.list?.samples ?? [])).joined(separator: "\n"))
            }
            if let list = reading.list { listNotes(list) }
        } else if isEditing, let known = knownEntries {
            entriesRow(known)
        }
        if let failure = readingFailure ?? saveFailure {
            Text(failure).foregroundStyle(.secondary).textSelection(.enabled)
        } else if validAddress != nil, sourceChanged, let unavailable {
            Text(unavailable).foregroundStyle(.secondary)
        }
    }

    private func entriesRow(_ count: Int) -> some View {
        LabeledContent("条目") { Text(count.formatted()).foregroundStyle(.secondary) }
    }

    @ViewBuilder private func listNotes(_ list: RuleSetProbe.ListReport) -> some View {
        let samples = list.samples.joined(separator: "\n")
        if list.withPolicy > 0 {
            note("\(list.withPolicy.formatted()) 条带策略", help: (list.policies.isEmpty ? "" : list.policies.joined(separator: "、") + "\n") + samples)
        }
        if list.optionsDropped > 0 {
            note("\(list.optionsDropped.formatted()) 条去掉了选项", help: samples)
        }
    }

    private func note(_ text: String, help: String) -> some View {
        Text(text).font(.callout).foregroundStyle(.secondary).help(help)
    }

    // MARK: Actions

    /// Reads the address (and, once it is read, fills what the owner has not set). An edit that has not changed the source needs no
    /// reading.
    private func read() async {
        reading = nil
        readingFailure = nil
        guard sourceChanged else {
            isReading = false
            return
        }
        guard validAddress != nil else {
            isReading = false
            if !address.isEmpty { readingFailure = UserRuleSets.Problem.invalidURL.text }
            return
        }
        isReading = true
        // Typing: wait for a pause before asking. The task is cancelled by the next keystroke.
        try? await Task.sleep(for: .milliseconds(700))
        guard !Task.isCancelled else { return }
        let result = await controller.probeRuleSet(url: address, behavior: behaviorHint, format: formatHint)
        guard !Task.isCancelled else { return }
        isReading = false
        switch result {
        case let .success(probe):
            reading = probe
            detailsShown = true
            behavior = probe.behavior
            format = probe.format
            if !nameTouched { name = UserRuleSets.suggestedName(from: address, taken: takenNames) }
            if !targetTouched { target = UserRuleSets.suggestedTarget(policy: probe.policy) }
        case let .failure(error):
            readingFailure = error.text
        }
    }

    private func save() {
        guard canSave else { return }
        isSaving = true
        saveFailure = nil
        let draft = draft
        Task {
            let message: String?
            if let editedName {
                message = await controller.updateRuleSet(editedName, with: draft)
            } else {
                message = await controller.addRuleSet(draft)
            }
            isSaving = false
            if let message { saveFailure = message } else { dismiss() }
        }
    }
}

extension RoutingProfile.RuleSet.Behavior: CaseIterable {
    static var allCases: [RoutingProfile.RuleSet.Behavior] { [.domain, .ipcidr, .classical] }
}

extension RoutingProfile.RuleSet.Format: CaseIterable {
    static var allCases: [RoutingProfile.RuleSet.Format] { [.yaml, .text, .mrs, .list] }
}
