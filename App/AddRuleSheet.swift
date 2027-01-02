import SwiftUI

/// 添加规则: either from a connection's host (连接 inspector: inserts a DOMAIN-SUFFIX or DOMAIN line at the top of the
/// user rules) or, from the 规则 page, any common match (域名、域名后缀、关键字、IP 段、进程), new or edited.
struct AddRuleSheet: View {
    enum Mode {
        case host(String)
        /// The 规则 page: the rule to edit (nil = a new one) and what to do with the result.
        case custom(RulesDocument.Rule?, save: (RulesDocument.Rule) -> Void)
    }

    private let mode: Mode

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    @Environment(\.dismiss) private var dismiss

    @State private var scope = UserRules.Scope.hostAndSubdomains
    @State private var domain: String
    @State private var kind: RulesDocument.Kind
    @State private var value: String
    @State private var note: String
    @State private var target: String
    /// The owner picked a target: do not replace it with the default once the groups are known.
    @State private var targetTouched: Bool

    init(host: String) {
        self.init(mode: .host(host))
    }

    init(editing rule: RulesDocument.Rule?, save: @escaping (RulesDocument.Rule) -> Void) {
        self.init(mode: .custom(rule, save: save))
    }

    private init(mode: Mode) {
        self.mode = mode
        switch mode {
        case let .host(host):
            _domain = State(initialValue: UserRules.value(for: .hostAndSubdomains, host: host) ?? host)
            _kind = State(initialValue: .domainSuffix)
            _value = State(initialValue: "")
            _note = State(initialValue: "")
            _target = State(initialValue: RoutingRules.direct)
            _targetTouched = State(initialValue: false)
        case let .custom(rule, _):
            _domain = State(initialValue: "")
            _kind = State(initialValue: rule?.kind ?? .domainSuffix)
            _value = State(initialValue: rule?.value ?? "")
            _note = State(initialValue: rule?.note ?? "")
            _target = State(initialValue: rule?.target ?? RoutingRules.direct)
            _targetTouched = State(initialValue: rule != nil)
        }
    }

    private var host: String? {
        if case let .host(host) = mode { return host }
        return nil
    }

    private var existing: RulesDocument.Rule? {
        if case let .custom(rule, _) = mode { return rule }
        return nil
    }

    private var options: (groups: [ProxyTargets.Option], nodes: [ProxyTargets.Option]) {
        nodes.targets.options(including: nil)
    }

    /// The line the sheet would write; nil while the input cannot make a valid rule.
    private var line: String? {
        if host != nil {
            return UserRules.line(type: scope.type, domain: domain, target: target)
        }
        return rule?.line
    }

    private var rule: RulesDocument.Rule? {
        RulesDocument.Rule(kind: kind, value: value, target: target, note: note, options: existing?.options ?? [])
    }

    private var scopes: [UserRules.Scope] { host.map(UserRules.scopes(for:)) ?? [] }

    private var validationMessage: String? {
        if host != nil {
            let text = domain.trimmingCharacters(in: .whitespaces)
            if text.isEmpty { return String(localized: "填写域名") }
            if !UserRules.isValid(domain: text) { return String(localized: "域名不含协议、端口和路径，如 example.com") }
            return RulesDocument.Rule.isSafe(target: target) ? nil : String(localized: "目标名称无法用于规则")
        }
        return RulesDocument.Rule.validationMessage(kind: kind, value: value, target: target, note: note)
    }

    private var inputIsEmpty: Bool {
        (host == nil ? value : domain).trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private func label(_ scope: UserRules.Scope) -> String {
        let host = host ?? ""
        switch scope {
        case .hostAndSubdomains: return String(localized: "域名及子域名")
        case .exactHost: return String(localized: "仅此域名")
        case .wholeSite: return String(localized: "整个站点（\(UserRules.value(for: .wholeSite, host: host) ?? host)）")
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                if host != nil {
                    Picker("范围", selection: $scope) {
                        ForEach(scopes, id: \.self) { Text(label($0)).tag($0) }
                    }
                    .help(line ?? "")
                    TextField("域名", text: $domain, prompt: Text("example.com"))
                        .autocorrectionDisabled()
                } else {
                    Picker("类型", selection: $kind) {
                        ForEach(RulesDocument.Kind.allCases) { Text($0.label).tag($0) }
                    }
                    TextField(String(localized: "内容|value", defaultValue: "内容"), text: $value, prompt: Text(kind.placeholder))
                        .autocorrectionDisabled()
                }
                // Only after something was typed: an untouched empty field is not an error.
                if let validationMessage, !inputIsEmpty {
                    Text(validationMessage.inAppLanguage).font(.callout).foregroundStyle(.red)
                }
                Picker("目标", selection: Binding(get: { target }, set: { target = $0; targetTouched = true })) {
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
                if let note = nodes.targets.targetNote(for: target, emptyGroups: Set(controller.groupIssues)) {
                    Text(note).font(.callout).foregroundStyle(.secondary)
                }
                if host == nil {
                    TextField("备注", text: $note, prompt: Text("可选"))
                }
                } header: {
                    Text(existing == nil ? "添加规则" : "编辑规则").font(.headline).foregroundStyle(.primary)
                }
            }
            .formStyle(.grouped)
            HStack {
                Spacer()
                Button("取消", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button(existing == nil ? "添加" : "保存") { commit() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(line == nil)
            }
            .padding([.horizontal, .bottom], 20)
        }
        .frame(width: 420)
        .onChange(of: scope) { if let host { domain = UserRules.value(for: scope, host: host) ?? domain } }
        .task {
            // The groups are what the core reports; refresh once so the list is current and then pick a first group.
            await nodes.refresh(api: controller.controllerAPI)
        }
        .onChange(of: nodes.targets) { applyDefaultTarget() }
        .onAppear(perform: applyDefaultTarget)
    }

    /// The core's groups and nodes; a target the rule already has stays selectable even when the core does not list it.
    private var targetOptions: (groups: [ProxyTargets.Option], nodes: [ProxyTargets.Option]) {
        let stored = existing.map(\.target).flatMap { $0 == RoutingRules.direct || $0 == RoutingRules.reject ? nil : $0 }
        return nodes.targets.options(including: stored)
    }

    private func commit() {
        switch mode {
        case .host:
            if let line { controller.addUserRule(line) }
        case let .custom(_, save):
            if let rule { save(rule) }
        }
        dismiss()
    }

    /// Most rules added from here send a domain through the proxy: start on the first group, else 直连.
    private func applyDefaultTarget() {
        guard !targetTouched, let first = options.groups.first else { return }
        target = first.name
    }
}
