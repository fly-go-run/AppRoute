import SwiftUI

/// 内网域名: the suffixes whose names the core sends DIRECT for apps that are not in strict mode, with DNS going to the resolver the
/// app chose (IN1, `docs/specs/IN1-intranet-and-split-dns.md`). The owner's own list, what the current network names and the
/// built-in ones. Each change is saved at once, like the other rule edits.
struct IntranetDomainsSheet: View {
    /// Saves the owner's list as the profile's `intranetDomains`; returns the reason it was refused, or nil.
    let save: ([String]) async -> String?

    @EnvironmentObject private var controller: ProxyController
    @Environment(\.dismiss) private var dismiss

    @State private var adding = false
    @State private var text = ""
    @State private var builtinDisclosed = false
    @State private var saving = false
    @State private var failure: String?
    @State private var found: NetworkDNSDomains.Snapshot?
    @FocusState private var fieldFocused: Bool

    private var user: [String] { controller.configuration.profile?.intranetDomains ?? [] }

    private var candidates: [IntranetDomainList.Candidate] {
        guard let found else { return [] }
        return IntranetDomainList.candidates(zones: found.zones, searchDomains: found.searchDomains, user: user)
    }

    /// The field's error, only once something was typed.
    private var fieldProblem: IntranetDomains.Problem? {
        guard !text.trimmingCharacters(in: .whitespaces).isEmpty else { return nil }
        if case let .failure(problem) = IntranetDomains.validate(text, existing: user) { return problem }
        return nil
    }

    private var canAdd: Bool {
        !text.trimmingCharacters(in: .whitespaces).isEmpty && fieldProblem == nil && !saving
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    ForEach(user, id: \.self) { suffix in
                        LabeledContent {
                            Button("移除", role: .destructive) { change(user.filter { $0 != suffix }) }
                                .controlSize(.small)
                                .disabled(saving)
                                .accessibilityLabel("移除 \(IntranetDomainList.display(suffix))")
                        } label: {
                            Text(IntranetDomainList.display(suffix)).font(.system(.body, design: .monospaced))
                        }
                    }
                    if adding {
                        entryRow
                    } else {
                        Button("添加…") { adding = true }
                            .disabled(saving)
                    }
                } header: {
                    Text("内网域名").font(.headline).foregroundStyle(.primary)
                        .help("这些域名下的连接直连，域名交给网络自己的 DNS 解析；严格模式的应用除外")
                }
                if !candidates.isEmpty {
                    Section("在当前网络发现") {
                        ForEach(candidates) { candidate in
                            LabeledContent {
                                Button("添加") { change(user + [candidate.domain]) }
                                    .controlSize(.small)
                                    .disabled(saving)
                                    .accessibilityLabel("添加 \(IntranetDomainList.display(candidate.domain))")
                            } label: {
                                Text(IntranetDomainList.display(candidate.domain)).font(.system(.body, design: .monospaced))
                                    .help(candidate.sourceText)
                            }
                        }
                    }
                }
                Section {
                    DisclosureGroup(isExpanded: $builtinDisclosed) {
                        ForEach(IntranetDomains.builtin, id: \.self) { suffix in
                            Text(IntranetDomainList.display(suffix))
                                .font(.system(.callout, design: .monospaced)).foregroundStyle(.secondary).textSelection(.enabled)
                        }
                    } label: {
                        HStack {
                            Text("内置")
                            Spacer()
                            Text("\(IntranetDomains.builtin.count) 个").foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .formStyle(.grouped)
            HStack {
                Spacer()
                Button("完成") { dismiss() }.keyboardShortcut(.defaultAction)
            }
            .padding([.horizontal, .bottom], 20)
        }
        .frame(width: 440)
        .frame(minHeight: 300, maxHeight: 520)
        .onChange(of: adding) { _, on in if on { fieldFocused = true } }
        .task { found = controller.isFixture ? Self.sampleDiscovery : NetworkDNSDomains.current() }
        .alert("无法保存", isPresented: Binding(get: { failure != nil }, set: { if !$0 { failure = nil } })) {
            Button("好") {}
        } message: {
            Text(failure?.inAppLanguage ?? "")
        }
    }

    /// The one-field entry under the list: the domain, the field's error in red below it, 添加 and 取消.
    private var entryRow: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                TextField("域名", text: $text, prompt: Text("corp.example.com"))
                    .labelsHidden()
                    .autocorrectionDisabled()
                    .focused($fieldFocused)
                    .onSubmit(add)
                Button("取消") { text = ""; adding = false }
                    .controlSize(.small)
                Button("添加", action: add)
                    .controlSize(.small)
                    .disabled(!canAdd)
            }
            if let fieldProblem {
                Text(fieldProblem.message.inAppLanguage).font(.callout).foregroundStyle(.red)
            }
        }
    }

    private func add() {
        guard canAdd, case let .success(domain) = IntranetDomains.validate(text, existing: user) else { return }
        text = ""
        adding = false
        change(user + [domain])
    }

    private func change(_ list: [String]) {
        guard !saving else { return }
        saving = true
        Task {
            failure = await save(list)
            saving = false
        }
    }

    /// What the sample network names (`--fixture sample`): fake domains only.
    private static let sampleDiscovery = NetworkDNSDomains.Snapshot(zones: ["vpn.example.com"], searchDomains: ["office.example.com"])
}
