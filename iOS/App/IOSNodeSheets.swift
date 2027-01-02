import SwiftUI

/// 添加节点… and 编辑…: one manual node by its fields. The Mac's form logic (`NodeFormModel`): the same fields per type, the same
/// checks, the same link written back with the parameters the form does not show kept. The draft lives in this view's @State
/// only (it holds credentials) and is never stored or logged.
struct IOSNodeFormSheet: View {
    @Bindable var manager: IOSProxyManager
    @Environment(\.dismiss) private var dismiss
    @State private var model: NodeFormModel
    @FocusState private var focus: NodeLinkForm.FieldID?
    @State private var revealsSecret = false
    @State private var revealsPassword = false
    @State private var failure: String?

    init(manager: IOSProxyManager, model: NodeFormModel) {
        self.manager = manager
        _model = State(initialValue: model)
    }

    private var context: NodeFormModel.Context { NodeFormModel.Context(document: manager.nodeDocument, editing: model.editing) }

    var body: some View {
        // Read once per body: every row asks it.
        let context = context
        let isDuplicate = model.isDuplicate(in: context)
        NavigationStack {
            Form {
                Section {
                    if model.isAdding {
                        Picker("类型", selection: Binding(get: { model.draft.kind }, set: { changeKind($0) })) {
                            ForEach(NodeLinkForm.Kind.allCases) { Text($0.label).tag($0) }
                        }
                    } else {
                        LabeledContent("类型", value: model.draft.kind.label)
                    }
                    field(String(localized: "名称"), .name, prompt: String(localized: "必填"), text: $model.draft.name, context: context)
                }
                Section {
                    field(String(localized: "地址|host", defaultValue: "地址"), .host, prompt: String(localized: "域名或 IP"), text: $model.draft.host, context: context, keyboard: .URL)
                    field(String(localized: "端口"), .port, prompt: model.draft.kind == .hysteria2 ? String(localized: "443 或 443,20000-30000") : "443",
                          text: $model.draft.port, context: context, keyboard: .numbersAndPunctuation)
                    if model.draft.kind == .shadowsocks {
                        Picker("加密方式", selection: $model.draft.method) {
                            ForEach(NodeLinkForm.ciphers, id: \.self) { Text($0).tag($0) }
                        }
                    }
                    secretField(model.secretTitle, $model.draft.secret, field: .secret, reveals: $revealsSecret,
                                prompt: model.secretPrompt, context: context)
                    if model.draft.kind == .tuic {
                        secretField(String(localized: "密码"), $model.draft.password, field: .password, reveals: $revealsPassword,
                                    prompt: model.passwordPrompt, context: context)
                    }
                    if model.draft.kind == .vmess {
                        Picker("加密方式", selection: $model.draft.cipher) {
                            ForEach(NodeLinkForm.vmessCiphers, id: \.self) { Text($0 == "auto" ? String(localized: "自动") : $0).tag($0) }
                        }
                    }
                } footer: {
                    if isDuplicate { Text("已存在") }
                }
                kindSections(context: context)
            }
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .navigationTitle(model.title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(model.confirmTitle) { save() }
                        .disabled(!model.hasDraftChanges || isDuplicate)
                }
            }
            .onChange(of: focus) { old, _ in model.leave(old) }
            .onChange(of: model.draft.transport) { model.fitChoices() }
            .onChange(of: model.draft.security) { model.fitChoices() }
            .alert("操作未完成", isPresented: Binding(get: { failure != nil }, set: { if !$0 { failure = nil } })) {
                Button("好") {}
            } message: {
                Text(failure?.inAppLanguage ?? "")
            }
            #if RABBO_REVIEW_DEMO
            .onAppear {
                if IOSDemoLaunch.show == "node-form-error" { model.attempted = true }
            }
            #endif
        }
    }

    // MARK: Sections by type

    @ViewBuilder
    private func kindSections(context: NodeFormModel.Context) -> some View {
        switch model.draft.kind {
        case .vless:
            Section {
                transportRows
                if model.draft.transport == .xhttp {
                    Picker("模式", selection: $model.draft.mode) {
                        ForEach(NodeLinkForm.XHTTPMode.allCases, id: \.self) { Text($0.label).tag($0) }
                    }
                }
                if model.offersVision {
                    Picker("流控", selection: $model.draft.usesVision) {
                        Text("无").tag(false)
                        Text(NodeLinkForm.vision).tag(true)
                    }
                }
            }
            Section {
                securityPicker
                if model.draft.security != .none { plain("SNI", prompt: model.sameAsHostPrompt, text: $model.draft.sni) }
                if model.draft.security == .reality {
                    field(String(localized: "公钥"), .publicKey, prompt: String(localized: "必填"), text: $model.draft.publicKey, context: context)
                    field("Short ID", .shortID, prompt: String(localized: "可选"), text: $model.draft.shortID, context: context)
                }
                if model.draft.security != .none { fingerprintPicker }
                if model.draft.security == .tls { restoreCertificateCheck }
            }
        case .vmess:
            Section { transportRows }
            Section {
                securityPicker
                if model.draft.security == .tls {
                    plain("SNI", prompt: model.sameAsHostPrompt, text: $model.draft.sni)
                    fingerprintPicker
                    restoreCertificateCheck
                }
            }
        case .hysteria2:
            Section {
                plain("SNI", prompt: model.sameAsHostPrompt, text: $model.draft.sni)
                Picker("混淆", selection: $model.draft.usesObfs) {
                    Text("无").tag(false)
                    Text("Salamander").tag(true)
                }
                if model.draft.usesObfs {
                    field(String(localized: "混淆密码"), .obfsPassword, prompt: String(localized: "必填"), text: $model.draft.obfsPassword, context: context)
                }
                field(String(localized: "证书指纹"), .certificatePin, prompt: String(localized: "可选"), text: $model.draft.certificatePin, context: context)
                restoreCertificateCheck
            }
            Section {
                field(String(localized: "上行"), .up, prompt: String(localized: "未设置"), text: $model.draft.up, context: context, unit: "Mbps", keyboard: .numberPad)
                field(String(localized: "下行"), .down, prompt: String(localized: "未设置"), text: $model.draft.down, context: context, unit: "Mbps", keyboard: .numberPad)
            }
        case .tuic:
            Section {
                Picker("拥塞控制", selection: $model.draft.congestion) {
                    ForEach(NodeLinkForm.Congestion.allCases, id: \.self) { Text($0.label).tag($0) }
                }
                Picker("UDP 转发", selection: $model.draft.udpRelay) {
                    ForEach(NodeLinkForm.UDPRelay.allCases, id: \.self) { Text($0.label).tag($0) }
                }
                Toggle("0-RTT", isOn: $model.draft.reducesRTT)
            }
            Section {
                plain("SNI", prompt: model.sameAsHostPrompt, text: $model.draft.sni)
                restoreCertificateCheck
            }
        case .anytls:
            Section {
                plain("SNI", prompt: model.sameAsHostPrompt, text: $model.draft.sni)
                restoreCertificateCheck
            }
        case .trojan:
            Section { transportRows }
            Section {
                plain("SNI", prompt: model.sameAsHostPrompt, text: $model.draft.sni)
                fingerprintPicker
                restoreCertificateCheck
            }
        case .shadowsocks:
            EmptyView()
        }
    }

    @ViewBuilder
    private var transportRows: some View {
        Picker("传输", selection: $model.draft.transport) {
            ForEach(model.transports, id: \.self) { Text($0.label).tag($0) }
        }
        if model.showsPathAndHost {
            plain(String(localized: "路径"), prompt: "/", text: $model.draft.path)
            plain("Host", prompt: model.sameAsHostPrompt, text: $model.draft.hostHeader)
        }
    }

    private var securityPicker: some View {
        Picker("安全", selection: $model.draft.security) {
            ForEach(model.securities, id: \.self) { Text($0.label).tag($0) }
        }
    }

    private var fingerprintPicker: some View {
        Picker("指纹", selection: $model.draft.fingerprint) {
            ForEach(NodeLinkForm.fingerprints, id: \.self) { Text($0).tag($0) }
        }
    }

    // MARK: Fields

    /// A text field whose message (red, the one red a form may have) shows under its value once it was left or saved.
    private func field(_ title: String, _ id: NodeLinkForm.FieldID, prompt: String, text: Binding<String>,
                       context: NodeFormModel.Context, unit: String? = nil, keyboard: UIKeyboardType = .default) -> some View {
        LabeledContent(title) {
            VStack(alignment: .trailing, spacing: 2) {
                HStack(spacing: 4) {
                    TextField(title, text: text, prompt: Text(prompt))
                        .multilineTextAlignment(.trailing)
                        .keyboardType(keyboard)
                        .focused($focus, equals: id)
                    if let unit { Text(unit).foregroundStyle(.secondary) }
                }
                if let message = model.message(for: id, in: context) { FieldMessage(text: message) }
            }
        }
    }

    private func plain(_ title: String, prompt: String, text: Binding<String>) -> some View {
        LabeledContent(title) {
            TextField(title, text: text, prompt: Text(prompt))
                .multilineTextAlignment(.trailing)
        }
    }

    private func secretField(_ title: String, _ value: Binding<String>, field id: NodeLinkForm.FieldID, reveals: Binding<Bool>,
                             prompt: String, context: NodeFormModel.Context) -> some View {
        LabeledContent(title) {
            VStack(alignment: .trailing, spacing: 2) {
                HStack(spacing: 8) {
                    Group {
                        if reveals.wrappedValue {
                            TextField(title, text: value, prompt: Text(prompt))
                        } else {
                            SecureField(title, text: value, prompt: Text(prompt))
                        }
                    }
                    .multilineTextAlignment(.trailing)
                    .focused($focus, equals: id)
                    Button { reveals.wrappedValue.toggle() } label: {
                        Image(systemName: reveals.wrappedValue ? "eye.slash" : "eye")
                    }
                    .buttonStyle(.borderless)
                    .foregroundStyle(.secondary)
                    .accessibilityLabel(reveals.wrappedValue ? "隐藏\(title)" : "显示\(title)")
                }
                if let message = model.message(for: id, in: context) { FieldMessage(text: message) }
            }
        }
    }

    @ViewBuilder private var restoreCertificateCheck: some View {
        if model.draft.skipsCertificateCheck {
            Button("恢复证书验证") { model.draft.skipsCertificateCheck = false }
        }
    }

    private func changeKind(_ kind: NodeLinkForm.Kind) {
        model.changeKind(kind)
        revealsSecret = false
        revealsPassword = false
    }

    private func save() {
        model.attempted = true
        let context = context
        // Field messages say what is wrong where it is; only a refusal from the save itself is an alert.
        guard model.problems(in: context).isEmpty, !model.isDuplicate(in: context) else { return }
        if let message = manager.saveNodeForm(&model) { failure = message } else { dismiss() }
    }
}

/// 重命名…: the manual node's name. Every rule, chain and group that names the node follows it (`NodeEdit.renaming`).
struct IOSRenameNodeSheet: View {
    @Bindable var manager: IOSProxyManager
    let name: String
    @Environment(\.dismiss) private var dismiss
    @State private var draft: String
    @State private var failure: String?

    init(manager: IOSProxyManager, name: String) {
        self.manager = manager
        self.name = name
        _draft = State(initialValue: name)
    }

    private var trimmed: String { draft.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var problem: String? { IOSNodeEdits.renameProblem(name, to: draft, in: manager.nodeDocument) }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("名称", text: $draft)
                        .autocorrectionDisabled()
                        .submitLabel(.done)
                        .onSubmit(save)
                } footer: {
                    if let problem {
                        FieldMessage(text: problem)
                    } else if NodeEdit.hasNameMatchedGroups(manager.state.profile) {
                        Text(NodeEdit.renameFootnote)
                    }
                }
            }
            .navigationTitle("重命名")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("重命名") { save() }
                        .disabled(problem != nil || trimmed == name)
                }
            }
            .alert("操作未完成", isPresented: Binding(get: { failure != nil }, set: { if !$0 { failure = nil } })) {
                Button("好") {}
            } message: {
                Text(failure?.inAppLanguage ?? "")
            }
        }
    }

    private func save() {
        guard problem == nil, trimmed != name else { return }
        if let message = manager.renameNode(name, to: trimmed) { failure = message } else { dismiss() }
    }
}

/// 添加订阅… and 编辑…: address, name and interval, in that order (the Mac's and Android's order). The address is a secret (it
/// can carry a token): an edit never shows the stored one, only its host (来源), and an empty 新地址 keeps it. Checked like the
/// Mac's sheet (`SubscriptionEdit.validURL`); the intervals are the Mac's (`SubscriptionEdit.intervals`).
struct IOSSubscriptionSheet: View {
    @Bindable var manager: IOSProxyManager
    /// The subscription being edited; nil when adding.
    let editing: RoutingProfile.Subscription?
    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var url = ""
    @State private var interval: Int
    @State private var failure: String?

    init(manager: IOSProxyManager, editing: RoutingProfile.Subscription? = nil) {
        self.manager = manager
        self.editing = editing
        _name = State(initialValue: editing?.name ?? "")
        _interval = State(initialValue: SubscriptionEdit.pickerValue(for: editing?.interval ?? RoutingProfile.Subscription.defaultInterval))
    }

    private var address: String { url.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var trimmedName: String { name.trimmingCharacters(in: .whitespacesAndNewlines) }

    private var addressProblem: String? {
        guard !address.isEmpty, SubscriptionEdit.validURL(address) == nil else { return nil }
        return SubscriptionEdit.Problem.invalidURL.text
    }

    /// Editing keeps a name; adding may leave it blank (it becomes the address's host).
    private var nameProblem: String? {
        guard editing != nil, trimmedName.isEmpty else { return nil }
        return SubscriptionEdit.Problem.emptyName.text
    }

    /// Adding needs an address; editing needs a change.
    private var canSave: Bool {
        guard addressProblem == nil, nameProblem == nil else { return false }
        guard let editing else { return !address.isEmpty }
        return trimmedName != editing.name || !address.isEmpty || interval != SubscriptionEdit.pickerValue(for: editing.interval)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    if let editing {
                        LabeledContent("来源", value: manager.subscriptionSourceHost(id: editing.id) ?? String(localized: "不可用"))
                    }
                    LabeledContent(editing == nil ? "地址" : "新地址") {
                        VStack(alignment: .trailing, spacing: 2) {
                            TextField(editing == nil ? "地址" : "新地址", text: $url, prompt: Text(editing == nil ? "https://" : "不更改"))
                                .multilineTextAlignment(.trailing)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .keyboardType(.URL)
                            if let addressProblem { FieldMessage(text: addressProblem) }
                        }
                    }
                    LabeledContent("名称") {
                        VStack(alignment: .trailing, spacing: 2) {
                            TextField("名称", text: $name, prompt: editing == nil ? Text("自动命名") : nil)
                                .multilineTextAlignment(.trailing)
                            if let nameProblem { FieldMessage(text: nameProblem) }
                        }
                    }
                    Picker("更新间隔", selection: $interval) {
                        ForEach(SubscriptionEdit.intervals, id: \.seconds) { option in
                            Text(option.label.inAppLanguage).tag(option.seconds)
                        }
                    }
                }
            }
            .navigationTitle(editing == nil ? "添加订阅" : "编辑订阅")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(editing == nil ? "添加" : "保存") { save() }
                        .disabled(!canSave)
                }
            }
            .onChange(of: url) { _, newValue in
                // Shadowrocket's subscription link (`sub://base64(https://…)#remarks`): its real address, and its name when none is typed.
                if newValue.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().hasPrefix("sub://"),
                   let info = NodePasteDraft.subscriptionInfo(of: newValue) {
                    url = info.address
                    if editing == nil, trimmedName.isEmpty, let suggested = info.name { name = suggested }
                }
            }
            .alert("操作未完成", isPresented: Binding(get: { failure != nil }, set: { if !$0 { failure = nil } })) {
                Button("好") {}
            } message: {
                Text(failure?.inAppLanguage ?? "")
            }
        }
    }

    private func save() {
        guard canSave else { return }
        if let editing {
            if let message = manager.editSubscription(id: editing.id, name: name, url: address, interval: interval) {
                failure = message
                return
            }
        } else if let message = manager.addSubscription(name: name, url: address, interval: interval) {
            failure = message
            return
        }
        // The address is not kept in the view once it is stored.
        url = ""
        dismiss()
    }
}

/// A field's validation message: the one red a sheet may have (UX4).
private struct FieldMessage: View {
    let text: String

    var body: some View {
        Text(text.inAppLanguage).font(.caption).foregroundStyle(.red)
    }
}
