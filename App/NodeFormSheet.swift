import SwiftUI

/// 添加节点… and 编辑… (AN2): one manual node as a form. The node stays one line of the stored share links; the form reads that
/// line into fields and writes them back (`NodeLinkForm`), so a parameter it does not show survives an edit. The draft lives in this
/// view's @State only (no SceneStorage, no UserDefaults, never logged): it holds credentials.
struct NodeFormSheet: View {
    let request: NodeFormRequest
    /// The edited node's link, as stored; nil when adding.
    let original: String?

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    @Environment(NavigationModel.self) private var nav
    @Environment(\.dismiss) private var dismiss

    /// The draft, what it opened with and which messages show: the form logic the iPhone's form shares (`NodeFormModel`).
    @State private var model: NodeFormModel
    /// The chosen 入口 ("" is 不使用) and the one the node had when the form opened. Only an existing node has them.
    @State private var via: String
    private let initialVia: String
    @FocusState private var focus: NodeLinkForm.FieldID?
    @State private var revealsSecret = false
    @State private var revealsPassword = false
    @State private var tests = NodeTestSession()
    @State private var isSaving = false
    @State private var failure: String?

    init(request: NodeFormRequest, original: String?, entry: String? = nil) {
        self.request = request
        self.original = original
        initialVia = entry ?? ""
        _via = State(initialValue: entry ?? "")
        var model = NodeFormModel(editing: request.editing, original: original, draft: request.draft)
        model.attempted = LaunchOptions.isFixture && LaunchOptions.show == "node-form-error"
        _model = State(initialValue: model)
    }

    private var editing: String? { request.editing }
    private var list: NodeList { controller.nodeList }

    // MARK: Checking

    private var isReferenced: Bool {
        guard let editing else { return false }
        return !NodeReferences.find([editing], policies: controller.configuration.policies, rulesText: controller.configuration.rules,
                                    profile: controller.configuration.profile).isEmpty
    }

    private var context: NodeFormModel.Context { NodeFormModel.Context(list: list, isReferenced: isReferenced) }

    private var problems: [NodeLinkForm.FieldID: String] { model.problems(in: context) }

    private func message(_ field: NodeLinkForm.FieldID) -> String? { model.message(for: field, in: context) }

    private var link: String { model.link }

    /// The same node already exists: the link without its name is the identity (AN1's 已存在).
    private var isDuplicate: Bool { model.isDuplicate(in: context) }

    /// The 入口 row is offered when the core lists this node and it may have an entry (a new node is not listed yet).
    private var offersEntry: Bool {
        guard let editing else { return false }
        return nodes.chainOptions(for: editing)?.isOffered == true
    }

    private var hasChanges: Bool { model.hasDraftChanges || (offersEntry && via != initialVia) }

    // MARK: Body

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    if editing == nil {
                        Picker("类型", selection: Binding(get: { model.draft.kind }, set: { changeKind($0) })) {
                            ForEach(NodeLinkForm.Kind.allCases) { Text($0.label).tag($0) }
                        }
                    } else {
                        LabeledContent("类型", value: model.draft.kind.label)
                    }
                    text(String(localized: "名称"), .name, prompt: String(localized: "必填"), text: $model.draft.name)
                } header: {
                    Text(model.title).font(.headline).foregroundStyle(.primary)
                }
                Section {
                    text(String(localized: "地址|host", defaultValue: "地址"), .host, prompt: String(localized: "域名或 IP"), text: $model.draft.host)
                    if model.draft.kind == .hysteria2 {
                        text(String(localized: "端口"), .port, prompt: String(localized: "443 或 443,20000-30000"), text: $model.draft.port)
                            .help("多个端口用逗号或连字符；第一个是节点端口")
                    } else {
                        text(String(localized: "端口"), .port, prompt: "443", text: $model.draft.port)
                    }
                    if model.draft.kind == .shadowsocks {
                        Picker("加密方式", selection: $model.draft.method) {
                            ForEach(NodeLinkForm.ciphers, id: \.self) { Text($0).tag($0) }
                        }
                    }
                    secretField(model.secretTitle, $model.draft.secret, field: .secret, reveals: $revealsSecret)
                    if model.draft.kind == .tuic {
                        secretField(String(localized: "密码"), $model.draft.password, field: .password, reveals: $revealsPassword,
                                    prompt: model.passwordPrompt)
                    }
                    if model.draft.kind == .vmess {
                        Picker("加密方式", selection: $model.draft.cipher) {
                            ForEach(NodeLinkForm.vmessCiphers, id: \.self) { Text($0 == "auto" ? String(localized: "自动") : $0).tag($0) }
                        }
                    }
                }
                switch model.draft.kind {
                case .vless: vlessSections
                case .vmess: vmessSections
                case .hysteria2: hysteria2Sections
                case .tuic: tuicSections
                case .anytls: anytlsSections
                case .trojan: trojanSections
                case .shadowsocks: EmptyView()
                }
                if let editing, offersEntry {
                    Section {
                        ChainEntryPicker(landing: editing, via: $via)
                    } footer: {
                        ChainEntryFooter(landing: editing, via: via)
                    }
                }
            }
            .formStyle(.grouped)
            .scrollBounceBehavior(.basedOnSize)
            // Nothing typed meanwhile is lost to the apply that follows 添加 / 保存.
            .disabled(isSaving)
            footer
        }
        // The form scrolls inside, so the sheet never outgrows a small window and the buttons stay in view.
        .frame(width: 480)
        .frame(minHeight: 300, maxHeight: 640)
        .onChange(of: focus) { old, _ in model.leave(old) }
        .onChange(of: model.draft.transport) { model.fitChoices() }
        .onChange(of: model.draft.security) { model.fitChoices() }
        .onDisappear { tests.cancel() }
        .alert("操作未完成", isPresented: Binding(get: { failure != nil }, set: { if !$0 { failure = nil } })) {
            Button("好") {}
        } message: {
            Text(failure?.inAppLanguage ?? "")
        }
    }

    // MARK: Sections

    @ViewBuilder private var vlessSections: some View {
        Section {
            Picker("传输", selection: $model.draft.transport) {
                ForEach(model.transports, id: \.self) { Text($0.label).tag($0) }
            }
            if model.showsPathAndHost {
                plain(String(localized: "路径"), prompt: "/", text: $model.draft.path)
                plain("Host", prompt: model.sameAsHostPrompt, text: $model.draft.hostHeader)
            }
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
            Picker("安全", selection: $model.draft.security) {
                ForEach(model.securities, id: \.self) { Text($0.label).tag($0) }
            }
            if model.draft.security != .none {
                plain("SNI", prompt: model.sameAsHostPrompt, text: $model.draft.sni)
            }
            if model.draft.security == .reality {
                text(String(localized: "公钥"), .publicKey, prompt: String(localized: "必填"), text: $model.draft.publicKey)
                text("Short ID", .shortID, prompt: String(localized: "可选"), text: $model.draft.shortID)
            }
            if model.draft.security != .none {
                fingerprintPicker
            }
            if model.draft.security == .tls {
                restoreCertificateCheck
            }
        }
    }

    @ViewBuilder private var hysteria2Sections: some View {
        Section {
            plain("SNI", prompt: model.sameAsHostPrompt, text: $model.draft.sni)
            Picker("混淆", selection: $model.draft.usesObfs) {
                Text("无").tag(false)
                Text("Salamander").tag(true)
            }
            if model.draft.usesObfs {
                text(String(localized: "混淆密码"), .obfsPassword, prompt: String(localized: "必填"), text: $model.draft.obfsPassword)
            }
            text(String(localized: "证书指纹"), .certificatePin, prompt: String(localized: "可选"), text: $model.draft.certificatePin)
            restoreCertificateCheck
        }
        Section {
            text(String(localized: "上行"), .up, prompt: String(localized: "未设置"), text: $model.draft.up, unit: "Mbps")
            text(String(localized: "下行"), .down, prompt: String(localized: "未设置"), text: $model.draft.down, unit: "Mbps")
        }
    }

    @ViewBuilder private var vmessSections: some View {
        webSocketTransportSection
        Section {
            Picker("安全", selection: $model.draft.security) {
                ForEach(model.securities, id: \.self) { Text($0.label).tag($0) }
            }
            if model.draft.security == .tls {
                plain("SNI", prompt: model.sameAsHostPrompt, text: $model.draft.sni)
                fingerprintPicker
                restoreCertificateCheck
            }
        }
    }

    @ViewBuilder private var tuicSections: some View {
        Section {
            Picker("拥塞控制", selection: $model.draft.congestion) {
                ForEach(NodeLinkForm.Congestion.allCases, id: \.self) { Text($0.label).tag($0) }
            }
            Picker("UDP 转发", selection: $model.draft.udpRelay) {
                ForEach(NodeLinkForm.UDPRelay.allCases, id: \.self) { Text($0.label).tag($0) }
            }
            Toggle("0-RTT", isOn: $model.draft.reducesRTT)
                .help("更快建立连接，可能被重放")
        }
        Section {
            plain("SNI", prompt: model.sameAsHostPrompt, text: $model.draft.sni)
            restoreCertificateCheck
        }
    }

    @ViewBuilder private var anytlsSections: some View {
        Section {
            plain("SNI", prompt: model.sameAsHostPrompt, text: $model.draft.sni)
            restoreCertificateCheck
        }
    }

    /// TCP or WebSocket, the two transports Trojan and VMess share in the core.
    private var webSocketTransportSection: some View {
        Section {
            Picker("传输", selection: $model.draft.transport) {
                ForEach(model.transports, id: \.self) { Text($0.label).tag($0) }
            }
            if model.showsPathAndHost {
                plain(String(localized: "路径"), prompt: "/", text: $model.draft.path)
                plain("Host", prompt: model.sameAsHostPrompt, text: $model.draft.hostHeader)
            }
        }
    }

    @ViewBuilder private var trojanSections: some View {
        webSocketTransportSection
        Section {
            plain("SNI", prompt: model.sameAsHostPrompt, text: $model.draft.sni)
            fingerprintPicker
            restoreCertificateCheck
        }
    }

    private var fingerprintPicker: some View {
        Picker("指纹", selection: $model.draft.fingerprint) {
            ForEach(NodeLinkForm.fingerprints, id: \.self) { Text($0).tag($0) }
        }
    }

    // MARK: Fields

    /// A text field that can say what is wrong with it, under its value.
    private func text(_ title: String, _ field: NodeLinkForm.FieldID, prompt: String, text: Binding<String>, unit: String? = nil) -> some View {
        LabeledContent(title) {
            VStack(alignment: .trailing, spacing: 2) {
                HStack(spacing: 4) {
                    TextField(title, text: text, prompt: Text(prompt))
                        .labelsHidden()
                        .multilineTextAlignment(.trailing)
                        .focused($focus, equals: field)
                    if let unit { Text(unit).foregroundStyle(.secondary) }
                }
                if let message = message(field) { FieldMessage(text: message) }
            }
        }
    }

    private func plain(_ title: String, prompt: String, text: Binding<String>) -> some View {
        LabeledContent(title) {
            TextField(title, text: text, prompt: Text(prompt)).labelsHidden().multilineTextAlignment(.trailing)
        }
    }

    private func secretField(_ title: String, _ value: Binding<String>, field: NodeLinkForm.FieldID, reveals: Binding<Bool>,
                             prompt: String? = nil) -> some View {
        LabeledContent(title) {
            VStack(alignment: .trailing, spacing: 2) {
                HStack(spacing: 6) {
                    Group {
                        if reveals.wrappedValue {
                            TextField(title, text: value, prompt: Text(prompt ?? model.secretPrompt))
                        } else {
                            SecureField(title, text: value, prompt: Text(prompt ?? model.secretPrompt))
                        }
                    }
                    .labelsHidden()
                    .multilineTextAlignment(.trailing)
                    .focused($focus, equals: field)
                    Button { reveals.wrappedValue.toggle() } label: {
                        Image(systemName: reveals.wrappedValue ? "eye.slash" : "eye")
                    }
                    .buttonStyle(.borderless)
                    .help(reveals.wrappedValue ? "隐藏" : "显示")
                    .accessibilityLabel(reveals.wrappedValue ? "隐藏\(title)" : "显示\(title)")
                }
                if let message = message(field) { FieldMessage(text: message) }
            }
        }
    }

    /// Another type starts from that type's defaults; what the types share (name, address) stays.
    @ViewBuilder private var restoreCertificateCheck: some View {
        if model.draft.skipsCertificateCheck {
            Button("恢复证书验证") { model.draft.skipsCertificateCheck = false }
        }
    }

    private func changeKind(_ kind: NodeLinkForm.Kind) {
        guard kind != model.draft.kind else { return }
        model.changeKind(kind)
        revealsSecret = false
        revealsPassword = false
    }

    // MARK: Footer

    private var footer: some View {
        HStack {
            statusLine
            Spacer()
            Button("测试") { runTest() }
                .disabled(!problems.keys.allSatisfy { $0 == .name } || tests.isRunning || isSaving || !controller.isCoreServing)
                .help(controller.isCoreServing ? "" : "Rabbo 运行时才能测试")
            Button("取消", role: .cancel) { dismiss() }
                .keyboardShortcut(.cancelAction)
            Button(model.confirmTitle) { save() }
                .keyboardShortcut(.defaultAction)
                .disabled(isSaving || !hasChanges || isDuplicate)
        }
        .padding(.horizontal, 20)
        .padding(.top, 8)
        .padding(.bottom, 20)
    }

    /// 已存在, or what 测试 found: a delay, or the reason it failed.
    @ViewBuilder private var statusLine: some View {
        if isDuplicate {
            Text("已存在").foregroundStyle(.secondary)
        } else if let state = tests.state(of: link) {
            switch state {
            case .failed(let reason):
                Text(reason.inAppLanguage).foregroundStyle(.secondary).lineLimit(1)
            default:
                DelayText(state: state.delayState).help(state.help?.inAppLanguage ?? "")
            }
        }
    }

    private func runTest() {
        let controller = controller
        tests.start(links: [link]) { link in await controller.testNode(link: link) }
    }

    private func save() {
        model.attempted = true
        guard problems.isEmpty, !isSaving, !isDuplicate else { return }
        if let problem = model.certificateProblem { failure = problem; return }
        let link = link
        let name = model.name
        isSaving = true
        Task {
            let message: String?
            if let editing {
                message = await controller.editNode(editing, link: link, name: name, entry: offersEntry ? via : nil)
                if message == nil, nav.showsNodesTable { nav.selectedNodes = [name] }
            } else {
                let rows = controller.nodeList.previewAdding(link)
                guard let row = rows.first, row.isAddable else {
                    isSaving = false
                    failure = rows.first?.status.text ?? String(localized: "无法解析")
                    return
                }
                message = await controller.addNodes(rows, chosen: [row.id])
                if message == nil {
                    if nav.showsNodesTable { nav.selectedNodes = [row.name ?? name] }
                }
            }
            isSaving = false
            if let message { failure = message } else { dismiss() }
        }
    }
}

/// The one red in the form: a field's validation message (UX4 allows red for that in a sheet).
private struct FieldMessage: View {
    let text: String

    var body: some View {
        Text(text.inAppLanguage).font(.caption).foregroundStyle(.red)
    }
}
