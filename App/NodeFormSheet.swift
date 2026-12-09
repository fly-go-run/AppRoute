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

    @State private var draft: NodeLinkForm.Draft
    /// The chosen 入口 ("" is 不使用) and the one the node had when the form opened. Only an existing node has them.
    @State private var via: String
    private let initialVia: String
    /// What the form showed when it opened, to tell whether 保存 has anything to save.
    private let initial: NodeLinkForm.Draft?
    /// A message shows once its field was left, or once 添加 / 保存 was pressed.
    @State private var touched: Set<NodeLinkForm.FieldID> = []
    @State private var attempted: Bool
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
        var start = request.draft ?? NodeLinkForm.Draft(kind: .vless)
        var initial: NodeLinkForm.Draft?
        if let name = request.editing, let original, var parsed = NodeLinkForm.parse(original) {
            // The name the core uses (`HK-2` for a second `HK`), which is what rules and policies refer to.
            parsed.name = name
            start = parsed
            initial = parsed
        }
        _draft = State(initialValue: start)
        self.initial = initial
        _attempted = State(initialValue: LaunchOptions.isFixture && LaunchOptions.show == "node-form-error")
    }

    private var editing: String? { request.editing }
    private var list: NodeList { controller.nodeList }

    // MARK: Checking

    private var isReferenced: Bool {
        guard let editing else { return false }
        return !NodeReferences.find([editing], policies: controller.configuration.policies, rulesText: controller.configuration.rules,
                                    profile: controller.configuration.profile).isEmpty
    }

    private var problems: [NodeLinkForm.FieldID: String] {
        var found = NodeLinkForm.problems(in: draft)
        let name = draft.name.trimmingCharacters(in: .whitespacesAndNewlines)
        if name != editing, let problem = list.nameProblem(draft.name, renaming: editing, needsRuleSafeName: isReferenced) {
            found[.name] = problem.text
        }
        return found
    }

    private func message(_ field: NodeLinkForm.FieldID) -> String? {
        attempted || touched.contains(field) ? problems[field] : nil
    }

    private var link: String { NodeLinkForm.link(from: draft, keeping: original) }

    /// The same node already exists: the link without its name is the identity (AN1's 已存在).
    private var isDuplicate: Bool {
        guard problems.keys.allSatisfy({ $0 == .name }) else { return false }
        if let editing { return list.previewReplacing(editing, with: link)?.status == .duplicate }
        return list.previewAdding(link).first?.status == .duplicate
    }

    /// The 入口 row is offered when the core lists this node and it may have an entry (a new node is not listed yet).
    private var offersEntry: Bool {
        guard let editing else { return false }
        return nodes.chainOptions(for: editing)?.isOffered == true
    }

    private var hasChanges: Bool { initial == nil || draft != initial || (offersEntry && via != initialVia) }

    // MARK: Body

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    if editing == nil {
                        Picker("类型", selection: Binding(get: { draft.kind }, set: { changeKind($0) })) {
                            ForEach(NodeLinkForm.Kind.allCases) { Text($0.label).tag($0) }
                        }
                    } else {
                        LabeledContent("类型", value: draft.kind.label)
                    }
                    text("名称", .name, prompt: "必填", text: $draft.name)
                } header: {
                    Text(editing == nil ? "添加节点" : "编辑节点").font(.headline).foregroundStyle(.primary)
                }
                Section {
                    text("地址", .host, prompt: "域名或 IP", text: $draft.host)
                    if draft.kind == .hysteria2 {
                        text("端口", .port, prompt: "443 或 443,20000-30000", text: $draft.port)
                            .help("多个端口用逗号或连字符；第一个是节点端口")
                    } else {
                        text("端口", .port, prompt: "443", text: $draft.port)
                    }
                    if draft.kind == .shadowsocks {
                        Picker("加密方式", selection: $draft.method) {
                            ForEach(NodeLinkForm.ciphers, id: \.self) { Text($0).tag($0) }
                        }
                    }
                    secretField(secretTitle, $draft.secret, field: .secret, reveals: $revealsSecret)
                    if draft.kind == .tuic {
                        secretField("密码", $draft.password, field: .password, reveals: $revealsPassword,
                                    prompt: draft.passwordIsOptional ? "可选" : "必填")
                    }
                    if draft.kind == .vmess {
                        Picker("加密方式", selection: $draft.cipher) {
                            ForEach(NodeLinkForm.vmessCiphers, id: \.self) { Text($0 == "auto" ? "自动" : $0).tag($0) }
                        }
                    }
                }
                switch draft.kind {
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
        .onChange(of: focus) { old, _ in
            if let old { touched.insert(old) }
        }
        .onChange(of: draft.transport) {
            if draft.transport == .ws, draft.security == .reality { draft.security = .tls }
            if draft.transport != .tcp { draft.usesVision = false }
        }
        .onChange(of: draft.security) { if draft.security == .none { draft.usesVision = false } }
        .onDisappear { tests.cancel() }
        .alert("操作未完成", isPresented: Binding(get: { failure != nil }, set: { if !$0 { failure = nil } })) {
            Button("好") {}
        } message: {
            Text(failure ?? "")
        }
    }

    // MARK: Sections

    @ViewBuilder private var vlessSections: some View {
        Section {
            Picker("传输", selection: $draft.transport) {
                ForEach(NodeLinkForm.Transport.allCases, id: \.self) { Text($0.label).tag($0) }
            }
            if draft.transport != .tcp {
                plain("路径", prompt: "/", text: $draft.path)
                plain("Host", prompt: draft.host.isEmpty ? "同地址" : draft.host, text: $draft.hostHeader)
            }
            if draft.transport == .xhttp {
                Picker("模式", selection: $draft.mode) {
                    ForEach(NodeLinkForm.XHTTPMode.allCases, id: \.self) { Text($0.label).tag($0) }
                }
            }
            if draft.security != .none, draft.transport == .tcp {
                Picker("流控", selection: $draft.usesVision) {
                    Text("无").tag(false)
                    Text(NodeLinkForm.vision).tag(true)
                }
            }
        }
        Section {
            Picker("安全", selection: $draft.security) {
                ForEach(NodeLinkForm.Security.allCases.filter { !($0 == .reality && draft.transport == .ws) }, id: \.self) { Text($0.label).tag($0) }
            }
            if draft.security != .none {
                plain("SNI", prompt: draft.host.isEmpty ? "同地址" : draft.host, text: $draft.sni)
            }
            if draft.security == .reality {
                text("公钥", .publicKey, prompt: "必填", text: $draft.publicKey)
                text("Short ID", .shortID, prompt: "可选", text: $draft.shortID)
            }
            if draft.security != .none {
                fingerprintPicker
            }
            if draft.security == .tls {
                Toggle("跳过证书验证", isOn: $draft.skipsCertificateCheck)
            }
        }
    }

    @ViewBuilder private var hysteria2Sections: some View {
        Section {
            plain("SNI", prompt: draft.host.isEmpty ? "同地址" : draft.host, text: $draft.sni)
            Picker("混淆", selection: $draft.usesObfs) {
                Text("无").tag(false)
                Text("Salamander").tag(true)
            }
            if draft.usesObfs {
                text("混淆密码", .obfsPassword, prompt: "必填", text: $draft.obfsPassword)
            }
            Toggle("跳过证书验证", isOn: $draft.skipsCertificateCheck)
        }
        Section {
            text("上行", .up, prompt: "未设置", text: $draft.up, unit: "Mbps")
            text("下行", .down, prompt: "未设置", text: $draft.down, unit: "Mbps")
        }
    }

    @ViewBuilder private var vmessSections: some View {
        webSocketTransportSection
        Section {
            Picker("安全", selection: $draft.security) {
                ForEach([NodeLinkForm.Security.none, .tls], id: \.self) { Text($0.label).tag($0) }
            }
            if draft.security == .tls {
                plain("SNI", prompt: draft.host.isEmpty ? "同地址" : draft.host, text: $draft.sni)
                fingerprintPicker
                Toggle("跳过证书验证", isOn: $draft.skipsCertificateCheck)
            }
        }
    }

    @ViewBuilder private var tuicSections: some View {
        Section {
            Picker("拥塞控制", selection: $draft.congestion) {
                ForEach(NodeLinkForm.Congestion.allCases, id: \.self) { Text($0.label).tag($0) }
            }
            Picker("UDP 转发", selection: $draft.udpRelay) {
                ForEach(NodeLinkForm.UDPRelay.allCases, id: \.self) { Text($0.label).tag($0) }
            }
            Toggle("0-RTT", isOn: $draft.reducesRTT)
                .help("更快建立连接，可能被重放")
        }
        Section {
            plain("SNI", prompt: draft.host.isEmpty ? "同地址" : draft.host, text: $draft.sni)
            Toggle("跳过证书验证", isOn: $draft.skipsCertificateCheck)
        }
    }

    @ViewBuilder private var anytlsSections: some View {
        Section {
            plain("SNI", prompt: draft.host.isEmpty ? "同地址" : draft.host, text: $draft.sni)
            Toggle("跳过证书验证", isOn: $draft.skipsCertificateCheck)
        }
    }

    /// TCP or WebSocket, the two transports Trojan and VMess share in the core.
    private var webSocketTransportSection: some View {
        Section {
            Picker("传输", selection: $draft.transport) {
                ForEach([NodeLinkForm.Transport.tcp, .ws], id: \.self) { Text($0.label).tag($0) }
            }
            if draft.transport == .ws {
                plain("路径", prompt: "/", text: $draft.path)
                plain("Host", prompt: draft.host.isEmpty ? "同地址" : draft.host, text: $draft.hostHeader)
            }
        }
    }

    @ViewBuilder private var trojanSections: some View {
        webSocketTransportSection
        Section {
            plain("SNI", prompt: draft.host.isEmpty ? "同地址" : draft.host, text: $draft.sni)
            fingerprintPicker
            Toggle("跳过证书验证", isOn: $draft.skipsCertificateCheck)
        }
    }

    private var fingerprintPicker: some View {
        Picker("指纹", selection: $draft.fingerprint) {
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

    private var secretTitle: String { [.vless, .vmess, .tuic].contains(draft.kind) ? "UUID" : "密码" }

    private func secretField(_ title: String, _ value: Binding<String>, field: NodeLinkForm.FieldID, reveals: Binding<Bool>,
                             prompt: String? = nil) -> some View {
        LabeledContent(title) {
            VStack(alignment: .trailing, spacing: 2) {
                HStack(spacing: 6) {
                    Group {
                        if reveals.wrappedValue {
                            TextField(title, text: value, prompt: Text(prompt ?? (draft.secretIsOptional ? "可选" : "必填")))
                        } else {
                            SecureField(title, text: value, prompt: Text(prompt ?? (draft.secretIsOptional ? "可选" : "必填")))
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
    private func changeKind(_ kind: NodeLinkForm.Kind) {
        guard kind != draft.kind else { return }
        draft = NodeLinkForm.Draft(kind: kind, name: draft.name, host: draft.host)
        touched = []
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
                .help(controller.isCoreServing ? "" : "AppRoute 运行时才能测试")
            Button("取消", role: .cancel) { dismiss() }
                .keyboardShortcut(.cancelAction)
            Button(editing == nil ? "添加" : "保存") { save() }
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
                Text(reason).foregroundStyle(.secondary).lineLimit(1)
            default:
                DelayText(state: state.delayState).help(state.help ?? "")
            }
        }
    }

    private func runTest() {
        let controller = controller
        tests.start(links: [link]) { link in await controller.testNode(link: link) }
    }

    private func save() {
        attempted = true
        guard problems.isEmpty, !isSaving, !isDuplicate else { return }
        let link = link
        let name = draft.name.trimmingCharacters(in: .whitespacesAndNewlines)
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
                    failure = rows.first?.status.text ?? "无法解析"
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
        Text(text).font(.caption).foregroundStyle(.red)
    }
}
