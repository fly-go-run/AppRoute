import SwiftUI
import UniformTypeIdentifiers

struct IOSModulesView: View {
    @Bindable var manager: IOSProxyManager
    @State private var editor: RouteModule?
    @State private var warning: RouteModule?
    @State private var error: String?
    @State private var saving = false
    @State private var certificate: String?
    private var items: [RouteModule] { manager.state.modules }

    var body: some View {
        List {
            Section {
                ForEach(items) { item in
                    let parsed = item.parsed
                    HStack {
                        Button { editor = item } label: {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(parsed.name)
                                Text(item.enabled && manager.state.outboundMode != .rule ? String(localized: "规则模式下生效") : parsed.fact)
                                    .font(.subheadline).foregroundStyle(.secondary)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .contentShape(Rectangle())
                        }.buttonStyle(.plain)
                        Toggle("启用\(parsed.name)", isOn: Binding(get: { item.enabled }, set: { value in
                            if value, parsed.http != nil { warning = item }
                            else { toggle(item, value) }
                        })).labelsHidden()
                    }
                }.onDelete { offsets in
                    var next = items
                    next.remove(atOffsets: offsets)
                    save(next)
                }.onMove { from, to in
                    var next = items
                    next.move(fromOffsets: from, toOffset: to)
                    save(next)
                }
                Button("添加模块…") { editor = RouteModule(text: "") }
                if let error { Text(error.inAppLanguage).foregroundStyle(.secondary) }
            }
            if manager.isRunning && manager.state.outboundMode == .rule && items.contains(where: { $0.enabled && $0.parsed.http?.jobs.isEmpty == false }) {
                Section("任务") { ModulePanels(fetch: manager.modulePanels, modules: items, send: manager.moduleWeb) }
            }
            Section {
                Toggle(isOn: Binding(get: { manager.state.profile?.mixedPort != nil }, set: { value in
                    manager.state.profile?.mixedPort = value ? CoreDefaults.mixedPort : nil
                    manager.persistAndApplyIfRunning(pushCloud: false)
                })) {
                    Text("本地代理端口")
                    if let port = manager.state.profile?.mixedPort { Text("127.0.0.1:" + String(port)).textSelection(.enabled) }
                    else if manager.isRunning { Text("断开后可开启") }
                }.disabled(manager.isRunning || manager.state.profile == nil || items.contains(where: { $0.enabled && $0.parsed.http?.rules.isEmpty == false }))
                if let port = manager.state.profile?.mixedPort, manager.isRunning,
                   items.contains(where: { $0.enabled && $0.parsed.http?.https.isEmpty == false }) {
                    if let certificate {
                        ShareLink("共享调试证书…", item: certificate)
                    } else {
                        Button("读取调试证书") {
                            Task {
                                do { certificate = String(decoding: try await ModuleDownload.debugCertificate(port: port), as: UTF8.self) }
                                catch { self.error = "无法读取调试证书" }
                            }
                        }
                    }
                }
            }
        }.navigationTitle("自定义模块").toolbar { if !items.isEmpty { EditButton() } }.disabled(saving)
        .sheet(item: $editor) { item in IOSModuleEditor(manager: manager, item: item) }
        .alert("允许此版本的脚本与访问范围？", isPresented: Binding(get: { warning != nil }, set: { if !$0 { warning = nil } }), presenting: warning) { item in
            Button("允许并启用") { toggle(item, true) }
            Button("取消", role: .cancel) {}
        } message: { item in
            Text((item.parsed.http?.summary ?? "") + "\n\n" + String(localized: "仅用于有权调试的服务。源码变更后需重新确认。"))
        }
        #if RABBO_REVIEW_DEMO
        .task {
            guard let show = IOSDemoLaunch.show, editor == nil else { return }
            if show == "module-editor" { editor = items.first }
            if show == "module-new" { editor = RouteModule(text: "") }
        }
        #endif
    }

    private func toggle(_ item: RouteModule, _ enabled: Bool) {
        var next = items
        guard let i = next.firstIndex(where: { $0 == item }) else { return }
        next[i].enabled = enabled
        next[i].approvedHTTPDigest = enabled && item.parsed.http != nil ? item.httpDigest : nil
        save(next)
    }

    private func save(_ next: [RouteModule]) {
        let original = items
        saving = true
        Task {
            error = await manager.saveModules(next, replacing: original)
            saving = false
        }
    }
}

private struct IOSModuleEditor: View {
    @Environment(\.dismiss) private var dismiss
    let manager: IOSProxyManager
    let item: RouteModule
    @State private var original: [RouteModule]
    @State private var draft: RouteModule
    @State private var address = ""
    @State private var file = false
    @State private var busy = false
    @State private var reviewing = false
    @State private var error: String?

    private var exists: Bool { original.contains { $0.id == item.id } }

    init(manager: IOSProxyManager, item: RouteModule) {
        self.manager = manager
        self.item = item
        _original = State(initialValue: manager.state.modules)
        _draft = State(initialValue: item)
    }

    var body: some View {
        let parsed = draft.parsed
        NavigationStack {
            Form {
                Section("来源") {
                    SecureField("链接", text: $address, prompt: Text(SubscriptionEdit.sourceHost(draft.url) ?? "https://"))
                        .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                    Button(address.isEmpty && draft.url != nil ? "检查更新" : "下载") {
                        let link = address.isEmpty ? draft.url ?? "" : address
                        busy = true
                        Task {
                            defer { busy = false }
                            do {
                                draft.text = try await ModuleDownload.fetch(link)
                                draft.url = link
                                address = ""
                                error = nil
                            } catch { self.error = "无法下载，检查链接" }
                        }
                    }.disabled(address.isEmpty && draft.url == nil)
                    Button("从文件导入…") { file = true }
                    if draft.previous != nil { Button("恢复上一版") { draft.restorePrevious(); address = "" } }
                    if let error { Text(error.inAppLanguage).foregroundStyle(.red) }
                }
                Section("源码") {
                    TextEditor(text: $draft.text).font(.system(.footnote, design: .monospaced))
                        .autocorrectionDisabled().textInputAutocapitalization(.never).frame(minHeight: 180)
                    if !draft.text.isEmpty {
                        ForEach(parsed.problems, id: \.self) { Text($0.inAppLanguage).foregroundStyle(.red) }
                    }
                }
                ModuleDetails(draft: $draft, parsed: parsed, saved: item, groups: ModuleProjection.groups(manager.state.profile), busy: $reviewing)
                    .textInputAutocapitalization(.never)
            }.navigationTitle(exists ? "编辑模块" : "添加模块").navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("取消") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button(exists ? "保存" : "添加") { save(parsed) }.disabled(!address.isEmpty || !parsed.problems.isEmpty || busy || reviewing)
                }
            }.disabled(busy).interactiveDismissDisabled(busy)
            .fileImporter(isPresented: $file, allowedContentTypes: [.data]) { result in
                guard case let .success(url) = result else { return }
                do { draft.text = try ModuleDownload.file(url); draft.url = nil; address = ""; error = nil }
                catch { self.error = "无法读取文件，仅支持 256 KB 以内的文本" }
            }
        }
    }

    private func save(_ parsed: RouteModule.Parsed) {
        var next = original
        draft.prune(parsed)
        if !draft.enabled || parsed.http == nil { draft.approvedHTTPDigest = nil }
        if let i = next.firstIndex(where: { $0.id == item.id }) {
            if draft.revision != item.revision { draft.previous = item.revision }
            next[i] = draft
        } else { next.append(draft) }
        busy = true
        Task {
            error = await manager.saveModules(next, replacing: original)
            busy = false
            if error == nil { dismiss() }
        }
    }
}
