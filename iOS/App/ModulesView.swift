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
                Button("添加模块", systemImage: "plus") { editor = RouteModule(text: "") }
                ForEach(items) { item in
                    HStack {
                        Button {
                            editor = item
                        } label: {
                            VStack(alignment: .leading) {
                                Text(item.parsed.name)
                                Text("\(item.parsed.rules.count) 条规则  \(item.parsed.version)").font(.caption).foregroundStyle(.secondary)
                            }
                        }.buttonStyle(.plain)
                        Spacer()
                        Toggle("启用", isOn: Binding(get: { item.enabled }, set: { value in
                            if value, item.parsed.http != nil { warning = item }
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
            } footer: {
                Text("仅规则模式生效。模块按列表顺序优先于基础规则。源码和更新地址只保存在此设备。")
            }
            if let error { Text(error).foregroundStyle(.orange) }
            if manager.isRunning && manager.state.outboundMode == .rule && items.contains(where: { $0.enabled && $0.parsed.http?.jobs.isEmpty == false }) {
                Section("任务与面板") { ModulePanels(fetch: manager.modulePanels, modules: items, send: manager.moduleWeb) }
            }
            Section {
                Toggle("本机混合代理", isOn: Binding(get: { manager.state.profile?.mixedPort != nil }, set: { value in
                    manager.state.profile?.mixedPort = value ? CoreDefaults.mixedPort : nil
                    manager.persistAndApplyIfRunning(pushCloud: false)
                })).disabled(manager.isRunning || manager.state.profile == nil || items.contains(where: { $0.enabled && $0.parsed.http?.rules.isEmpty == false }))
                if let port = manager.state.profile?.mixedPort {
                    Text("127.0.0.1:\(port)").textSelection(.enabled)
                    if manager.isRunning && items.contains(where: { $0.enabled && $0.parsed.http?.https.isEmpty == false }) {
                        Button("读取调试证书") {
                            Task {
                                do { certificate = String(decoding: try await ModuleDownload.debugCertificate(port: port), as: UTF8.self) }
                                catch { self.error = "无法读取调试证书" }
                            }
                        }
                        if let certificate { ShareLink(item: certificate) }
                    }
                }
            } footer: {
                Text("断开 VPN 后可更改。HTTP 操作需要客户端显式连接此端口。HTTPS 调试仅限自有服务，需单独指定证书并发送调试标记。")
            }
        }.navigationTitle("自定义模块").toolbar { EditButton() }.disabled(saving)
        .sheet(item: $editor) { item in IOSModuleEditor(manager: manager, item: item) }
        .alert("允许此版本的脚本与访问范围？", isPresented: Binding(get: { warning != nil }, set: { if !$0 { warning = nil } }), presenting: warning) { item in
            Button("启用") { toggle(item, true) }
            Button("取消", role: .cancel) {}
        } message: { item in Text(item.parsed.http?.summary ?? "") }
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
                Section("导入与更新") {
                    SecureField("HTTPS 模块直链", text: $address).keyboardType(.URL).textInputAutocapitalization(.never)
                    Button(address.isEmpty && draft.url != nil ? "检查更新" : "下载预览") {
                        let link = address.isEmpty ? draft.url ?? "" : address
                        busy = true
                        Task {
                            defer { busy = false }
                            do {
                                draft.text = try await ModuleDownload.fetch(link)
                                draft.url = link
                                address = ""
                                error = nil
                            } catch { self.error = "无法下载模块，请检查 HTTPS 直链" }
                        }
                    }.disabled(address.isEmpty && draft.url == nil)
                    Button("从文件导入") { file = true }
                    if draft.previous != nil { Button("恢复上一版") { draft.restorePrevious(); address = "" } }
                }
                Section("粘贴或编辑源码") {
                    TextEditor(text: $draft.text).font(.system(.footnote, design: .monospaced))
                        .autocorrectionDisabled().textInputAutocapitalization(.never).frame(minHeight: 200)
                }
                Section(parsed.name) {
                    Text("\(parsed.rules.count) 条规则  \(parsed.version)")
                    if !parsed.detail.isEmpty { Text(parsed.detail) }
                    ForEach(parsed.dependencies, id: \.self) { url in Text("远程规则集  " + (URL(string: url)?.host ?? "")) }
                    ModuleArguments(draft: $draft, parsed: parsed).textInputAutocapitalization(.never)
                    if !parsed.scriptURLs.isEmpty {
                        ModuleScriptReview(draft: $draft, addresses: parsed.scriptURLs, busy: $reviewing)
                    }
                    if let web = parsed.http {
                        Text(web.summary)
                        if draft.enabled {
                            Toggle("允许此版本的脚本与访问范围", isOn: Binding(get: { draft.approvedHTTPDigest == draft.httpDigest },
                                set: { draft.approvedHTTPDigest = $0 ? draft.httpDigest : nil }))
                        }
                    }
                    ForEach(parsed.targets, id: \.self) { target in
                        let groups = ModuleProjection.groups(manager.state.profile)
                        Picker(target, selection: Binding(get: { draft.bindings[target] ?? (groups.contains(target) ? target : "") },
                                                         set: { draft.bindings[target] = $0 })) {
                            Text("选择策略组").tag("")
                            ForEach(groups, id: \.self) { Text($0).tag($0) }
                        }
                    }
                    ForEach(parsed.problems.indices, id: \.self) { i in Text(parsed.problems[i]).foregroundStyle(.orange) }
                }
                if let error { Text(error).foregroundStyle(.red) }
            }.navigationTitle("编辑模块").navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("取消") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") { save(parsed) }.disabled(!address.isEmpty || !parsed.problems.isEmpty || busy || reviewing)
                }
            }.disabled(busy).interactiveDismissDisabled(busy)
            .fileImporter(isPresented: $file, allowedContentTypes: [.data]) { result in
                guard case let .success(url) = result else { return }
                do { draft.text = try ModuleDownload.file(url); draft.url = nil; address = ""; error = nil }
                catch { self.error = "请选择不超过 256 KB 的 UTF-8 文本" }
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
