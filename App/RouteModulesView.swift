import SwiftUI
import UniformTypeIdentifiers

struct RouteModulesView: View {
    static let template = "#!name=\(String(localized: "我的模块"))\n\n[Rule]\nDOMAIN,ads.example.test,REJECT\nDOMAIN-SUFFIX,example.test,PROXY"

    static let webTemplate = #"""
    #!name=\#(String(localized: "本地 HTTP 调试"))
    [Rabbo]
    http-hosts = example.test

    [Map Local]
    ^http://example\.test/hello$ data-type=text data="Hello, Rabbo" status-code=200
    """#

    @EnvironmentObject private var controller: ProxyController
    @Environment(\.openSettings) private var openSettings
    @State private var editor: RouteModule?
    @State private var removal: RouteModule?
    @State private var permission: RouteModule?
    @State private var busy = false
    @State private var message: String?
    private var items: [RouteModule] { controller.configuration.modules }

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            VStack(alignment: .leading, spacing: 8) {
                if !items.isEmpty {
                    VStack(spacing: 0) {
                        ForEach(Array(items.enumerated()), id: \.element.id) { index, item in
                            if index > 0 { CalmDivider(inset: 12) }
                            row(item, at: index)
                                .disabled(!controller.canEditPolicies)
                                .dropDestination(for: String.self) { ids, _ in
                                    guard !busy, controller.canEditPolicies, let key = ids.first,
                                          let from = items.firstIndex(where: { "rabbo-module:" + $0.id.uuidString == key }) else { return false }
                                    move(from, to: index)
                                    return true
                                }
                        }
                    }
                    .surface()
                }
                HStack(spacing: 8) {
                    Button("添加模块…") { editor = RouteModule(text: "") }
                        .buttonStyle(.bordered).controlSize(.small)
                        .disabled(!controller.canEditPolicies)
                    if busy { ProgressView().controlSize(.small) }
                    if let message { Text(message.inAppLanguage).font(.system(size: 12)).foregroundStyle(.secondary).textSelection(.enabled) }
                }
            }
            if controller.isCoreServing, !controller.isFixture, controller.outboundMode == .rule,
               items.contains(where: { $0.enabled && $0.parsed.http?.jobs.isEmpty == false }) {
                VStack(alignment: .leading, spacing: 8) {
                    Text("任务").font(.system(size: 11, weight: .semibold)).foregroundStyle(.secondary)
                    ModulePanels(fetch: controller.modulePanels, modules: items, send: controller.moduleWeb)
                        .frame(maxWidth: .infinity, alignment: .leading).padding(12).surface()
                }
            }
            if items.contains(where: { $0.enabled && $0.parsed.http?.rules.isEmpty == false }) { debugInfo }
        }
        .disabled(busy)
        .onAppear {
            if LaunchOptions.isFixture, LaunchOptions.show == "modules", items.isEmpty { save(RouteModule.samples) }
            if LaunchOptions.isFixture, LaunchOptions.show == "http-editor" {
                editor = RouteModule(text: Self.webTemplate)
            }
            if LaunchOptions.isFixture, LaunchOptions.show == "module-editor" {
                editor = RouteModule(text: Self.template)
            }
        }
        .sheet(item: $editor) { item in
            RouteModuleEditor(item: item, original: items)
        }
        .alert("允许此版本的脚本与访问范围？", isPresented: Binding(
            get: { permission != nil }, set: { if !$0 { permission = nil } }
        ), presenting: permission) { item in
            Button("允许并启用") { toggle(item, enabled: true) }
            Button("取消", role: .cancel) {}
        } message: { item in
            Text([item.parsed.http?.summary, String(localized: "仅用于有权调试的服务。源码变更后需重新确认。")].compactMap { $0 }.joined(separator: "\n\n"))
        }
        .confirmationDialog("删除 \(removal?.parsed.name ?? String(localized: "模块|one", defaultValue: "模块"))？", isPresented: Binding(
            get: { removal != nil }, set: { if !$0 { removal = nil } }
        ), presenting: removal) { item in
            Button("删除", role: .destructive) { save(items.filter { $0.id != item.id }) }
            Button("取消", role: .cancel) {}
        }
    }

    private var debugInfo: some View {
        VStack(spacing: 0) {
            HStack {
                Text("本地代理端口")
                Spacer()
                if let port = controller.mixedPort {
                    Text("127.0.0.1:" + String(port)).foregroundStyle(.secondary).textSelection(.enabled)
                } else {
                    Text("关闭").foregroundStyle(.secondary)
                    Button("设置…") { openSettings() }.controlSize(.small)
                }
            }
            .padding(.horizontal, 12).frame(minHeight: 44)
            .help("HTTP 操作只处理发往此端口的请求")
            if let port = controller.mixedPort, items.contains(where: { $0.enabled && $0.parsed.http?.https.isEmpty == false }) {
                CalmDivider(inset: 12)
                HStack {
                    Text("调试证书")
                    Spacer()
                    Button("导出…") { exportCertificate(port) }.controlSize(.small)
                        .disabled(!controller.isCoreServing || controller.outboundMode != .rule || controller.isFixture)
                }
                .padding(.horizontal, 12).frame(minHeight: 44)
                .help("调试 HTTPS 的客户端须单独指定此证书，并在 CONNECT 上发送 X-Rabbo-Debug: 1")
            }
        }
        .font(.system(size: 13))
        .surface()
    }

    private func exportCertificate(_ port: Int) {
        busy = true
        message = nil
        Task {
            defer { busy = false }
            do {
                let pem = try await ModuleDownload.debugCertificate(port: port)
                let panel = NSSavePanel()
                panel.nameFieldStringValue = "Rabbo-debug.pem"
                guard panel.runModal() == .OK, let url = panel.url else { return }
                try pem.write(to: url, options: .atomic)
            } catch {
                message = String(localized: "无法导出证书")
            }
        }
    }

    private func toggle(_ item: RouteModule, enabled: Bool) {
        var next = items
        guard let i = next.firstIndex(of: item) else { return }
        next[i].enabled = enabled
        next[i].approvedHTTPDigest = enabled && item.parsed.http != nil ? item.httpDigest : nil
        save(next)
    }

    private func row(_ item: RouteModule, at index: Int) -> some View {
        let parsed = item.parsed
        return HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text(parsed.name).font(.system(size: 13)).lineLimit(1)
                Text(parsed.fact).font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(1)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .contentShape(Rectangle())
            .onTapGesture(count: 2) { editor = item }
            .draggable("rabbo-module:" + item.id.uuidString)
            .help([parsed.detail, parsed.version, SubscriptionEdit.sourceHost(item.url) ?? "", parsed.http?.summary ?? ""]
                .filter { !$0.isEmpty }.joined(separator: "\n"))
            Menu { actions(item, at: index) } label: { Image(systemName: "ellipsis.circle").foregroundStyle(.secondary) }
                .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize().accessibilityLabel("管理模块")
            Toggle("启用\(parsed.name)", isOn: Binding(get: { item.enabled }, set: { value in
                if value, parsed.http != nil { permission = item }
                else { toggle(item, enabled: value) }
            })).labelsHidden().toggleStyle(.switch).controlSize(.small)
        }
        .padding(.horizontal, 12)
        .frame(minHeight: 50)
        .contextMenu { actions(item, at: index) }
    }

    @ViewBuilder private func actions(_ item: RouteModule, at index: Int) -> some View {
        Button("编辑…") { editor = item }
        Button("上移") { move(index, to: index - 1) }.disabled(index == 0)
        Button("下移") { move(index, to: index + 1) }.disabled(index + 1 == items.count)
        Divider()
        Button("删除…", role: .destructive) { removal = item }
    }

    private func move(_ from: Int, to: Int) {
        guard from != to, items.indices.contains(from), items.indices.contains(to) else { return }
        var next = items
        next.insert(next.remove(at: from), at: to)
        save(next)
    }

    private func save(_ next: [RouteModule]) {
        let old = items
        busy = true
        message = nil
        Task {
            message = await controller.saveModules(next, replacing: old)
            busy = false
        }
    }
}

private struct RouteModuleEditor: View {
    @EnvironmentObject private var controller: ProxyController
    @Environment(\.dismiss) private var dismiss
    @State private var original: [RouteModule]
    let item: RouteModule
    @State private var draft: RouteModule
    @State private var address = ""
    @State private var filePicker = false
    @State private var error: String?
    @State private var status: String?
    @State private var download: Task<Void, Never>?
    @State private var reviewing = false
    @State private var saving = false
    private var editing: Bool { original.contains { $0.id == item.id } }

    init(item: RouteModule, original: [RouteModule]) {
        self.item = item
        _original = State(initialValue: original)
        _draft = State(initialValue: item)
    }

    var body: some View {
        let parsed = draft.parsed
        VStack(spacing: 0) {
            Form {
                Section {
                    HStack {
                        SecureField("链接", text: $address, prompt: Text(SubscriptionEdit.sourceHost(draft.url) ?? "https://"))
                            .onSubmit { fetch() }
                        Button(address.isEmpty && draft.url != nil ? "检查更新" : "下载") { fetch() }
                            .disabled(address.isEmpty && draft.url == nil)
                    }
                    if let error { Text(error.inAppLanguage).foregroundStyle(.secondary).textSelection(.enabled) }
                } header: {
                    Text(editing ? "编辑模块" : "添加模块").font(.headline).foregroundStyle(.primary)
                }
                Section {
                    TextEditor(text: $draft.text).font(.system(size: 12, design: .monospaced))
                        .autocorrectionDisabled().scrollContentBackground(.hidden).frame(height: 180)
                        .accessibilityLabel("源码")
                    if let status { Text(status.inAppLanguage).foregroundStyle(.secondary) }
                    if !draft.text.isEmpty {
                        ForEach(parsed.problems, id: \.self) { Text($0.inAppLanguage).foregroundStyle(.secondary) }
                    }
                } header: {
                    HStack {
                        Text("源码")
                        Spacer()
                        Group {
                            Button("从文件导入…") { filePicker = true }
                            Button("粘贴") {
                                guard let text = NSPasteboard.general.string(forType: .string) else { error = String(localized: "剪贴板没有文本"); return }
                                load(text, url: nil)
                            }
                            Menu("模板") {
                                Button("分流规则") { load(RouteModulesView.template, url: nil) }
                                Button("本地 HTTP 响应") { load(RouteModulesView.webTemplate, url: nil) }
                            }.fixedSize()
                        }.controlSize(.small)
                    }
                }
                ModuleDetails(draft: $draft, parsed: parsed, saved: item, groups: ModuleProjection.groups(controller.configuration.profile),
                              overlaps: RouteModule.overlap(in: parsed, excluding: item.id, modules: original, base: controller.configuration.rules),
                              busy: $reviewing)
            }
            .formStyle(.grouped)
            .disabled(download != nil || saving)
            HStack {
                if draft.previous != nil {
                    Button("恢复上一版") {
                        draft.restorePrevious()
                        address = ""
                        status = nil
                        error = nil
                    }.disabled(download != nil || saving)
                }
                if download != nil || saving { ProgressView().controlSize(.small) }
                Spacer()
                Button("取消", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction).disabled(saving)
                Button(editing ? "保存" : "添加") { save(parsed) }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!parsed.problems.isEmpty || reviewing || saving || download != nil || !address.isEmpty)
            }
            .padding([.horizontal, .bottom], 20)
            .padding(.top, 12)
        }
        .frame(width: 560, height: 600)
        .interactiveDismissDisabled(saving)
        .onDisappear { download?.cancel() }
        .fileImporter(isPresented: $filePicker, allowedContentTypes: [.data]) { result in
            guard case let .success(url) = result else { return }
            do { load(try ModuleDownload.file(url), url: nil) }
            catch { self.error = ModuleDownload.Failure.content.localizedDescription }
        }
    }

    private func load(_ text: String, url: String?) {
        guard text.utf8.count <= RouteModule.byteLimit else { error = ModuleDownload.Failure.content.localizedDescription; return }
        status = nil
        if url != nil {
            let before = draft.parsed
            let after = RouteModule.parse(text)
            let oldLines = Set(draft.text.split(whereSeparator: \.isNewline))
            let newLines = Set(text.split(whereSeparator: \.isNewline))
            status = draft.text == text ? String(localized: "内容没有变化") : String(localized: """
                规则 \(before.rules.count) → \(after.rules.count) 条，新增 \(newLines.subtracting(oldLines).count) 行，\
                移除 \(oldLines.subtracting(newLines).count) 行
                """)
        }
        error = nil
        draft.url = url
        draft.text = text
        address = ""
    }

    private func fetch() {
        guard download == nil, !saving, let url = address.isEmpty ? draft.url : address.trimmingCharacters(in: .whitespacesAndNewlines) else { return }
        error = nil
        status = nil
        download = Task {
            defer { download = nil }
            do {
                let text = try await ModuleDownload.fetch(url)
                if !Task.isCancelled { load(text, url: url) }
            } catch let failure as ModuleDownload.Failure { error = failure.localizedDescription }
            catch { self.error = ModuleDownload.Failure.response.localizedDescription }
        }
    }

    private func save(_ parsed: RouteModule.Parsed) {
        var updated = draft
        updated.prune(parsed)
        if !updated.enabled || parsed.http == nil { updated.approvedHTTPDigest = nil }
        if editing, updated.revision != item.revision { updated.previous = item.revision }
        var next = original
        if let i = next.firstIndex(where: { $0.id == item.id }) { next[i] = updated }
        else { next.append(updated) }
        var check = controller.configuration
        check.modules = next
        if let idx = check.modules.firstIndex(where: { $0.id == item.id }) {
            check.modules[idx].enabled = true
            if !updated.enabled { check.modules[idx].approvedHTTPDigest = updated.httpDigest }
        }
        if let issue = check.moduleProjection.problem { error = issue; return }
        saving = true
        Task {
            error = await controller.saveModules(next, replacing: original)
            saving = false
            if error == nil { dismiss() }
        }
    }
}
