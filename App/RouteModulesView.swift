import SwiftUI
import UniformTypeIdentifiers

struct RouteModulesView: View {
    static let template = "#!name=我的模块\n\n[Rule]\nDOMAIN,ads.example.test,REJECT\nDOMAIN-SUFFIX,example.test,PROXY"

    static let webTemplate = #"""
    #!name=本地 HTTP 调试
    [AppRoute]
    http-hosts = example.test

    [Map Local]
    ^http://example\.test/hello$ data-type=text data="Hello, AppRoute" status-code=200
    """#

    @EnvironmentObject private var controller: ProxyController
    @State private var editor: RouteModule?
    @State private var removal: RouteModule?
    @State private var permission: RouteModule?
    @State private var busy = false
    @State private var message: String?
    private var items: [RouteModule] { controller.configuration.modules }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("自定义模块").font(.headline)
                Spacer()
                Button("添加模块", systemImage: "plus") { editor = RouteModule(text: "") }
                    .disabled(!controller.canEditPolicies)
            }
            Text("仅在规则模式生效。模块按从上到下的顺序匹配，优先于自定义规则。应用策略和严格模式仍然有效。")
                .font(.callout).foregroundStyle(.secondary)
            if items.contains(where: { $0.enabled && $0.parsed.http?.rules.isEmpty == false }) {
                debugInfo
            }
            if controller.isCoreServing, !controller.isFixture, controller.outboundMode == .rule,
               items.contains(where: { $0.enabled && $0.parsed.http?.jobs.isEmpty == false }) {
                ModulePanels(fetch: controller.modulePanels, modules: items, send: controller.moduleWeb)
            }
            if items.isEmpty {
                ContentUnavailableView("还没有模块", systemImage: "square.stack.3d.up",
                    description: Text("通过链接、文件或剪贴板导入分流模块，也可以从模板开始。"))
                    .frame(maxWidth: .infinity, minHeight: 180).surface(radius: CalmRadius.control)
            } else {
                ForEach(Array(items.enumerated()), id: \.element.id) { index, item in
                    row(item, at: index)
                        .disabled(!controller.canEditPolicies)
                        .dropDestination(for: String.self) { ids, _ in
                            guard !busy, controller.canEditPolicies, let key = ids.first,
                                  let from = items.firstIndex(where: { "approute-module:" + $0.id.uuidString == key }) else { return false }
                            move(from, to: index)
                            return true
                        }
                }
            }
            if busy { ProgressView().controlSize(.small) }
            if let message { Label(message, systemImage: "info.circle").foregroundStyle(.secondary).textSelection(.enabled) }
        }
        .disabled(busy)
        .onAppear {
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
        .alert("允许此版本的脚本和访问范围？", isPresented: Binding(
            get: { permission != nil }, set: { if !$0 { permission = nil } }
        ), presenting: permission) { item in
            Button("允许并启用") { toggle(item, enabled: true) }
            Button("取消", role: .cancel) {}
        } message: { item in
            Text((item.parsed.http?.summary ?? "") + "\n仅用于有权调试的服务。HTTPS 需要客户端单独指定证书并发送调试标记，不会修改系统信任。")
        }
        .confirmationDialog("删除这个模块及其历史版本？", isPresented: Binding(
            get: { removal != nil }, set: { if !$0 { removal = nil } }
        ), presenting: removal) { item in
            Button("删除", role: .destructive) { save(items.filter { $0.id != item.id }) }
            Button("取消", role: .cancel) {}
        }
    }

    @ViewBuilder private var debugInfo: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let port = controller.mixedPort {
                Text("HTTP 调试 · 127.0.0.1:\(port)").font(.headline)
                Text("仅处理显式发往本地代理端口的请求，不接管其他应用的 HTTPS。")
                if items.contains(where: { $0.enabled && $0.parsed.http?.https.isEmpty == false }) {
                    Text("HTTPS 需指定当前调试证书，并在 CONNECT 上发送 X-AppRoute-Debug: 1。证书在内核重启或模块执行配置改变后更新。")
                    Button("导出调试证书…") { exportCertificate(port) }
                        .disabled(!controller.isCoreServing || controller.outboundMode != .rule || controller.isFixture)
                }
            } else {
                Text("HTTP 调试未运行").font(.headline)
                Text("请在设置中开启「本地代理端口」。HTTP 操作仅对使用该端口的客户端生效。")
            }
        }.font(.callout).foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading).padding(12).surface(radius: CalmRadius.control)
    }

    private func exportCertificate(_ port: Int) {
        busy = true
        message = nil
        Task {
            defer { busy = false }
            do {
                let pem = try await ModuleDownload.debugCertificate(port: port)
                let panel = NSSavePanel()
                panel.nameFieldStringValue = "AppRoute-debug.pem"
                panel.message = "仅供调试客户端单独指定，无需安装到系统。"
                guard panel.runModal() == .OK, let url = panel.url else { return }
                try pem.write(to: url, options: .atomic)
                message = "已导出调试证书，请在客户端单独指定此文件。"
            } catch {
                message = "无法导出证书，请确认代理正在运行、模块已生效且文件可写。"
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
            Image(systemName: "line.3.horizontal").foregroundStyle(.tertiary)
                .draggable("approute-module:" + item.id.uuidString).help("拖动排序")
            VStack(alignment: .leading, spacing: 4) {
                Text(parsed.name).font(.headline).lineLimit(1)
                if let http = parsed.http { Text(http.summary).font(.caption).foregroundStyle(.secondary).lineLimit(4) }
                if !parsed.detail.isEmpty { Text(parsed.detail).lineLimit(2).foregroundStyle(.secondary) }
                Text([SubscriptionEdit.sourceHost(item.url) ?? "本地", parsed.version, parsed.rules.isEmpty ? "" : "\(parsed.rules.count) 条分流规则"]
                    .filter { !$0.isEmpty }.joined(separator: " · ")).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Button(item.url == nil ? "编辑" : "编辑与更新") { editor = item }
            Menu {
                Button("上移") { move(index, to: index - 1) }.disabled(index == 0)
                Button("下移") { move(index, to: index + 1) }.disabled(index + 1 == items.count)
                Divider()
                Button("删除…", role: .destructive) { removal = item }
            } label: { Image(systemName: "ellipsis.circle") }
            .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize().accessibilityLabel("管理模块")
            Toggle("启用\(parsed.name)", isOn: Binding(get: { item.enabled }, set: { value in
                if value, parsed.http != nil { permission = item }
                else { toggle(item, enabled: value) }
            })).labelsHidden().toggleStyle(.switch).controlSize(.small)
        }
        .padding(14).surface(radius: CalmRadius.control)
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
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text(editing ? "编辑模块" : "添加模块").font(.title2.bold())
                Spacer()
                if draft.previous != nil {
                    Button("恢复上一版") {
                        draft.restorePrevious()
                        address = ""
                        status = "已载入上一版，保存后生效"
                        error = nil
                    }.disabled(download != nil || saving)
                }
            }
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    SecureField(SubscriptionEdit.sourceHost(draft.url) ?? "HTTPS 模块直链", text: $address)
                        .textFieldStyle(.roundedBorder).onSubmit { fetch() }
                    Button(address.isEmpty && draft.url != nil ? "检查更新" : "下载预览") { fetch() }
                        .disabled(address.isEmpty && draft.url == nil)
                    Button("选择文件…") { filePicker = true }
                }
                HStack {
                    Text("模块源码").font(.headline)
                    Spacer()
                    Button("粘贴") {
                        guard let text = NSPasteboard.general.string(forType: .string) else { error = "剪贴板没有文本"; return }
                        load(text, url: nil)
                    }
                    Menu("使用模板") {
                        Button("分流规则") { load(RouteModulesView.template, url: nil) }
                        Button("本地 HTTP 响应") { load(RouteModulesView.webTemplate, url: nil) }
                    }.fixedSize()
                }
                TextEditor(text: $draft.text).font(.system(.body, design: .monospaced))
                    .autocorrectionDisabled().padding(6).frame(height: 190)
                    .overlay(RoundedRectangle(cornerRadius: 6).stroke(.quaternary))
                if let status { Text(status).font(.callout).foregroundStyle(.secondary) }
                ScrollView {
                    VStack(alignment: .leading, spacing: 8) {
                        if draft.text.isEmpty {
                            Text("支持分流、HTTP 重写、本地响应和受限内联脚本。仅导入可信来源，HTTP 操作需要明确指定主机。")
                                .foregroundStyle(.secondary)
                        } else {
                            preview(parsed)
                        }
                    }.frame(maxWidth: .infinity, alignment: .leading)
                }
            }.disabled(download != nil || saving)
            if !address.isEmpty { Text("先下载预览，或清空地址后保存本地内容。").font(.callout).foregroundStyle(.secondary) }
            if let error { Label(error, systemImage: "info.circle").foregroundStyle(.orange).textSelection(.enabled).lineLimit(3) }
            Divider()
            HStack {
                if download != nil || saving { ProgressView().controlSize(.small) }
                Text(editing ? (draft.enabled ? "保存后更新正在使用的模块" : "此模块已停用") : "添加后默认关闭").foregroundStyle(.secondary)
                Spacer()
                Button("取消") { dismiss() }.keyboardShortcut(.cancelAction).disabled(saving)
                Button(editing ? "保存" : "添加模块") { save(parsed) }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!parsed.problems.isEmpty || reviewing || saving || download != nil || !address.isEmpty)
            }
        }
        .padding(22).frame(width: 600, height: 590)
        .interactiveDismissDisabled(saving)
        .onDisappear { download?.cancel() }
        .fileImporter(isPresented: $filePicker, allowedContentTypes: [.data]) { result in
            guard case let .success(url) = result else { return }
            do { load(try ModuleDownload.file(url), url: nil) }
            catch { self.error = ModuleDownload.Failure.content.localizedDescription }
        }
    }

    @ViewBuilder private func preview(_ parsed: RouteModule.Parsed) -> some View {
        let groups = ModuleProjection.groups(controller.configuration.profile)
        let overlaps = RouteModule.overlap(in: parsed, excluding: item.id, modules: original, base: controller.configuration.rules)
        Text(parsed.rules.isEmpty ? parsed.name : "\(parsed.name) · \(parsed.rules.count) 条分流规则").font(.headline)
        if overlaps > 0 {
            Text("\(overlaps) 条匹配条件重复，排在前面的规则优先。").foregroundStyle(.orange)
        }
        if !parsed.detail.isEmpty { Text(parsed.detail).foregroundStyle(.secondary) }
        ModuleArguments(draft: $draft, parsed: parsed)
        if !parsed.scriptURLs.isEmpty {
            ModuleScriptReview(draft: $draft, addresses: parsed.scriptURLs, busy: $reviewing)
        }
        if let web = parsed.http {
            Text(web.summary).font(.callout).textSelection(.enabled)
            if draft.enabled, item.httpDigest != draft.httpDigest || draft.approvedHTTPDigest != draft.httpDigest {
                Toggle("我已核对源码，允许此版本的脚本和访问范围", isOn: Binding(
                    get: { draft.approvedHTTPDigest == draft.httpDigest },
                    set: { draft.approvedHTTPDigest = $0 ? draft.httpDigest : nil }
                )).toggleStyle(.checkbox)
            }
        }
        ForEach(parsed.problems, id: \.self) { Text($0).foregroundStyle(.orange) }
        if parsed.problems.isEmpty, !parsed.dependencies.isEmpty {
            Text("启用时加载以下远程规则集，仅支持经典文本格式。请确认来源可信。").foregroundStyle(.orange)
            ForEach(parsed.dependencies, id: \.self) { url in
                Text(SubscriptionEdit.sourceHost(url) ?? "").font(.caption.monospaced())
            }
        }
        ForEach(parsed.problems.isEmpty ? parsed.targets : [], id: \.self) { target in
            Picker(target, selection: Binding(get: {
                draft.bindings[target] ?? (groups.contains(target) ? target : "")
            }, set: { draft.bindings[target] = $0 })) {
                Text("选择策略组").tag("")
                ForEach(groups, id: \.self) { Text($0).tag($0) }
            }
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
            let changes = "新增 \(newLines.subtracting(oldLines).count) 行，移除 \(oldLines.subtracting(newLines).count) 行"
            status = draft.text == text ? "内容没有变化" : "规则 \(before.rules.count) → \(after.rules.count) 条。\(changes)，请核对源码。"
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
