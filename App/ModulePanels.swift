import SwiftUI

struct ModulePanels: View {
    @Environment(\.scenePhase) private var phase
    let fetch: (Int?) async throws -> [ModulePanel]
    let modules: [RouteModule]
    let send: ModuleWebView.Send
    @State private var results = [Int:ModuleWebView.Output]()
    @State private var dates = [Int:Date]()
    @State private var panels = [ModulePanel]()
    @State private var busy = false
    @State private var failed = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if failed { Text("无法读取任务").foregroundStyle(.secondary) }
            ForEach(panels) { panel in
                let title = results[panel.id]?.title ?? panel.title
                let content = panel.failed ? String(localized: "失败") : results[panel.id]?.content ?? panel.content
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(title.isEmpty ? panel.name : title)
                        if !content.isEmpty { Text(content).font(.callout).foregroundStyle(.secondary).textSelection(.enabled) }
                    }
                    Spacer()
                    Button(panel.running ? "运行中" : "运行") { Task { await reload(panel.id) } }
                        .buttonStyle(.bordered).controlSize(.small).disabled(panel.running || busy)
                }
            }
        }.task(id: phase) {
            guard phase == .active else { return }
            while !Task.isCancelled {
                await reload(nil)
                do { try await Task.sleep(for: .seconds(5)) } catch { return }
            }
        }
    }

    private func reload(_ id: Int?) async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do {
            let manualWeb = id.flatMap { run in panels.first(where: { $0.id == run })?.webKey }
            let next = try await fetch(manualWeb == nil ? id : nil)
            if panels.map(\.webKey) != next.map(\.webKey) {
                results.removeAll()
                dates.removeAll()
            }
            panels = next
            failed = false
            guard panels.contains(where: { $0.webKey != nil }) else { return }
            let jobs = modules.filter { $0.enabled && $0.approvedHTTPDigest == $0.httpDigest }
                .compactMap { $0.parsed.http }.flatMap { m in m.jobs.map { ($0, m.networkHosts) } }
            for panel in panels {
                guard let key = panel.webKey, jobs.indices.contains(panel.id) else { continue }
                let (job, hosts) = jobs[panel.id]
                guard job.webView && job.webKey(hosts: hosts) == key else { continue }
                let automatic = id == nil && job.interval > 0 && Date().timeIntervalSince(dates[panel.id] ?? .distantPast) >= Double(max(job.interval,30))
                guard id == panel.id || automatic else { continue }
                dates[panel.id] = Date()
                results[panel.id] = try await ModuleWebView().run(job, id: panel.id, key: key,
                    stored: results[panel.id]?.stored ?? [:], trigger: automatic ? "auto-interval" : "button", send: send)
            }
        } catch { failed = !Task.isCancelled }
    }
}

/// What a module's source says, as sections of the editor's `Form` on the Mac and the iPhone.
struct ModuleDetails: View {
    @Binding var draft: RouteModule
    let parsed: RouteModule.Parsed
    /// The module as it was saved: an unchanged, approved one is not asked about again.
    let saved: RouteModule
    let groups: [String]
    var overlaps = 0
    @Binding var busy: Bool

    var body: some View {
        if !parsed.scriptURLs.isEmpty { ModuleScriptReview(draft: $draft, addresses: parsed.scriptURLs, busy: $busy) }
        if !draft.text.isEmpty, parsed.problems.isEmpty {
            if !parsed.detail.isEmpty || !parsed.version.isEmpty || !parsed.rules.isEmpty {
                Section(parsed.name) {
                    if !parsed.detail.isEmpty { Text(parsed.detail).foregroundStyle(.secondary) }
                    if !parsed.version.isEmpty { LabeledContent("版本", value: parsed.version) }
                    if !parsed.rules.isEmpty { LabeledContent("规则", value: "\(parsed.rules.count)") }
                    if overlaps > 0 { LabeledContent("重复", value: "\(overlaps)").help("匹配条件与已有规则相同，排在前面的生效") }
                    ForEach(parsed.dependencies, id: \.self) { url in LabeledContent("远程规则集", value: URL(string: url)?.host ?? "") }
                }
            }
            if let web = parsed.http {
                Section("访问范围") {
                    Text(web.summary).textSelection(.enabled)
                    if draft.enabled, saved.httpDigest != draft.httpDigest || draft.approvedHTTPDigest != draft.httpDigest {
                        Toggle("允许此版本的脚本与访问范围", isOn: Binding(
                            get: { draft.approvedHTTPDigest == draft.httpDigest },
                            set: { draft.approvedHTTPDigest = $0 ? draft.httpDigest : nil }))
                    }
                }
            }
        }
        if !parsed.defaults.isEmpty { ModuleArguments(draft: $draft, parsed: parsed) }
        if parsed.problems.isEmpty, !parsed.targets.isEmpty {
            Section("策略组") {
                ForEach(parsed.targets, id: \.self) { target in
                    Picker(target, selection: Binding(
                        get: { draft.bindings[target] ?? (groups.contains(target) ? target : "") },
                        set: { draft.bindings[target] = $0 })) {
                        Text("未选择").tag("")
                        ForEach(groups, id: \.self) { Text(ProxyTypeLabel.displayName($0)).tag($0) }
                    }
                }
            }
        }
    }
}

private struct ModuleScriptReview: View {
    @Binding var draft: RouteModule
    let addresses: [String]
    @Binding var busy: Bool
    @State private var failure = false

    var body: some View {
        Section("脚本") {
            ForEach(addresses, id: \.self) { address in
                let host = URL(string: address)?.host ?? String(localized: "脚本")
                if let code = draft.scripts?[address] {
                    DisclosureGroup(host) {
                        Text(code).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                    }
                } else {
                    LabeledContent(host, value: String(localized: "未下载"))
                }
            }
            Button(busy ? "正在下载…" : addresses.contains { draft.scripts?[$0] == nil } ? "下载脚本" : "更新脚本", action: download)
                .disabled(busy || addresses.count > 8)
            if failure { Text("无法下载脚本").foregroundStyle(.secondary) }
        }
    }

    private func download() {
        busy = true
        failure = false
        Task {
            defer { busy = false }
            do {
                let scripts = try await ModuleDownload.scripts(addresses)
                if draft.parsed.scriptURLs == addresses { draft.scripts = scripts }
            } catch { failure = true }
        }
    }
}

private struct ModuleArguments: View {
    @Binding var draft: RouteModule
    let parsed: RouteModule.Parsed

    var body: some View {
        Section("参数") {
            if !parsed.argumentHelp.isEmpty { Text(parsed.argumentHelp).foregroundStyle(.secondary) }
            ForEach(parsed.defaults.keys.sorted(), id: \.self) { key in
                LabeledContent(key) {
                    HStack {
                        TextField(key, text: Binding(get: { draft.overrides?[key] ?? parsed.defaults[key] ?? "" },
                            set: { value in
                                if draft.overrides == nil { draft.overrides = [:] }
                                draft.overrides?[key] = value
                            })).labelsHidden().autocorrectionDisabled().multilineTextAlignment(.trailing)
                        if draft.overrides?[key] != nil {
                            Button("重置") { draft.overrides?[key] = nil }.buttonStyle(.borderless)
                        }
                    }
                }
            }
        }
    }
}

extension RouteModule.Parsed {
    /// What a module does, in one count.
    var fact: String {
        if !rules.isEmpty { return String(localized: "\(rules.count) 条规则") }
        if let http, !http.rules.isEmpty { return String(localized: "\(http.rules.count) 条 HTTP 操作") }
        return String(localized: "\(http?.jobs.count ?? 0) 个任务")
    }
}

extension RouteModule {
    /// The design review's modules (the Mac's fixture and the iPhone's demo).
    static var samples: [RouteModule] {
        [RouteModule(enabled: true, text: """
            #!name=\(String(localized: "测试环境分流"))
            #!desc=\(String(localized: "用保留域名验证模块顺序和策略组绑定"))
            #!version=1.0

            [Rule]
            DOMAIN,dev.example.test,DIRECT
            DOMAIN,metrics.example.test,REJECT
            DOMAIN-SUFFIX,example.test,PROXY
            """, bindings: ["PROXY": CoreDefaults.selectGroup]),
         RouteModule(text: """
            #!name=\(String(localized: "本机任务与面板"))
            #!version=1.0
            #!arguments=label:\(String(localized: "已执行"))

            [Script]
            report = type=generic, argument="{{{label}}}", script-path=inline:show

            [Panel]
            stats = script-name=report, title="\(String(localized: "本机计数"))", update-interval=60

            [Script Source]
            show = $done({content:$argument})
            """),
         RouteModule(text: #"""
            #!name=\#(String(localized: "本机调试"))

            [Rabbo]
            http-hosts = demo.example.test

            [Map Local]
            ^http://demo\.example\.test/hello$ data-type=text data="Hello" status-code=200
            """#)]
    }
}
