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
        VStack(alignment: .leading, spacing: 10) {
            if failed { Text("无法读取任务状态，请检查内核连接").foregroundStyle(.secondary) }
            ForEach(panels) { panel in
                HStack {
                    let output = results[panel.id]
                    let date = dates[panel.id]
                    let title = output?.title ?? panel.title
                    let content = output?.content ?? panel.content
                    VStack(alignment: .leading, spacing: 4) {
                        Text(title.isEmpty ? panel.name : title).font(.headline)
                        if !content.isEmpty { Text(content).textSelection(.enabled) }
                        HStack {
                            Text(panel.scheduled ? "定时" : "手动")
                            if panel.failed { Text("执行失败").foregroundStyle(.orange) }
                            if panel.webKey != nil { Text("WebView") }
                            if let date { Text(date, style: .relative) }
                            else if panel.updated > 0 { Text(Date(timeIntervalSince1970: panel.updated), style: .relative) }
                        }.font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button(panel.running ? "运行中" : "运行") { Task { await reload(panel.id) } }
                        .buttonStyle(.bordered).disabled(panel.running || busy)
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

struct ModuleScriptReview: View {
    @Binding var draft: RouteModule
    let addresses: [String]
    @Binding var busy: Bool
    @State private var failure = false

    var body: some View {
        ForEach(addresses, id: \.self) { address in
            DisclosureGroup(URL(string: address)?.host ?? "脚本") {
                Text(draft.scripts?[address] ?? "尚未下载")
                    .font(.system(.caption, design: .monospaced)).textSelection(.enabled)
            }
        }
        Button(busy ? "正在下载…" : "下载或更新脚本并审阅") {
            busy = true
            failure = false
            Task {
                defer { busy = false }
                do {
                    let scripts = try await ModuleDownload.scripts(addresses)
                    if draft.parsed.scriptURLs == addresses { draft.scripts = scripts }
                } catch { failure = true }
            }
        }.disabled(busy || addresses.count > 8)
        if failure { Text("脚本下载失败，已保留原版").foregroundStyle(.orange) }
        Text("联网仅限已授权的 HTTPS 域名。WebView 面板只在模块页打开时运行。").font(.caption).foregroundStyle(.secondary)
    }
}

struct ModuleArguments: View {
    @Binding var draft: RouteModule
    let parsed: RouteModule.Parsed

    var body: some View {
        if !parsed.argumentHelp.isEmpty { Text(parsed.argumentHelp).font(.caption) }
        ForEach(parsed.defaults.keys.sorted(), id: \.self) { key in
            VStack(alignment: .leading) {
                Text(key).font(.caption).foregroundStyle(.secondary)
                HStack {
                    TextField(key, text: Binding(get: { draft.overrides?[key] ?? parsed.defaults[key] ?? "" },
                        set: { value in
                            if draft.overrides == nil { draft.overrides = [:] }
                            draft.overrides?[key] = value
                        })).autocorrectionDisabled().textFieldStyle(.roundedBorder)
                    Button("重置") { draft.overrides?[key] = nil }
                        .buttonStyle(.borderless).disabled(draft.overrides?[key] == nil)
                }
            }
        }
    }
}
