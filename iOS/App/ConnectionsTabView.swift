import SwiftUI

struct ConnectionsTabView: View {
    enum Filter: CaseIterable {
        case all, proxy, direct, tailscale

        var title: String {
            switch self {
            case .all: return String(localized: "全部")
            case .proxy: return String(localized: "代理")
            case .direct: return String(localized: "直连")
            case .tailscale: return "Tailscale"
            }
        }
    }

    @Bindable var manager: IOSProxyManager
    @State private var searchText = ""
    @State private var filter: Filter = .all
    @State private var showPreviewSheet = false
    @State private var path: [ConnectionKey] = []
    /// What each open detail page showed when it was opened, so the page stays when its connection ends. Only the pages on
    /// the stack are kept.
    @State private var opened: [ConnectionKey: LiveConnectionEntry] = [:]

    private var filters: [Filter] {
        manager.tailscaleEnabled ? Filter.allCases : [.all, .proxy, .direct]
    }

    private var trimmedSearch: String {
        searchText.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var filteredConnections: [LiveConnectionEntry] {
        let byCategory = manager.liveConnections.filter { conn in
            let exit = conn.chains.first ?? ""
            switch filter {
            case .all: return true
            case .direct: return exit == "DIRECT"
            case .tailscale: return exit == TailscaleStatus.outboundName
            case .proxy: return exit != "DIRECT" && exit != TailscaleStatus.outboundName && !exit.isEmpty
            }
        }
        let query = trimmedSearch.lowercased()
        guard !query.isEmpty else { return byCategory }
        return byCategory.filter { conn in
            conn.metadata.host.lowercased().contains(query)
                || conn.metadata.destinationIP.lowercased().contains(query)
                || conn.rulePayload.lowercased().contains(query)
                || conn.chains.contains { $0.lowercased().contains(query) || IOSDisplay.outbound($0).lowercased().contains(query) }
        }
    }

    var body: some View {
        NavigationStack(path: $path) {
            List {
                if manager.isRunning {
                    Section {
                        Picker("筛选", selection: $filter) {
                            ForEach(filters, id: \.self) { f in
                                Text(f.title).tag(f)
                            }
                        }
                        .pickerStyle(.segmented)
                        .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 0, trailing: 0))
                        .listRowBackground(Color.clear)
                    }

                    if !filteredConnections.isEmpty {
                        Section {
                            ForEach(filteredConnections, id: \.id) { conn in
                                NavigationLink(value: ConnectionKey(conn)) {
                                    ConnectionRow(connection: conn)
                                }
                            }
                        }
                    }
                }
            }
            .listStyle(.insetGrouped)
            .listSectionSpacing(.compact)
            // The grouped background also while the list is empty (未连接, 没有连接).
            .scrollContentBackground(.hidden)
            .background(Color(.systemGroupedBackground))
            .overlay {
                if !manager.isRunning {
                    ContentUnavailableView {
                        Text("未连接")
                    } actions: {
                        Button(String(localized: "连接|button", defaultValue: "连接")) {
                            Task { await manager.startVPN() }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.large)
                        .disabled(manager.isBusy || manager.isTransitioning)
                    }
                } else if filteredConnections.isEmpty {
                    if trimmedSearch.isEmpty {
                        ContentUnavailableView("没有连接", systemImage: "arrow.left.arrow.right")
                    } else {
                        ContentUnavailableView.search(text: trimmedSearch)
                    }
                }
            }
            .navigationTitle("连接")
            .modifier(ConditionalSearchable(enabled: manager.isRunning, text: $searchText, prompt: String(localized: "域名、IP 或节点")))
            .toolbar {
                if manager.isRunning {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button("试算") {
                            showPreviewSheet = true
                        }
                    }
                }
            }
            .onChange(of: manager.tailscaleEnabled) { _, enabled in
                if !enabled && filter == .tailscale { filter = .all }
            }
            .navigationDestination(for: ConnectionKey.self) { key in
                // The live entry while it lasts (its traffic keeps counting), then what the page opened on.
                if let conn = manager.liveConnections.first(where: { key.matches($0) }) ?? opened[key] {
                    ConnectionDetailView(manager: manager, connection: conn)
                }
            }
            .onChange(of: path) { _, keys in
                // Snapshot a page as it opens; forget the pages that were closed.
                opened = Dictionary(uniqueKeysWithValues: keys.compactMap { key in
                    (opened[key] ?? manager.liveConnections.first { key.matches($0) }).map { (key, $0) }
                })
            }
            .onAppear {
                if manager.isRunning {
                    Task { await manager.refreshTrafficAndConnections(includeConnections: true) }
                }
                #if RABBO_REVIEW_DEMO
                if IOSDemoLaunch.show == "connection", path.isEmpty, let first = manager.liveConnections.first {
                    path = [ConnectionKey(first)]
                }
                if IOSDemoLaunch.show == "preview" { showPreviewSheet = true }
                #endif
            }
            .refreshable {
                await manager.refreshTrafficAndConnections(includeConnections: true)
            }
            .sheet(isPresented: $showPreviewSheet) {
                RoutePreviewToolSheet(manager: manager)
            }
        }
    }
}

/// One connection across polls: the core numbers connections from 1 again after it restarts, so the id alone could name a
/// different connection later; the start time tells them apart.
struct ConnectionKey: Hashable {
    var id: String
    var start: String?

    init(_ connection: LiveConnectionEntry) {
        id = connection.id
        start = connection.start
    }

    func matches(_ connection: LiveConnectionEntry) -> Bool {
        connection.id == id && connection.start == start
    }
}

private struct ConditionalSearchable: ViewModifier {
    let enabled: Bool
    @Binding var text: String
    let prompt: String

    func body(content: Content) -> some View {
        if enabled {
            content.searchable(text: $text, prompt: prompt)
        } else {
            content
        }
    }
}

/// A list row: the domain (the address when there is none) over its exit in grey, the connection's traffic at the end.
private struct ConnectionRow: View {
    let connection: LiveConnectionEntry

    var body: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(IOSDisplay.host(connection.metadata.host, ip: connection.metadata.destinationIP,
                                     port: connection.metadata.destinationPort))
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text(IOSDisplay.outbound(connection.chains.first ?? ""))
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 8)
            Text(IOSByteFormat.traffic(connection.upload + connection.download))
                .font(.subheadline.monospacedDigit())
                .foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .combine)
    }
}

/// One connection: how it was routed first, one station a row (规则, each group it went through, 出口), then its traffic and
/// start, then the address the title does not already say. 诊断连接 tests the same host and port.
private struct ConnectionDetailView: View {
    @Bindable var manager: IOSProxyManager
    let connection: LiveConnectionEntry
    @State private var diagnosis: IOSDiagnosis? = nil
    @State private var diagnoseError: String? = nil
    @State private var isDiagnosing = false

    private var host: String { connection.metadata.host }
    private var ip: String { connection.metadata.destinationIP }
    private var title: String { IOSDisplay.host(host, ip: ip, port: "") }
    private var rule: String { IOSDisplay.rule(type: connection.rule, payload: connection.rulePayload) }
    private var exit: String? { connection.chains.first.map(IOSDisplay.outbound) }

    /// The groups between the rule and the exit, outermost first; a name the page already shows (the rule, the exit or an
    /// earlier group) is not repeated.
    private var via: [String] {
        var seen: Set<String> = [rule]
        if let exit { seen.insert(exit) }
        return connection.chains.dropFirst().reversed().map(IOSDisplay.outbound).filter { seen.insert($0).inserted }
    }

    var body: some View {
        List {
            Section {
                LabeledContent(String(localized: "规则|one", defaultValue: "规则"), value: rule)
                ForEach(Array(via.enumerated()), id: \.offset) { _, group in
                    LabeledContent("经过", value: group)
                }
                if let exit {
                    LabeledContent("出口", value: exit)
                }
            }
            Section {
                LabeledContent("上传", value: IOSByteFormat.traffic(connection.upload))
                LabeledContent("下载", value: IOSByteFormat.traffic(connection.download))
                if let start = connection.startDate {
                    LabeledContent("开始时间", value: start.formatted(date: .omitted, time: .standard))
                }
            }
            if (!host.isEmpty && !ip.isEmpty) || !connection.metadata.destinationPort.isEmpty {
                Section {
                    // The title is the domain, or the address when there is none: never repeat it as a row.
                    if !host.isEmpty, !ip.isEmpty {
                        LabeledContent(String(localized: "地址|host", defaultValue: "地址"), value: ip)
                    }
                    if !connection.metadata.destinationPort.isEmpty {
                        LabeledContent("端口", value: connection.metadata.destinationPort)
                    }
                }
            }
            Section {
                Button("诊断连接", action: diagnose)
                    .disabled(isDiagnosing || port == nil || title.isEmpty)
            } footer: {
                if isDiagnosing {
                    ProgressView().controlSize(.small)
                } else if let diagnoseError {
                    Text(diagnoseError.inAppLanguage)
                }
            }
            if let steps = diagnosis?.steps, !steps.isEmpty {
                Section {
                    DiagnosisStepRows(steps: steps)
                }
            }
        }
        .contentMargins(.top, 8, for: .scrollContent)
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if !host.isEmpty || !ip.isEmpty || !connection.chains.isEmpty {
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        if !host.isEmpty {
                            Button("拷贝域名", systemImage: "doc.on.doc") { UIPasteboard.general.string = host }
                        }
                        if !ip.isEmpty {
                            Button("拷贝 IP", systemImage: "doc.on.doc") { UIPasteboard.general.string = ip }
                        }
                        if !connection.chains.isEmpty {
                            // The whole chain, entry first, the way the core built it.
                            Button("拷贝路径", systemImage: "doc.on.doc") {
                                UIPasteboard.general.string = IOSDisplay.path(connection.chains.reversed())
                            }
                        }
                    } label: {
                        Label("拷贝", systemImage: "doc.on.doc")
                    }
                }
            }
        }
    }

    private var port: Int? { Int(connection.metadata.destinationPort) }

    private func diagnose() {
        guard let port else { return }
        let target = host.isEmpty ? ip : host
        Task {
            isDiagnosing = true
            diagnoseError = nil
            switch await manager.diagnose(host: target, port: port) {
            case .success(let result):
                diagnosis = result
            case .failure(let error):
                diagnosis = nil
                diagnoseError = error.message
            }
            isDiagnosing = false
        }
    }
}

/// The steps of a diagnosis: the time of each step that worked, the outcome of the one that did not.
private struct DiagnosisStepRows: View {
    let steps: [DiagnosisStep]

    var body: some View {
        ForEach(Array(steps.enumerated()), id: \.offset) { _, step in
            LabeledContent(IOSDisplay.diagnosisStep(step.step)) {
                if let ms = step.ms, step.outcome.lowercased() == "ok" {
                    Text(verbatim: "\(ms) ms")
                        .monospacedDigit()
                } else {
                    Text(IOSDisplay.outcome(step.outcome))
                }
            }
        }
    }
}

private struct RoutePreviewToolSheet: View {
    @Bindable var manager: IOSProxyManager
    @Environment(\.dismiss) private var dismiss
    @State private var host = ""
    @State private var portText = "443"
    @State private var preview: IOSRoutePreview? = nil
    @State private var diagnosis: IOSDiagnosis? = nil
    @State private var errorText: String? = nil
    @State private var isRunning = false

    private var trimmedHost: String { host.trimmingCharacters(in: .whitespaces) }
    private var validPort: Int? {
        guard let p = Int(portText.trimmingCharacters(in: .whitespaces)), (1...65535).contains(p) else { return nil }
        return p
    }
    private var canRun: Bool { !isRunning && !trimmedHost.isEmpty && validPort != nil }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("域名或 IP", text: $host)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                    LabeledContent("端口") {
                        TextField("443", text: $portText)
                            .keyboardType(.numberPad)
                            .multilineTextAlignment(.trailing)
                    }
                } footer: {
                    if !portText.isEmpty && validPort == nil {
                        Text("端口需在 1–65535 之间")
                            .foregroundStyle(.red)
                    }
                }

                Section {
                    Button("试算") {
                        guard let port = validPort else { return }
                        Task {
                            isRunning = true
                            errorText = nil
                            diagnosis = nil
                            switch await manager.previewRoute(host: trimmedHost, port: port) {
                            case .success(let res): preview = res
                            case .failure(let err):
                                preview = nil
                                errorText = err.message
                            }
                            isRunning = false
                        }
                    }
                    .disabled(!canRun)

                    Button("诊断连接") {
                        guard let port = validPort else { return }
                        Task {
                            isRunning = true
                            errorText = nil
                            switch await manager.diagnose(host: trimmedHost, port: port) {
                            case .success(let res): diagnosis = res
                            case .failure(let err):
                                diagnosis = nil
                                errorText = err.message
                            }
                            isRunning = false
                        }
                    }
                    .disabled(!canRun)
                } footer: {
                    if let errorText {
                        Text(errorText.inAppLanguage)
                    }
                }

                if let preview {
                    Section {
                        LabeledContent(String(localized: "规则|one", defaultValue: "规则"), value: IOSDisplay.rule(type: preview.rule, payload: preview.payload ?? ""))
                        LabeledContent("路径", value: IOSDisplay.path(preview.candidateChain ?? []))
                        LabeledContent("结果", value: IOSDisplay.outcome(preview.outcome))
                        if let reason = IOSDisplay.outcomeReason(preview.outcome) {
                            LabeledContent("原因", value: reason)
                        }
                    }
                }

                if let diagnosis, let steps = diagnosis.steps {
                    Section {
                        DiagnosisStepRows(steps: steps)
                    }
                }
            }
            .navigationTitle("试算")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismiss() }
                }
            }
        }
    }
}
