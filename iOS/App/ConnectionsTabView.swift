import SwiftUI

struct ConnectionsTabView: View {
    enum Filter: String, CaseIterable {
        case all = "全部"
        case proxy = "代理"
        case direct = "直连"
        case tailscale = "Tailscale"
    }

    @Bindable var manager: IOSProxyManager
    @State private var searchText = ""
    @State private var filter: Filter = .all
    @State private var showPreviewSheet = false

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
        NavigationStack {
            List {
                if manager.isRunning {
                    Section {
                        Picker("筛选", selection: $filter) {
                            ForEach(filters, id: \.self) { f in
                                Text(f.rawValue).tag(f)
                            }
                        }
                        .pickerStyle(.segmented)
                        .listRowInsets(EdgeInsets(top: 6, leading: 0, bottom: 6, trailing: 0))
                        .listRowBackground(Color.clear)
                    }

                    if !filteredConnections.isEmpty {
                        Section {
                            ForEach(filteredConnections, id: \.id) { conn in
                                NavigationLink {
                                    ConnectionDetailView(connection: conn)
                                } label: {
                                    LabeledContent {
                                        Text(IOSDisplay.outbound(conn.chains.first ?? ""))
                                            .lineLimit(1)
                                    } label: {
                                        Text(IOSDisplay.host(conn.metadata.host, ip: conn.metadata.destinationIP,
                                                             port: conn.metadata.destinationPort))
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .overlay {
                if !manager.isRunning {
                    ContentUnavailableView("未连接", systemImage: "wifi.slash")
                } else if filteredConnections.isEmpty {
                    if trimmedSearch.isEmpty {
                        ContentUnavailableView("没有连接", systemImage: "arrow.left.arrow.right")
                    } else {
                        ContentUnavailableView.search(text: trimmedSearch)
                    }
                }
            }
            .navigationTitle("连接")
            .modifier(ConditionalSearchable(enabled: manager.isRunning, text: $searchText, prompt: "域名、IP 或节点"))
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
            .onAppear {
                if manager.isRunning {
                    Task { await manager.refreshTrafficAndConnections(includeConnections: true) }
                }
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

private struct ConnectionDetailView: View {
    let connection: LiveConnectionEntry

    var body: some View {
        List {
            Section {
                if !connection.metadata.host.isEmpty {
                    LabeledContent("域名", value: connection.metadata.host)
                        .contextMenu {
                            Button("拷贝域名") { UIPasteboard.general.string = connection.metadata.host }
                        }
                }
                if !connection.metadata.destinationIP.isEmpty {
                    LabeledContent("IP", value: connection.metadata.destinationIP)
                        .contextMenu {
                            Button("拷贝 IP") { UIPasteboard.general.string = connection.metadata.destinationIP }
                        }
                }
                if !connection.metadata.destinationPort.isEmpty {
                    LabeledContent("端口", value: connection.metadata.destinationPort)
                }
            }
            Section {
                LabeledContent("规则", value: IOSDisplay.rule(type: connection.rule, payload: connection.rulePayload))
                LabeledContent("路径", value: IOSDisplay.path(connection.chains.reversed()))
            }
            Section {
                LabeledContent("上传", value: IOSByteFormat.traffic(connection.upload))
                LabeledContent("下载", value: IOSByteFormat.traffic(connection.download))
            }
        }
        .navigationTitle(IOSDisplay.host(connection.metadata.host, ip: connection.metadata.destinationIP, port: ""))
        .navigationBarTitleDisplayMode(.inline)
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
                        Text(errorText)
                    }
                }

                if let preview {
                    Section {
                        LabeledContent("规则", value: IOSDisplay.rule(type: preview.rule, payload: preview.payload ?? ""))
                        LabeledContent("路径", value: IOSDisplay.path(preview.candidateChain ?? []))
                        LabeledContent("结果", value: IOSDisplay.outcome(preview.outcome))
                    }
                }

                if let diagnosis, let steps = diagnosis.steps {
                    Section {
                        ForEach(Array(steps.enumerated()), id: \.offset) { _, step in
                            LabeledContent(IOSDisplay.diagnosisStep(step.step)) {
                                if let ms = step.ms, step.outcome.lowercased() == "ok" {
                                    Text("\(ms) ms")
                                        .monospacedDigit()
                                } else {
                                    Text(IOSDisplay.outcome(step.outcome))
                                }
                            }
                        }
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
