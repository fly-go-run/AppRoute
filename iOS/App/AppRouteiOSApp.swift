import SwiftUI

#if !APPROUTE_MODULE_DEVICE_TEST
@main
#endif
struct AppRouteiOSApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @State private var manager = IOSProxyManager()
    @State private var importPassword = ""
    @State private var importPasswordError: String? = nil
    @State private var isUnlockingImport = false
    @State private var pendingImportSuccessAfterDismiss = false
    #if APPROUTE_REVIEW_DEMO
    @State private var selectedTab: AppTab = IOSDemoLaunch.tab ?? .overview
    #else
    @State private var selectedTab: AppTab = .overview
    #endif
    /// 概览's add buttons: switch to 节点 and open that form there.
    @State private var nodesAddRequest: IOSAddAction? = nil

    #if DEBUG && APPROUTE_ROUTE_CHECK
    @State private var checkedRoutes = false
    #endif

    var body: some Scene {
        WindowGroup {
            // Icons match the Mac sidebar (`Page.symbol`); 设置 is the system gear.
            TabView(selection: $selectedTab) {
                OverviewTabView(
                    manager: manager,
                    showNodes: { selectedTab = .nodes },
                    add: { add in
                        nodesAddRequest = add
                        selectedTab = .nodes
                    }
                )
                .tabItem { Label("概览", systemImage: "chart.bar.xaxis") }
                .tag(AppTab.overview)

                NodesTabView(manager: manager, addRequest: $nodesAddRequest)
                    .tabItem { Label("节点", systemImage: "globe") }
                    .tag(AppTab.nodes)

                ConnectionsTabView(manager: manager)
                    .tabItem { Label("连接", systemImage: "arrow.left.arrow.right") }
                    .tag(AppTab.connections)

                SettingsTabView(manager: manager)
                    .tabItem { Label("设置", systemImage: "gearshape") }
                    .tag(AppTab.settings)
            }
            #if DEBUG && APPROUTE_ROUTE_CHECK
            .task { await checkRoutes() }
            #endif
            .onChange(of: selectedTab) { _, tab in
                #if APPROUTE_REVIEW_DEMO
                // The review demo's state is synthetic: never let the tunnel's real status or polling replace it.
                guard !IOSDemoLaunch.isActive else { return }
                #endif
                manager.setActiveTab(tab)
            }
            .onChange(of: scenePhase) { _, newPhase in
                #if APPROUTE_REVIEW_DEMO
                guard !IOSDemoLaunch.isActive else { return }
                #endif
                manager.setSceneActive(newPhase == .active)
            }
            .onOpenURL { url in
                manager.handleIncomingURL(url)
            }
            .sheet(
                isPresented: $manager.pendingImportNeedsPassword,
                onDismiss: {
                    importPassword = ""
                    importPasswordError = nil
                    isUnlockingImport = false
                    manager.pendingImportEnvelope = nil
                    if pendingImportSuccessAfterDismiss {
                        pendingImportSuccessAfterDismiss = false
                        manager.importAlertMessage = "已导入配置"
                    }
                }
            ) {
                NavigationStack {
                    Form {
                        Section {
                            SecureField("密码", text: $importPassword)
                                .textContentType(.password)
                                .disabled(isUnlockingImport)
                        } footer: {
                            Text("导入含节点的配置会覆盖本机的节点修改。")
                            if isUnlockingImport {
                                HStack(spacing: 8) {
                                    ProgressView().controlSize(.small)
                                    Text("正在解密…")
                                }
                            } else if let importPasswordError {
                                Text(importPasswordError)
                                    .foregroundStyle(.red)
                            }
                        }
                    }
                    .navigationTitle("配置密码")
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("取消") {
                                manager.pendingImportNeedsPassword = false
                            }
                            .disabled(isUnlockingImport)
                        }
                        ToolbarItem(placement: .confirmationAction) {
                            Button("导入") {
                                let pw = importPassword
                                isUnlockingImport = true
                                importPasswordError = nil
                                Task {
                                    if let err = await manager.confirmEncryptedImport(password: pw) {
                                        importPasswordError = err
                                        isUnlockingImport = false
                                    } else {
                                        importPassword = ""
                                        pendingImportSuccessAfterDismiss = true
                                        isUnlockingImport = false
                                    }
                                }
                            }
                            .disabled(importPassword.isEmpty || isUnlockingImport)
                        }
                    }
                }
                .presentationDetents([.medium])
            }
            .alert(
                "导入配置",
                isPresented: Binding(
                    get: { manager.pendingPlainImport != nil },
                    set: { if !$0 { manager.cancelPlainImport() } }
                )
            ) {
                Button("取消", role: .cancel) { manager.cancelPlainImport() }
                Button("导入") { manager.confirmPlainImport() }
            } message: {
                if let doc = manager.pendingPlainImport {
                    Text(doc.includesSecrets
                         ? "将用导入文件中的节点、订阅和规则替换当前配置，覆盖已编辑的节点。"
                         : "将更新分流规则与规则集，并保留本机已有的节点与订阅。")
                }
            }
            .alert(
                "导入链接",
                isPresented: Binding(
                    get: { manager.pendingLinkImport != nil },
                    set: { if !$0 { manager.cancelLinkImport() } }
                )
            ) {
                Button("取消", role: .cancel) { manager.cancelLinkImport() }
                Button("添加") { manager.confirmLinkImport() }
            } message: {
                if let link = manager.pendingLinkImport {
                    switch link {
                    case .nodes:
                        Text("确认添加此分享链接中的节点？")
                    case .subscription(_, let name):
                        Text("确认添加订阅「\(name ?? "订阅")」？")
                    }
                }
            }
            .alert(
                manager.importAlertMessage ?? "",
                isPresented: Binding(
                    get: { manager.importAlertMessage != nil },
                    set: { if !$0 { manager.importAlertMessage = nil } }
                )
            ) {
                Button("好", role: .cancel) { manager.importAlertMessage = nil }
            }
        }
    }

    #if DEBUG && APPROUTE_ROUTE_CHECK
    // Development launch only. The device runner requests restore only when
    // the user's existing VPN was running immediately before a signed update.
    @MainActor private func checkRoutes() async {
        let env = ProcessInfo.processInfo.environment
        guard let mode = env["APPROUTE_ROUTE_CHECK"], ["preview", "restore", "recover"].contains(mode),
              !checkedRoutes else { return }
        checkedRoutes = true
        await manager.loadTunnelManager()
        let urlRoot = IOSAppGroup.appLogURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: urlRoot, withIntermediateDirectories: true)
        try? String(Date().timeIntervalSince1970 + 330).write(to:urlRoot.appendingPathComponent("sample-until"),atomically:true,encoding:.utf8)
        if manager.vpnStatus == .disconnected, mode == "recover" || (mode == "restore" && manager.state.vpnWantedOn) {
            await manager.startVPN()
        }
        for _ in 0..<80 where !manager.isRunning {
            try? await Task.sleep(for: .milliseconds(250))
        }
        var result = ["running": manager.isRunning ? 1 : 0,
                      "mode": manager.state.outboundMode == .rule ? 0 : manager.state.outboundMode == .direct ? 1 : 2,
                      "fakeIP": manager.state.tuning.fakeIP ? 1 : 0]
        if manager.isRunning {
            let suffixes = ["douyinpic.com", "byteimg.com", "pstatp.com", "douyincdn.com"]
            let outcomes = ["direct", "proxy", "reject", "strict-direct", "udp-unsupported"]
            await manager.refreshTrafficAndConnections()
            for (i, suffix) in suffixes.enumerated() {
                let live = manager.liveConnections.filter {
                    let host = $0.metadata.host.lowercased()
                    return host == suffix || host.hasSuffix("." + suffix)
                }
                result["live\(i)"] = live.count
                result["direct\(i)"] = live.filter { $0.chains.first == "DIRECT" }.count
                result["data\(i)"] = live.filter { $0.download > 0 }.count
                let host = live.first?.metadata.host ?? "p3." + suffix
                for proto in ["tcp", "udp"] {
                    if case .success(let route) = await manager.previewRoute(host: host, port: 443, network: proto) {
                        result["\(proto)\(i)"] = outcomes.firstIndex(of: route.outcome) ?? -1
                    }
                }
            }
            await manager.refreshCoreStatusAndRuntime()
        }
        // No hostnames, URLs, IP addresses or credentials in the result.
        let url = URL.cachesDirectory.appendingPathComponent("route-check.json")
        try? JSONEncoder().encode(result).write(to: url, options: [.atomic, .completeFileProtection])
    }
    #endif
}

enum AppTab: Hashable {
    case overview, nodes, connections, settings
}
