import SwiftUI

@main
struct AppRouteiOSApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @State private var manager = IOSProxyManager()
    @State private var importPassword = ""
    @State private var importPasswordError: String? = nil
    @State private var isUnlockingImport = false
    @State private var pendingImportSuccessAfterDismiss = false
    @State private var selectedTab: AppTab = .overview

    var body: some Scene {
        WindowGroup {
            TabView(selection: $selectedTab) {
                OverviewTabView(manager: manager, showNodes: { selectedTab = .nodes })
                    .tabItem { Label("概览", systemImage: "dot.radiowaves.left.and.right") }
                    .tag(AppTab.overview)

                NodesTabView(manager: manager)
                    .tabItem { Label("节点", systemImage: "server.rack") }
                    .tag(AppTab.nodes)

                ConnectionsTabView(manager: manager)
                    .tabItem { Label("连接", systemImage: "arrow.left.arrow.right") }
                    .tag(AppTab.connections)

                SettingsTabView(manager: manager)
                    .tabItem { Label("设置", systemImage: "gearshape") }
                    .tag(AppTab.settings)
            }
            .onChange(of: selectedTab) { _, tab in
                manager.setActiveTab(tab)
            }
            .onChange(of: scenePhase) { _, newPhase in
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
                         ? "将用导入文件中的节点、订阅和规则替换当前配置。"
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
}

enum AppTab: Hashable {
    case overview, nodes, connections, settings
}
