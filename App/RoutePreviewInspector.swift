import SwiftUI

/// The state of the route preview shown in the 连接 inspector (RT1): the destination, the three controls and the last answer. A
/// changed control reruns at once; an answer for an older request is dropped.
@MainActor @Observable
final class RoutePreviewModel {
    enum Phase: Equatable {
        case loading
        case done(RoutePreviewResult)
        /// The extension did not answer or cannot preview (an older one).
        case failed
    }

    var host = ""
    var port: UInt16 = 443
    var network = RoutePreviewNetwork.tcp
    var appID = PreviewApps.otherID
    private(set) var phase = Phase.loading
    private var generation = 0

    func begin(host: String, port: UInt16, network: RoutePreviewNetwork, appID: String) {
        self.host = host
        self.port = port
        self.network = network
        self.appID = appID
    }

    /// Asks again with the current controls; the answer of the one before is dropped at once.
    func run(options: [PreviewApp], send: @escaping (RoutePreviewRequest) async -> RoutePreviewResult?) {
        generation += 1
        let mine = generation
        let app = options.first { $0.id == appID } ?? PreviewApps.other
        let request = RoutePreviewChain.request(host: host, port: port, network: network, app: app)
        // Never the previous answer under the new controls: a strict or blocked app must not flash as 直连 while the question is open.
        phase = .loading
        Task {
            let result = await send(request)
            guard mine == generation else { return }
            phase = result.map(Phase.done) ?? .failed
        }
    }
}

/// The inspector for a preview: the host with the 试算 tag, the three controls, and the decision chain a real flow of that app would
/// show. No traffic, time or connection sections: nothing was connected.
struct RoutePreviewInspector: View {
    @Bindable var model: RoutePreviewModel
    let options: [PreviewApp]
    let rerun: () -> Void
    let onAddRule: (String) -> Void

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    @Environment(NavigationModel.self) private var nav
    @State private var portText = ""
    @FocusState private var portFocused: Bool
    @State private var diagnosis = DiagnosisModel()
    /// A port committed by 诊断 reruns the preview, whose start clears a diagnosis; the one that committed it stays.
    @State private var keepsDiagnosisOnRerun = false

    private static let limitsHelp = String(localized: "按域名试算，解析到本地网络的实际连接会直连\n自动选择组显示当前的成员")

    var body: some View {
        ScrollViewReader { scroller in
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                title.padding(.bottom, 12)
                InspectorField(String(localized: "应用|one", defaultValue: "应用")) {
                    Picker(String(localized: "应用|one", defaultValue: "应用"), selection: $model.appID) {
                        ForEach(options) { Text($0.name).tag($0.id) }
                    }
                    .labelsHidden()
                    .pickerStyle(.menu)
                    .fixedSize()
                }
                InspectorField(String(localized: "端口")) {
                    TextField("端口", text: $portText)
                        .labelsHidden()
                        .multilineTextAlignment(.trailing)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 72)
                        .focused($portFocused)
                        .onSubmit { commitPort() }
                }
                InspectorField(String(localized: "协议")) {
                    NeutralSegmentedControl(segments: RoutePreviewNetwork.allCases.map { .init(value: $0, label: $0.label) },
                                            selection: $model.network, accessibilityLabel: String(localized: "协议"), fillsWidth: false)
                }
                InspectorBlock(String(localized: "路径")) {
                    switch model.phase {
                    case .loading:
                        ProgressView().controlSize(.small).frame(maxWidth: .infinity, alignment: .center).padding(.vertical, 8)
                    case let .done(result):
                        if let label = controller.configuration.moduleLabel(for: result.moduleSource) {
                            Label(label, systemImage: "square.stack.3d.up").font(.callout)
                        }
                        DecisionChainView(steps: chain(for: result).steps, appKind: app.identity?.kind ?? .unknown, omitsApp: true)
                    case .failed:
                        Text("无法试算").foregroundStyle(.secondary).padding(.vertical, 4)
                    }
                }
                DiagnosisSection(model: diagnosis)
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        // A run starting or ending brings its section into view: it sits below the chain.
        .onChange(of: diagnosis.phase) { withAnimation { scroller.scrollTo(DiagnosisSection.anchor, anchor: .bottom) } }
        }
        .safeAreaInset(edge: .bottom, spacing: 0) { actions }
        .onAppear { portText = String(model.port) }
        .onChange(of: model.appID) { rerun() }
        .onChange(of: model.network) { rerun() }
        .onChange(of: model.port) { portText = String(model.port) }
        .onChange(of: portFocused) { if !portFocused { commitPort() } }
        // Design review: `--diagnose` runs 诊断 once the preview has answered.
        .task {
            guard LaunchOptions.diagnose else { return }
            try? await Task.sleep(for: .milliseconds(900))
            runDiagnosis()
        }
        // A new question (any control, the 试算 button again, another host) leaves the old diagnosis behind.
        .onChange(of: model.phase) {
            guard model.phase == .loading else { return }
            if keepsDiagnosisOnRerun { keepsDiagnosisOnRerun = false } else { diagnosis.clear() }
        }
    }

    /// The same bar as a real connection's inspector: the policy of the chosen app, and a rule for the host.
    @ViewBuilder private var actions: some View {
        let policies = controller.configuration.policies
        let match = app.identity.flatMap { AppList.policyMatch(for: $0, in: policies) }.flatMap { AppList.isExpressible($0) ? $0 : nil }
        let canAddRule = !UserRules.scopes(for: model.host).isEmpty && controller.canEditPolicies
        // 诊断 needs the core to answer and a TCP question (UDP is not diagnosed).
        let canDiagnose = controller.isCoreServing && model.network == .tcp
        if match != nil || canAddRule || canDiagnose {
            InspectorActionBar {
                if canDiagnose {
                    DiagnoseButton(model: diagnosis, action: runDiagnosis)
                }
            } more: {
                if let match {
                    Button("更改策略…") { nav.showApp(id: AppList.id(for: match)) }
                        .help("更改 \(app.name) 的策略")
                }
                if canAddRule {
                    Button("添加规则…") { onAddRule(model.host) }
                        .help("为 \(model.host) 添加规则")
                }
            }
        }
    }

    /// Goes to the previewed destination once as the chosen app. The reason a closed route is closed is read from the chain of the route
    /// the diagnosis decided.
    func runDiagnosis() {
        // The port being typed counts: a button does not take focus from the field, so it was not committed yet. Its rerun only
        // starts a start-of-loading clear when the preview was not loading already.
        let reruns = model.phase != .loading
        if commitPort() && reruns { keepsDiagnosisOnRerun = true }
        let request = RoutePreviewChain.request(host: model.host, port: model.port, network: model.network, app: app)
        let (host, port, app) = (model.host, model.port, app)
        let policies = controller.configuration.policies, chains = controller.chainEntries
        let problems = nodes.chainNotes.compactMapValues { $0.isProblem ? $0.text : nil }
        diagnosis.run(request: request, network: controller.runtimeStatus?.network, blockedHelp: { result in
            DiagnosisPresentation.blockedHelp(in: RoutePreviewChain.make(host: host, port: port, network: .tcp, app: app, result: result.preview,
                                                                         policies: policies, configuredChains: chains, entryProblems: problems))
        }, send: { [controller] in await controller.diagnose($0) })
    }

    private var app: PreviewApp { options.first { $0.id == model.appID } ?? PreviewApps.other }

    private var title: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(model.host)
                .font(.system(size: 15, weight: .semibold))
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
                .help(model.host)
                .layoutPriority(1)
            // The tag of the 节点 page's group type: a small grey capsule.
            Text("试算").font(.subheadline).foregroundStyle(.secondary)
                .padding(.horizontal, 8).padding(.vertical, 1)
                .background(.quaternary, in: Capsule())
                .fixedSize()
                .help(Self.limitsHelp)
        }
    }

    private func chain(for result: RoutePreviewResult) -> DecisionChain {
        RoutePreviewChain.make(host: model.host, port: model.port, network: model.network, app: app, result: result,
                               policies: controller.configuration.policies, configuredChains: controller.chainEntries,
                               entryProblems: nodes.chainNotes.compactMapValues { $0.isProblem ? $0.text : nil })
    }

    /// A valid port reruns; anything else goes back to the port in use. True when the port changed.
    @discardableResult
    private func commitPort() -> Bool {
        guard let value = RoutePreviewQuery.port(fromField: portText) else {
            portText = String(model.port)
            return false
        }
        portText = String(value)
        guard value != model.port else { return false }
        model.port = value
        rerun()
        return true
    }
}
