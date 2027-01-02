import SwiftUI

/// The inspector of the 连接 page: why this connection went the way it did, as a vertical chain, with the details
/// below and the two things the owner can do about it.
struct ConnectionInspector: View {
    let row: ConnectionRow
    var repeated: [ConnectionRow] = []
    let onAddRule: (String) -> Void

    @Environment(NavigationModel.self) private var nav
    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    @Environment(\.openSettings) private var openSettings
    @State private var probe = DiagnosisModel()

    var body: some View {
        let claiming = AppList.claimingPolicy(for: row.app, in: controller.configuration.policies)
        let chain = row.chain(configuredChains: controller.chainEntries,
                              policyName: claiming?.displayName, policyPattern: claiming?.pathPattern,
                              entryProblems: nodes.chainNotes.compactMapValues { $0.isProblem ? $0.text : nil })
        // One fact once: the failing step already says 超时 or 被拒绝, so the diagnosis' sentence is that step's tooltip and
        // its 原因 row is left out; without such a step the row stays.
        let diagnosis = row.failureDiagnosis
        let failingStep = chain.steps.lastIndex { $0.tone == .error && $0.via != nil }
        let steps: [DecisionChain.Step] = {
            var steps = chain.steps
            if let diagnosis, diagnosis.causeIsKnown, let failingStep {
                let help = steps[failingStep].help
                steps[failingStep].help = help.map { $0.contains(diagnosis.reason) ? $0 : "\(diagnosis.reason)\n\($0)" } ?? diagnosis.reason
            }
            return steps
        }()
        let reasonIsInPath = diagnosis?.causeIsKnown == true && failingStep != nil
        ScrollViewReader { scroller in
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                // The destination is what the question is about; the chain right under it says why it went this way (taste §5:
                // what the owner came to ask is at the top), the facts follow.
                destination(chain)
                InspectorBlock(String(localized: "路径")) {
                    DecisionChainView(steps: steps, appKind: row.app.kind)
                }
                // Without a recorded cause the chain's 连接失败 says it all; only a flow the extension could not hand to the core
                // keeps the section, with the link to the status.
                // When the path's failing step already carries the reason, the block keeps only what the path lacks.
                if let diagnosis, diagnosis.causeIsKnown || row.record.handling == .failed,
                   !reasonIsInPath || diagnosis.guidance != nil || row.record.handling == .failed {
                    InspectorBlock(String(localized: "失败原因")) {
                        if !reasonIsInPath {
                            InspectorRow(String(localized: "阶段"), value: diagnosis.phase)
                            InspectorRow(String(localized: "原因"), value: diagnosis.reason).help(diagnosis.reason)
                            // A dial that took less than a millisecond has nothing to say.
                            if let elapsed = diagnosis.elapsedMs, elapsed > 0 {
                                InspectorRow(String(localized: "建立连接耗时"), value: String(localized: "\(String(elapsed)) 毫秒"))
                            }
                        }
                        if let guidance = diagnosis.guidance { Text(guidance).font(.callout).foregroundStyle(.secondary).padding(.vertical, 4) }
                        if row.record.handling == .failed {
                            Button("查看状态与导出诊断…") {
                                SettingsNavigation.shared.tab = .advanced
                                openSettings()
                            }
                            .padding(.top, 4)
                        }
                    }
                }
                if repeated.count > 1 {
                    InspectorBlock(String(localized: "重复失败")) {
                        InspectorRow(String(localized: "次数"), value: "\(repeated.count)")
                        if let earliest = repeated.last {
                            InspectorRow(String(localized: "首次"), value: StartText.format(earliest.timestamp))
                        }
                        InspectorRow(String(localized: "最近一次"), value: StartText.format(row.timestamp))
                    }
                }
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(chain.details) { detail in
                        // Every fact is a label with its value on the trailing side; a long value truncates in the middle and
                        // is whole in the tooltip.
                        InspectorRow(detail.label, value: detail.value)
                            .help(detail.help ?? "")
                            .contextMenu {
                                if let path = detail.path {
                                    Button("拷贝路径") {
                                        NSPasteboard.general.clearContents()
                                        NSPasteboard.general.setString(path, forType: .string)
                                    }
                                    Button("在访达中显示") {
                                        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
                                    }
                                }
                            }
                    }
                }
                .padding(.top, 12)
                DiagnosisSection(model: probe)
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        // A run starting or ending brings its section into view: it sits below the chain and the details.
        .onChange(of: probe.phase) { withAnimation { scroller.scrollTo(DiagnosisSection.anchor, anchor: .bottom) } }
        }
        .safeAreaInset(edge: .bottom, spacing: 0) { actions }
        // The answer belongs to the connection it was asked for.
        .onChange(of: row.id) { probe.clear() }
    }

    private func destination(_ chain: DecisionChain) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(chain.destination)
                    .font(.system(size: 15, weight: .semibold))
                    // The title is what the panel is about, hostname or IP alike.
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                    .help(chain.destination)
                    .layoutPriority(1)
                // The transport as the table's tag beside the host, not a clause in a sentence.
                Text(chain.transport).font(.subheadline).foregroundStyle(.secondary).fixedSize()
            }
            if let status = chain.status {
                Text(status).font(.subheadline).foregroundStyle(.secondary)
            }
        }
    }

    /// Asks for a diagnosis of this flow's app and destination. The reason a closed route is closed is read from the chain of the route
    /// the diagnosis decided now, not from the flow's own record, which may be from before a policy changed.
    private func runDiagnosis(_ request: RoutePreviewRequest) {
        let app = PreviewApp(id: row.app.key, name: row.app.name, identity: row.app)
        let policies = controller.configuration.policies, chains = controller.chainEntries
        let problems = nodes.chainNotes.compactMapValues { $0.isProblem ? $0.text : nil }
        probe.run(request: request, network: controller.runtimeStatus?.network, blockedHelp: { result in
            DiagnosisPresentation.blockedHelp(in: RoutePreviewChain.make(host: request.host, port: request.port, network: .tcp, app: app,
                                                                         result: result.preview, policies: policies,
                                                                         configuredChains: chains, entryProblems: problems))
        }, send: { [controller] in await controller.diagnose($0) })
    }

    /// One button row under the inspector, outside the form, like the bottom bar of an inspector in Finder or Xcode.
    @ViewBuilder private var actions: some View {
        let match = AppList.policyMatch(for: row.app, in: controller.configuration.policies).flatMap { AppList.isExpressible($0) ? $0 : nil }
        let host = row.ruleHost
        let canAddRule = host.map { !UserRules.scopes(for: $0).isEmpty } ?? false
        // 诊断 needs the core to answer (what cannot be used is not shown) and a TCP flow of a known app.
        let request = controller.isCoreServing ? row.diagnosisRequest : nil
        if match != nil || (canAddRule && controller.canEditPolicies) || request != nil {
            InspectorActionBar {
                if let request {
                    DiagnoseButton(model: probe) { runDiagnosis(request) }
                }
            } more: {
                // The chain names the app and the destination the host; the host is also the tooltip.
                if let match {
                    Button("更改策略…") { nav.showApp(id: AppList.id(for: match)) }
                        .help("更改 \(row.app.name) 的策略")
                }
                if canAddRule, let host, controller.canEditPolicies {
                    Button("添加规则…") { onAddRule(host) }
                        .help("为 \(host) 添加规则")
                }
            }
        }
    }
}

/// The nodes of the chain, one line each: a dot (the app's icon for the first), the name, and the grey word on the trailing
/// side that says how the flow got there. The last dot says how it ended (accent for where it went, red for an error). A
/// chained landing node has its entry on an indented line under it.
struct DecisionChainView: View {
    let steps: [DecisionChain.Step]
    let appKind: AppIdentity.Kind
    /// The route preview names its app in a control above the chain, so the chain starts at the first decision.
    var omitsApp = false

    private static let markerWidth: CGFloat = 16
    private static let lineColor = Color(nsColor: .tertiaryLabelColor)

    var body: some View {
        let steps = omitsApp ? steps.filter { !$0.isApp } : steps
        VStack(alignment: .leading, spacing: 0) {
            ForEach(steps) { step in
                row(step, isFirst: step.id == steps.first?.id, isLast: step.id == steps.last?.id)
                if let entry = step.entry { entryLine(entry) }
            }
        }
        .accessibilityElement(children: .contain)
    }

    private func row(_ step: DecisionChain.Step, isFirst: Bool, isLast: Bool) -> some View {
        HStack(spacing: 8) {
            marker(step)
            Text(step.name)
                .foregroundStyle(nameStyle(step.tone))
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
                .layoutPriority(1)
            Spacer(minLength: 8)
            if let via = step.via {
                Text(via).foregroundStyle(.secondary).lineLimit(1).fixedSize()
            }
        }
        .frame(minHeight: 26)
        .background(alignment: .leading) { connector(isFirst: isFirst, isLast: isLast && step.entry == nil) }
        .help(step.help ?? step.name)
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder private func marker(_ step: DecisionChain.Step) -> some View {
        Group {
            if step.isApp {
                AppIconView(kind: appKind, size: 16)
            } else {
                dot(step.tone)
            }
        }
        .frame(width: Self.markerWidth)
    }

    /// The line behind the markers: from the middle of a row to the middle of the next.
    private func connector(isFirst: Bool, isLast: Bool) -> some View {
        VStack(spacing: 0) {
            Rectangle().fill(Self.lineColor).frame(width: 1.5).opacity(isFirst ? 0 : 1)
            Rectangle().fill(Self.lineColor).frame(width: 1.5).opacity(isLast ? 0 : 1)
        }
        .frame(width: Self.markerWidth)
    }

    /// The entry of a chained node: under its landing node, indented to the names, with a short branch instead of a dot.
    private func entryLine(_ entry: DecisionChain.Entry) -> some View {
        HStack(spacing: 8) {
            Branch()
                .stroke(Self.lineColor, lineWidth: 1.5)
                .frame(width: Self.markerWidth, height: 22)
            Text(entry.name)
                .foregroundStyle(entry.isUnavailable ? .secondary : .primary)
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
                .layoutPriority(1)
            Spacer(minLength: 8)
            if entry.isUnavailable {
                StatusBadge(word: String(localized: "不可用"), help: entry.help ?? String(localized: "入口不可用"))
            } else {
                Text(DecisionChain.Entry.via).foregroundStyle(.secondary).fixedSize()
            }
        }
        .frame(minHeight: 22)
        .help(entry.help ?? entry.name)
        .accessibilityElement(children: .combine)
    }

    /// The tree branch of the entry line: down from the landing node's dot, then across to the name.
    private struct Branch: Shape {
        func path(in rect: CGRect) -> Path {
            var path = Path()
            path.move(to: CGPoint(x: rect.midX, y: rect.minY))
            path.addLine(to: CGPoint(x: rect.midX, y: rect.midY))
            path.addLine(to: CGPoint(x: rect.maxX, y: rect.midY))
            return path
        }
    }

    private func dot(_ tone: DecisionChain.Tone) -> some View {
        Circle()
            .fill(fill(tone))
            .overlay(Circle().strokeBorder(stroke(tone), lineWidth: 1.5))
            .frame(width: 10, height: 10)
    }

    private func fill(_ tone: DecisionChain.Tone) -> Color {
        switch tone {
        case .final: return .accentColor
        case .blocked: return .secondary
        // The failing step is a grey dot, like a block; the word says what failed.
        case .error: return .secondary
        case .normal, .dim: return Color(nsColor: .windowBackgroundColor)
        }
    }

    private func stroke(_ tone: DecisionChain.Tone) -> Color {
        switch tone {
        case .final: return .accentColor
        case .blocked: return .secondary
        case .error: return .secondary
        case .normal: return Color(nsColor: .tertiaryLabelColor)
        case .dim: return Color(nsColor: .quaternaryLabelColor)
        }
    }

    private func nameStyle(_ tone: DecisionChain.Tone) -> AnyShapeStyle {
        switch tone {
        case .dim, .blocked: return AnyShapeStyle(.secondary)
        case .normal, .final, .error: return AnyShapeStyle(.primary)
        }
    }
}


/// A calm surfaced block inside the inspectors (connection and route preview).
struct InspectorBlock<Content: View>: View {
    let title: String
    @ViewBuilder let content: Content

    init(_ title: String, @ViewBuilder content: () -> Content) {
        self.title = title
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionHeader(title, style: .column)
                .padding(.leading, 4)
            VStack(alignment: .leading, spacing: 4) {
                content
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .frame(maxWidth: .infinity, alignment: .leading)
            .surface()
        }
        .padding(.top, 12)
    }
}

/// One line of the flat inspectors: the label grey on the leading side, the value or control on the trailing side.
struct InspectorField<Value: View>: View {
    let label: String
    @ViewBuilder let value: Value

    init(_ label: String, @ViewBuilder value: () -> Value) {
        self.label = label
        self.value = value()
    }

    var body: some View {
        HStack(spacing: 8) {
            Text(label).foregroundStyle(.secondary).lineLimit(1).fixedSize()
            Spacer(minLength: 8)
            value
        }
        .font(.callout)
        .frame(minHeight: 26)
    }
}

/// One fact of the flat inspectors, as text.
struct InspectorRow: View {
    let label: String
    let value: String

    init(_ label: String, value: String) {
        self.label = label
        self.value = value
    }

    var body: some View {
        InspectorField(label) {
            Text(value).lineLimit(1).truncationMode(.middle).textSelection(.enabled).multilineTextAlignment(.trailing)
        }
    }
}
