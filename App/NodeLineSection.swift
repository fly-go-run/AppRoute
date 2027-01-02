import SwiftUI

/// 线路 and 途经 (LR1): which line the path from this network to the node's server takes, and the stations it went through, in the
/// node's inspector. Only while the core serves; 测速 asks the line of every node it tests, 检测 / 重新检测 measure this one again.
struct NodeLineSection: View {
    let node: String

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    @Environment(\.pageIsActive) private var pageIsActive

    private static let takeoverHelp = String(localized: "TCP 连接被本地网关应答，路由器可能在代理此节点")

    var body: some View {
        if controller.isCoreServing(visible: pageIsActive), nodes.isListed(node) {
            let line = nodes.line(of: node)
            let tracing = nodes.tracingLines.contains(node)
            Section {
                if let line {
                    LabeledContent("去程") {
                        Text(line.line.inAppLanguage).help(line.line == NodeLine.takeover ? Self.takeoverHelp : String(localized: "从当前网络到服务器的去程"))
                    }
                    if let rtt = line.rtt { LabeledContent("往返", value: "\(rtt) ms").monospacedDigit() }
                } else {
                    LabeledContent("去程") {
                        if tracing {
                            ProgressView().controlSize(.small)
                        } else {
                            Button("检测", action: detect).controlSize(.small)
                        }
                    }
                }
            } header: {
                Text("线路")
            } footer: {
                footer(line: line, tracing: tracing)
            }
            if let line, !line.passedStations.isEmpty {
                Section {
                    ForEach(Array(line.passedStations.enumerated()), id: \.offset) { _, station in
                        LabeledContent {
                            if let text = line.rttText(of: station) { Text(text).monospacedDigit() }
                        } label: {
                            Text(station.name.inAppLanguage)
                        }
                        .help(station.hopsHelp)
                    }
                } header: {
                    Text("途经")
                }
            }
        }
    }

    @ViewBuilder private func footer(line: NodeLine?, tracing: Bool) -> some View {
        let failed = nodes.failedLines.contains(node)
        if line != nil || failed {
            HStack {
                if failed {
                    Text("无法检测")
                } else if let line {
                    Text("检测时间 \(MeasuredText.format(line.measuredDate))")
                }
                Spacer()
                if line != nil { Button("重新检测", action: detect).controlSize(.small).disabled(tracing) }
            }
        }
    }

    private func detect() {
        let api = controller.controllerAPI
        Task { await nodes.detectLine(of: node, api: api) }
    }
}
