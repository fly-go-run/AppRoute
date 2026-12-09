import SwiftUI

/// 质量 (LR2): on-demand stability and download speed measured through the node itself, in the node's inspector.
/// Shown only while the core serves; nothing runs automatically.
struct NodeQualitySection: View {
    let node: String

    @EnvironmentObject private var controller: ProxyController
    @EnvironmentObject private var nodes: NodeStore
    @Environment(\.pageIsActive) private var pageIsActive

    var body: some View {
        if controller.isCoreServing(visible: pageIsActive), nodes.isListed(node) {
            let quality = nodes.quality(of: node)
            let testing = nodes.testingQualities.contains(node)
            Section {
                if let quality {
                    if let speed = quality.downloadSpeedText {
                        LabeledContent("下载速度") {
                            Text(speed).monospacedDigit().help(quality.downloadHelp)
                        }
                    } else if quality.succeeded > 0 {
                        LabeledContent("下载速度") {
                            Text("无法测速").foregroundStyle(.secondary).help(quality.downloadHelp)
                        }
                    }
                    if let delay = quality.medianDelayState {
                        LabeledContent("延迟中位数") {
                            DelayText(state: delay).help(quality.medianDelayHelp)
                        }
                    }
                    if let jitter = quality.jitterText {
                        LabeledContent("抖动") {
                            Text(jitter).monospacedDigit().help("相邻响应延迟的平均变化")
                        }
                    }
                    if quality.attempts > 0 {
                        LabeledContent("丢包") {
                            Text(quality.lossText).monospacedDigit().help(quality.lossHelp)
                        }
                    }
                } else {
                    LabeledContent("质量") {
                        if testing {
                            ProgressView().controlSize(.small)
                        } else {
                            Button("检测", action: run).controlSize(.small)
                        }
                    }
                }
            } header: {
                Text("质量")
            } footer: {
                footer(quality: quality, testing: testing)
            }
        }
    }

    @ViewBuilder private func footer(quality: NodeQuality?, testing: Bool) -> some View {
        let failed = nodes.failedQualities.contains(node)
        if quality != nil || failed {
            HStack {
                if failed {
                    Text("无法检测")
                } else if let quality {
                    Text("检测时间 \(MeasuredText.format(quality.measuredDate))")
                }
                Spacer()
                if quality != nil {
                    Button("重新检测", action: run).controlSize(.small).disabled(testing)
                }
            }
        }
    }

    private func run() {
        let api = controller.controllerAPI
        Task { await nodes.testQuality(of: node, api: api) }
    }
}
