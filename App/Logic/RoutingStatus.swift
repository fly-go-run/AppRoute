import Foundation

/// Where the proxy configuration stands, without NetworkExtension types so it can be tested.
enum RunPhase: Equatable, Sendable {
    case stopped, starting, running, reconnecting, stopping
}

/// The sidebar's 开关 and the lines under it, and the rule for confirming a stop.
enum RoutingStatus {
    struct Lines: Equatable {
        var title: String
        /// While the core is not running.
        var note: String?
        /// Why, when the extension gave a reason (the core's redacted start error).
        var help: String?

        init(title: String, note: String? = nil, help: String? = nil) {
            self.title = title
            self.note = note
            self.help = help
        }
    }

    /// The second line while the core is preparing or down: apps without strict mode go direct meanwhile.
    static let directNote = String(localized: "其他应用现在是直连")

    /// The status word while everything runs.
    static let runningTitle = String(localized: "运行中")

    /// The status word while the switch is off.
    static let stoppedTitle = String(localized: "已停止")

    /// Shown instead of 运行中 while the extension runs but its core does not.
    static let coreDownTitle = String(localized: "内核未运行")

    /// In its place when the core found no node to run on: what to fix, not only that it is down.
    static let noUsableNodeTitle = String(localized: "没有可用的节点")

    /// A title that says Rabbo is on its way somewhere (not a state it stays in).
    static func isTransitional(_ title: String) -> Bool {
        [String(localized: "正在启动…"), String(localized: "正在停止…"), String(localized: "正在重连…"), String(localized: "正在准备内核…")].contains(title)
    }

    /// The 开关 is on while Rabbo runs or is on its way.
    static func isOn(phase: RunPhase) -> Bool {
        switch phase {
        case .starting, .running, .reconnecting: return true
        case .stopped, .stopping: return false
        }
    }

    /// What the 开关 shows: where the owner just put it while the slow work runs, otherwise the real phase.
    /// `intent` is nil when nothing was asked (or the request has finished or failed).
    static func isOn(phase: RunPhase, intent: Bool?) -> Bool { intent ?? isOn(phase: phase) }

    /// The status word stays honest about the phase (运行中 only once it runs); a request that the phase has not reached
    /// yet shows as the transition it is.
    static func lines(phase: RunPhase, intent: Bool?, runtime: ExtensionRuntimeStatus? = nil) -> Lines {
        switch intent {
        case true? where !isOn(phase: phase): return Lines(title: String(localized: "正在启动…"))
        case false? where isOn(phase: phase): return Lines(title: String(localized: "正在停止…"))
        default: return lines(phase: phase, runtime: runtime)
        }
    }

    /// `runtime` is what the extension last said about itself (nil: unknown, so nothing beyond the connection is claimed).
    static func lines(phase: RunPhase, runtime: ExtensionRuntimeStatus? = nil) -> Lines {
        switch phase {
        case .stopped: return Lines(title: stoppedTitle)
        case .starting: return Lines(title: String(localized: "正在启动…"))
        case .reconnecting: return Lines(title: String(localized: "正在重连…"))
        case .stopping: return Lines(title: String(localized: "正在停止…"))
        case .running:
            if runtime?.coreStarting == true {
                return Lines(title: String(localized: "正在准备内核…"), note: directNote, help: runtime?.coreError)
            }
            if let runtime, !runtime.coreRunning {
                let lacksNodes = [ExtensionRuntimeStatus.noUsableNode, ExtensionRuntimeStatus.subscriptionUnavailable].contains(runtime.coreError)
                return Lines(title: lacksNodes ? noUsableNodeTitle : coreDownTitle, note: directNote, help: runtime.coreError)
            }
            return Lines(title: runningTitle)
        }
    }

    /// 重试 is offered where a core failure is shown: the extension runs, the core is down
    /// and not on its way up (a preparing core must not get a second start).
    static func canRetryCore(phase: RunPhase, runtime: ExtensionRuntimeStatus?) -> Bool {
        guard phase == .running, let runtime else { return false }
        return !runtime.coreRunning && runtime.coreStarting != true
    }
}
