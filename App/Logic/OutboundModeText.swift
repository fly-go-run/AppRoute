import Foundation

extension OutboundMode {
    /// The segment label in the mode control.
    var title: String {
        switch self {
        case .rule: "规则"
        case .global: "全局"
        case .direct: "直连"
        }
    }

    /// `.help` of the mode control, wherever it appears.
    static let controlHelp = "出站模式：只影响跟随默认的应用"
}
