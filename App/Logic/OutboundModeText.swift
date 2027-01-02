import Foundation

extension OutboundMode {
    /// The segment label in the mode control.
    var title: String {
        switch self {
        case .rule: String(localized: "规则")
        case .global: String(localized: "全局")
        case .direct: String(localized: "直连")
        }
    }

    /// `.help` of the mode control, wherever it appears.
    static let controlHelp = String(localized: "出站模式：只影响跟随默认的应用")
}
