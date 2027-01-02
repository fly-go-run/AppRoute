import Foundation
import SystemExtensions

/// What an activation request's failure means to the owner.
enum ExtensionActivationError {
    enum Outcome: Equatable {
        /// The request was cancelled (superseded, or the owner dismissed it): not a failure.
        case canceled
        case failed(String)
    }

    static func classify(_ error: Error) -> Outcome {
        let ns = error as NSError
        guard ns.domain == OSSystemExtensionErrorDomain, let code = OSSystemExtensionError.Code(rawValue: ns.code) else {
            return .failed(error.localizedDescription)
        }
        switch code {
        case .requestCanceled: return .canceled
        case .unsupportedParentBundleLocation: return .failed(String(localized: "Rabbo 需要放在「应用程序」文件夹中"))
        case .forbiddenBySystemPolicy: return .failed(String(localized: "系统策略禁止安装系统扩展"))
        default: return .failed(error.localizedDescription)
        }
    }
}
