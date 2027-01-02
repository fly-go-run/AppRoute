import Foundation

/// Validation and shell-export helper for the optional loopback HTTP/SOCKS5 mixed proxy port.
enum MixedProxy {
    static let validPortRange = 1024...65535

    enum ValidationError: Error, Equatable {
        case invalidRange
        case conflictsWithController

        var message: String {
            switch self {
            case .invalidRange: return String(localized: "端口需在 1024–65535 之间")
            case .conflictsWithController: return String(localized: "不能与控制端口 \(String(CoreDefaults.controllerPort)) 相同")
            }
        }
    }

    static func validatePort(_ raw: String, controllerPort: Int = CoreDefaults.controllerPort) -> Result<Int, ValidationError> {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let port = Int(trimmed), validPortRange.contains(port) else {
            return .failure(.invalidRange)
        }
        if port == controllerPort {
            return .failure(.conflictsWithController)
        }
        return .success(port)
    }

    static func shellCommand(port: Int) -> String {
        "export https_proxy=http://127.0.0.1:\(port) http_proxy=http://127.0.0.1:\(port) all_proxy=socks5://127.0.0.1:\(port)"
    }
}
