import Foundation
import Observation

/// The state of the 诊断 section under the decision chain of the 连接 inspectors (DG1). It is the state of one row: the inspector
/// clears it when the row changes, and an answer for an older request is dropped.
@MainActor @Observable
final class DiagnosisModel {
    enum Phase: Equatable {
        case idle
        case running
        case done([DiagnosisRow])
        /// The extension did not answer or cannot diagnose (an older one).
        case failed
    }

    private(set) var phase = Phase.idle
    private var generation = 0

    var isRunning: Bool { phase == .running }
    /// A result (or its failure) is shown.
    var hasOutcome: Bool {
        switch phase {
        case .done, .failed: return true
        case .idle, .running: return false
        }
    }

    func clear() {
        generation += 1
        phase = .idle
    }

    /// Asks the extension to go to the destination once. A problem the app already knows (the Wi-Fi wants a login, no network) is
    /// the answer by itself and nothing is sent: a probe would only fail the same way.
    func run(request: RoutePreviewRequest, network: ExtensionNetworkState?, blockedHelp: @escaping (DiagnosisResult) -> String?,
             send: @escaping (RoutePreviewRequest) async -> DiagnosisResult?) {
        generation += 1
        let mine = generation
        if let known = DiagnosisPresentation.networkRow(network) {
            phase = .done([known])
            return
        }
        phase = .running
        Task {
            let result = await send(request)
            guard mine == generation else { return }
            phase = result.map { .done(DiagnosisPresentation.rows(for: $0, blockedHelp: blockedHelp($0))) } ?? .failed
        }
    }
}

extension ConnectionRow {
    /// What 诊断 asks for a real flow: the same app, host and port. nil for UDP and QUIC (not diagnosed), for an app the extension
    /// could not name (the diagnosis would be of another app), and for a flow without a destination.
    var diagnosisRequest: RoutePreviewRequest? {
        guard !isUDP, app.kind != .unknown, app.pathPattern == nil, let (endpointHost, port) = Self.split(endpoint: record.remoteEndpoint) else { return nil }
        let host = ruleHost ?? endpointHost
        let request = RoutePreviewRequest(host: host, port: port, network: RoutePreviewNetwork.tcp.rawValue,
                                          identity: PreviewApps.requestIdentity(app))
        return request.isValid ? request : nil
    }

    /// `host:port` or `[v6]:port` of the flow log's remote endpoint.
    static func split(endpoint: String?) -> (host: String, port: UInt16)? {
        guard let endpoint, let colon = endpoint.lastIndex(of: ":"), let port = UInt16(endpoint[endpoint.index(after: colon)...]), port > 0 else { return nil }
        var host = String(endpoint[..<colon])
        if host.hasPrefix("["), host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
        return host.isEmpty ? nil : (host, port)
    }
}
