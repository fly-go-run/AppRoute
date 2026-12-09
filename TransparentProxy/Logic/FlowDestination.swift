import Foundation
import Network

/// What the extension hands the core as a TCP flow's destination: the resolver IP for DNS, otherwise the hostname the
/// app used, else the remote IP (IN1 adds the address the system resolved for that name).
enum FlowDestination {
    struct Value: Equatable {
        var host: String
        var port: UInt16
        /// The remote endpoint's IP when the app connected by name: what macOS resolved, including a supplemental resolver's answer
        /// the core's own lookups never see. The core dials it only for an intranet DIRECT connection. nil when the app connected by IP.
        var systemAddress: String?
    }

    /// UDP reports one hostname for the initial endpoint, even if later datagrams use another peer.
    static func udpHint(hostname: String?, endpoint: NWEndpoint) -> Value? {
        guard case let .hostPort(host, port) = endpoint, let hostname, !hostname.isEmpty,
              case .name = NWEndpoint.Host(hostname) else { return nil }
        let value = make(hostname: hostname, endpoint: host, port: port.rawValue)
        return value.systemAddress == nil ? nil : value
    }

    static func make(hostname: String?, endpoint host: NWEndpoint.Host, port: UInt16) -> Value {
        // For TCP DNS macOS can report the query name as remoteHostname; the connection still targets the resolver.
        if port == 53 {
            switch host {
            case .ipv4, .ipv6: return Value(host: "\(host)", port: port, systemAddress: nil)
            default: break
            }
        }
        guard let name = hostname, !name.isEmpty else { return Value(host: "\(host)", port: port, systemAddress: nil) }
        switch host {
        case .ipv4, .ipv6: return Value(host: name, port: port, systemAddress: "\(host)")
        case .name: return Value(host: name, port: port, systemAddress: nil)
        @unknown default: return Value(host: name, port: port, systemAddress: nil)
        }
    }
}
