import Foundation
import Network
import NetworkExtension

/// `UDPFlowTransport` over a real `NEAppProxyUDPFlow`. Each datagram carries its own endpoint: the one the app sent it to
/// (read) and the one it appears to come from (write), so a reply is attributed to the destination that sent it, not to
/// the flow's first endpoint.
final class NEUDPFlowTransport: UDPFlowTransport, @unchecked Sendable {
    typealias ReadDatagrams = (@escaping ([(Data, NWEndpoint)]?, Error?) -> Void) -> Void
    private let flow: NEAppProxyUDPFlow

    init(flow: NEAppProxyUDPFlow) { self.flow = flow }

    func open(_ completion: @escaping @Sendable (Error?) -> Void) {
        flow.open(withLocalFlowEndpoint: nil, completionHandler: completion)
    }

    func readDatagrams(_ completion: @escaping @Sendable ([UDPDatagram]?, Error?) -> Void) {
        Self.readDatagrams(using: flow.readDatagrams, completion: completion)
    }

    /// The platform read adapter, also exercised with scripted raw reads without a system-owned flow.
    static func readDatagrams(using read: ReadDatagrams,
                              completion: @escaping @Sendable ([UDPDatagram]?, Error?) -> Void) {
        read { pairs, error in
            // The system's empty array is EOF. Check before filtering: a nonempty batch whose endpoints cannot
            // be mapped is still an open flow, so its empty mapped batch must be read past by the pump.
            guard error == nil, let pairs, !pairs.isEmpty else {
                completion(nil, error)
                return
            }
            // A datagram whose endpoint is not host:port cannot be routed and is left out.
            completion(pairs.compactMap { payload, endpoint in
                Self.endpoint(endpoint).map { UDPDatagram(endpoint: $0, payload: payload) }
            }, nil)
        }
    }

    func writeDatagrams(_ datagrams: [UDPDatagram], _ completion: @escaping @Sendable (Error?) -> Void) {
        let pairs = datagrams.compactMap { datagram in
            Self.nwEndpoint(datagram.endpoint).map { (datagram.payload, $0) }
        }
        guard !pairs.isEmpty else {
            completion(nil)
            return
        }
        flow.writeDatagrams(pairs, completionHandler: completion)
    }

    func close(_ kind: FlowCloseKind?) {
        flow.closeReadWithError(kind?.flowError)
        flow.closeWriteWithError(kind?.flowError)
    }

    static func endpoint(_ endpoint: NWEndpoint) -> UDPEndpoint? {
        guard case let .hostPort(host, port) = endpoint else { return nil }
        switch host {
        case let .ipv4(address): return UDPEndpoint(host: .ipv4([UInt8](address.rawValue)), port: port.rawValue)
        case let .ipv6(address):
            // A link-local neighbour is only reachable on its interface (L1): the 16 bytes cannot carry the zone, so the
            // core gets the literal as a name, "fe80::1%en0".
            if address.isLinkLocal, let interface = address.interface, let plain = IPv6Address(address.rawValue) {
                return UDPEndpoint(host: .name("\(plain.debugDescription)%\(interface.name)"), port: port.rawValue)
            }
            return UDPEndpoint(host: .ipv6([UInt8](address.rawValue)), port: port.rawValue)
        case let .name(name, _): return UDPEndpoint(host: .name(name), port: port.rawValue)
        @unknown default: return nil
        }
    }

    static func nwEndpoint(_ endpoint: UDPEndpoint) -> NWEndpoint? {
        guard let port = NWEndpoint.Port(rawValue: endpoint.port) else { return nil }
        switch endpoint.host {
        case let .ipv4(bytes): return IPv4Address(Data(bytes)).map { .hostPort(host: .ipv4($0), port: port) }
        case let .ipv6(bytes): return IPv6Address(Data(bytes)).map { .hostPort(host: .ipv6($0), port: port) }
        case let .name(name):
            // The core reports a zoned link-local source as the literal it was given; the app expects the address back.
            if name.contains("%"), let address = IPv6Address(name), address.isLinkLocal, address.interface != nil {
                return .hostPort(host: .ipv6(address), port: port)
            }
            return .hostPort(host: .name(name, nil), port: port)
        }
    }
}
