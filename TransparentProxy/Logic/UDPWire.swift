import Foundation

/// A UDP endpoint as the core's datagram socket carries it: an IP (4 or 16 bytes) or a name, and a port.
struct UDPEndpoint: Hashable, Sendable {
    enum Host: Hashable, Sendable {
        case ipv4([UInt8])
        case ipv6([UInt8])
        case name(String)
    }

    var host: Host
    var port: UInt16
}

/// One datagram of an app flow: the peer it was sent to (app to core) or came from (core to app), and the payload.
struct UDPDatagram: Equatable, Sendable {
    var endpoint: UDPEndpoint
    var payload: Data
}

/// The message format of the socket pair behind `AppRouteCoreOpenUDP` (see `core/approutecore.h` and
/// `core/engine/udp.go`). Every message is one datagram:
///
/// - data: address type (1 IPv4, 3 domain, 4 IPv6), the address (4 bytes, 1 length byte and the name, 16 bytes), the
///   port (2 bytes, big endian), then the payload, which may be empty;
///   a link-local IPv6 address with its interface travels as a name, the literal `fe80::1%en0`, in both directions;
/// - close: byte 0 = 0, optionally followed by a reason byte (core to app: why the core ended the flow).
enum UDPWire {
    static let maxPayload = 65535
    /// The largest message: a 255-byte name, its length byte, the type byte, the port and a full payload.
    static let maxMessage = 1 + 1 + 255 + 2 + maxPayload

    /// Reason byte of a close message from the core.
    enum CloseReason: UInt8 {
        /// Ended without a fault (idle, core stopped).
        case normal = 0
        /// Refused by policy (UDP/443 whose policy is a proxy: the client should fall back to TCP).
        case refused = 1
        /// A strict flow whose policy resolves to DIRECT.
        case unreachable = 2
        case aborted = 3

        /// What the app that opened the flow sees; nil for a clean end.
        var flowCloseKind: FlowCloseKind? {
            switch self {
            case .normal: nil
            case .refused: .refused
            case .unreachable: .hostUnreachable
            case .aborted: .aborted
            }
        }
    }

    enum Message: Equatable, Sendable {
        case datagram(UDPDatagram)
        /// The core ended the flow; a missing reason reads as a clean end, an unknown one as an abort.
        case close(CloseReason)
    }

    /// The message that tells the core the app ended the flow.
    static let closeMessage = Data([0])
    static let abortMessage = Data([0, CloseReason.aborted.rawValue])

    /// nil when the payload is too large or a name does not fit (empty or over 255 bytes).
    static func encode(_ datagram: UDPDatagram) -> Data? {
        guard datagram.payload.count <= maxPayload, datagram.endpoint.port != 0 else { return nil }
        var out: Data
        switch datagram.endpoint.host {
        case let .ipv4(bytes):
            guard bytes.count == 4 else { return nil }
            out = Data(capacity: 7 + datagram.payload.count)
            out.append(1)
            out.append(contentsOf: bytes)
        case let .ipv6(bytes):
            guard bytes.count == 16 else { return nil }
            out = Data(capacity: 19 + datagram.payload.count)
            out.append(4)
            out.append(contentsOf: bytes)
        case let .name(name):
            let utf8 = name.utf8
            let nameLength = utf8.count
            guard nameLength > 0, nameLength <= 255 else { return nil }
            out = Data(capacity: 4 + nameLength + datagram.payload.count)
            out.append(3)
            out.append(UInt8(nameLength))
            out.append(contentsOf: utf8)
        }
        out.append(UInt8(datagram.endpoint.port >> 8))
        out.append(UInt8(datagram.endpoint.port & 0xFF))
        out.append(datagram.payload)
        return out
    }

    /// nil for a message that is not valid (too short, unknown address type, port 0).
    static func decode(_ bytes: UnsafeRawBufferPointer) -> Message? {
        guard let type = bytes.first else { return nil }
        if type == 0 {
            return .close(bytes.count > 1 ? CloseReason(rawValue: bytes[1]) ?? .aborted : .normal)
        }
        var offset = 1
        let host: UDPEndpoint.Host
        switch type {
        case 1:
            guard bytes.count >= offset + 4 + 2 else { return nil }
            host = .ipv4(Array(bytes[offset..<offset + 4]))
            offset += 4
        case 4:
            guard bytes.count >= offset + 16 + 2 else { return nil }
            host = .ipv6(Array(bytes[offset..<offset + 16]))
            offset += 16
        case 3:
            guard bytes.count >= offset + 1 else { return nil }
            let length = Int(bytes[offset])
            guard length > 0, bytes.count >= offset + 1 + length + 2 else { return nil }
            host = .name(String(decoding: bytes[offset + 1..<offset + 1 + length], as: UTF8.self))
            offset += 1 + length
        default:
            return nil
        }
        let port = UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
        guard port != 0 else { return nil }
        offset += 2
        return .datagram(UDPDatagram(endpoint: UDPEndpoint(host: host, port: port), payload: Data(bytes[offset...])))
    }
}
