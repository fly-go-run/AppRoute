import Foundation

/// The first question of a DNS message.
struct DNSQuestion: Equatable, Sendable {
    /// Lowercased, without the trailing dot ("" for the root).
    var name: String
    var type: UInt16
    var qclass: UInt16
}

enum DNSRecordType {
    static let a: UInt16 = 1
    static let aaaa: UInt16 = 28
    static let svcb: UInt16 = 64
    static let https: UInt16 = 65
}

enum DNSResponseCode {
    static let servfail: UInt8 = 2
    static let refused: UInt8 = 5
}

/// Just enough of the DNS wire format (RFC 1035) for the DNS proxy: read the question to decide, and write an error
/// response for a query the extension must not forward. Everything else, and every answer that is not an error, is
/// the core's or the upstream server's bytes, passed through untouched.
enum DNSMessage {
    static let headerLength = 12

    /// The question of a plain query (QR = 0, opcode QUERY, exactly one question); nil for anything else, so such a
    /// message is judged by what the caller does with an unreadable one (forward, or drop for a blocked app).
    static func question(of data: Data) -> DNSQuestion? {
        data.withUnsafeBytes { bytes -> DNSQuestion? in
            guard let end = questionEnd(in: bytes) else { return nil }
            var offset = headerLength
            var nameBytes: [UInt8] = []
            nameBytes.reserveCapacity(max(0, end - headerLength - 5))
            var asciiOnly = true
            while true {
                let length = Int(bytes[offset])
                offset += 1
                if length == 0 { break }
                if !nameBytes.isEmpty { nameBytes.append(0x2E) } // '.'
                for i in offset..<(offset + length) {
                    let b = bytes[i]
                    if b >= 0x80 {
                        asciiOnly = false
                        nameBytes.append(b)
                    } else if b >= 0x41 && b <= 0x5A {
                        nameBytes.append(b | 0x20)
                    } else {
                        nameBytes.append(b)
                    }
                }
                offset += length
            }
            let decoded = String(decoding: nameBytes, as: UTF8.self)
            let name = asciiOnly ? decoded : decoded.lowercased()
            let type = UInt16(bytes[end - 4]) << 8 | UInt16(bytes[end - 3])
            let qclass = UInt16(bytes[end - 2]) << 8 | UInt16(bytes[end - 1])
            return DNSQuestion(name: name, type: type, qclass: qclass)
        }
    }

    /// The offset just after the question, or nil when the message is not a well-formed single-question query.
    private static func questionEnd(in bytes: UnsafeRawBufferPointer) -> Int? {
        guard bytes.count >= headerLength + 5 else { return nil }
        let flags = bytes[2]
        let questions = Int(bytes[4]) << 8 | Int(bytes[5])
        guard flags & 0x80 == 0, (flags >> 3) & 0x0F == 0, questions == 1 else { return nil }
        var offset = headerLength
        while true {
            guard offset < bytes.count else { return nil }
            let length = Int(bytes[offset])
            // A compression pointer (or a reserved label type) cannot appear in the first question of a query.
            guard length & 0xC0 == 0 else { return nil }
            offset += 1
            if length == 0 { break }
            offset += length
            guard offset <= bytes.count else { return nil }
        }
        offset += 4
        return offset <= bytes.count ? offset : nil
    }

    /// An error response to `query`: the same id and question, QR and RA set, RD copied, no records. nil when the query
    /// is not readable (the caller then closes the flow instead of answering).
    static func errorResponse(to query: Data, rcode: UInt8) -> Data? {
        query.withUnsafeBytes { bytes -> Data? in
            guard let end = questionEnd(in: bytes) else { return nil }
            var response = Data(capacity: end)
            response.append(bytes[0])
            response.append(bytes[1])
            response.append(0x80 | (bytes[2] & 0x79))        // QR, opcode QUERY, RD copied (AA/TC/RD bits: only RD is kept)
            response.append(0x80 | (rcode & 0x0F))           // RA, the response code
            response.append(contentsOf: [0, 1, 0, 0, 0, 0, 0, 0] as [UInt8])
            if let base = bytes.baseAddress {
                response.append(base.assumingMemoryBound(to: UInt8.self).advanced(by: headerLength), count: end - headerLength)
            }
            return response
        }
    }
}

/// DNS over TCP (RFC 1035 4.2.2): every message is preceded by its length in two bytes. A flow can carry several, and a
/// read can end anywhere, so bytes are collected until a whole message is there.
struct DNSTCPFramer: Sendable {
    /// Larger than any real message (the length field allows 65535); a stream that claims more is not DNS.
    static let maxMessage = 65535

    private var buffer = Data()

    mutating func append(_ data: Data) -> [Data] {
        buffer.append(data)
        var messages: [Data] = []
        while buffer.count >= 2 {
            let length = Int(buffer[buffer.startIndex]) << 8 | Int(buffer[buffer.startIndex + 1])
            guard buffer.count >= 2 + length else { break }
            let start = buffer.startIndex + 2
            messages.append(Data(buffer[start..<start + length]))
            buffer = Data(buffer[(start + length)...])
        }
        return messages
    }

    var pendingBytes: Int { buffer.count }

    static func frame(_ message: Data) -> Data {
        var framed = Data([UInt8(message.count >> 8 & 0xFF), UInt8(message.count & 0xFF)])
        framed.append(message)
        return framed
    }
}
