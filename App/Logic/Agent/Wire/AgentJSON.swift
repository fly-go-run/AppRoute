import Foundation

/// A JSON value with ordered object keys (AG1). The command line prints these objects for agents and people, so the fields stay in the
/// order the contract lists them, which neither `JSONEncoder` nor a dictionary keeps.
enum AgentJSON: Equatable, Sendable {
    case null
    case bool(Bool)
    case int(Int64)
    case double(Double)
    case string(String)
    case array([AgentJSON])
    case object([Member])

    struct Member: Equatable, Sendable {
        var key: String
        var value: AgentJSON
    }

    /// Unknown is `null`, never 0 or an empty string.
    static func text(_ value: String?) -> AgentJSON { value.map { .string($0) } ?? .null }
    static func flag(_ value: Bool?) -> AgentJSON { value.map { .bool($0) } ?? .null }
    static func number(_ value: Int?) -> AgentJSON { value.map { .int(Int64($0)) } ?? .null }
    static func number(_ value: Int64?) -> AgentJSON { value.map { .int($0) } ?? .null }
    static func date(_ value: Date?) -> AgentJSON { value.map { .string($0.formatted(.iso8601)) } ?? .null }
    static func strings(_ values: [String]) -> AgentJSON { .array(values.map { .string($0) }) }

    /// Every list a command returns: `total` is the count before `limit` cut it.
    static func list(_ items: [AgentJSON], limit: Int? = nil) -> AgentJSON {
        ["items": .array(limit.map { Array(items.prefix($0)) } ?? items), "total": .number(items.count)]
    }

    subscript(key: String) -> AgentJSON? {
        guard case let .object(members) = self else { return nil }
        return members.first { $0.key == key }?.value
    }

    var stringValue: String? { if case let .string(value) = self { value } else { nil } }
    var boolValue: Bool? { if case let .bool(value) = self { value } else { nil } }
    var intValue: Int? { if case let .int(value) = self { Int(exactly: value) } else { nil } }
    var arrayValue: [AgentJSON]? { if case let .array(value) = self { value } else { nil } }
    /// The `items` of a list.
    var items: [AgentJSON] { self["items"]?.arrayValue ?? [] }

    // MARK: Text

    /// One line: every control character, the newline included, is escaped, so a value can never end the line early.
    var encoded: String {
        var out = ""
        write(to: &out)
        return out
    }

    private func write(to out: inout String) {
        switch self {
        case .null: out += "null"
        case let .bool(value): out += value ? "true" : "false"
        case let .int(value): out += String(value)
        case let .double(value): out += value.isFinite ? "\(value)" : "null"
        case let .string(value): Self.write(value, to: &out)
        case let .array(values):
            out += "["
            for (index, value) in values.enumerated() {
                if index > 0 { out += "," }
                value.write(to: &out)
            }
            out += "]"
        case let .object(members):
            out += "{"
            for (index, member) in members.enumerated() {
                if index > 0 { out += "," }
                Self.write(member.key, to: &out)
                out += ":"
                member.value.write(to: &out)
            }
            out += "}"
        }
    }

    private static func write(_ text: String, to out: inout String) {
        out += "\""
        for scalar in text.unicodeScalars {
            switch scalar {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            default:
                if scalar.value < 0x20 || scalar.value == 0x7F || scalar.value == 0x2028 || scalar.value == 0x2029 {
                    let hex = String(scalar.value, radix: 16)
                    out += "\\u" + String(repeating: "0", count: 4 - hex.count) + hex
                } else {
                    out.unicodeScalars.append(scalar)
                }
            }
        }
        out += "\""
    }

    /// nil for anything that is not one JSON value. Keys come back sorted: the parser does not report their order.
    init?(parsing data: Data) {
        guard let value = try? JSONDecoder().decode(Decoded.self, from: data) else { return nil }
        self = value.json
    }

    private struct Decoded: Decodable {
        var json: AgentJSON

        private struct Key: CodingKey {
            var stringValue: String
            var intValue: Int? { nil }
            init?(stringValue: String) { self.stringValue = stringValue }
            init?(intValue: Int) { nil }
        }

        init(from decoder: Decoder) throws {
            if let container = try? decoder.container(keyedBy: Key.self) {
                json = .object(try container.allKeys.sorted { $0.stringValue < $1.stringValue }.map {
                    Member(key: $0.stringValue, value: try container.decode(Decoded.self, forKey: $0).json)
                })
            } else if var container = try? decoder.unkeyedContainer() {
                var values: [AgentJSON] = []
                while !container.isAtEnd { values.append(try container.decode(Decoded.self).json) }
                json = .array(values)
            } else {
                let container = try decoder.singleValueContainer()
                if container.decodeNil() { json = .null }
                else if let value = try? container.decode(Bool.self) { json = .bool(value) }
                else if let value = try? container.decode(Int64.self) { json = .int(value) }
                else if let value = try? container.decode(Double.self) { json = .double(value) }
                else { json = .string(try container.decode(String.self)) }
            }
        }
    }
}

extension AgentJSON: ExpressibleByDictionaryLiteral, ExpressibleByStringLiteral, ExpressibleByBooleanLiteral, ExpressibleByIntegerLiteral {
    init(dictionaryLiteral elements: (String, AgentJSON)...) { self = .object(elements.map { Member(key: $0.0, value: $0.1) }) }
    init(stringLiteral value: String) { self = .string(value) }
    init(booleanLiteral value: Bool) { self = .bool(value) }
    init(integerLiteral value: Int64) { self = .int(value) }
}
