import XCTest

final class FlowLogLineTests: XCTestCase {
    private func decode(_ json: String) throws -> FlowLogLine {
        try JSONDecoder.flowLog.decode(FlowLogLine.self, from: Data(json.utf8))
    }

    func testRecordLineDecodesAsRecordIncludingTheCoreSourcePort() throws {
        let id = UUID()
        let record = FlowRecord(id: id, timestamp: Date(timeIntervalSince1970: 1_700_000_000), proto: "tcp",
                                signingIdentifier: "com.example.app", remoteEndpoint: "1.1.1.1:443",
                                handling: .core, coreSourcePort: 4321)
        let line = String(decoding: try JSONEncoder.flowLog.encode(record), as: UTF8.self)
        guard case let .record(decoded) = try decode(line) else { return XCTFail("not a record") }
        XCTAssertEqual(decoded, record)
        XCTAssertEqual(decoded.coreSourcePort, 4321)
    }

    func testUpdateLineDecodesAsUpdate() throws {
        let update = FlowUpdate(flowID: UUID(), timestamp: Date(timeIntervalSince1970: 1_700_000_000), rule: "InUser",
                                rulePayload: "com.example.app", chain: ["AI", "美国"], uploadBytes: 10, downloadBytes: 20,
                                closedAt: Date(timeIntervalSince1970: 1_700_000_005))
        let line = String(decoding: try JSONEncoder.flowLog.encode(update), as: UTF8.self)
        guard case let .update(decoded) = try decode(line) else { return XCTFail("not an update") }
        XCTAssertEqual(decoded, update)
    }

    func testOldLogsWithoutKindOrNewFieldsStillDecode() throws {
        // Stage 0 line: no handling, no reason, no coreSourcePort, no kind.
        let old = #"{"id":"6F1A1C57-3C0E-4E4B-8B2D-0B0F6C9F0A11","timestamp":"2026-10-01T08:00:00Z","proto":"udp","signingIdentifier":"com.apple.mDNSResponder","remoteEndpoint":"8.8.8.8:53"}"#
        guard case let .record(record) = try decode(old) else { return XCTFail("not a record") }
        XCTAssertNil(record.handling)
        XCTAssertNil(record.coreSourcePort)
        XCTAssertEqual(record.proto, "udp")
    }

    func testUpdateWithOnlyAnEndTimeDecodes() throws {
        let line = #"{"kind":"update","flowID":"6F1A1C57-3C0E-4E4B-8B2D-0B0F6C9F0A11","timestamp":"2026-10-01T08:00:05Z","closedAt":"2026-10-01T08:00:05Z"}"#
        guard case let .update(update) = try decode(line) else { return XCTFail("not an update") }
        XCTAssertNil(update.rule)
        XCTAssertNil(update.chain)
        XCTAssertNotNil(update.closedAt)
    }

    func testUpdateWithEffectiveHostAndStrictDirectDecodes() throws {
        let line = #"{"kind":"update","flowID":"6F1A1C57-3C0E-4E4B-8B2D-0B0F6C9F0A11","timestamp":"2026-10-01T08:00:05Z","rule":"InUser","rulePayload":"com.x","chain":["节点选择","DIRECT"],"failure":"strict-direct","effectiveHost":"example.com","closedAt":"2026-10-01T08:00:05Z"}"#
        guard case let .update(update) = try decode(line) else { return XCTFail("not an update") }
        XCTAssertEqual(update.failure, FlowFailure.strictDirect)
        XCTAssertEqual(update.effectiveHost, "example.com")
        let old = #"{"kind":"update","flowID":"6F1A1C57-3C0E-4E4B-8B2D-0B0F6C9F0A11","timestamp":"2026-10-01T08:00:05Z"}"#
        guard case let .update(older) = try decode(old) else { return XCTFail("not an update") }
        XCTAssertNil(older.effectiveHost)
        // A later line without the host does not erase the one an earlier line reported.
        var later = update
        later.effectiveHost = nil
        XCTAssertEqual(update.merged(with: later).effectiveHost, "example.com")
    }

    func testUpdateWithFailureDecodes() throws {
        let line = #"{"kind":"update","flowID":"6F1A1C57-3C0E-4E4B-8B2D-0B0F6C9F0A11","timestamp":"2026-10-01T08:00:05Z","rule":"InUser","rulePayload":"com.x","chain":["AI","HK"],"failure":"timeout","elapsedMs":5000,"closedAt":"2026-10-01T08:00:05Z"}"#
        guard case let .update(update) = try decode(line) else { return XCTFail("not an update") }
        XCTAssertEqual(update.failure, FlowFailure.timeout)
        XCTAssertEqual(update.elapsedMs, 5000)
        // Older lines have neither.
        let old = #"{"kind":"update","flowID":"6F1A1C57-3C0E-4E4B-8B2D-0B0F6C9F0A11","timestamp":"2026-10-01T08:00:05Z"}"#
        guard case let .update(older) = try decode(old) else { return XCTFail("not an update") }
        XCTAssertNil(older.failure)
        XCTAssertNil(older.elapsedMs)
    }
}
