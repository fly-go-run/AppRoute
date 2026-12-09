import XCTest
import os

final class CoreFlowTableTests: XCTestCase {
    // MARK: source ports

    func testAllocatorNeverHandsOutAPortInUse() {
        var ports = SourcePortAllocator(range: 10...14)
        let first = (0..<5).compactMap { _ in ports.allocate() }
        XCTAssertEqual(Set(first), [10, 11, 12, 13, 14])
        XCTAssertNil(ports.allocate(), "all five are live")
        ports.release(12)
        XCTAssertEqual(ports.allocate(), 12, "the only free port")
        XCTAssertNil(ports.allocate())
        XCTAssertEqual(ports.liveCount, 5)
    }

    func testAllocatorWrapsAndSkipsLivePorts() {
        var ports = SourcePortAllocator(range: 10...14)
        let held = (0..<3).compactMap { _ in ports.allocate() }   // 10, 11, 12
        XCTAssertEqual(held, [10, 11, 12])
        XCTAssertEqual(ports.allocate(), 13)
        XCTAssertEqual(ports.allocate(), 14)
        ports.release(11)
        XCTAssertEqual(ports.allocate(), 11, "wrapped past the live 10 to the freed 11")
        ports.release(10)
        ports.release(14)
        // The counter keeps moving forward: next is 12 (live) -> 13 (live) -> 14.
        XCTAssertEqual(ports.allocate(), 14)
        XCTAssertEqual(ports.allocate(), 10)
    }

    func testAllocatorStaysInItsRangeAndReleasingAnUnknownPortIsHarmless() {
        var ports = SourcePortAllocator()
        ports.release(5)
        for _ in 0..<2_000 {
            let port = try! XCTUnwrap(ports.allocate())
            XCTAssertTrue(SourcePortAllocator.defaultRange.contains(port))
            ports.release(port)
        }
        XCTAssertEqual(ports.liveCount, 0)
    }

    // MARK: table

    private func event(_ json: String) throws -> CoreEvent {
        try JSONDecoder().decode(CoreEvent.self, from: Data(json.utf8))
    }

    private func end(token: UInt64, at: Int64 = 1) throws -> CoreEvent {
        try event(#"{"token":\#(token),"port":1,"at":\#(at),"closed":true}"#)
    }

    func testCoreEventCarriesTheDialFailureIntoTheUpdate() throws {
        let table = CoreFlowTable(ports: SourcePortAllocator(range: 100...100))
        let flowID = try table.begin { _, _, id in id }
        let failed = try event(#"{"token":1,"port":100,"at":1,"rule":"InUser","rulePayload":"com.x","chain":["AI","HK"],"failure":"auth","elapsedMs":42,"closed":true}"#)
        let update = try XCTUnwrap(table.update(for: failed))
        XCTAssertEqual(update.flowID, flowID)
        XCTAssertEqual(update.failure, "auth")
        XCTAssertEqual(update.elapsedMs, 42)
        XCTAssertEqual(update.chain, ["AI", "HK"])
        XCTAssertNotNil(update.closedAt)
    }

    func testCoreEventCarriesTheSniffedHostAndTheStrictDirectKind() throws {
        let table = CoreFlowTable(ports: SourcePortAllocator(range: 100...100))
        try table.begin { _, _, _ in }
        let ended = try event(#"{"token":1,"port":100,"at":1,"rule":"InUser","rulePayload":"com.x","chain":["节点选择","DIRECT"],"failure":"strict-direct","elapsedMs":0,"host":"example.com","dstIP":"93.184.216.34","closed":true}"#)
        let update = try XCTUnwrap(table.update(for: ended))
        XCTAssertEqual(update.failure, FlowFailure.strictDirect)
        XCTAssertEqual(update.effectiveHost, "example.com")
        // Without `host` (the app connected by name, nothing sniffed) there is none.
        let plain = try event(#"{"token":2,"port":1,"at":1,"closed":true}"#)
        XCTAssertNil(plain.flowUpdate(flowID: UUID()).effectiveHost)
    }

    func testBeginReservesAPortATokenAndAnIdForTheRecord() throws {
        let table = CoreFlowTable(ports: SourcePortAllocator(range: 100...101))
        var seen: [(UInt16, UInt64, UUID)] = []
        for _ in 0..<2 {
            try table.begin { port, token, id in seen.append((port, token, id)) }
        }
        XCTAssertEqual(Set(seen.map(\.0)), [100, 101])
        XCTAssertEqual(Set(seen.map(\.1)).count, 2)
        XCTAssertNotEqual(seen[0].2, seen[1].2)
        XCTAssertThrowsError(try table.begin { _, _, _ in }, "no port left") { XCTAssertTrue($0 is CoreFlowTable.Exhausted) }
        XCTAssertEqual(table.liveCount, 2)
    }

    func testFailedBeginReleasesItsPort() throws {
        struct Refused: Error {}
        let table = CoreFlowTable(ports: SourcePortAllocator(range: 100...100))
        XCTAssertThrowsError(try table.begin { _, _, _ in throw Refused() }) { XCTAssertTrue($0 is Refused) }
        XCTAssertEqual(table.liveCount, 0)
        XCTAssertEqual(table.heldPortCount, 0)
        XCTAssertNoThrow(try table.begin { _, _, _ in }, "the single port is free again")
    }

    func testPortInUseInTheCoreMakesBeginPickAnotherPort() throws {
        let table = CoreFlowTable(ports: SourcePortAllocator(range: 100...105))
        var tried: [UInt16] = []
        let port = try table.begin { port, _, _ -> UInt16 in
            tried.append(port)
            if tried.count < 3 { throw CoreFlowTable.PortInUse() }
            return port
        }
        XCTAssertEqual(tried.count, 3)
        XCTAssertEqual(Set(tried).count, 3, "never the same port twice in a row")
        XCTAssertEqual(port, tried[2])
        XCTAssertEqual(table.liveCount, 1, "the refused attempts left nothing behind")
        XCTAssertEqual(table.heldPortCount, 1)
    }

    func testBeginGivesUpWhenEveryPortIsRefused() {
        let table = CoreFlowTable(ports: SourcePortAllocator(range: 100...110))
        XCTAssertThrowsError(try table.begin { _, _, _ in throw CoreFlowTable.PortInUse() }) {
            XCTAssertTrue($0 is CoreFlowTable.Exhausted)
        }
        XCTAssertEqual(table.liveCount, 0)
        XCTAssertEqual(table.heldPortCount, 0)
    }

    func testEventsJoinTheFlowOfTheirTokenAndTheFinalOneForgetsIt() throws {
        let table = CoreFlowTable()
        var flow: (UInt64, UUID)!
        try table.begin { _, token, id in flow = (token, id) }

        let early = try XCTUnwrap(table.update(for: try event(
            #"{"token":\#(flow.0),"port":1,"at":1700000000000,"rule":"InUser","rulePayload":"com.x","chain":["组","节点"]}"#)))
        XCTAssertEqual(early.flowID, flow.1)
        XCTAssertEqual(early.rule, "InUser")
        XCTAssertEqual(early.rulePayload, "com.x")
        XCTAssertEqual(early.chain, ["组", "节点"])
        XCTAssertNil(early.closedAt)
        XCTAssertNil(early.uploadBytes)
        XCTAssertEqual(early.timestamp, Date(timeIntervalSince1970: 1_700_000_000))
        XCTAssertEqual(table.liveCount, 1)

        let final = try XCTUnwrap(table.update(for: try event(
            #"{"token":\#(flow.0),"port":1,"at":1700000001500,"rule":"InUser","rulePayload":"com.x","chain":["组","节点"],"upload":5,"download":9,"closed":true}"#)))
        XCTAssertEqual(final.flowID, flow.1)
        XCTAssertEqual(final.uploadBytes, 5)
        XCTAssertEqual(final.downloadBytes, 9)
        XCTAssertEqual(final.closedAt, Date(timeIntervalSince1970: 1_700_000_001.5))
        XCTAssertEqual(table.liveCount, 0)
        XCTAssertNil(table.update(for: try end(token: flow.0)), "an ended flow is gone")
    }

    /// The port follows the pump, not the events: with no event ever delivered the port is reusable once the pump
    /// has finished, and an old flow's late event cannot land on the newer flow that got the same port.
    func testPortIsFreedWhenThePumpFinishesNotWhenTheEventArrives() throws {
        let table = CoreFlowTable(ports: SourcePortAllocator(range: 100...100))
        var first: (UInt16, UInt64, UUID)!
        try table.begin { port, token, id in first = (port, token, id) }
        XCTAssertThrowsError(try table.begin { _, _, _ in }, "held while the flow is running")

        table.portFinished(token: first.1)
        XCTAssertEqual(table.heldPortCount, 0)
        var second: (UInt16, UInt64, UUID)!
        try table.begin { port, token, id in second = (port, token, id) }
        XCTAssertEqual(second.0, first.0, "the single port was reused without any event")
        XCTAssertNotEqual(second.1, first.1)

        // The old flow's end event arrives late: it belongs to the old flow, and the new one is unaffected.
        let late = try XCTUnwrap(table.update(for: try end(token: first.1)))
        XCTAssertEqual(late.flowID, first.2)
        XCTAssertEqual(table.liveCount, 1)
        XCTAssertNotNil(table.update(for: try event(#"{"token":\#(second.1),"port":100,"at":1,"rule":"Match"}"#)))
    }

    func testManyShortFlowsLeakNeitherPortsNorEntriesOnceTheyEnd() throws {
        let table = CoreFlowTable(ports: SourcePortAllocator(range: 100...109))
        for _ in 0..<500 {
            var token: UInt64!
            try table.begin { _, t, _ in token = t }
            table.portFinished(token: token)
            XCTAssertNotNil(table.update(for: try end(token: token)))
        }
        XCTAssertEqual(table.heldPortCount, 0)
        XCTAssertEqual(table.liveCount, 0)
    }

    func testFlowsWhoseEndEventNeverComesAreForgottenAfterAWhile() throws {
        let clock = OSAllocatedUnfairLock(initialState: Date(timeIntervalSince1970: 1_000))
        let table = CoreFlowTable(now: { clock.withLock { $0 } })
        var tokens: [UInt64] = []
        for _ in 0..<3 {
            try table.begin { _, token, _ in tokens.append(token) }
            table.portFinished(token: tokens.last!)
        }
        XCTAssertEqual(table.liveCount, 3)
        clock.withLock { $0 += CoreFlowTable.staleAfter + 1 }
        var last: UInt64!
        try table.begin { _, token, _ in last = token }
        table.portFinished(token: last)   // any later finish prunes the stale ones
        XCTAssertEqual(table.liveCount, 1, "only the fresh flow is still waiting for its end event")
    }

    func testBareEndEventHasOnlyClosedAt() throws {
        let table = CoreFlowTable()
        var id: UUID!
        var token: UInt64!
        try table.begin { _, t, i in token = t; id = i }
        let update = try XCTUnwrap(table.update(for: try end(token: token, at: 1_700_000_000_000)))
        XCTAssertEqual(update.flowID, id)
        XCTAssertNotNil(update.closedAt)
        XCTAssertNil(update.rule)
        XCTAssertNil(update.chain)
        XCTAssertNil(update.uploadBytes)
    }

    func testUnknownTokenIsIgnored() throws {
        let table = CoreFlowTable()
        XCTAssertNil(table.update(for: try event(#"{"token":5,"port":5,"at":1,"rule":"Match"}"#)))
    }

    func testConcurrentFlowsKeepTheirOwnEvents() throws {
        let table = CoreFlowTable(ports: SourcePortAllocator(range: 2000...2999))
        let ids = OSAllocatedUnfairLock(initialState: [UInt64: UUID]())
        DispatchQueue.concurrentPerform(iterations: 500) { _ in
            try! table.begin { port, token, id in ids.withLock { $0[token] = id } }
        }
        let byToken = ids.withLock { $0 }
        XCTAssertEqual(byToken.count, 500, "every flow got its own token")
        XCTAssertEqual(table.heldPortCount, 500, "and its own port")
        let tokens = byToken.keys.sorted()
        let wrong = OSAllocatedUnfairLock(initialState: 0)
        DispatchQueue.concurrentPerform(iterations: tokens.count) { i in
            let token = tokens[i]
            let update = table.update(for: try! JSONDecoder().decode(
                CoreEvent.self, from: Data(#"{"token":\#(token),"port":1,"at":1,"closed":true}"#.utf8)))
            if update?.flowID != byToken[token] { wrong.withLock { $0 += 1 } }
        }
        XCTAssertEqual(wrong.withLock { $0 }, 0)
        XCTAssertEqual(table.liveCount, 0)
    }

    // MARK: what reaches the log

    /// The update line holds the contract's fields and nothing else, whatever else the core's JSON carries.
    func testUpdateLineCarriesOnlyContractFields() throws {
        let table = CoreFlowTable()
        var token: UInt64!
        try table.begin { _, t, _ in token = t }
        let json = #"{"token":\#(token!),"port":1,"at":1700000000000,"rule":"GeoSite","rulePayload":"cn","chain":["DIRECT"],"upload":1,"download":2,"closed":true,"hostname":"secret.example.com","payload":"GET /","token":"abc"}"#
        let update = try XCTUnwrap(table.update(for: try event(json)))
        let line = try JSONEncoder.flowLog.encode(update)
        let keys = Set(try XCTUnwrap(JSONSerialization.jsonObject(with: line) as? [String: Any]).keys)
        let contract: Set<String> = ["kind", "flowID", "timestamp", "rule", "rulePayload", "chain", "uploadBytes", "downloadBytes", "closedAt", "effectiveHost"]
        XCTAssertTrue(keys.isSubset(of: contract), "unexpected keys: \(keys.subtracting(contract))")
        let text = String(decoding: line, as: UTF8.self)
        for leaked in ["secret.example.com", "GET /", "abc"] {
            XCTAssertFalse(text.contains(leaked))
        }
    }

    func testMalformedEventIsRejected() {
        XCTAssertThrowsError(try event(#"{"at":1}"#))
        XCTAssertThrowsError(try event(#"{"port":1,"at":1}"#), "no token")
        XCTAssertThrowsError(try event("not json"))
    }
}
