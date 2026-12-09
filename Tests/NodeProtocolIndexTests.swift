import XCTest

final class NodeProtocolIndexTests: XCTestCase {
    private func row(_ name: String, type: String = "Fallback") -> NodeRow {
        NodeRow(name: name, type: type, delay: .unknown, isCurrent: false, isTestable: true)
    }

    func testLookupPrecedenceAndSearchPreserveRowIdentityAndOrder() {
        let manual = NodeList(text: "vless://00000000-0000-0000-0000-000000000001@example.com:443?security=tls#Manual")
        let sections = [SubscriptionNodeSection(id: "sub", name: "Subscription", nodes: [
            .init(id: "Manual", name: "Collision", protocolLabel: "Wrong", hostPort: ""),
            .init(id: "Subscribed", name: "Subscribed", protocolLabel: "Hysteria 2", hostPort: "")
        ])]
        let index = NodeProtocolIndex(manual: manual, subscriptions: sections)
        let rows = [row("Manual"), row("Subscribed"), row("Unknown", type: "Trojan")]
        XCTAssertEqual(index.label(for: rows[0]), manual.nodes[0].protocolLabel)
        XCTAssertEqual(index.label(for: rows[1]), "Hysteria 2")
        XCTAssertEqual(index.label(for: rows[2]), "Trojan")
        XCTAssertEqual(index.filter(rows, query: "  "), rows)
        XCTAssertEqual(index.filter(rows, query: "vLeSs"), [rows[0]])
        XCTAssertEqual(index.filter(rows, query: " hysteria "), [rows[1]])
        XCTAssertEqual(index.filter(rows, query: "Unknown"), [rows[2]])
        XCTAssertTrue(index.filter(rows, query: "missing").isEmpty)
    }

    func testBuiltinAndGroupFallbackLabelsStayEmpty() {
        let index = NodeProtocolIndex(manual: NodeList(text: ""), subscriptions: [])
        var group = row("Auto", type: "自动选择")
        group.isGroup = true
        XCTAssertEqual(index.label(for: group), "")
        XCTAssertEqual(index.label(for: row("DIRECT")), "")
    }
}
