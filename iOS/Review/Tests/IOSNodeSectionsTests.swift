import XCTest

final class IOSNodeSectionsTests: XCTestCase {
    private let subs = [IOSNodeSections.Source(id: "sub-a", name: "极光云"), IOSNodeSections.Source(id: "sub-b", name: "星河")]
    private let locals = [IOSNodeSections.Source(id: "loc-c", name: "公司配置")]

    func testSplitsBySourceInStoredOrder() {
        let members = ["香港 01 · sub-a", "AnyTLS", "首尔 01 · sub-b", "跳板 · loc-c", "日本 01 · sub-a"]
        let sections = IOSNodeSections.make(members: members, subscriptions: subs, localSources: locals)
        XCTAssertEqual(sections.map(\.title), ["手动添加", "极光云", "星河", "公司配置"])
        XCTAssertEqual(sections.map(\.kind), [.manual, .subscription, .subscription, .local])
        XCTAssertEqual(sections[0].members, ["AnyTLS"])
        XCTAssertEqual(sections[1].members, ["香港 01 · sub-a", "日本 01 · sub-a"])
        XCTAssertEqual(sections[2].members, ["首尔 01 · sub-b"])
        XCTAssertEqual(sections[3].members, ["跳板 · loc-c"])
    }

    func testUnknownSuffixStaysManual() {
        let sections = IOSNodeSections.make(members: ["家宽 · 备用", "香港 · sub-a · sub-b"], subscriptions: subs, localSources: [])
        // Only the last ` · ` counts, and only for a known source id.
        XCTAssertEqual(sections[0].members, ["家宽 · 备用"])
        XCTAssertEqual(sections.first { $0.sourceID == "sub-b" }?.members, ["香港 · sub-a · sub-b"])
    }

    func testEmptySourcesKeepTheirHeaderButManualNeedsMembers() {
        let sections = IOSNodeSections.make(members: [], subscriptions: subs, localSources: locals)
        XCTAssertEqual(sections.map(\.sourceID), ["sub-a", "sub-b", "loc-c"])
        XCTAssertTrue(sections.allSatisfy(\.members.isEmpty))
        let kept = IOSNodeSections.make(members: [], subscriptions: [], localSources: [], keepManual: true)
        XCTAssertEqual(kept.map(\.id), [IOSNodeSections.manualID])
    }

    func testDuplicateSourceIDListedOnce() {
        let sections = IOSNodeSections.make(members: ["a · sub-a"], subscriptions: subs + [subs[0]], localSources: [])
        XCTAssertEqual(sections.map(\.sourceID), ["sub-a", "sub-b"])
    }

    func testSourceNamedManualDoesNotCollideWith手动添加() {
        let sections = IOSNodeSections.make(members: ["AnyTLS", "a · manual"],
                                            subscriptions: [.init(id: "manual", name: "订阅")],
                                            localSources: [.init(id: "manual", name: "本地")])
        XCTAssertEqual(sections.map(\.kind), [.manual, .subscription])
        XCTAssertEqual(Set(sections.map(\.id)).count, sections.count)
        XCTAssertEqual(sections[0].members, ["AnyTLS"])
        XCTAssertEqual(sections[1].members, ["a · manual"])
        let distinct = IOSNodeSections.make(members: [], subscriptions: [.init(id: "x", name: "订阅")],
                                            localSources: [.init(id: "y", name: "本地")], keepManual: true)
        XCTAssertEqual(distinct.map(\.id), ["manual", "subscription:x", "local:y"])
    }
}
