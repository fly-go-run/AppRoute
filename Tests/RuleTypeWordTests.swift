import XCTest

final class RuleTypeWordTests: XCTestCase {
    func testTheCommonTypesReadAsShortWords() {
        XCTAssertEqual(RuleTypeWord.word(for: "DOMAIN-SUFFIX"), "域名后缀")
        XCTAssertEqual(RuleTypeWord.word(for: "DOMAIN"), "域名")
        XCTAssertEqual(RuleTypeWord.word(for: "DOMAIN-KEYWORD"), "关键词")
        XCTAssertEqual(RuleTypeWord.word(for: "IP-CIDR"), "IP 段")
        XCTAssertEqual(RuleTypeWord.word(for: "IP-CIDR6"), "IP 段")
        XCTAssertEqual(RuleTypeWord.word(for: "PROCESS-NAME"), "进程名")
        XCTAssertEqual(RuleTypeWord.word(for: "GEOIP"), "地区")
    }

    func testLogicRulesAreOneWord() {
        XCTAssertEqual(["AND", "OR", "NOT"].map(RuleTypeWord.word(for:)), ["组合", "组合", "组合"])
    }

    func testCaseDoesNotMatterAndAnUnknownTypeIsShownAsWritten() {
        XCTAssertEqual(RuleTypeWord.word(for: "domain-suffix"), "域名后缀")
        XCTAssertEqual(RuleTypeWord.word(for: "URL-REGEX"), "URL-REGEX")
    }
}
