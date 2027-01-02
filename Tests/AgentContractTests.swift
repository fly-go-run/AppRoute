import XCTest

/// AG1: `rabbo` on the Mac and `rabbod ctl` on the router are one contract. Both pass the cases of this file (router/ctl.rs, router/agent_tests.rs).
final class AgentContractTests: XCTestCase {
    private func cases() throws -> AgentJSON {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        return try XCTUnwrap(AgentJSON(parsing: Data(contentsOf: root.appendingPathComponent("rust-core/tests/fixtures/agent_contract.json"))))
    }

    private func list(_ name: String) throws -> [AgentJSON] { try XCTUnwrap(cases()[name]?.arrayValue) }

    func testArguments() throws {
        for item in try list("arguments") {
            let words = try XCTUnwrap(item["argv"]?.arrayValue).compactMap(\.stringValue)
            let got: AgentJSON
            do {
                switch try AgentCommandLine(words).action {
                case .guide: got = "guide"
                case .help: got = "help"
                case .version: got = "version"
                case let .ask(request):
                    let expected = try XCTUnwrap(item["is"])
                    XCTAssertEqual(expected["command"]?.stringValue, request.command, "\(words)")
                    let args = try XCTUnwrap(expected["args"])
                    for (key, value) in request.args { XCTAssertEqual(args[key], value, "\(words)") }
                    guard case let .object(fields) = args else { return XCTFail("\(words)") }
                    XCTAssertEqual(fields.count, request.args.count, "\(words)")
                    continue
                }
            } catch { got = .string((error as? AgentFailure)?.code.rawValue ?? "\(error)") }
            XCTAssertEqual(got, item["is"], "\(words)")
        }
    }

    func testExitStatus() throws {
        guard case let .object(codes)? = try cases()["exit"] else { return XCTFail("no exit codes") }
        for item in codes {
            let (code, status) = (item.key, item.value)
            XCTAssertEqual(AgentExit.status(for: ["ok": false, "error": ["code": .string(code)]]), status.intValue.map { Int32($0) }, code)
        }
    }

    func testText() throws {
        for item in try list("clean").compactMap(\.arrayValue) {
            let text: String = try XCTUnwrap(item[0].stringValue)
            let cleaned: String = AgentText.clean(text)
            XCTAssertEqual(cleaned, item[1].stringValue)
        }
    }

    func testTargets() throws {
        for item in try list("targets").compactMap(\.arrayValue) {
            let text = try XCTUnwrap(item[0].stringValue)
            let target = try? AgentTarget(text)
            XCTAssertEqual(target?.host, item[1].stringValue, text)
            XCTAssertEqual(target.map { Int($0.port) }, item[2].intValue.map { Int($0) }, text)
        }
    }

    func testVerdicts() throws {
        for item in try list("verdicts").compactMap(\.arrayValue) {
            let steps = item[1].arrayValue?.compactMap(\.arrayValue).map { DiagnosisStep(step: $0[0].stringValue ?? "", outcome: $0[1].stringValue ?? "") }
            let route = RoutePreviewResult(handling: .core, outcome: item[0].stringValue)
            XCTAssertEqual(AgentVerdict.of(route: route, steps: steps).rawValue, item[2].stringValue, "\(item)")
        }
    }
}
