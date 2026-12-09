import Foundation

/// The fixture's answer to a node test (`--fixture sample`): the shapes the real core returns, keyed by the sample paste's servers
/// (`SampleConfiguration.addNodesPaste`), so the add sheet can be reviewed without an extension.
enum SampleNodeTest {
    static func state(for link: String) async -> NodeTestState {
        try? await Task.sleep(for: .milliseconds(300))
        if link.contains("@tw.") { return .delay(86) }
        if link.contains("@kr.") { return .timeout }
        if link.contains("@hk3.") { return .delay(420) }
        if link.contains("@us3.") { return NodeTestState(NodeTestResult(index: 0, failure: "handshake")) }
        return .delay(112)
    }
}
