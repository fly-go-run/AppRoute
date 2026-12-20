import Foundation
import WebKit

/// Foreground-only DOM runtime. No native script handler, file base URL or persistent web data.
@MainActor
final class ModuleWebView: NSObject, WKNavigationDelegate {
    typealias Send = (Int, Data) async throws -> Data
    struct Output: Decodable {
        let title: String
        let content: String
        let stored: [String:String]
    }

    private var pending: CheckedContinuation<String, Error>?
    private var loaded = false
    private var expired = false
    private var web: WKWebView?
    private let error = URLError(.cannotParseResponse)

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) { loaded = true }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping @MainActor @Sendable (WKNavigationActionPolicy) -> Void) {
        decisionHandler(!loaded && action.request.url?.absoluteString == "about:blank" ? .allow : .cancel)
    }

    private func evaluate(_ source: String) async throws -> String {
        try Task.checkCancellation()
        guard let web, !expired else { throw error }
        return try await withCheckedThrowingContinuation { continuation in
            pending = continuation
            web.evaluateJavaScript(source) { [weak self] result, _ in
                guard let self, let pending else { return }
                self.pending = nil
                if let text = result as? String { pending.resume(returning: text) }
                else { pending.resume(throwing: error) }
            }
        }
    }

    private func stop() {
        expired = true
        web?.stopLoading()
        web?.navigationDelegate = nil
        web = nil
        pending?.resume(throwing: error)
        pending = nil
    }

    func run(_ job: HTTPModule.Job, id: Int, key: String, stored: [String:String],
             trigger: String, send: Send) async throws -> Output {
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()
        configuration.preferences.javaScriptCanOpenWindowsAutomatically = false
        let rules = #"[{"trigger":{"url-filter":"^https?://"},"action":{"type":"block"}}]"#
        let blocker = try await WKContentRuleListStore.default().compileContentRuleList(
            forIdentifier: "AppRouteOfflineModule", encodedContentRuleList: rules)
        guard let blocker else { throw error }
        configuration.userContentController.add(blocker)
        let view = WKWebView(frame: .zero, configuration: configuration)
        web = view
        view.navigationDelegate = self
        let watchdog = Task {
            do { try await Task.sleep(for: .seconds(12)) } catch { return }
            stop()
        }
        defer { watchdog.cancel(); stop() }
        view.loadHTMLString(#"<!doctype html><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-eval'; base-uri 'none'; form-action 'none'"><body></body>"#, baseURL: nil)
        while !loaded && !expired { try await Task.sleep(for: .milliseconds(25)) }
        guard !expired, let url = Bundle.main.url(forResource: "runtime", withExtension: "js") else { throw error }
        let runtime = try String(contentsOf: url, encoding: .utf8)
        let input: [String:Any] = ["job":true, "argument":job.argument, "name":job.name, "trigger":trigger, "stored":stored]
        func quote(_ s: String) throws -> String { String(decoding: try JSONEncoder().encode(s), as: UTF8.self) }
        let config = String(decoding: try JSONSerialization.data(withJSONObject: input), as: UTF8.self)
        _ = try await evaluate("globalThis.__input=\(try quote(config));globalThis.__source=\(try quote(job.script));globalThis.__step=\(runtime);'ready'")
        var reply = "", requests = 0
        for _ in 0..<250 {
            let text = try await evaluate("globalThis.__step(\(try quote(reply)))")
            guard text.utf8.count <= 49152,
                  let step = try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String:Any] else { throw error }
            if let values = step["values"] as? [String:String] {
                guard values.count <= 64, values.reduce(0,{ $0 + $1.key.utf8.count + $1.value.utf8.count }) <= 32768 else { throw error }
                let result = step["result"] as? [String:Any]
                let title = result?["title"] as? String ?? job.title
                let content = result?["content"] as? String ?? step["result"] as? String ?? step["notice"] as? String ?? ""
                return Output(title: String(title.prefix(128)), content: String(content.prefix(1024)), stored: values)
            }
            if let op = step["op"] as? [String:Any] {
                if let delay = op["delay"] as? Int, (0...2000).contains(delay) {
                    try await Task.sleep(for: .milliseconds(delay))
                    reply = "{}"
                } else {
                    requests += 1
                    guard requests <= 4 else { throw error }
                    let body = try JSONSerialization.data(withJSONObject: ["key":key, "request":op])
                    reply = String(decoding: try await send(id, body), as: UTF8.self)
                }
            } else if step["waiting"] as? Bool == true {
                try await Task.sleep(for: .milliseconds(40))
            } else if step["again"] as? Bool != true { throw error }
        }
        throw error
    }
}
