import Foundation

/// What the node view needs from the core's REST controller. The real client talks to 127.0.0.1;
/// `--fixture` swaps in an in-process stand-in so design review never touches the network.
protocol ControllerAPI: Sendable {
    func proxies() async throws -> ProxiesResponse
    func select(group: String, node: String) async throws
    func delay(of node: String) async throws -> DelayResult
    /// The line of a node's path (LR1). `refresh` measures again, else the core answers from its cache and measures only when it
    /// has nothing. Nil for an exit that has no line (400).
    func line(of node: String, refresh: Bool) async throws -> NodeLine?
    /// On-demand stability and download speed test through the node (LR2). Nil for an exit that cannot be tested (400).
    func quality(of node: String) async throws -> NodeQuality?
    func connections() async throws -> ConnectionsResponse
    /// Lightweight cumulative counters (`GET /traffic/summary`) for rate sampling without decoding the full connection list.
    func trafficSummary() async throws -> TrafficSummaryResponse
    /// The core's latest sealed minute of traffic per app and exit; nil before its first one.
    func trafficMinute() async throws -> TrafficMinute?
    /// The core's traffic per local day, today included.
    func trafficDays() async throws -> [TrafficToday]
    func ruleProviders() async throws -> RuleProvidersResponse
    /// Asks the core to download one rule set again now.
    func updateRuleProvider(name: String) async throws
}

extension ControllerAPI {
    /// Stand-ins that have no traffic to report need not implement it.
    func trafficMinute() async throws -> TrafficMinute? { nil }
    func trafficDays() async throws -> [TrafficToday] { [] }
    func line(of node: String, refresh: Bool) async throws -> NodeLine? { nil }
    func quality(of node: String) async throws -> NodeQuality? { nil }
    func trafficSummary() async throws -> TrafficSummaryResponse {
        let response = try await connections()
        let up = response.uploadTotal ?? response.connections.reduce(0) { $0 + $1.upload }
        let down = response.downloadTotal ?? response.connections.reduce(0) { $0 + $1.download }
        return TrafficSummaryResponse(uploadTotal: up, downloadTotal: down, count: response.connections.count)
    }
}

enum ControllerError: LocalizedError, Equatable {
    case unauthorized
    case unexpectedStatus(Int)
    case malformedResponse

    var errorDescription: String? {
        switch self {
        // One sentence for the user; the kind (and the status code) is for whoever reads the case in a log or a test.
        case .unauthorized, .unexpectedStatus, .malformedResponse: return String(localized: "内核没有响应")
        }
    }
}

/// Client for the core's REST controller (our subset of the Clash API). Only ever builds requests to 127.0.0.1.
struct ControllerClient: ControllerAPI {
    typealias Transport = @Sendable (URLRequest) async throws -> (Data, HTTPURLResponse)

    static let host = "127.0.0.1"
    static let delayURL = "https://www.gstatic.com/generate_204"
    static let delayTimeoutMilliseconds = 5000
    private static let decoder = JSONDecoder()
    private static let encoder = JSONEncoder()

    let port: Int
    let secret: String
    private let transport: Transport

    init(port: Int, secret: String, transport: @escaping Transport = ControllerClient.urlSessionTransport()) {
        self.port = port
        self.secret = secret
        self.transport = transport
    }

    // MARK: Request building

    /// Percent-encodes one path segment strictly: `/`, `?` and `#` inside a node name must not leak into the URL structure.
    static func encodeSegment(_ name: String) -> String {
        name.addingPercentEncoding(withAllowedCharacters: CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")) ?? name
    }

    func makeRequest(method: String, segments: [String], query: [URLQueryItem] = [], body: Data? = nil,
                     timeout: TimeInterval = 10) -> URLRequest {
        var components = URLComponents()
        components.scheme = "http"
        components.host = Self.host
        components.port = port
        components.percentEncodedPath = "/" + segments.map(Self.encodeSegment).joined(separator: "/")
        if !query.isEmpty { components.queryItems = query }
        // Every component is set above, so the URL always exists.
        var request = URLRequest(url: components.url!, timeoutInterval: timeout)
        request.httpMethod = method
        request.setValue("Bearer \(secret)", forHTTPHeaderField: "Authorization")
        if let body {
            request.httpBody = body
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        return request
    }

    func proxiesRequest() -> URLRequest {
        makeRequest(method: "GET", segments: ["proxies"])
    }

    func selectRequest(group: String, node: String) -> URLRequest {
        // Encoding a [String: String] cannot fail.
        let body = try? Self.encoder.encode(["name": node])
        return makeRequest(method: "PUT", segments: ["proxies", group], body: body)
    }

    func versionRequest() -> URLRequest {
        makeRequest(method: "GET", segments: ["version"], timeout: 3)
    }

    func connectionsRequest() -> URLRequest {
        makeRequest(method: "GET", segments: ["connections"], timeout: 5)
    }

    func trafficSummaryRequest() -> URLRequest {
        makeRequest(method: "GET", segments: ["traffic", "summary"], timeout: 5)
    }

    func trafficMinuteRequest() -> URLRequest {
        makeRequest(method: "GET", segments: ["traffic", "minute"], timeout: 5)
    }

    func trafficDaysRequest() -> URLRequest {
        makeRequest(method: "GET", segments: ["traffic", "days"], timeout: 5)
    }

    func ruleProvidersRequest() -> URLRequest {
        makeRequest(method: "GET", segments: ["providers", "rules"])
    }

    /// The core downloads before it answers, so this waits as long as its own download timeout.
    func updateRuleProviderRequest(name: String) -> URLRequest {
        makeRequest(method: "PUT", segments: ["providers", "rules", name], timeout: 40)
    }

    func delayRequest(node: String) -> URLRequest {
        let timeout = Self.delayTimeoutMilliseconds
        return makeRequest(method: "GET", segments: ["proxies", node, "delay"],
                           query: [URLQueryItem(name: "url", value: Self.delayURL),
                                   URLQueryItem(name: "timeout", value: String(timeout))],
                           timeout: TimeInterval(timeout) / 1000 + 3)
    }

    /// The core traces (up to 6 s), resolves and connects before it answers.
    func lineRequest(node: String, refresh: Bool) -> URLRequest {
        makeRequest(method: "GET", segments: ["proxies", node, "line"], query: [URLQueryItem(name: "refresh", value: refresh ? "1" : "0")],
                    timeout: 15)
    }

    /// Runs multiple delay samples and a bounded download through the node.
    func qualityRequest(node: String) -> URLRequest {
        makeRequest(method: "GET", segments: ["proxies", node, "quality"], timeout: 30)
    }

    // MARK: ControllerAPI

    func proxies() async throws -> ProxiesResponse {
        let (data, response) = try await transport(proxiesRequest())
        try Self.check(response)
        guard let decoded = try? Self.decoder.decode(ProxiesResponse.self, from: data) else {
            throw ControllerError.malformedResponse
        }
        return decoded
    }

    /// The core's version (`Rabbo core 2`), for Settings; not part of `ControllerAPI` because only the real core has one.
    func version() async throws -> String {
        let (data, response) = try await transport(versionRequest())
        try Self.check(response)
        struct Body: Decodable { var version: String }
        guard let body = try? Self.decoder.decode(Body.self, from: data) else { throw ControllerError.malformedResponse }
        return body.version
    }

    func connections() async throws -> ConnectionsResponse {
        let (data, response) = try await transport(connectionsRequest())
        try Self.check(response)
        guard let decoded = try? Self.decoder.decode(ConnectionsResponse.self, from: data) else {
            throw ControllerError.malformedResponse
        }
        return decoded
    }

    func trafficSummary() async throws -> TrafficSummaryResponse {
        let (data, response) = try await transport(trafficSummaryRequest())
        // Older running extension without `/traffic/summary`: fall back to `/connections`.
        if response.statusCode == 404 {
            let fallback = try await connections()
            let up = fallback.uploadTotal ?? fallback.connections.reduce(0) { $0 + $1.upload }
            let down = fallback.downloadTotal ?? fallback.connections.reduce(0) { $0 + $1.download }
            return TrafficSummaryResponse(uploadTotal: up, downloadTotal: down, count: fallback.connections.count)
        }
        try Self.check(response)
        guard let decoded = try? Self.decoder.decode(TrafficSummaryResponse.self, from: data) else {
            throw ControllerError.malformedResponse
        }
        return decoded
    }

    func trafficMinute() async throws -> TrafficMinute? {
        let (data, response) = try await transport(trafficMinuteRequest())
        // 204: the core has not sealed a minute yet.
        if response.statusCode == 204 { return nil }
        try Self.check(response)
        guard let decoded = try? Self.decoder.decode(TrafficMinute.self, from: data) else {
            throw ControllerError.malformedResponse
        }
        return decoded
    }

    func trafficDays() async throws -> [TrafficToday] {
        let (data, response) = try await transport(trafficDaysRequest())
        try Self.check(response)
        guard let decoded = try? Self.decoder.decode(TrafficDaysResponse.self, from: data) else {
            throw ControllerError.malformedResponse
        }
        return decoded.days
    }

    func ruleProviders() async throws -> RuleProvidersResponse {
        let (data, response) = try await transport(ruleProvidersRequest())
        try Self.check(response)
        guard let decoded = try? Self.decoder.decode(RuleProvidersResponse.self, from: data) else {
            throw ControllerError.malformedResponse
        }
        return decoded
    }

    func updateRuleProvider(name: String) async throws {
        let (_, response) = try await transport(updateRuleProviderRequest(name: name))
        try Self.check(response)
    }

    func select(group: String, node: String) async throws {
        let (_, response) = try await transport(selectRequest(group: group, node: node))
        try Self.check(response)
    }

    func delay(of node: String) async throws -> DelayResult {
        let data: Data, response: HTTPURLResponse
        do {
            (data, response) = try await transport(delayRequest(node: node))
        } catch let error as URLError where error.code == .timedOut {
            return .timeout
        }
        switch response.statusCode {
        case 200..<300:
            struct Body: Decodable { var delay: Int }
            guard let body = try? Self.decoder.decode(Body.self, from: data) else { throw ControllerError.malformedResponse }
            return body.delay > 0 ? .milliseconds(body.delay) : .timeout
        case 408, 504: return .timeout
        case 401: throw ControllerError.unauthorized
        default: return .failed
        }
    }

    func line(of node: String, refresh: Bool) async throws -> NodeLine? {
        let (data, response) = try await transport(lineRequest(node: node, refresh: refresh))
        // 400: a group, DIRECT, Tailscale or an IPv6 server has no line.
        if response.statusCode == 400 { return nil }
        try Self.check(response)
        guard let decoded = try? Self.decoder.decode(NodeLine.self, from: data) else { throw ControllerError.malformedResponse }
        return decoded
    }

    func quality(of node: String) async throws -> NodeQuality? {
        let (data, response) = try await transport(qualityRequest(node: node))
        // 400: a group, DIRECT, REJECT, Tailscale or an unsupported node cannot be tested.
        if response.statusCode == 400 { return nil }
        try Self.check(response)
        guard let decoded = try? Self.decoder.decode(NodeQuality.self, from: data) else { throw ControllerError.malformedResponse }
        return decoded
    }

    private static func check(_ response: HTTPURLResponse) throws {
        switch response.statusCode {
        case 200..<300: return
        case 401: throw ControllerError.unauthorized
        default: throw ControllerError.unexpectedStatus(response.statusCode)
        }
    }

    /// Ephemeral session with proxies disabled: requests to the local controller must not be sent to
    /// whatever system proxy happens to be configured, and nothing is cached or stored.
    static func urlSessionTransport() -> Transport {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.connectionProxyDictionary = [:]
        configuration.urlCache = nil
        configuration.httpMaximumConnectionsPerHost = 12
        let session = URLSession(configuration: configuration)
        return { request in
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse else { throw ControllerError.malformedResponse }
            return (data, http)
        }
    }
}

struct ModulePanel: Codable, Identifiable, Sendable {
    let id: Int
    let name, title, content: String
    let updated: TimeInterval
    let failed, scheduled, running: Bool
    var webKey: String?
}

extension ControllerClient {
    func moduleWeb(_ id: Int, _ payload: Data) async throws -> Data {
        let req = makeRequest(method: "POST", segments: ["module-web", String(id)], body: payload, timeout: 10)
        let (data, response) = try await transport(req)
        try Self.check(response)
        return data
    }

    func modulePanels(run: Int? = nil) async throws -> [ModulePanel] {
        if let run {
            let (_, response) = try await transport(makeRequest(method: "POST", segments: ["module-panels", String(run)]))
            try Self.check(response)
        }
        let (data, response) = try await transport(makeRequest(method: "GET", segments: ["module-panels"]))
        try Self.check(response)
        return try JSONDecoder().decode([ModulePanel].self, from: data)
    }
}
