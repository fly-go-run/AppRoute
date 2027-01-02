import Foundation

/// Which line the path from this network to a node's server takes (LR1, `GET /proxies/{node}/line`): the outbound path only,
/// measured from the network the Mac is on now.
struct NodeLine: Codable, Equatable, Sendable {
    /// One group of hops: the local network, a backbone, the stretch abroad, and the server last (named as the node writes it).
    struct Station: Codable, Equatable, Sendable {
        var name: String
        /// Milliseconds of the last hop of the station that answered; nil when none did.
        var rtt: Int?
        var hops: [String]
    }

    /// `CN2 GIA`, `CN2 GT`, `163`, `联通 9929`, `联通 4837`, `移动 CMI`, `移动 CMNET`, `国内中转`, `网关接管` or `未识别`.
    var line: String
    /// The carrier of the first backbone hop (`电信`, `联通`, `移动`).
    var isp: String?
    /// The ICMP round trip to the server, in milliseconds; nil when the server did not answer.
    var rtt: Int?
    var stations: [Station]
    /// Unix milliseconds of the measurement.
    var measuredAt: Int64

    /// The core's words (`rust-tailnet/src/line.rs`), compared with what it reports; shown with `inAppLanguage`.
    static let unknown = "未识别"
    static let takeover = "网关接管"

    var measuredDate: Date { Date(timeIntervalSince1970: TimeInterval(measuredAt) / 1000) }

    /// The word on a tile (LR2): only `网关接管` (an actionable exception). Ordinary outbound lines stay in the inspector.
    var tileWord: String? { line == Self.takeover ? line.inAppLanguage : nil }

    /// The core's name for the stations on this network before the backbone.
    static let localStation = "本地网络"

    /// The server, its station last.
    var serverStation: Station? { stations.last }
    /// The stations before the server.
    var routeStations: [Station] { Array(stations.dropLast()) }

    /// 途经: the stations the path went through, nothing when that is only the local network.
    var passedStations: [Station] { routeStations.contains { $0.name != Self.localStation } ? routeStations : [] }

    /// A station's round trip as the row says it. A router that answered slower than the server did would read as a contradiction
    /// (it is nearer), so such a number is not shown.
    func rttText(of station: Station) -> String? {
        guard let value = station.rtt else { return nil }
        if let total = rtt, value > total { return nil }
        return "\(value) ms"
    }
}

extension NodeLine.Station {
    /// The hop addresses, for the tooltip; they describe the owner's network and are never shown otherwise.
    var hopsHelp: String { hops.joined(separator: "\n") }
}
