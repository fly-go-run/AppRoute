import Foundation

/// Deterministic synthetic `flows.jsonl` content shaped like the real log (about 170 apps, a record and one or two updates per
/// flow, updates arriving a few records later, some very late or early), for the replay equivalence test and for
/// `scripts/bench-flow-replay.sh`. Contains no real flow data.
struct SyntheticFlowLog {
    struct Generator: RandomNumberGenerator {
        var state: UInt64
        mutating func next() -> UInt64 {
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = state
            z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            return z ^ (z >> 31)
        }
    }

    private struct Process {
        var signingIdentifier: String
        var executablePath: String?
        var appBundlePath: String?
        var appBundleIdentifier: String?
        var teamIdentifier: String?
        var verifiedSigningIdentifier: String?
        /// Records before this index of the app's own flows are written without the verified identity (an older log).
        var verifiedFromFlow = 0
    }

    private var rng: Generator
    private var processes: [Process] = []
    private var hosts: [String] = []
    private var start = Date(timeIntervalSince1970: 1_760_000_000)
    private var flowNumber = 0
    private var pendingUpdates: [(due: Int, update: FlowUpdate)] = []
    private var sinceVerified: [Int: Int] = [:]

    init(seed: UInt64 = 7, apps: Int = 170) {
        rng = Generator(state: seed)
        for index in 0..<apps {
            switch index % 10 {
            case 0..<4:
                // A bundled app; some have helper processes inside the bundle (browser, Electron).
                let name = "App\(index)"
                let bundle = "/Applications/\(name).app"
                let identifier = "com.example.\(name.lowercased())"
                processes.append(Process(signingIdentifier: identifier, executablePath: "\(bundle)/Contents/MacOS/\(name)",
                                         appBundlePath: bundle, appBundleIdentifier: identifier, teamIdentifier: "TEAM\(index % 7)"))
                if index % 4 == 0 {
                    for helper in ["Renderer", "GPU", "Network"] {
                        processes.append(Process(signingIdentifier: "\(identifier).helper",
                                                 executablePath: "\(bundle)/Contents/Frameworks/\(name) Helper (\(helper)).app/Contents/MacOS/\(name) Helper (\(helper))",
                                                 appBundlePath: bundle, appBundleIdentifier: identifier, teamIdentifier: "TEAM\(index % 7)"))
                    }
                }
            case 4..<7:
                processes.append(Process(signingIdentifier: "tool\(index)", executablePath: "/opt/homebrew/bin/tool\(index)"))
            case 7:
                // A versioned CLI install and a signed tool whose verified identity appears only in newer records.
                processes.append(Process(signingIdentifier: "cli\(index)", executablePath: "/Users/tester/.local/share/cli\(index)/versions/2.1.\(index)"))
            case 8:
                processes.append(Process(signingIdentifier: "com.example.signed\(index)", executablePath: "/Users/tester/bin/signed\(index)",
                                         teamIdentifier: "TEAM\(index % 5)", verifiedSigningIdentifier: "com.example.signed\(index)",
                                         verifiedFromFlow: 8))
            default:
                if index % 20 == 9 {
                    processes.append(Process(signingIdentifier: "unknown\(index)"))
                } else {
                    processes.append(Process(signingIdentifier: "com.apple.daemon\(index)", executablePath: "/usr/libexec/daemon\(index)"))
                }
            }
        }
        for index in 0..<3000 { hosts.append("service-\(index % 977).edge-cache-\(index % 31).region\(index % 13).content-delivery.example.com") }
    }

    /// Roughly Zipf: a few apps open most of the flows.
    private mutating func pickProcess() -> Int {
        let unit = Double.random(in: 0..<1, using: &rng)
        return min(processes.count - 1, Int(Double(processes.count) * unit * unit * unit))
    }

    private mutating func uuid() -> UUID {
        let high = rng.next(), low = rng.next()
        return withUnsafeBytes(of: (high, low)) { UUID(uuid: $0.load(as: uuid_t.self)) }
    }

    /// The next lines in log order: one record, and the updates that fall due at this point.
    mutating func nextLines() throws -> [Data] {
        flowNumber += 1
        let when = start.addingTimeInterval(Double(flowNumber) * 0.15)
        let processIndex = pickProcess()
        let process = processes[processIndex]
        let ofApp = (sinceVerified[processIndex] ?? 0)
        sinceVerified[processIndex] = ofApp + 1
        let verified = ofApp >= process.verifiedFromFlow
        let udp = Int.random(in: 0..<100, using: &rng) < 35
        let host = Int.random(in: 0..<100, using: &rng) < 80 ? hosts.randomElement(using: &rng) : nil
        var record = FlowRecord(
            id: uuid(), timestamp: when, proto: udp ? "udp" : "tcp", signingIdentifier: process.signingIdentifier,
            pid: Int32.random(in: 100..<90_000, using: &rng), executablePath: process.executablePath,
            appBundlePath: process.appBundlePath, appBundleIdentifier: process.appBundleIdentifier,
            teamIdentifier: process.teamIdentifier, verifiedSigningIdentifier: verified ? process.verifiedSigningIdentifier : nil,
            remoteHostname: host,
            remoteEndpoint: "\(Int.random(in: 1...223, using: &rng)).\(Int.random(in: 0...255, using: &rng)).\(Int.random(in: 0...255, using: &rng)).\(Int.random(in: 1...254, using: &rng)):\(udp ? 443 : 443)",
            handling: Int.random(in: 0..<100, using: &rng) < 70 ? .core : .direct)
        if record.handling == .core { record.coreSourcePort = UInt16.random(in: 20_000..<60_000, using: &rng) }
        let encoder = JSONEncoder.flowLog

        var lines: [Data] = []
        // About one flow in 40 has its first update written before its record (the extension's two writers race).
        let early = Int.random(in: 0..<40, using: &rng) == 0
        let known = FlowUpdate(flowID: record.id, timestamp: when.addingTimeInterval(1), rule: "Process", rulePayload: process.signingIdentifier,
                               chain: ["节点选择", "自动选择", "香港 \(Int.random(in: 1...30, using: &rng))"])
        if early { lines.append(try encoder.encode(known)) }
        lines.append(try encoder.encode(record))
        if !early, Int.random(in: 0..<100, using: &rng) < 55 { pendingUpdates.append((flowNumber + Int.random(in: 0...6, using: &rng), known)) }
        // The closing update: usually soon, sometimes a long time later (outside the recent window).
        let late = Int.random(in: 0..<6, using: &rng) == 0
        let closing = FlowUpdate(flowID: record.id, timestamp: when.addingTimeInterval(late ? 600 : 3),
                                 uploadBytes: Int64.random(in: 0..<100_000, using: &rng), downloadBytes: Int64.random(in: 0..<5_000_000, using: &rng),
                                 closedAt: when.addingTimeInterval(late ? 600 : 3))
        if Int.random(in: 0..<100, using: &rng) < 40 {
            pendingUpdates.append((flowNumber + (late ? Int.random(in: 600...4000, using: &rng) : Int.random(in: 1...40, using: &rng)), closing))
        }
        while let due = pendingUpdates.firstIndex(where: { $0.due <= flowNumber }) {
            lines.append(try encoder.encode(pendingUpdates.remove(at: due).update))
        }
        return lines
    }

    /// Lines until the encoded size (with newlines) reaches `bytes`.
    static func lines(bytes: Int, seed: UInt64 = 7, apps: Int = 170) throws -> [Data] {
        var generator = SyntheticFlowLog(seed: seed, apps: apps)
        var result: [Data] = []
        var total = 0
        while total < bytes {
            for line in try generator.nextLines() {
                result.append(line)
                total += line.count + 1
            }
        }
        return result
    }

    static func joined(_ lines: [Data]) -> Data {
        var data = Data(capacity: lines.reduce(0) { $0 + $1.count + 1 })
        for line in lines { data.append(line); data.append(0x0A) }
        return data
    }
}
