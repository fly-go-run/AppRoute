import Foundation
import Darwin

// Same local control plane and ephemeral echo peer as the Mac smoke test,
// but with the mobile policy ABI, no desktop state, and actual TUN packets.
extension MacCoreSmoke {
    static func mobileTailnet(home: String, peer: String) async throws {
        let generation: UInt64 = 9001
        precondition(ArTsConfigure(generation, home, #"{"hostname":"mobile-lab"}"#) == 1)
        defer { ArTsStop(generation) }
        var ready = false
        for _ in 0..<100 {
            if let raw = ArTsStatus(generation, 1) {
                defer { ArTsFree(raw) }
                let status = try JSONDecoder().decode(TailscaleStatus.self, from: Data(bytes: raw, count: strlen(raw)))
                if status.state == .running && status.peers.contains(where: { $0.ips.contains(peer) }) {
                    ready = true
                    break
                }
            }
            try await Task.sleep(for: .milliseconds(120))
        }
        precondition(ready)
        let config = #"{"version":1,"rules":"MATCH,REJECT","dns":{"tunServers":["10.73.0.2"],"fakeIpRange":"198.18.0.1/16","filterAAAA":true}}"#
        let tailnet = CoreABI.Tailnet(id: generation, dial: ArTsDial, dns: ArTsDNS)
        let core = CoreABI.start(config, tailnet: tailnet)!
        defer { ar_core_stop(core) }
        let tun = ar_tun_start(core, 1500, "mobile", "", "", false)!
        defer { ar_tun_cancel(tun); ar_tun_stop(tun) }

        func exchange(_ dest: [UInt8], _ port: UInt16, _ payload: [UInt8]) -> [UInt8] {
            let length = payload.count + 28
            var ip: [UInt8] = [69,0,0,UInt8(length),0,0,0,0,64,17,0,0,10,73,0,1] + dest
            var sum = 0
            for i in stride(from: 0, to: 20, by: 2) { sum += Int(ip[i])*256 + Int(ip[i+1]) }
            while sum > 65535 { sum = (sum & 65535) + (sum >> 16) }
            ip[10] = UInt8(truncatingIfNeeded: ~sum >> 8)
            ip[11] = UInt8(truncatingIfNeeded: ~sum)
            ip += [122,183,UInt8(port >> 8),UInt8(truncatingIfNeeded: port),0,UInt8(length-20),0,0]
            let frame: [UInt8] = [4,UInt8(length),0,0,0] + ip + payload
            precondition(ar_tun_inject(tun, frame, frame.count) == 1)
            var out = [UInt8](repeating: 0, count: 4096)
            for _ in 0..<5 {
                let n = Int(ar_tun_read(tun, &out, out.count, 1000))
                if n >= 33 {
                    precondition(Array(out[17..<21]) == dest && out[27] == 122 && out[28] == 183)
                    return Array(out[33..<n])
                }
            }
            preconditionFailure("mobile UDP timeout on port \(port)")
        }

        let ip = peer.split(separator: ".").map { UInt8($0)! }
        let dns: [UInt8] = [10,73,0,2]
        func query(_ name: String, _ type: UInt8) -> [UInt8] {
            var q: [UInt8] = [0,1,1,0,0,1,0,0,0,0,0,0]
            for label in name.split(separator: ".") {
                q.append(UInt8(label.utf8.count))
                q.append(contentsOf: label.utf8)
            }
            return exchange(dns, 53, q + [0,0,type,0,1])
        }
        let name = "peer.lab-tailnet.ts.net"
        precondition(query(name, 1).suffix(4).elementsEqual(ip))
        precondition(query("missing.lab-tailnet.ts.net", 1)[3] & 15 == 3)
        precondition(query("public.example", 1).suffix(4).prefix(2).elementsEqual([198,18]))
        precondition(CoreABI.apply(core, config, tailnet: tailnet))
        precondition(!CoreABI.apply(core, "{}", tailnet: tailnet))
        precondition(query(name, 1).suffix(4).elementsEqual(ip))
        let tcp = CoreABI.openTCP(core, host: peer, port: 7001, mode: AR_FLOW_STRICT,
                                  identity: .init(process: "", path: "", user: ""))
        precondition(tcp >= 0)
        var b: UInt8 = 65
        precondition(write(tcp, &b, 1) == 1)
        b = 0
        precondition(read(tcp, &b, 1) == 1 && b == 65)
        close(tcp)
        precondition(exchange(ip, 7002, [65,66,67]) == [65,66,67])
        ArTsStop(generation)
        precondition(ArTsDial(generation, peer, 7001, 0) == -1)
        precondition(query(name, 1)[3] & 15 == 2, "stale node must not issue fake IPs")
        print("Mobile Rust + tailnet: TCP, TUN UDP, MagicDNS, NXDOMAIN, fake IP, reload and stop passed")
    }
}
