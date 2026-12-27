// Build this together with the app's UDPWire.swift and Rust's C header.
import Darwin
import Foundation

@main
struct NativeUDPTest {
    static func write(_ fd: Int32, _ data: Data) {
        let n = data.withUnsafeBytes { Darwin.send(fd, $0.baseAddress, $0.count, 0) }
        precondition(n == data.count)
    }

    static func read(_ fd: Int32) -> UDPWire.Message {
        var bytes = [UInt8](repeating: 0, count: UDPWire.maxMessage + 1)
        let n = bytes.withUnsafeMutableBytes { Darwin.recv(fd, $0.baseAddress, $0.count, 0) }
        precondition(n > 0)
        return bytes.withUnsafeBytes { UDPWire.decode(UnsafeRawBufferPointer(rebasing: $0.prefix(n)))! }
    }

    static func udp(_ core: OpaquePointer, _ process: String, _ user: String, _ mode: UInt32 = AR_FLOW_RULES) -> Int32 {
        CoreABI.openUDP(core, mode: mode, identity: .init(process: process, path: "", user: user))
    }

    static func noTraffic(_ fd: Int32) {
        var descriptor = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        precondition(poll(&descriptor, 1, 150) == 0)
    }

    static func main() {
        alarm(8)
        let server = socket(AF_INET, SOCK_DGRAM, 0)
        precondition(server >= 0)
        defer { close(server) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                precondition(bind(server, $0, size) == 0)
                precondition(getsockname(server, $0, &size) == 0)
            }
        }
        let endpoint = UDPEndpoint(host: .ipv4([127, 0, 0, 1]), port: UInt16(bigEndian: address.sin_port))
        let config = #"{"version":1,"rules":"IN-USER,com.test,DIRECT\nMATCH,REJECT"}"#
        let core = ar_core_start(config, nil)!
        let fd = udp(core, "example", "com.test")
        let blocked = udp(core, "", "other")
        let strict = udp(core, "", "com.test", AR_FLOW_STRICT)
        precondition(min(fd, blocked, strict) >= 0)
        defer { close(fd); close(blocked); close(strict) }
        let probe = UDPWire.encode(UDPDatagram(endpoint: endpoint, payload: Data([42])))!
        let quic = udp(core, "", "other")
        precondition(quic >= 0)
        let dest = UDPEndpoint(host: .ipv4([203,0,113,10]), port: 443)
        write(quic, UDPWire.encode(UDPDatagram(endpoint: dest, payload: Data([1])))!)
        guard case .close(.refused) = read(quic) else { fatalError("QUIC should fall back promptly") }
        close(quic)
        write(blocked, probe)
        write(strict, probe)
        guard case .close(.unreachable) = read(strict) else { fatalError("strict route") }
        noTraffic(server)
        write(blocked, UDPWire.abortMessage)
        guard case .close(.aborted) = read(blocked) else { fatalError("abort") }

        var peer = sockaddr()
        var received = [UInt8](repeating: 0, count: 65536)
        for count in [0, 1, 8192] {
            let packet = UDPDatagram(endpoint: endpoint, payload: Data(repeating: 75, count: count))
            write(fd, UDPWire.encode(packet)!)
            let n = received.withUnsafeMutableBytes {
                recvfrom(server, $0.baseAddress, $0.count, 0, &peer, &size)
            }
            precondition(n == count && Data(received.prefix(n)) == packet.payload)
            let sent = received.withUnsafeBytes { sendto(server, $0.baseAddress, n, 0, &peer, size) }
            precondition(sent == n)
            guard case .datagram(let answer) = read(fd), answer == packet else {
                fatalError("invalid UDP reply")
            }
        }
        // Optional wall-clock regression in addition to the paused Tokio clock test.
        // The last upload is above. The same peer must remain usable beyond both
        // the old 90-second deadline and a full 300-second idle window.
        if ProcessInfo.processInfo.environment["APPROUTE_UDP_SOAK"] == "1" {
            alarm(360)
            let start = ProcessInfo.processInfo.systemUptime
            for index in 1...11 {
                sleep(30)
                let payload = Data([UInt8(index)])
                let n = payload.withUnsafeBytes { sendto(server, $0.baseAddress, $0.count, 0, &peer, size) }
                precondition(n == 1)
                var poller = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                precondition(poll(&poller, 1, 3000) == 1)
                let expected = UDPDatagram(endpoint: endpoint, payload: payload)
                precondition(read(fd) == .datagram(expected))
                print("Downlink-only", index, "elapsed", ProcessInfo.processInfo.systemUptime - start)
                fflush(stdout)
            }
            alarm(8)
        }
        precondition(ar_core_apply(core, #"{"version":1,"rules":"MATCH,REJECT"}"#, nil) == 0)
        write(fd, probe)
        noTraffic(server)
        write(fd, UDPWire.closeMessage)
        guard case .close(.normal) = read(fd) else { fatalError("close") }
        // Hold a proxy handshake open on one destination. Another target
        // using the same native flow must continue to send and receive.
        let listener = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(listener) }
        address.sin_port = 0
        withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                precondition(bind(listener, $0, size) == 0)
                precondition(getsockname(listener, $0, &size) == 0)
            }
        }
        precondition(listen(listener, 2) == 0)
        let port = UInt16(bigEndian: address.sin_port)
        let profile = #"{"version":1,"rules":"IP-CIDR,203.0.113.0/24,hold\nMATCH,DIRECT","nodes":[{"type":"trojan","name":"hold","server":"127.0.0.1","port":\#(port),"password":"abc","udp":true}]}"#
        precondition(ar_core_apply(core, profile, nil) == 0)
        let flow = udp(core, "", "")
        defer { close(flow) }
        let hold = UDPEndpoint(host: dest.host, port: 1234)
        write(flow, UDPWire.encode(UDPDatagram(endpoint: hold, payload: Data([42])))!)
        let stalled = accept(listener, nil, nil)
        precondition(stalled >= 0)
        var byte: UInt8 = 0
        precondition(recv(stalled, &byte, 1, 0) == 1)
        write(flow, probe)
        precondition(recv(server, &byte, 1, 0) == 1 && byte == 42)
        close(stalled)
        write(flow, UDPWire.closeMessage)
        // A DIRECT app can reuse the same flow for a restored fake IP
        // and a numeric destination. Use localhost to keep both local.
        let mixed = ar_core_start(#"{"version":1,"rules":"MATCH,REJECT","dns":{"fakeIpRange":"198.18.0.1/16"}}"#, nil)!
        let query: [UInt8] = [0,1,1,0,0,1,0,0,0,0,0,0,9] + Array("localhost".utf8) + [0,0,1,0,1]
        var answer = [UInt8](repeating: 0, count: 512)
        let n = ar_core_local_dns(mixed, query, query.count, &answer, 512)
        precondition(n > query.count && Array(answer[n-4..<n]) == [198,18,0,4])
        let overrideFD = udp(mixed, "", "", AR_FLOW_DIRECT_RESTORE)
        precondition(overrideFD >= 0)
        let fake = UDPEndpoint(host: .ipv4([198,18,0,4]), port: endpoint.port)
        write(overrideFD, UDPWire.encode(UDPDatagram(endpoint: fake, payload: Data([21])))!)
        write(overrideFD, probe)
        // localhost can resolve to ::1, so only the numeric packet is required.
        repeat { precondition(recv(server, &byte, 1, 0) == 1) } while byte == 21
        precondition(byte == 42)
        write(overrideFD, UDPWire.closeMessage)
        close(overrideFD)
        ar_core_stop(mixed)
        let idle = udp(core, "", "")
        precondition(idle >= 0)
        ar_core_stop(core)
        guard case .close(.normal) = read(idle) else { fatalError("stop") }
        close(idle)
        print("Swift UDPWire round trip, identity, reload and close passed")
    }
}
