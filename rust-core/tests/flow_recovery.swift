import Darwin
import Foundation

// Shadow only the system-owned endpoint in this standalone executable.
// The production pump, its Dispatch sources and both socket ends are real.
final class NEAppProxyTCPFlow: @unchecked Sendable {
    let eof = DispatchSemaphore(value: 0)
    let finished = DispatchSemaphore(value: 0)
    let writing = DispatchSemaphore(value: 0)
    let reading = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var reader: (@Sendable (Data?, Error?) -> Void)?
    private var writer: (@Sendable (Error?) -> Void)?
    private(set) var received = Data()
    private let delayWrite: Bool

    init(delayWrite: Bool = false) { self.delayWrite = delayWrite }

    func open(withLocalFlowEndpoint: Any?, completionHandler: @escaping @Sendable (Error?) -> Void) {
        completionHandler(nil)
    }
    func readData(completionHandler: @escaping @Sendable (Data?, Error?) -> Void) {
        lock.withLock { reader = completionHandler }
        reading.signal()
    }
    func deliver(_ data: Data?) {
        let callback = lock.withLock {
            defer { reader = nil }
            return reader
        }
        callback?(data, nil)
    }
    func write(_ data: Data, completionHandler: @escaping @Sendable (Error?) -> Void) {
        received.append(data)
        if delayWrite {
            lock.withLock { writer = completionHandler }
            writing.signal()
        } else {
            completionHandler(nil)
        }
    }
    func completeWrite() {
        let callback = lock.withLock {
            defer { writer = nil }
            return writer
        }
        callback?(nil)
    }
    func closeWriteWithError(_ error: Error?) {
        precondition(error == nil)
        eof.signal()
    }
    func closeReadWithError(_ error: Error?) {
        precondition(error == nil)
        deliver(nil)
    }
    func start(_ fd: Int32) {
        let pump = TCPFlowPump(flow: self, fd: fd) { [finished] in finished.signal() }
        pump.start()
    }
}

@main
struct FlowRecovery {
    static func wait(_ signal: DispatchSemaphore) {
        precondition(signal.wait(timeout: .now() + 6) == .success)
    }

    /// Descriptors of a finished flow close a little later on other queues.
    /// Wait until the count holds still, so none closes during a check.
    static func settledDescriptors() -> Int {
        var count = FlowDescriptors.count()!, still = 0
        for _ in 0..<500 where still < 20 {
            usleep(10_000)
            let now = FlowDescriptors.count()!
            still = now == count ? still + 1 : 0
            count = now
        }
        precondition(still == 20)
        return count
    }

    static func halfClose() {
        var pair = [Int32](repeating: 0, count: 2)
        precondition(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        let flow = NEAppProxyTCPFlow(delayWrite: true)
        flow.start(pair[0])
        precondition(write(pair[1], "a", 1) == 1)
        precondition(shutdown(pair[1], SHUT_WR) == 0)
        wait(flow.writing)
        precondition(flow.eof.wait(timeout: .now() + .milliseconds(100)) == .timedOut)
        flow.completeWrite()
        wait(flow.eof)
        // An idle half-close must still allow uploads after the cleanup check.
        precondition(flow.finished.wait(timeout: .now() + .milliseconds(2400)) == .timedOut)
        flow.deliver(Data([42]))
        var byte: UInt8 = 0
        precondition(read(pair[1], &byte, 1) == 1 && byte == 42)
        close(pair[1])
        wait(flow.finished)
        precondition(flow.received == Data("a".utf8))
        print("PASS delayed write and continued upload after peer FIN")
    }

    static func appHalfClose() {
        var pair = [Int32](repeating: 0, count: 2)
        precondition(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        let flow = NEAppProxyTCPFlow()
        flow.start(pair[0])
        wait(flow.reading)
        flow.deliver(nil)
        var byte: UInt8 = 0
        precondition(read(pair[1], &byte, 1) == 0)
        precondition(flow.finished.wait(timeout: .now() + .milliseconds(2400)) == .timedOut)
        precondition(write(pair[1], "reply", 5) == 5)
        close(pair[1])
        wait(flow.finished)
        precondition(flow.received == Data("reply".utf8))
        print("PASS delayed reply after app FIN")
    }

    static func main() throws {
        let env = ProcessInfo.processInfo.environment
        let seconds = UInt32(env["AR_LAB_SECONDS"] ?? "0")!
        let idle = UInt32(env["AR_LAB_IDLE"] ?? "0")!
        let rapid = env["AR_LAB_RAPID"] == "1"
        alarm(seconds + 180)
        let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: home) }
        try FileHandle(forReadingFrom: URL(fileURLWithPath: "/dev/null")).close()
        var limits = rlimit()
        precondition(getrlimit(RLIMIT_NOFILE, &limits) == 0)
        let hard = limits.rlim_max
        limits.rlim_cur = 256
        precondition(setrlimit(RLIMIT_NOFILE, &limits) == 0)
        precondition(FlowDescriptors.prepare() == nil)
        precondition(getrlimit(RLIMIT_NOFILE, &limits) == 0 && limits.rlim_max == hard)
        precondition(limits.rlim_cur > 256)
        print("PASS soft limit raised to \(limits.rlim_cur), hard limit unchanged")
        halfClose()
        appHalfClose()

        let server = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(server) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                precondition(bind(server, $0, size) == 0 && listen(server, 4) == 0)
                precondition(getsockname(server, $0, &size) == 0)
            }
        }
        let port = UInt16(bigEndian: address.sin_port)
        let config = #"{"version":1,"nodes":[{"name":"local","type":"http","server":"127.0.0.1","port":\#(port)}],"rules":"MATCH,local"}"#
        let core = CoreABI.start(config, desktop: true, home: home.path)!
        defer { ar_core_stop(core) }
        let app = CoreABI.Identity(process: "test", path: "", user: "")
        func connect(_ code: inout Int32) -> Int32 {
            CoreABI.openTCP(core, host: "203.0.113.9", port: 8888, mode: 0, identity: app, openErrno: &code)
        }
        func control(_ request: String) -> String {
            let reply = ar_core_control(core, request)!
            defer { ar_string_free(reply) }
            return String(cString: reply)
        }
        func attempt(online: Bool) -> NEAppProxyTCPFlow {
            var code: Int32 = 0
            let fd = connect(&code)
            precondition(fd >= 0 && code == 0)
            let flow = NEAppProxyTCPFlow()
            flow.start(fd)
            let client = accept(server, nil, nil)
            precondition(client >= 0)
            var request = [UInt8](repeating: 0, count: 2048)
            var bytes = 0
            while !request.prefix(bytes).suffix(4).elementsEqual("\r\n\r\n".utf8) {
                let n = request.withUnsafeMutableBytes { read(client, $0.baseAddress! + bytes, $0.count - bytes) }
                precondition(n > 0)
                bytes += n
            }
            let reply = online ? "HTTP/1.1 200 OK\r\n\r\nok" : "HTTP/1.1 503 Offline\r\nContent-Length: 0\r\n\r\n"
            precondition(reply.withCString { write(client, $0, reply.utf8.count) } == reply.utf8.count)
            close(client)
            wait(flow.eof)
            precondition(flow.received == Data((online ? "ok" : "").utf8))
            return flow
        }

        let first = attempt(online: true)
        first.deliver(nil)
        wait(first.finished)
        limits.rlim_cur = 256
        precondition(setrlimit(RLIMIT_NOFILE, &limits) == 0)
        _ = control(#"{"op":"network","online":false,"change":1}"#)
        let url = home.appendingPathComponent("diagnostic.jsonl")
        let log = NetworkDiagnosticLog(url: url)
        let monitor = FlowDescriptorMonitor(log: log, flows: CoreFlowTable())
        log.start()
        monitor.record(.startup)
        log.flush()
        _ = settledDescriptors()
        var spare: [Int32] = []
        while true {
            let fd = open("/dev/null", O_RDONLY)
            if fd < 0 { break }
            spare.append(fd)
        }
        var code: Int32 = 0
        precondition(connect(&code) == -1 && code == EMFILE)
        code = 0
        precondition(CoreABI.openUDP(core, mode: 0, identity: app, openErrno: &code) == -1 && code == EMFILE)
        precondition(FlowDescriptors.count() == 256)
        for _ in 0..<2 {
            monitor.failed(.udp, error: EmbeddedCore.OpenFailure(code: code))
        }
        spare.forEach { close($0) }
        log.flush()
        let entries = EventLogCodec.records(in: NetworkDiagnosticCodec.exportFile(url)!)
        precondition(entries.filter { $0.text == "descriptors" }.count == 2) // startup and one throttled failure
        let detail = entries.last!.detail!
        precondition(detail.contains(#""errorCode":24"#) && detail.contains(#""open":256"#))
        precondition(detail.contains(#""soft":256"#) && detail.contains(#""transport":"udp""#))
        print("PASS TCP and UDP report EMFILE with 256 descriptors")

        let baseline = settledDescriptors()
        func checkReleased() {
            // The source cancellation handler may run just after onFinish.
            for _ in 0..<100 {
                if let count = FlowDescriptors.count(), count <= baseline { return }
                usleep(10_000)
            }
            fatalError("fds after cleanup: \(String(describing: FlowDescriptors.count())), expected at most \(baseline)")
        }
        func clock() -> UInt64 { DispatchTime.now().uptimeNanoseconds / 1_000_000 }
        let start = clock()
        var round = 0, rejected = 0, delivered = 0
        func sample(_ phase: String, first: UInt64 = 0) {
            var info = proc_taskinfo()
            let size = Int32(MemoryLayout.size(ofValue: info))
            precondition(proc_pidinfo(getpid(), PROC_PIDTASKINFO, 0, &info, size) == size)
            let fd = FlowDescriptors.count()!
            print("LAB phase=\(phase) ms=\(clock()-start) round=\(round) fd=\(fd) rss=\(info.pti_resident_size/1024) rejected=\(rejected) tcp=\(delivered) first_ms=\(first)")
            fflush(nil)
        }
        sample("start")
        repeat {
            round += 1
            _ = control(#"{"op":"network","online":false,"change":1}"#)
            // No app EOF after a failed dial. Keep the fixtures alive until
            // every pump has finished, without restarting the core.
            for _ in 0..<(round == 1 ? 2 : 1) {
                let flows = (0..<(round == 1 ? 140 : 52)).map { _ in attempt(online: false) }
                for flow in flows { wait(flow.finished) }
                rejected += flows.count
            }
            checkReleased()
            if round == 1 {
                for i in 0..<idle {
                    if i % 10 == 0 { sample("idle") }
                    sleep(1)
                }
            }
            if round % 13 == 0 { precondition(CoreABI.apply(core, config, tailnet: nil)) }
            let begin = clock()
            let change = [3, 0, 2][(round - 1) % 3]
            _ = control(#"{"op":"network","online":true,"change":\#(change)}"#)
            var firstMS: UInt64 = 0
            for i in 0..<20 {
                let flow = attempt(online: true)
                if i == 0 { firstMS = clock() - begin }
                flow.deliver(nil)
                wait(flow.finished)
                delivered += 1
            }
            checkReleased()
            precondition(control(#"{"op":"connections"}"#) == "[]")
            sample("recovered", first: firstMS)
            if !rapid && round >= 13 && clock() - start < UInt64(seconds) * 1000 { sleep(1) }
        } while round < 13 || clock() - start < UInt64(seconds) * 1000
        sample("end")
        print("PASS \(rejected) offline attempts, \(delivered) delivered after recovery, final fds \(FlowDescriptors.count()!), baseline \(baseline)")
    }
}
