// One process per run (tests/peer/tailnetlab drives it). No real identity or public control URL.
import Darwin
import Foundation

func now() -> Double { Double(DispatchTime.now().uptimeNanoseconds) / 1e6 }
func report(_ s: String) {
  FileHandle.standardOutput.write(Data((s + "\n").utf8))
}
func check(_ ok: Bool, _ reason: String) {
  if !ok {
    report("FAIL " + reason)
    exit(1)
  }
}
func usage() -> (Double, Double) {
  var u = rusage()
  getrusage(RUSAGE_SELF, &u)
  func ms(_ t: timeval) -> Double { Double(t.tv_sec) * 1000 + Double(t.tv_usec) / 1000 }
  return (ms(u.ru_utime) + ms(u.ru_stime), Double(u.ru_maxrss) / 1_048_576)
}
func waitFor(_ reason: String, _ condition: () -> Bool) {
  let deadline = now() + 15000
  while !condition() {
    check(now() < deadline, reason)
    usleep(20_000)
  }
}
func status(_ full: Int32 = 1) -> [String: Any] {
  guard let raw = ArTsStatus(1, full) else { return [:] }
  defer { ArTsFree(raw) }
  return (try? JSONSerialization.jsonObject(with: Data(bytes: raw, count: strlen(raw))))
    as? [String: Any] ?? [:]
}
func openFlow(_ ip: String, _ udp: Bool, _ phase: String = "warmup") -> Int32 {
  let fd = ArTsDial(1, ip, udp ? 7002 : 7001, udp ? 1 : 0)
  check(fd >= 0, phase + (udp ? " udp-dial" : " tcp-dial"))
  var timeout = timeval(tv_sec: 5, tv_usec: 0)
  for opt in [SO_RCVTIMEO, SO_SNDTIMEO] {
    setsockopt(fd, SOL_SOCKET, opt, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout)))
  }
  return fd
}
func echo(_ fd: Int32, _ payload: [UInt8], _ reason: String, finish: Bool = false) {
  let count = payload.count
  var reply = [UInt8](repeating: 0, count: count)
  payload.withUnsafeBytes { bytes in
    var offset = 0
    while offset < count {
      let n = write(fd, bytes.baseAddress! + offset, count - offset)
      check(n > 0, reason + " write")
      offset += n
    }
  }
  if finish { check(shutdown(fd, SHUT_WR) == 0, "shutdown write") }
  reply.withUnsafeMutableBytes { bytes in
    var offset = 0
    while offset < count {
      let n = read(fd, bytes.baseAddress! + offset, count - offset)
      check(n > 0, reason + " read")
      offset += n
    }
  }
  check(payload == reply, reason + " contents")
}
// The authenticated Mac smoke test exercises lookup by configured name.
// Here we also require an actual ICMP reply, identical cached bytes, and
// invalidation on a simulated network change.
func checkLocalLine() {
  func line(_ flags: UInt8) -> Data {
    var bytes = [UInt8](repeating: 0, count: 4096)
    let n = ArMacLine(0x7f00_0001, 7001, flags, &bytes, 4096)
    check(n > 0, "line result")
    return Data(bytes.prefix(Int(n)))
  }
  let first = line(4)
  let result = try! JSONSerialization.jsonObject(with: first) as! [String: Any]
  check(result["line"] as? String == "未识别" && (result["rtt"] as? Int ?? 0) > 0, "ICMP loopback")
  check(line(0) == first, "line cache")
  ArMacClearLines()
  usleep(5000)
  check(line(0) != first, "line cache reset")
}
alarm(90)
signal(SIGPIPE, SIG_IGN)
let env = ProcessInfo.processInfo.environment
if let value = env["APPROUTE_LAB_CYCLES"], let cycles = Int(value) {
  let base = env["APPROUTE_LAB_HOME"]!
  for index in 1...cycles {
    let gen = UInt64(index)
    check(ArTsConfigure(gen, base, #"{"hostname":"lifecycle"}"#) == 1, "start cycle")
    if index % 4 == 0 {
      usleep(2000)
    } else {
      waitFor("cycle ready") {
        guard let raw = ArTsStatus(gen, 0) else { return false }
        defer { ArTsFree(raw) }
        return String(cString: raw).contains("\"running\"")
      }
      for _ in 0..<(index % 4) { ArTsRebind(gen) }
      usleep(UInt32(index % 7) * 1000)
    }
    ArTsStop(gen)
    check(ArTsStatus(gen, 1) == nil, "leaked generation")
  }
  report("PASS cycles")
  exit(0)
}
if env["APPROUTE_LAB_LOCK"] == "1" {
  let home = env["APPROUTE_LAB_HOME"]!
  let host = env["APPROUTE_LAB_IP"]!
  let cfg = #"{"hostname":"lock-client"}"#
  func current() -> [String: Any] { status() }
  func hasPeer() -> Bool {
    let s = current()
    return (s["peers"] as? [[String: Any]])?.contains {
      ($0["ips"] as? [String])?.contains(host) == true
    } == true
  }
  check(ArTsConfigure(1, home, cfg) == 1, "configure lock")
  waitFor("initial map") { hasPeer() }
  report("LOCK now")
  check(readLine() == "OK", "lock handshake")
  waitFor("verified lock map") {
    let s = current()
    check(s["problem"] == nil, "lock verification rejected")
    return (s["tailnetLock"] as? Bool) == true && hasPeer()
  }
  let socket = openFlow(host, false, "signed")
  echo(socket, [1, 2, 3, 5], "signed")
  close(socket)
  ArTsStop(1)
  check(ArTsConfigure(1, home, cfg) == 1, "restart locked node")
  waitFor("replay lock") { (current()["tailnetLock"] as? Bool) == true && hasPeer() }
  report("TAMPER now")
  waitFor("peer excluded") { !hasPeer() && (current()["tailnetLock"] as? Bool) == true }
  check(ArTsDial(1, host, 7001, 0) < 0, "reject modified signature")
  report("DOWNGRADE now")
  waitFor("deny unverified disable") { current()["problem"] as? String == "tailnet-lock" }
  check(ArTsDial(1, host, 7001, 0) < 0, "deny after downgrade")
  ArTsStop(1)
  report("PASS lock")
  exit(0)
}
if env["APPROUTE_LAB_RENEW"] == "1" {
  let base = env["APPROUTE_LAB_HOME"]!
  check(ArTsConfigure(1, base, #"{"hostname":"renew"}"#) == 1, "configure renewal")
  waitFor("first authorization URL") { status()["authURL"] as? String != nil }
  report("AUTH " + (status()["authURL"] as! String))
  waitFor("initial node") { status()["state"] as? String == "running" }
  let original = status()["ips"] as! [String]
  report("EXPIRE initial")
  waitFor("expired state") { status()["state"] as? String == "expired" }
  report("EXPIRED state")
  check(ArTsDial(1, "100.64.0.2", 80, 0) < 0, "expired node rejected")
  check(status(0)["authURL"] == nil, "expired URL privacy")
  waitFor("renewal URL") { status()["authURL"] as? String != nil }
  report("AUTH " + (status()["authURL"] as! String))
  waitFor("renewed node") { status()["state"] as? String == "running" }
  check(status()["ips"] as? [String] == original, "addresses changed")
  report("RENEWED ok")
  ArTsStop(1)
  exit(0)
}
let peer = env["APPROUTE_LAB_IP"]!
let home = env["APPROUTE_LAB_HOME"]!
let interactive = env["APPROUTE_LAB_KEY"] == nil
let target = env["APPROUTE_LAB_TARGET"]!
let cfg =
  #"{"hostname":"ar-lab","forwards":[{"port":8001,"target":"\#(target)","allow":["\#(peer)"]}]}"#
let t0 = now()
check(ArTsConfigure(1, home, cfg) == 1, "configure")
check(ArTsConfigure(2, home, cfg) == 0, "stale configure")
ArTsStop(2)
check(ArTsDial(1, "127.0.0.1", 80, 0) < 0, "non-tailnet")
if env["APPROUTE_LAB_APPROVAL"] == "1" {
  waitFor("approval state") { status()["state"] as? String == "needs-approval" }
  check(ArTsDial(1, peer, 7001, 0) < 0, "approval dial")
  check(status(0)["authURL"] == nil, "approval privacy")
  ArTsStop(1)
  report("PASS approval")
  exit(0)
}
if interactive {
  waitFor("login URL") {
    status()["authURL"] as? String != nil && status()["authURL"] as? String != ""
  }
  check(status(0)["authURL"] == nil, "login privacy")
  report("AUTH " + (status()["authURL"] as! String))
}
func ready() -> Bool {
  let s = status()
  guard s["state"] as? String == "running", let peers = s["peers"] as? [[String: Any]] else {
    return false
  }
  return peers.contains { ($0["ips"] as? [String])?.contains(peer) == true }
}
waitFor("ready", ready)
let readyMs = now() - t0
let info = status()
check((info["tailnet"] as? String)?.isEmpty == false, "tailnet name")
let list = info["peers"] as! [[String: Any]]
check(list.contains { ($0["os"] as? String)?.isEmpty == false }, "peer OS")
do {
  func dns(_ name: String) -> [UInt8] {
    var packet: [UInt8] = [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]
    for label in name.split(separator: ".") {
      packet.append(UInt8(label.utf8.count))
      packet.append(contentsOf: label.utf8)
    }
    packet += [0, 0, 1, 0, 1]
    var out = [UInt8](repeating: 0, count: 512)
    let n = ArTsDNS(1, packet, Int32(packet.count), &out, 512)
    check(n > 12, "DNS packet")
    return Array(out.prefix(Int(n)))
  }
  check(
    dns("alias.lab-tailnet.ts.net").suffix(4).elementsEqual(
      peer.split(separator: ".").map { UInt8($0)! }), "alias")
  check(dns("outside.lab-tailnet.ts.net")[3] & 15 == 3, "external alias rejected")
}
func listening() -> Bool {
  (status()["forwards"] as? [[String: Any]])?.first?["listening"] as? Bool == true
}
waitFor("listen", listening)
let own = (status()["ips"] as! [String]).first { !$0.contains(":") }!
report("FORWARD " + own)
check(readLine() == "OK", "inbound echo")
if env["APPROUTE_LAB_SPLIT"] == "1" {
  func answer(_ host: String) -> (Int32, [UInt8]) {
    var packet: [UInt8] = [0, 23, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]
    for label in host.split(separator: ".") {
      packet.append(UInt8(label.utf8.count))
      packet.append(contentsOf: label.utf8)
    }
    packet += [0, 0, 1, 0, 1]
    var buf = [UInt8](repeating: 0, count: 512)
    let n = ArTsDNS(1, packet, Int32(packet.count), &buf, 512)
    return (n, Array(buf.prefix(max(0, Int(n)))))
  }
  let suffix = "lab-tailnet.ts.net"
  waitFor("split resolver via verified peer") {
    let (n,reply) = answer("nas.svc." + suffix)
    return n > 12 && reply[7] == 1 && reply.suffix(4).elementsEqual(peer.split(separator: ".").map { UInt8($0)! })
  }
  check(answer("bad.svc." + suffix).0 < 0, "drop non-peer answer")
  check(answer("name.untrusted." + suffix).0 < 0, "drop outside resolver")
  let (n,local) = answer("name.local.svc." + suffix)
  check(n > 12 && local[3] & 15 == 3, "local override")
  check(answer("example.org").0 == 0, "unrelated suffix")
  ArTsStop(1)
  report("RESULT {}")
  exit(0)
}
ArTsNetwork(1, 1)
check(status(0)["sleeping"] as? Bool == true, "sleep")
ArTsNetwork(1, 0)
waitFor("resume", listening)
let half = ArTsDial(1, peer, 7003, 0)
check(half >= 0, "half-close dial")
var deadline = timeval(tv_sec: 8, tv_usec: 0)
for opt in [SO_RCVTIMEO, SO_SNDTIMEO] {
  setsockopt(half, SOL_SOCKET, opt, &deadline, socklen_t(MemoryLayout.size(ofValue: deadline)))
}
echo(half, (0..<131072).map { UInt8(truncatingIfNeeded: $0) }, "reply after FIN", finish: true)
close(half)
let tcp = openFlow(peer, false)
echo(tcp, [7], "warmup")
let udp = openFlow(peer, true)
echo(udp, [0, 1, 17], "udp")
if let ip6 = env["APPROUTE_LAB_IP6"] {
  for datagram in [false, true] {
    let f = openFlow(ip6, datagram, "IPv6")
    echo(f, datagram ? [0, 1, 7] : [7], "IPv6")
    close(f)
  }
}
if interactive {
  close(udp)
  close(tcp)
  check(ArTsAction(1, 2) == 1, "logout")
  waitFor("logged out") { !ready() }
  check(ArTsDial(1, peer, 7001, 0) < 0, "post-logout dial")
  ArTsStop(1)
  checkLocalLine()
  report("PASS interactive")
  exit(0)
}
let block = (0..<16384).map { UInt8(truncatingIfNeeded: $0) }
if env["APPROUTE_TCP_SWEEP"] == "1" {
  // A response barrier per request tests latency. A concurrent reader
  // keeps a separate bulk flow moving without a barrier per 16 KiB.
  var result = [String: Double]()
  for size in [64, 1024, 4096, 16384, 65536] {
    let payload = (0..<size).map { UInt8(truncatingIfNeeded: $0) }
    let count = size > 16384 ? 128 : 512
    let before = now()
    for _ in 0..<count { echo(tcp, payload, "sweep \(size)") }
    result["echo_\(size)_us"] = (now() - before) * 1000 / Double(count)
  }
  let stream = openFlow(peer, false, "bulk")
  // Use one deterministic, non-repeating sequence with a known length.
  var seed: UInt64 = 123
  let bytes = (0..<(16 * 1048576)).map { _ -> UInt8 in
    seed = seed &* 6364136223846793005 &+ 1
    return UInt8(truncatingIfNeeded: seed >> 32)
  }
  var buf = [UInt8](repeating: 0, count: 65536)
  let done = DispatchGroup()
  let cpuStart = usage().0
  let started = now()
  DispatchQueue.global().async(group: done) {
    bytes.withUnsafeBytes { src in
      var pos = 0
      while pos < src.count {
        let n = write(stream, src.baseAddress! + pos, min(src.count - pos, 65536))
        check(n > 0, "bulk write")
        pos += n
      }
    }
  }
  bytes.withUnsafeBytes { src in
    buf.withUnsafeMutableBytes { dst in
      var pos = 0
      while pos < src.count {
        let n = read(stream, dst.baseAddress!, min(src.count - pos, dst.count))
        check(n > 0, "bulk read")
        check(memcmp(src.baseAddress! + pos, dst.baseAddress!, n) == 0, "bulk content")
        pos += n
      }
    }
  }
  done.wait()
  result["bulk_MiBs"] = 16000 / (now() - started)
  result["bulk_cpu_ms"] = usage().0 - cpuStart
  close(stream)
  close(tcp)
  close(udp)
  ArTsStop(1)
  let data = try! JSONSerialization.data(withJSONObject: result, options: .sortedKeys)
  report("RESULT " + String(decoding: data, as: UTF8.self))
  exit(0)
}
let cpu = usage().0
let start = now()
for _ in 0..<256 { echo(tcp, block, "TCP 16KiB") }
let mbps = 4000 / (now() - start)
var timings = [Double]()
for n in 0..<200 {
  let packet = [UInt8(0), 64] + [UInt8](repeating: UInt8(n), count: 64)
  let before = now()
  echo(udp, packet, "UDP 64B")
  timings.append(now() - before)
}
let transferCPU = usage().0 - cpu
timings.sort()
for i in 0..<128 {
  for datagram in [true, false] {
    let f = openFlow(peer, datagram, "churn \(i)")
    echo(f, datagram ? [0, 1, 9] : [9], "churn")
    close(f)
  }
}
report("PROFILE start")
let settling = usage().0
usleep(2_000_000)
let settledCPU = usage().0 - settling
let idle = usage().0
usleep(1_000_000)
let idleCPU = usage().0 - idle
check(ArTsConfigure(1, home, cfg) == 1, "reload")
let peak = usage().1
let rebind = now()
ArTsRebind(1)
// A network event is asynchronous. Allow the command to
// reach the worker before checking readiness and performing a real dial.
usleep(200_000)
waitFor("rebind") { ready() && listening() }
waitFor("direct socket rebind acknowledgement") { (status()["rebinds"] as? Int ?? 0) > 0 }
echo(tcp, [88, 89], "live TCP across rebind")
echo(udp, [0, 2, 44, 45], "live UDP across rebind")
check((status()["ips"] as? [String])?.contains(own) == true, "identity after rebind")
let again = openFlow(peer, false, "rebind")
echo(again, [42], "after rebind")
close(again)
let rebindMs = now() - rebind
do {
  usleep(3_200_000)
  echo(tcp, [66], "TCP after old socket retirement")
  echo(udp, [0, 1, 33], "UDP after old socket retirement")
}
close(tcp)
close(udp)
let stop = now()
ArTsStop(1)
let stopMs = now() - stop
check(ArTsDial(1, peer, 7001, 0) < 0 && ArTsStatus(1, 1) == nil, "stale generation")
let metrics = [
  "settling_cpu_ms": settledCPU, "ready_ms": readyMs, "tcp_MiBs": mbps, "udp_p50_ms": timings[99],
  "udp_p95_ms": timings[189], "transfer_cpu_ms": transferCPU, "peak_MiB": peak,
  "rebind_ms": rebindMs, "idle_cpu_ms": idleCPU, "stop_ms": stopMs,
]
let result = try! JSONSerialization.data(withJSONObject: metrics, options: .sortedKeys)
report("RESULT " + String(decoding: result, as: UTF8.self))
