#if APPROUTE_RUST_CORE
import Foundation

/// The addresses of the interfaces that are up, for the core's `network` request (PL2-M4: `change` 2).
enum MacInterfaceAddresses {
    static func current() -> [String] {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return [] }
        defer { freeifaddrs(list) }
        return sequence(first: first, next: { $0.pointee.ifa_next }).compactMap {
            let item = $0.pointee
            guard Int32(item.ifa_flags) & IFF_UP != 0, let sa = item.ifa_addr,
                  [AF_INET, AF_INET6].contains(Int32(sa.pointee.sa_family)) else { return nil }
            var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(sa, socklen_t(sa.pointee.sa_len), &buffer, socklen_t(buffer.count), nil, 0, NI_NUMERICHOST) == 0 else { return nil }
            let name = buffer.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
            return name.split(separator: "%").first.map(String.init)
        }
    }
}
#endif
