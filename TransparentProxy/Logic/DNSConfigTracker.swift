import Foundation

/// Tells when the system's DNS configuration changed (IN1): any service's servers or domains, a VPN's resolver coming or going.
/// The core then clears its DNS caches (`AppRouteCoreRefreshDNS`), even when the split-DNS zones are the same: the same domains may
/// now be answered by other servers. The first reading only records where we are. Not thread-safe: the watcher's queue owns it.
struct DNSConfigTracker {
    private var last: String?

    /// `signature` is `NetworkDNSDomains.Snapshot.signature`. Returns whether it differs from the previous reading.
    mutating func observe(signature: String) -> Bool {
        defer { last = signature }
        guard let last else { return false }
        return last != signature
    }
}
