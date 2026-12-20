import Darwin
import Foundation
import os

/// Reads the real Mach `task_vm_info.phys_footprint` and `os_proc_available_memory()` headroom used by iOS Jetsam.
final class IOSMemorySampler: @unchecked Sendable {
    struct Sample: Sendable {
        var physFootprintBytes: UInt64
        var peakFootprintBytes: UInt64
        var residentBytes: UInt64
        var availableBytes: UInt64
    }

    private let lock = NSLock()
    private var peak: UInt64 = 0

    func current() -> Sample {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.stride / MemoryLayout<integer_t>.stride)
        let kr = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), intPtr, &count)
            }
        }
        let footprint: UInt64 = (kr == KERN_SUCCESS) ? UInt64(info.phys_footprint) : 0
        // The process high-water mark also captures allocations between app polls,
        // including when the foreground UI has been suspended.
        let highWater = kr == KERN_SUCCESS ? UInt64(clamping: info.ledger_phys_footprint_peak) : 0
        let resident: UInt64 = (kr == KERN_SUCCESS) ? UInt64(info.resident_size) : 0
        let avail = UInt64(os_proc_available_memory())
        lock.lock()
        peak = max(peak, highWater, footprint)
        let currentPeak = peak
        lock.unlock()
        return Sample(
            physFootprintBytes: footprint,
            peakFootprintBytes: currentPeak,
            residentBytes: resident,
            availableBytes: avail
        )
    }
}

enum IOSByteFormat {
    static func megabytes(_ bytes: UInt64) -> String {
        String(format: "%.1f MiB", Double(bytes) / (1024.0 * 1024.0))
    }

    /// `1.2 MB`: decimal units as Finder shows them, the same text as the Mac's `ByteText` for the same count.
    static func traffic(_ bytes: Int64) -> String {
        formatter.string(fromByteCount: max(0, bytes))
    }

    /// `2.2 MB/s`, `13 KB/s`: the same formatter with `/s`; under 1 KB/s whole kilobytes (`0 KB/s`) as the Mac's `RateText`.
    static func rate(_ bytesPerSec: Int64) -> String {
        let v = max(0, bytesPerSec)
        if v < 1000 { return "\(Int((Double(v) / 1000).rounded())) KB/s" }
        return traffic(v) + "/s"
    }

    /// One formatter for every value (configured once, only read afterwards), as the Mac's `ByteText`.
    private nonisolated(unsafe) static let formatter: ByteCountFormatter = {
        let formatter = ByteCountFormatter()
        formatter.countStyle = .file
        formatter.allowsNonnumericFormatting = false
        return formatter
    }()
}
