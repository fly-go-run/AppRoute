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
        let resident: UInt64 = (kr == KERN_SUCCESS) ? UInt64(info.resident_size) : 0
        let avail = UInt64(os_proc_available_memory())
        lock.lock()
        if footprint > peak {
            peak = footprint
        }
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

    static func traffic(_ bytes: Int64) -> String {
        let v = max(0, bytes)
        if v < 1024 { return "\(v) B" }
        let kb = Double(v) / 1024.0
        if kb < 1024.0 { return String(format: "%.1f KB", kb) }
        let mb = kb / 1024.0
        if mb < 1024.0 { return String(format: "%.1f MB", mb) }
        return String(format: "%.2f GB", mb / 1024.0)
    }

    static func rate(_ bytesPerSec: Int64) -> String {
        let v = max(0, bytesPerSec)
        if v == 0 { return "0 B/s" }
        if v < 1024 { return "\(v) B/s" }
        let kb = Double(v) / 1024.0
        if kb < 1024.0 { return String(format: "%.0f KB/s", kb) }
        return String(format: "%.1f MB/s", kb / 1024.0)
    }
}
