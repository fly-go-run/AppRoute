import Foundation
import os.log

/// Appends FlowRecords (and the core's FlowUpdates) as JSON lines to /Library/Application Support/AppRoute/flows.jsonl.
/// The files are 0640 root:admin (`LogFileAccess`) so the (unprivileged, admin) app can display them and other users cannot.
/// All mutable state is confined to `queue`.
final class FlowLogWriter: @unchecked Sendable {
    private static let maxBytes: UInt64 = 50 * 1024 * 1024
    private static let flushThreshold = 32 * 1024
    private static let flushDelay: DispatchTimeInterval = .milliseconds(50)
    private static let maxPendingBytes = 4 * 1024 * 1024

    private let queue = DispatchQueue(label: "\(AppIdentifiers.macAppBundleID).flowlog")
    private let logger = Logger(subsystem: AppIdentifiers.macAppBundleID, category: "flowlog")
    private var handle: FileHandle?
    private var writtenBytes: UInt64 = 0
    private var pendingBuffer = Data()
    private var scheduledFlush: DispatchWorkItem?

    init() {
        // Files an earlier version created as 0644 are fixed at start, not only when the next one is created.
        queue.async { LogFileAccess.restrictAll() }
    }

    func append(_ record: FlowRecord) {
        write(record)
    }

    /// The core's decision for a flow (`FlowUpdate`), as its own line in the same file.
    func append(_ update: FlowUpdate) {
        write(update)
    }

    private func write(_ value: some Encodable & Sendable) {
        queue.async { [self] in
            guard let line = try? JSONEncoder.flowLog.encode(value) else { return }
            if pendingBuffer.isEmpty {
                pendingBuffer.reserveCapacity(Self.flushThreshold)
            }
            pendingBuffer.append(line)
            pendingBuffer.append(0x0A)
            if pendingBuffer.count >= Self.flushThreshold {
                flushBuffer(sync: false)
                trimPendingIfOversized()
            } else {
                scheduleFlushIfNeeded()
            }
        }
    }

    func flush() {
        queue.sync {
            flushBuffer(sync: true)
        }
    }

    private func scheduleFlushIfNeeded() {
        guard scheduledFlush == nil else { return }
        let item = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.scheduledFlush = nil
            self.flushBuffer(sync: false)
            self.trimPendingIfOversized()
        }
        scheduledFlush = item
        queue.asyncAfter(deadline: .now() + Self.flushDelay, execute: item)
    }

    private func flushBuffer(sync: Bool) {
        scheduledFlush?.cancel()
        scheduledFlush = nil
        if !pendingBuffer.isEmpty {
            do {
                let handle = try openHandle()
                try handle.write(contentsOf: pendingBuffer)
                writtenBytes &+= UInt64(pendingBuffer.count)
                let keepCapacity = pendingBuffer.count <= Self.flushThreshold * 4
                pendingBuffer.removeAll(keepingCapacity: keepCapacity)
                if writtenBytes > Self.maxBytes { rotate() }
            } catch {
                logger.error("flow log write failed: \(error.localizedDescription, privacy: .public)")
                try? self.handle?.close()
                self.handle = nil
                writtenBytes = 0
            }
        }
        if sync {
            try? handle?.synchronize()
        }
    }

    private func trimPendingIfOversized() {
        guard pendingBuffer.count > Self.maxPendingBytes else { return }
        let excess = pendingBuffer.count - Self.maxPendingBytes
        let cut = pendingBuffer.index(pendingBuffer.startIndex, offsetBy: excess)
        if let newline = pendingBuffer[cut...].firstIndex(of: 0x0A) {
            pendingBuffer.removeSubrange(pendingBuffer.startIndex...newline)
        } else {
            pendingBuffer.removeAll(keepingCapacity: true)
        }
    }

    private func openHandle() throws -> FileHandle {
        if let handle { return handle }
        let fm = FileManager.default
        try fm.createDirectory(at: SharedPaths.logDirectory, withIntermediateDirectories: true,
                               attributes: [.posixPermissions: 0o755])
        if !fm.fileExists(atPath: SharedPaths.flowLog.path) {
            fm.createFile(atPath: SharedPaths.flowLog.path, contents: nil, attributes: [.posixPermissions: Int(LogFileAccess.mode)])
            LogFileAccess.restrict(SharedPaths.flowLog)
        }
        let handle = try FileHandle(forWritingTo: SharedPaths.flowLog)
        writtenBytes = try handle.seekToEnd()
        self.handle = handle
        return handle
    }

    private func rotate() {
        try? handle?.close()
        handle = nil
        writtenBytes = 0
        let fm = FileManager.default
        try? fm.removeItem(at: SharedPaths.rotatedFlowLog)
        try? fm.moveItem(at: SharedPaths.flowLog, to: SharedPaths.rotatedFlowLog)
    }
}
