import Foundation

/// Splits a byte stream into newline-terminated lines with a cursor, keeping only the trailing
/// incomplete line between feeds (no repeated prefix removal, so a 50 MB first read stays linear).
struct LogLineScanner {
    /// A line longer than this is garbage (the writer emits short JSON lines); drop it rather than grow forever.
    static let maxLineBytes = 1 << 20

    private var carry = Data()

    /// Calls `emit` once per complete non-empty line in `carry + chunk`.
    mutating func feed(_ chunk: Data, _ emit: (Data) -> Void) {
        feed(chunk, lines: { emit(Data($0)) })
    }

    /// Same, handing out each line in place (valid only during the call), so a consumer that looks at most lines for a moment
    /// does not copy them. Only the line that spans two feeds is joined in a buffer.
    mutating func feed(_ chunk: Data, lines emit: (UnsafeRawBufferPointer) -> Void) {
        let consumed = chunk.withUnsafeBytes { raw -> Int in
            guard let base = raw.baseAddress, raw.count > 0 else { return 0 }
            var start = 0
            if !carry.isEmpty {
                guard let hit = memchr(base, 0x0A, raw.count) else {
                    // Still no end of line: keep growing the dangling part, unless it is too long to be a line.
                    if carry.count + raw.count <= Self.maxLineBytes { carry.append(chunk) } else { carry = Data() }
                    return raw.count
                }
                let end = base.distance(to: UnsafeRawPointer(hit))
                carry.append(base.assumingMemoryBound(to: UInt8.self), count: end)
                carry.withUnsafeBytes { emit($0) }
                carry = Data()
                start = end + 1
            }
            while start < raw.count, let hit = memchr(base + start, 0x0A, raw.count - start) {
                let end = base.distance(to: UnsafeRawPointer(hit))
                if end > start { emit(UnsafeRawBufferPointer(start: base + start, count: end - start)) }
                start = end + 1
            }
            return start
        }
        if consumed < chunk.count {
            let rest = chunk[(chunk.startIndex + consumed)...]
            if rest.count <= Self.maxLineBytes { carry = Data(rest) }
        }
    }

    mutating func reset() { carry = Data() }
}

/// Reads the extension's flow log incrementally, off the main actor. Owns the offset, the file identity
/// and the partial-line state. Detects rotation (flows.jsonl -> flows.1.jsonl) by inode: the rest of the
/// old file is read from the saved offset, then the new file from 0.
actor FlowLogReader {
    /// When the first poll (the launch replay of a log from a long session) finds this much unread log, it is read in summary mode
    /// (`FlowLogDigest`): one batch that carries per-app totals and only the records the index keeps, instead of every
    /// record. The limits are the index's own, so the resulting state is the same.
    struct BacklogPolicy: Sendable {
        var thresholdBytes: Int
        var recentLimit: Int
        var recentPerApp: Int

        static let launch = BacklogPolicy(thresholdBytes: 2 * 1024 * 1024, recentLimit: FlowIndex.defaultRecentLimit,
                                          recentPerApp: FlowIndex.recentPerApp)
    }

    private struct FileIdentity: Equatable {
        let device: dev_t
        let inode: UInt64
    }

    private struct FileStat: Equatable {
        let identity: FileIdentity
        let size: UInt64
    }

    private static let chunkBytes = 8 * 1024 * 1024
    /// Summary mode looks at lines in place, so small chunks keep the peak at about the chunk.
    private static let summaryChunkBytes = 1024 * 1024

    private let logFile: URL
    private let rotatedFile: URL
    private let backlog: BacklogPolicy?
    private let decoder = JSONDecoder.flowLog
    private var scanner = LogLineScanner()
    private var trackedFile: FileIdentity?
    private var lastRotatedStat: FileStat?
    private var offset: UInt64 = 0
    /// Bumped by skipToEnd() so a poll that is mid-flight stops without touching the new state.
    private var epoch = 0

    init(logFile: URL = SharedPaths.flowLog, rotatedFile: URL = SharedPaths.rotatedFlowLog, backlog: BacklogPolicy? = nil) {
        self.logFile = logFile
        self.rotatedFile = rotatedFile
        self.backlog = backlog
    }

    /// Forget history: the next poll starts at the current end of the log. The file is not modified.
    func skipToEnd() {
        epoch += 1
        scanner.reset()
        if let info = Self.fileStat(path: logFile.path) {
            trackedFile = info.identity
            offset = info.size
        } else {
            trackedFile = nil
            offset = 0
        }
        lastRotatedStat = Self.fileStat(path: rotatedFile.path)
    }

    /// Reads everything new since the last poll and hands it over in decoded batches of at most
    /// ~8 MB of log each, so the caller never has to hold or apply the whole backlog at once.
    func poll(onBatch: @MainActor @Sendable (FlowLogBatch) -> Void) async {
        await poll { batch in await onBatch(batch) }
    }

    /// Same, for a consumer that is not on the main actor (`FlowIndexer`); each call returns before the next chunk is read.
    /// A backlog beyond the policy's threshold comes as one summary batch instead (see `BacklogPolicy`).
    func poll(_ onBatch: @Sendable (FlowLogBatch) async -> Void) async {
        let startEpoch = epoch
        guard let logStat = Self.fileStat(path: logFile.path) else { return }
        let rotatedStat = Self.fileStat(path: rotatedFile.path)
        // Fast path: neither the active file nor the rotated file changed inode/size since the last poll.
        if trackedFile == logStat.identity, offset == logStat.size, rotatedStat == lastRotatedStat {
            return
        }

        guard let handle = try? FileHandle(forReadingFrom: logFile), let info = Self.fileStat(handle) else { return }
        defer { try? handle.close() }

        let rotated = trackedFile != nil && trackedFile != info.identity
        var old: (handle: FileHandle, size: UInt64)?
        if rotated, rotatedStat?.identity == trackedFile,
           let handle = try? FileHandle(forReadingFrom: rotatedFile),
           let oldInfo = Self.fileStat(handle), oldInfo.identity == trackedFile {
            // The file we were following is now flows.1.jsonl (if it is still there).
            old = (handle, oldInfo.size)
        }
        let unread: UInt64
        if rotated {
            unread = info.size + (old.map { $0.size > offset ? $0.size - offset : 0 } ?? 0)
        } else {
            unread = info.size >= offset ? info.size - offset : info.size
        }
        // Only the replay at launch (nothing read yet): a digest does not know which flows the index already holds, so mid-session
        // it would drop the closing updates of flows that are still in the recent lists.
        let firstRead = trackedFile == nil && offset == 0
        var digest = backlog.flatMap { policy in
            firstRead && unread >= UInt64(policy.thresholdBytes)
                ? FlowLogDigest(recentLimit: policy.recentLimit, recentPerApp: policy.recentPerApp) : nil
        }

        if let old {
            await drain(old.handle, startEpoch, &digest, onBatch)
            try? old.handle.close()
        }
        if rotated {
            guard epoch == startEpoch else { return }
            scanner.reset() // the writer only emits whole lines, so a dangling tail is garbage
            offset = 0
        } else if info.size < offset {
            scanner.reset() // truncated in place
            offset = 0
        }
        trackedFile = info.identity
        await drain(handle, startEpoch, &digest, onBatch)
        if epoch == startEpoch {
            lastRotatedStat = rotatedStat
            if let digest, !digest.isEmpty { await onBatch(digest.finish()) }
        }
    }

    private func drain(_ handle: FileHandle, _ startEpoch: Int, _ digest: inout FlowLogDigest?,
                       _ onBatch: @Sendable (FlowLogBatch) async -> Void) async {
        while epoch == startEpoch {
            let data: Data
            do {
                try handle.seek(toOffset: offset)
                guard let read = try handle.read(upToCount: digest == nil ? Self.chunkBytes : Self.summaryChunkBytes), !read.isEmpty else { return }
                data = read
            } catch { return }
            offset += UInt64(data.count)

            if digest != nil {
                scanner.feed(data, lines: { digest?.consume($0) })
                await Task.yield()
                continue
            }
            var batch = FlowLogBatch()
            let decoder = decoder
            scanner.feed(data) { line in
                switch try? decoder.decode(FlowLogLine.self, from: line) {
                case .record(let record)?: batch.records.append(record)
                case .update(let update)?: batch.updates.append(update)
                case nil: break
                }
            }
            if !batch.isEmpty { await onBatch(batch) }
        }
    }

    private static func fileStat(path: String) -> FileStat? {
        var info = Darwin.stat()
        guard stat(path, &info) == 0 else { return nil }
        return FileStat(identity: FileIdentity(device: info.st_dev, inode: UInt64(info.st_ino)), size: UInt64(max(0, info.st_size)))
    }

    private static func fileStat(_ handle: FileHandle) -> FileStat? {
        var info = Darwin.stat()
        guard fstat(handle.fileDescriptor, &info) == 0 else { return nil }
        return FileStat(identity: FileIdentity(device: info.st_dev, inode: UInt64(info.st_ino)), size: UInt64(max(0, info.st_size)))
    }
}
