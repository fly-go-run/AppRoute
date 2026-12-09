import Darwin
import Foundation

/// Appends `EventRecord` lines to one file and keeps it to seven days and 2 MB (`EventLogCodec`). The extension writes
/// `/Library/Application Support/AppRoute/events.jsonl` (0640 root:admin, like the flow log), the app its own file under
/// the user's Application Support (0600). File state lives on one serial queue; pending admission has its own lock.
/// A failed write drops that one event and never throws to the caller.
final class EventFileStore: @unchecked Sendable {
    static let day: TimeInterval = 24 * 60 * 60
    enum Operation: String, Sendable { case append, synchronize, compactRead, compactWrite, compactRename, queueFull }

    private let url: URL
    private let fileMode: mode_t
    private let directoryMode: Int
    private let restrict: @Sendable (URL) -> Void
    private let now: @Sendable () -> Date
    private let onFailure: @Sendable (Operation, Int) -> Void
    private let pendingLimit: Int?
    private let pendingLock = NSLock()
    private var pendingWrites = 0
    private let queue = DispatchQueue(label: "\(AppIdentifiers.macAppBundleID).eventlog", qos: .utility)
    private var handle: FileHandle?
    private var size = 0
    private var timer: DispatchSourceTimer?

    /// - Parameter restrict: sets owner and group on a file this store created (the extension's `LogFileAccess.restrict`).
    init(url: URL, fileMode: mode_t, directoryMode: Int = 0o755, restrict: @escaping @Sendable (URL) -> Void = { _ in },
         now: @escaping @Sendable () -> Date = { Date() },
         pendingLimit: Int? = nil,
         onFailure: @escaping @Sendable (Operation, Int) -> Void = { _, _ in }) {
        self.url = url
        self.fileMode = fileMode
        self.directoryMode = directoryMode
        self.restrict = restrict
        self.now = now
        self.onFailure = onFailure
        self.pendingLimit = pendingLimit
    }

    /// Drops what is past the retention now and once a day from here on.
    func start() {
        queue.async { [self] in
            compact()
            guard timer == nil else { return }
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now() + Self.day, repeating: Self.day, leeway: .seconds(600))
            timer.setEventHandler { [weak self] in self?.compact() }
            timer.resume()
            self.timer = timer
        }
    }

    func stop() {
        queue.async { [self] in
            timer?.cancel()
            timer = nil
        }
    }

    func append(_ record: EventRecord) {
        guard let line = EventLogCodec.line(for: record) else { return }
        // Diagnostic logs opt in: a slow/full disk cannot turn their asynchronous writer into an unbounded backlog.
        pendingLock.lock()
        if let pendingLimit, pendingWrites >= pendingLimit {
            pendingLock.unlock()
            onFailure(.queueFull, Int(ENOBUFS))
            return
        }
        pendingWrites += 1
        pendingLock.unlock()
        queue.async { [self] in
            defer {
                pendingLock.lock()
                pendingWrites -= 1
                pendingLock.unlock()
            }
            do {
                let handle = try openHandle()
                try handle.write(contentsOf: line)
                size += line.count
                if size > EventLogCodec.maxBytes { compact() }
            } catch {
                self.handle = nil
                onFailure(.append, (error as NSError).code)
            }
        }
    }

    /// Waits for what was appended so far (stopProxy: the process may end right after).
    func flush() {
        queue.sync {
            do { try handle?.synchronize() }
            catch { onFailure(.synchronize, (error as NSError).code) }
        }
    }

    // MARK: file

    private func openHandle() throws -> FileHandle {
        if let handle { return handle }
        let fm = FileManager.default
        try fm.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true,
                               attributes: [.posixPermissions: directoryMode])
        if !fm.fileExists(atPath: url.path) {
            fm.createFile(atPath: url.path, contents: nil, attributes: [.posixPermissions: Int(fileMode)])
            restrict(url)
        }
        let handle = try FileHandle(forUpdating: url)
        var end = try handle.seekToEnd()
        // A write cut short by a crash leaves a partial line: the next event starts on a line of its own.
        if end > 0 {
            try handle.seek(toOffset: end - 1)
            if try handle.read(upToCount: 1) != Data([0x0A]) {
                try handle.write(contentsOf: Data([0x0A]))
                end += 1
            }
        }
        size = Int(end)
        self.handle = handle
        return handle
    }

    /// Rewrites the file without what is past the retention or the cap. Atomic: a temporary file with the final mode, then a
    /// rename, so a reader never sees a half-written file and the mode is never wider than intended.
    private func compact() {
        try? handle?.close()
        handle = nil
        let data: Data
        do { data = try Data(contentsOf: url) }
        catch {
            let error = error as NSError
            if error.domain != NSCocoaErrorDomain || error.code != NSFileReadNoSuchFileError {
                onFailure(.compactRead, error.code)
            }
            return
        }
        let records = EventLogCodec.records(in: data)
        let kept = EventLogCodec.compacted(records, now: now())
        let output = EventLogCodec.data(for: kept)
        size = output.count
        // Nothing to drop and nothing damaged: leave the file as it is.
        guard output != data else { return }
        let temporary = url.deletingLastPathComponent().appendingPathComponent(".\(url.lastPathComponent).tmp")
        let fm = FileManager.default
        try? fm.removeItem(at: temporary)
        guard fm.createFile(atPath: temporary.path, contents: output, attributes: [.posixPermissions: Int(fileMode)]) else {
            onFailure(.compactWrite, Int(EIO))
            return
        }
        restrict(temporary)
        if rename(temporary.path, url.path) != 0 {
            onFailure(.compactRename, Int(errno))
            try? fm.removeItem(at: temporary)
        }
    }
}
