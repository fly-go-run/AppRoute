import Foundation

/// Reads an event file for the app. The files are at most 2 MB (`EventLogCodec.maxBytes`), so a change means reading the whole
/// file again; `signature` tells whether there is one without reading.
enum EventFileReader {
    struct Signature: Equatable, Sendable {
        var inode: UInt64
        var size: Int
        var modified: Date
    }

    /// nil when the file does not exist or cannot be read (the app is not an admin user, the extension never ran).
    static func signature(of url: URL) -> Signature? {
        var info = stat()
        guard stat(url.path, &info) == 0 else { return nil }
        let seconds = TimeInterval(info.st_mtimespec.tv_sec) + TimeInterval(info.st_mtimespec.tv_nsec) / 1_000_000_000
        return Signature(inode: UInt64(info.st_ino), size: Int(info.st_size), modified: Date(timeIntervalSince1970: seconds))
    }

    /// Unreadable or partial lines are skipped; an unreadable file is empty.
    static func read(_ url: URL) -> [EventRecord] {
        guard let data = try? Data(contentsOf: url, options: .mappedIfSafe) else { return [] }
        return EventLogCodec.records(in: data)
    }

    /// The file as text for the diagnostics bundle, each line sanitised again; nil when there is nothing.
    static func exportData(_ url: URL) -> Data? {
        let records = read(url)
        return records.isEmpty ? nil : EventLogCodec.data(for: records)
    }
}
