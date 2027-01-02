import Foundation

/// A change an agent made (AG1): what it did, who asked, and how to take it out again.
struct AgentChange: Codable, Equatable, Identifiable, Sendable {
    enum State: String, Codable, Sendable {
        /// Written down before the first byte reaches the core, so a crash in between is taken back too.
        case applying
        /// In effect, and taken back at `deadline` unless it is kept.
        case pending
        case kept
    }

    var id: String
    /// As the command line spells it: `rule add`.
    var command: String
    /// The program that ran `rabbo`, for reading only.
    var caller: String?
    var at: Date
    var deadline: Date?
    var state: State
    var patch: AgentPatch
    /// Groups and nodes that have to answer before the change can be kept.
    var exits: [String] = []
    var hasSecrets = false

    static func newID() -> String { "c" + String((0..<6).map { _ in "abcdefghjkmnpqrstuvwxyz23456789".randomElement()! }) }
}

/// What is left on disk while a change waits to be kept, and afterwards for `undo`.
struct AgentJournal: Codable, Equatable, Sendable {
    var active: AgentChange?
    /// Kept changes, oldest first.
    var history: [AgentChange] = []

    static let retention = EventLogCodec.retention
    static let historyLimit = 20

    mutating func prune(now: Date) {
        history = Array(history.filter { now.timeIntervalSince($0.at) <= Self.retention }.suffix(Self.historyLimit))
    }
}

@MainActor
protocol AgentChangeStore {
    /// Throws when something is stored that cannot be read, which is not the same as nothing.
    func load() throws -> AgentJournal
    func save(_ journal: AgentJournal) throws
}

/// The journal as a private file, with the credentials of each change in a Keychain item of its own.
@MainActor
final class AgentJournalFile: AgentChangeStore {
    private let url: URL
    private let secrets: (String) -> any SecretStore
    /// Changes whose credentials are stored already: they never change, and reading the Keychain again could ask for permission.
    private var stored = Set<String>()

    init(url: URL, secrets: @escaping (String) -> any SecretStore) {
        self.url = url
        self.secrets = secrets
    }

    func load() throws -> AgentJournal {
        let data: Data
        do { data = try Data(contentsOf: url) } catch CocoaError.fileReadNoSuchFile { return AgentJournal() }
        var journal = try JSONDecoder().decode(AgentJournal.self, from: data)
        func complete(_ change: AgentChange) throws -> AgentChange? {
            guard change.hasSecrets else { return change }
            guard let text = try secrets(change.id).read() else { return nil }
            var change = change
            change.patch.secrets = try JSONDecoder().decode(AgentPatch.Secrets.self, from: Data(text.utf8))
            stored.insert(change.id)
            return change
        }
        if let active = journal.active {
            // Without its credentials the rest can still be taken back.
            journal.active = try complete(active) ?? active
        }
        // One that cannot be undone any more is not offered.
        journal.history = try journal.history.compactMap(complete)
        return journal
    }

    func save(_ journal: AgentJournal) throws {
        let changes = journal.history + [journal.active].compactMap { $0 }
        for change in changes where change.hasSecrets && !stored.contains(change.id) {
            try secrets(change.id).write(String(decoding: try JSONEncoder().encode(change.patch.secrets), as: UTF8.self))
            stored.insert(change.id)
        }
        let directory = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        // Never readable by others, not even between writing and setting the mode.
        let temporary = directory.appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString)")
        guard FileManager.default.createFile(atPath: temporary.path, contents: try JSONEncoder().encode(journal), attributes: [.posixPermissions: 0o600]),
              rename(temporary.path, url.path) == 0 else {
            try? FileManager.default.removeItem(at: temporary)
            throw CocoaError(.fileWriteUnknown)
        }
        for id in stored.subtracting(changes.map(\.id)) {
            try? secrets(id).write(nil)
            stored.remove(id)
        }
    }
}

/// A fixture's: nothing of the owner's is touched.
@MainActor
final class AgentJournalMemory: AgentChangeStore {
    var journal = AgentJournal()
    func load() -> AgentJournal { journal }
    func save(_ journal: AgentJournal) { self.journal = journal }
}
