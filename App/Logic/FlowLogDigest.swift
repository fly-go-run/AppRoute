import Foundation

/// The few fields of one flow-log line the launch replay needs, located without decoding the line. `JSONDecoder` builds a full
/// `FlowRecord` (a dozen strings) per line, which is most of the cost of replaying a 50 MB log of which the UI keeps a few
/// hundred lines. The log is written by `JSONEncoder` as flat one-line objects; anything else this scanner does not fully
/// understand makes `init` return nil and the caller decodes that line the ordinary way, so odd input never changes the result.
struct FlowLogFields {
    /// Byte offsets of a string value's content (inside the quotes, still escaped).
    typealias Span = Range<Int>

    var kind: Span?
    var id: Span?
    var flowID: Span?
    var proto: Span?
    var timestamp: Span?
    var signingIdentifier: Span?
    var executablePath: Span?
    var appBundlePath: Span?
    var appBundleIdentifier: Span?
    var teamIdentifier: Span?
    var verifiedSigningIdentifier: Span?

    private struct Cursor {
        let base: UnsafePointer<UInt8>
        let end: Int
        var i = 0

        mutating func skipSpace() {
            while i < end, base[i] == 0x20 || base[i] == 0x09 || base[i] == 0x0D { i += 1 }
        }

        /// `i` at an opening quote; returns the content and leaves `i` after the closing quote. nil when unterminated.
        /// `memchr` does the walking: most of a line is inside strings, and unoptimized builds are slow per byte.
        mutating func string(escaped: inout Bool) -> Span? {
            let start = i + 1
            var from = start
            while from < end, let hit = memchr(base + from, 0x22, end - from) {
                let quote = base.distance(to: hit.assumingMemoryBound(to: UInt8.self))
                var slashes = 0
                while quote - slashes > start, base[quote - slashes - 1] == 0x5C { slashes += 1 }
                if slashes % 2 == 0 {
                    if memchr(base + start, 0x5C, quote - start) != nil { escaped = true }
                    i = quote + 1
                    return start..<quote
                }
                from = quote + 1
            }
            return nil
        }

        /// `i` at `[` or `{`: skips to after the matching close.
        mutating func skipNested() -> Bool {
            var depth = 0
            while i < end {
                switch base[i] {
                case 0x22:
                    var ignored = false
                    guard string(escaped: &ignored) != nil else { return false }
                    continue
                case 0x5B, 0x7B: depth += 1
                case 0x5D, 0x7D:
                    depth -= 1
                    if depth == 0 { i += 1; return true }
                default: break
                }
                i += 1
            }
            return false
        }

        /// A number, `true`, `false` or `null`; returns its extent.
        mutating func scalar() -> Span? {
            let start = i
            while i < end, base[i] != 0x2C, base[i] != 0x7D, base[i] != 0x5D, base[i] != 0x20, base[i] != 0x09, base[i] != 0x0D { i += 1 }
            return i > start ? start..<i : nil
        }
    }

    init?(_ line: UnsafeRawBufferPointer) {
        guard let raw = line.baseAddress else { return nil }
        let base = raw.assumingMemoryBound(to: UInt8.self)
        var cursor = Cursor(base: base, end: line.count)
        cursor.skipSpace()
        guard cursor.i < cursor.end, base[cursor.i] == 0x7B else { return nil }
        cursor.i += 1
        cursor.skipSpace()
        if cursor.i < cursor.end, base[cursor.i] == 0x7D { return nil } // `{}`: nothing a record or update has
        while true {
            cursor.skipSpace()
            guard cursor.i < cursor.end, base[cursor.i] == 0x22 else { return nil }
            var keyEscaped = false
            guard let key = cursor.string(escaped: &keyEscaped), !keyEscaped else { return nil }
            cursor.skipSpace()
            guard cursor.i < cursor.end, base[cursor.i] == 0x3A else { return nil }
            cursor.i += 1
            cursor.skipSpace()
            guard cursor.i < cursor.end else { return nil }

            // Only a string value (or `null`, which `decodeIfPresent` reads as absent) is understood for the keys we use.
            var span: Span?
            var escaped = false
            var wanted = true
            switch base[cursor.i] {
            case 0x22:
                guard let content = cursor.string(escaped: &escaped) else { return nil }
                span = content
            case 0x5B, 0x7B:
                guard cursor.skipNested() else { return nil }
                wanted = false
            default:
                guard let extent = cursor.scalar() else { return nil }
                let isNull = extent.count == 4 && memcmp(base + extent.lowerBound, "null", 4) == 0
                if !isNull { wanted = false }
            }

            if let name = Self.name(base, key) {
                // A key we use with a value we do not understand, an escape where the value must be plain, or a repeated key.
                guard wanted else { return nil }
                if escaped, name == .kind || name == .id || name == .flowID || name == .timestamp { return nil }
                let stored: Bool
                switch name {
                case .kind: stored = Self.store(&kind, span)
                case .id: stored = Self.store(&id, span)
                case .flowID: stored = Self.store(&flowID, span)
                case .proto: stored = Self.store(&proto, span)
                case .timestamp: stored = Self.store(&timestamp, span)
                case .signingIdentifier: stored = Self.store(&signingIdentifier, span)
                case .executablePath: stored = Self.store(&executablePath, span)
                case .appBundlePath: stored = Self.store(&appBundlePath, span)
                case .appBundleIdentifier: stored = Self.store(&appBundleIdentifier, span)
                case .teamIdentifier: stored = Self.store(&teamIdentifier, span)
                case .verifiedSigningIdentifier: stored = Self.store(&verifiedSigningIdentifier, span)
                }
                guard stored else { return nil }
            }

            cursor.skipSpace()
            guard cursor.i < cursor.end else { return nil }
            if base[cursor.i] == 0x2C { cursor.i += 1; continue }
            guard base[cursor.i] == 0x7D else { return nil }
            cursor.i += 1
            break
        }
        cursor.skipSpace()
        guard cursor.i == cursor.end else { return nil }
    }

    private enum Name {
        case kind, id, flowID, proto, timestamp, signingIdentifier, executablePath, appBundlePath, appBundleIdentifier
        case teamIdentifier, verifiedSigningIdentifier
    }

    /// The key we use that `span` spells, found by length first so most keys cost one comparison.
    private static func name(_ base: UnsafePointer<UInt8>, _ span: Span) -> Name? {
        func spells(_ text: StaticString) -> Bool { memcmp(base + span.lowerBound, text.utf8Start, text.utf8CodeUnitCount) == 0 }
        switch span.count {
        case 2: return spells("id") ? .id : nil
        case 4: return spells("kind") ? .kind : nil
        case 5: return spells("proto") ? .proto : nil
        case 6: return spells("flowID") ? .flowID : nil
        case 9: return spells("timestamp") ? .timestamp : nil
        case 13: return spells("appBundlePath") ? .appBundlePath : nil
        case 14: return spells("executablePath") ? .executablePath : spells("teamIdentifier") ? .teamIdentifier : nil
        case 17: return spells("signingIdentifier") ? .signingIdentifier : nil
        case 19: return spells("appBundleIdentifier") ? .appBundleIdentifier : nil
        case 25: return spells("verifiedSigningIdentifier") ? .verifiedSigningIdentifier : nil
        default: return nil
        }
    }

    private static func store(_ target: inout Span?, _ value: Span?) -> Bool {
        guard target == nil else { return false }
        target = value
        return true
    }

    /// Parses `8-4-4-4-12` hex (what `UUID.encode` writes); nil for anything else, which the slow path then rejects or accepts.
    static func uuid(_ line: UnsafeRawBufferPointer, _ span: Span) -> UUID? {
        guard span.count == 36, let raw = line.baseAddress else { return nil }
        let text = raw.assumingMemoryBound(to: UInt8.self) + span.lowerBound
        var bytes: uuid_t = (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        let ok = withUnsafeMutablePointer(to: &bytes) { tuple -> Bool in
            tuple.withMemoryRebound(to: UInt8.self, capacity: 16) { out in
                var read = 0, written = 0
                while read < 36 {
                    if read == 8 || read == 13 || read == 18 || read == 23 {
                        if text[read] != 0x2D { return false }
                        read += 1
                        continue
                    }
                    guard let high = hex(text[read]), let low = hex(text[read + 1]) else { return false }
                    out[written] = high << 4 | low
                    written += 1
                    read += 2
                }
                return true
            }
        }
        return ok ? UUID(uuid: bytes) : nil
    }

    private static func hex(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 0x30...0x39: return byte - 0x30
        case 0x41...0x46: return byte - 0x41 + 10
        case 0x61...0x66: return byte - 0x61 + 10
        default: return nil
        }
    }

    /// `2025-10-09T12:00:00Z`, the one shape `JSONEncoder.flowLog` writes; any other spelling goes the slow way.
    static func isPlainTimestamp(_ line: UnsafeRawBufferPointer, _ span: Span) -> Bool {
        guard span.count == 20, let raw = line.baseAddress else { return false }
        let text = raw.assumingMemoryBound(to: UInt8.self) + span.lowerBound
        var offset = 0
        while offset < 20 {
            let byte = text[offset]
            switch offset {
            case 4, 7: if byte != 0x2D { return false }
            case 10: if byte != 0x54 { return false }
            case 13, 16: if byte != 0x3A { return false }
            case 19: if byte != 0x5A { return false }
            default: if byte < 0x30 || byte > 0x39 { return false }
            }
            offset += 1
        }
        return true
    }
}

/// Folds the flow log's backlog into what `FlowIndex` keeps, without decoding every line: per-app totals come from the
/// identity fields alone, and only the lines the index would still hold afterwards (the newest `recentLimit` flows, the newest
/// `recentPerApp` of each app, and the updates of those flows) are kept as raw bytes and decoded at the end. The result is a
/// `FlowLogBatch` that `FlowIndex.apply` turns into the same state as applying every record would have.
struct FlowLogDigest {
    private struct Candidate {
        var sequence: Int
        var id: UUID
        var line: Data
    }

    /// Newest-last ring of the most recent candidates.
    private struct Ring {
        var storage: [Candidate?]
        var head = 0
        var count = 0

        init(capacity: Int) { storage = Array(repeating: nil, count: max(1, capacity)) }

        /// Appends and returns the candidate it pushed out, if any.
        mutating func append(_ candidate: Candidate) -> Candidate? {
            if count == storage.count {
                let evicted = storage[head]
                storage[head] = candidate
                head = (head + 1) % storage.count
                return evicted
            }
            storage[(head + count) % storage.count] = candidate
            count += 1
            return nil
        }

        var all: [Candidate] { (0..<count).compactMap { storage[(head + $0) % storage.count] } }
    }

    private struct SignatureKey: Hashable {
        var bytes: [UInt8]
        func hash(into hasher: inout Hasher) { bytes.withUnsafeBytes { hasher.combine(bytes: $0) } }
        static func == (lhs: SignatureKey, rhs: SignatureKey) -> Bool {
            lhs.bytes.count == rhs.bytes.count && lhs.bytes.withUnsafeBytes { left in
                rhs.bytes.withUnsafeBytes { right in left.count == 0 || memcmp(left.baseAddress!, right.baseAddress!, left.count) == 0 }
            }
        }
    }

    private struct AppSlot {
        var identity: AppIdentity
        var flows = 0
        var processes: [String: Int] = [:]
        var recent: [Candidate] = []
    }

    /// What one distinct set of identity fields resolves to; every flow with the same bytes counts against it.
    private struct Signature {
        var slot: Int
        var processName: String
        var identity: AppIdentity
        var flows = 0
    }

    private let recentLimit: Int
    private let recentPerApp: Int
    private let decoder = JSONDecoder.flowLog

    private var global: Ring
    private var slots: [AppSlot] = []
    private var slotByKey: [String: Int] = [:]
    private var signatures: [Signature] = []
    private var signatureIndex: [SignatureKey: Int] = [:]
    private var signatureBuffer: [UInt8] = []
    private var sequence = 0
    /// Flows held in `global` or in an app's recent list, with how many of the two still hold them.
    private var live: [UUID: Int] = [:]
    /// Update lines of live flows, in log order. Dropped with the flow.
    private var pending: [UUID: [Data]] = [:]
    /// Update lines whose flow is not live (yet), bounded like `FlowIndex`'s orphan buffer; a record that arrives adopts its own.
    private var orphans: [UUID: [Data]] = [:]
    private var orphanOrder: [UUID] = []
    private var orphanHead = 0

    init(recentLimit: Int, recentPerApp: Int) {
        self.recentLimit = recentLimit
        self.recentPerApp = recentPerApp
        global = Ring(capacity: recentLimit)
    }

    var isEmpty: Bool { sequence == 0 && pending.isEmpty && orphans.isEmpty }

    // MARK: reading

    /// One complete line of the log.
    mutating func consume(_ line: UnsafeRawBufferPointer) {
        guard let fields = FlowLogFields(line) else { return consumeSlowly(Data(line)) }
        if let kind = fields.kind, Self.equals(line, kind, "update") {
            guard let span = fields.flowID, let id = FlowLogFields.uuid(line, span) else { return consumeSlowly(Data(line)) }
            addUpdate(id, Data(line))
            return
        }
        // The fields a record must have; a line missing one, or spelling the date another way, is decoded the ordinary way.
        guard let idSpan = fields.id, let id = FlowLogFields.uuid(line, idSpan), fields.proto != nil, fields.signingIdentifier != nil,
              let stamp = fields.timestamp, FlowLogFields.isPlainTimestamp(line, stamp) else {
            return consumeSlowly(Data(line))
        }
        signatureBuffer.removeAll(keepingCapacity: true)
        appendSignature(line, fields.appBundleIdentifier)
        appendSignature(line, fields.appBundlePath)
        appendSignature(line, fields.executablePath)
        appendSignature(line, fields.signingIdentifier)
        appendSignature(line, fields.teamIdentifier)
        appendSignature(line, fields.verifiedSigningIdentifier)
        let key = SignatureKey(bytes: signatureBuffer)
        if let known = signatureIndex[key] {
            addRecord(signature: known, id: id, line: Data(line))
        } else {
            // First time these identity fields are seen: decode the line once to resolve them exactly as the index would.
            guard case .record(let record)? = try? decoder.decode(FlowLogLine.self, from: Data(line)) else { return }
            addRecord(signature: resolve(record, key: key), id: id, line: Data(line))
        }
    }

    /// One identity field into the signature: present or absent, then its bytes.
    private mutating func appendSignature(_ line: UnsafeRawBufferPointer, _ span: FlowLogFields.Span?) {
        if let span {
            signatureBuffer.append(1)
            signatureBuffer.append(contentsOf: UnsafeRawBufferPointer(rebasing: line[span]))
        }
        signatureBuffer.append(0)
    }

    private mutating func consumeSlowly(_ line: Data) {
        switch try? decoder.decode(FlowLogLine.self, from: line) {
        case .record(let record)?:
            var buffer: [UInt8] = []
            for field in [record.appBundleIdentifier, record.appBundlePath, record.executablePath, record.signingIdentifier,
                          record.teamIdentifier, record.verifiedSigningIdentifier] {
                if let field { buffer.append(1); buffer.append(contentsOf: Array(field.utf8)) }
                buffer.append(0)
            }
            let key = SignatureKey(bytes: buffer)
            addRecord(signature: signatureIndex[key] ?? resolve(record, key: key), id: record.id, line: line)
        case .update(let update)?:
            addUpdate(update.flowID, line)
        case nil:
            break
        }
    }

    private static func equals(_ line: UnsafeRawBufferPointer, _ span: FlowLogFields.Span, _ text: StaticString) -> Bool {
        guard span.count == text.utf8CodeUnitCount, let base = line.baseAddress else { return false }
        return memcmp(base + span.lowerBound, text.utf8Start, span.count) == 0
    }

    /// The app slot and process name a record's identity fields lead to; mirrors `FlowIndex.apply`'s first-seen and
    /// signed-upgrade rules, which only ever act on the first line that carries a given set of identity fields.
    private mutating func resolve(_ record: FlowRecord, key: SignatureKey) -> Int {
        let identity = AppIdentity(record: record)
        let slot: Int
        if let existing = slotByKey[identity.key] {
            slot = existing
            if identity.signed != nil, slots[slot].identity.signed == nil { slots[slot].identity = identity }
        } else {
            slot = slots.count
            slots.append(AppSlot(identity: identity))
            slotByKey[identity.key] = slot
        }
        signatures.append(Signature(slot: slot, processName: AppIdentity.processName(of: record), identity: identity))
        signatureIndex[key] = signatures.count - 1
        return signatures.count - 1
    }

    private mutating func addRecord(signature: Int, id: UUID, line: Data) {
        sequence += 1
        signatures[signature].flows += 1
        let candidate = Candidate(sequence: sequence, id: id, line: line)
        live[id, default: 0] += 2
        if let early = orphans.removeValue(forKey: id) { pending[id] = early }
        if let evicted = global.append(candidate) { release(evicted.id) }
        let slot = signatures[signature].slot
        slots[slot].recent.append(candidate)
        if slots[slot].recent.count > recentPerApp { release(slots[slot].recent.removeFirst().id) }
    }

    private mutating func release(_ id: UUID) {
        guard let holders = live[id] else { return }
        if holders > 1 {
            live[id] = holders - 1
        } else {
            live[id] = nil
            pending[id] = nil
        }
    }

    private mutating func addUpdate(_ id: UUID, _ line: Data) {
        if live[id] != nil {
            pending[id, default: []].append(line)
        } else if orphans[id] != nil {
            orphans[id]?.append(line)
        } else {
            orphans[id] = [line]
            orphanOrder.append(id)
            trimOrphans()
        }
    }

    /// Same bound and order as `FlowIndex.trimOrphans` (the oldest unmatched flows go first), but one entry at a time: this
    /// runs per update line, and filtering the whole order list for each of them is quadratic over a 50 MB log.
    private mutating func trimOrphans() {
        while orphans.count > FlowIndex.orphanLimit, orphanHead < orphanOrder.count {
            orphans[orphanOrder[orphanHead]] = nil
            orphanHead += 1
        }
        // Entries adopted by a record stay in the order list; drop them (and the consumed front) now and then.
        if orphanOrder.count - orphanHead > 4 * FlowIndex.orphanLimit {
            orphanOrder = orphanOrder[orphanHead...].filter { orphans[$0] != nil }
            orphanHead = 0
        }
    }

    // MARK: result

    /// Decodes what is kept. `records` are the flows the index holds afterwards in log order and `totals` count every record read.
    func finish() -> FlowLogBatch {
        var kept: [Int: Candidate] = [:]
        for candidate in global.all { kept[candidate.sequence] = candidate }
        for slot in slots { for candidate in slot.recent { kept[candidate.sequence] = candidate } }

        var batch = FlowLogBatch()
        for candidate in kept.values.sorted(by: { $0.sequence < $1.sequence }) {
            if case .record(let record)? = try? decoder.decode(FlowLogLine.self, from: candidate.line) { batch.records.append(record) }
        }
        // Unmatched lines first, so a flow's updates keep log order when its own record came after them.
        var lines: [Data] = []
        for id in orphanOrder[orphanHead...] { lines += orphans[id] ?? [] }
        for lineList in pending.values { lines += lineList }
        for line in lines {
            if case .update(let update)? = try? decoder.decode(FlowLogLine.self, from: line) { batch.updates.append(update) }
        }
        for (index, slot) in slots.enumerated() {
            var total = FlowLogBatch.AppTotal(identity: slot.identity)
            for signature in signatures where signature.slot == index && signature.flows > 0 {
                total.flows += signature.flows
                total.processes[signature.processName, default: 0] += signature.flows
                if total.processIdentities[signature.processName] == nil { total.processIdentities[signature.processName] = signature.identity }
            }
            batch.totals.append(total)
        }
        return batch
    }
}
