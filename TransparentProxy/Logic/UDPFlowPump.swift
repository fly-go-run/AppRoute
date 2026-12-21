import Darwin
import Dispatch
import Foundation

/// What the pump needs from an app UDP flow (`NEAppProxyUDPFlow` in the extension, a fake in tests). Completions may
/// run on any thread.
protocol UDPFlowTransport: AnyObject, Sendable {
    func open(_ completion: @escaping @Sendable (Error?) -> Void)
    /// The datagrams the app sent, each with the endpoint it sent it to. A nil result or an error ends the flow; an empty
    /// batch (every datagram unroutable) is read past.
    func readDatagrams(_ completion: @escaping @Sendable ([UDPDatagram]?, Error?) -> Void)
    /// Replies to the app; each datagram's endpoint is the source the app sees it come from.
    func writeDatagrams(_ datagrams: [UDPDatagram], _ completion: @escaping @Sendable (Error?) -> Void)
    /// Ends the flow in both directions; `nil` for a clean end, else the error the app sees.
    func close(_ kind: FlowCloseKind?)
}

/// Thread-safe pool of raw receive buffers shared across UDP pumps so idle flows retain 0 bytes.
private final class UDPReceiveBufferPool: @unchecked Sendable {
    static let shared = UDPReceiveBufferPool()
    static let bufferSize = UDPWire.maxMessage + 1
    private static let maxCached = 32

    private let lock = NSLock()
    private var free: [UnsafeMutableRawPointer] = []

    func acquire() -> UnsafeMutableRawPointer {
        lock.lock()
        let ptr = free.popLast()
        lock.unlock()
        return ptr ?? UnsafeMutableRawPointer.allocate(byteCount: Self.bufferSize, alignment: 16)
    }

    func release(_ ptr: UnsafeMutableRawPointer) {
        lock.lock()
        if free.count < Self.maxCached {
            free.append(ptr)
            lock.unlock()
        } else {
            lock.unlock()
            ptr.deallocate()
        }
    }
}

/// Amortized O(1) FIFO queue using a head cursor and releasing popped elements immediately.
private struct CursorQueue<Element> {
    private var storage: [Element?] = []
    private var head = 0

    var count: Int { storage.count - head }
    var isEmpty: Bool { head == storage.count }
    var first: Element? { head < storage.count ? storage[head] : nil }

    mutating func append(_ element: Element) {
        storage.append(element)
    }

    @discardableResult
    mutating func popFirst() -> Element? {
        guard head < storage.count else { return nil }
        let element = storage[head]
        storage[head] = nil
        head += 1
        compactIfNeeded()
        return element
    }

    mutating func popBatch(maxCount: Int) -> [Element] {
        let n = min(maxCount, count)
        guard n > 0 else { return [] }
        var batch: [Element] = []
        batch.reserveCapacity(n)
        for i in head..<(head + n) {
            if let item = storage[i] { batch.append(item) }
            storage[i] = nil
        }
        head += n
        compactIfNeeded()
        return batch
    }

    mutating func removeAll() {
        storage.removeAll()
        head = 0
    }

    private mutating func compactIfNeeded() {
        if head == storage.count {
            storage.removeAll(keepingCapacity: storage.capacity <= 256)
            head = 0
        } else if head >= 64, head * 2 >= storage.count {
            storage.removeFirst(head)
            head = 0
        }
    }
}

/// Copies datagrams both ways between an app UDP flow and the core's datagram socket (`UDPWire`).
///
/// Unlike `TCPFlowPump` there is no half-close and no partial write: every datagram is one message, sent whole or
/// dropped. All state lives on a private serial queue. Backpressure is a bounded queue in each direction (`maxQueued`
/// messages): towards the core, the pump stops reading from the flow while its queue drains (the system holds what the app
/// sends meanwhile); towards the app, a full queue drops the newest reply. Drops are counted, never silent.
///
/// The flow ends, in this order of precedence, when the core sends a close message (its reason says how the app sees
/// it), when `terminate` is called (policy change), when the app's flow errors or ends, when the socket fails, or after
/// `idleTimeout` without a datagram in either direction. Whenever the pump ends it, it sends the core a close message
/// first: the core does not see a closed descriptor until it next writes.
final class UDPFlowPump: @unchecked Sendable, LiveFlowHandle {
    /// A flow with no datagram in either direction for this long is closed (the core applies the same limit).
    static let defaultIdleTimeout: TimeInterval = 300
    static let defaultMaxQueued = 256
    private static let batch = 32
    private static let workers = DispatchQueue(label: "\(AppIdentifiers.macAppBundleID).udp-pump", qos: .userInitiated, attributes: .concurrent)

    struct Counters: Equatable, Sendable {
        /// Datagrams not sent to the core: queue full, or not representable (payload or name too large).
        var droppedToCore = 0
        /// Replies not delivered: the queue towards the app was full, or the message was oversize or malformed.
        var droppedToFlow = 0
        var uploads = 0
        var replies = 0
        var peakToCore = 0
        var peakToFlow = 0
        var writeFailures = 0
        var drainTimeouts = 0
        var lifetime: TimeInterval = 0
        var lastActivityUptime: TimeInterval = 0
        var end = ""

    }

    private let flow: UDPFlowTransport
    private let fd: Int32
    private let queue: DispatchQueue
    private let idleTimeout: TimeInterval
    private let maxQueued: Int
    private let now: @Sendable () -> TimeInterval
    private let started: TimeInterval
    private let report: (@Sendable (Counters) -> Void)?
    private var onFinish: (@Sendable () -> Void)?

    private var toCore = CursorQueue<Data>()
    private var toFlow = CursorQueue<UDPDatagram>()
    private var drainingReplies = false
    private var inputEnded = false
    private var flowReading = false
    private var flowWriting = false
    private var readSource: DispatchSourceRead?
    private var writeSource: DispatchSourceWrite?
    private var writeSuspended = false
    private var activeSources = 0
    private var lastActivity: TimeInterval
    private var closed = false
    private var fdClosed = false
    private var counters = Counters()

    /// - Parameter onFinish: called once after everything is closed.
    init(flow: UDPFlowTransport, fd: Int32, idleTimeout: TimeInterval = defaultIdleTimeout,
         maxQueued: Int = defaultMaxQueued, now: @escaping @Sendable () -> TimeInterval = { ProcessInfo.processInfo.systemUptime },
         report: (@Sendable (Counters) -> Void)? = nil,
         onFinish: (@Sendable () -> Void)? = nil) {
        self.flow = flow
        self.fd = fd
        self.idleTimeout = idleTimeout
        self.maxQueued = maxQueued
        self.now = now
        self.onFinish = onFinish
        self.report = report
        started = now()
        lastActivity = started
        queue = DispatchQueue(label: "\(AppIdentifiers.macAppBundleID).udp-pump.flow", target: Self.workers)
    }

    /// Counters since the pump started (drops by cause are in the core's own counters for the other side).
    var droppedCounters: Counters { queue.sync { counters } }

    /// Opens the flow and starts pumping. Returns immediately.
    func start() {
        queue.async { [self] in
            // `terminate` may have run between registration and start: the fd is gone (or going) then.
            guard !closed else { return }
            _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
            var one: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            flow.open { [self] error in
                queue.async { [self] in
                    guard !closed else { return }
                    if error != nil {
                        close(.aborted)
                        return
                    }
                    lastActivity = now()
                    startReadingCore()
                    readFromFlow()
                    scheduleIdleCheck()
                }
            }
        }
    }

    /// Ends the flow from outside (its app's policy changed): the app sees the error for `kind`.
    func terminate(_ kind: FlowCloseKind) {
        queue.async { [self] in close(kind, cause: "terminated") }
    }

    // MARK: flow -> core

    private func readFromFlow() {
        guard !closed, !drainingReplies, !inputEnded, !flowReading, toCore.isEmpty else { return }
        flowReading = true
        flow.readDatagrams { [weak self] datagrams, error in
            guard let self else { return }
            queue.async { [self] in
                flowReading = false
                guard !closed else { return }
                if error != nil { close(.aborted); return }
                guard !drainingReplies else { return }
                guard let datagrams else {
                    // Keep the descriptor and policy registration until the core acknowledges the
                    // EOF. Its pending first datagram may still be selecting or dialing an exit.
                    inputEnded = true
                    toCore.append(UDPWire.closeMessage)
                    flushToCore()
                    queue.asyncAfter(deadline: .now() + 7) { [weak self] in
                        guard let self, !drainingReplies else { return }
                        close(nil) // one second beyond the core's six-second drain budget
                    }
                    return
                }
                if datagrams.isEmpty {
                    readFromFlow()
                    return
                }
                let timestamp = now()
                for datagram in datagrams {
                    guard let message = UDPWire.encode(datagram) else {
                        counters.droppedToCore += 1
                        continue
                    }
                    counters.uploads += 1
                    lastActivity = timestamp
                    if toCore.count < maxQueued { toCore.append(message) } else { counters.droppedToCore += 1 }
                }
                counters.peakToCore = max(counters.peakToCore, toCore.count)
                flushToCore()
            }
        }
    }

    private func flushToCore() {
        while let message = toCore.first {
            let sent = message.withUnsafeBytes { Darwin.send(fd, $0.baseAddress, $0.count, 0) }
            if sent >= 0 {
                toCore.popFirst()
                continue
            }
            switch errno {
            case EINTR: continue
            case EAGAIN, ENOBUFS:
                // The core is not reading as fast as the app sends: keep the queue (bounded) and wait for room.
                waitUntilWritable()
                return
            case EMSGSIZE:
                toCore.popFirst()
                counters.droppedToCore += 1
            default:
                close(.aborted)
                return
            }
        }
        readFromFlow()
    }

    private func waitUntilWritable() {
        if let source = writeSource {
            if writeSuspended {
                writeSuspended = false
                source.resume()
            }
            return
        }
        let source = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [self] in
            guard !closed, !drainingReplies else { return }
            if !writeSuspended {
                source.suspend()
                writeSuspended = true
            }
            flushToCore()
        }
        source.setCancelHandler { [self] in sourceDidCancel() }
        activeSources += 1
        writeSource = source
        source.resume()
    }

    // MARK: core -> flow

    private func startReadingCore() {
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [self] in readFromCore() }
        source.setCancelHandler { [self] in sourceDidCancel() }
        activeSources += 1
        readSource = source
        source.resume()
    }

    private func readFromCore() {
        let buffer = UDPReceiveBufferPool.shared.acquire()
        defer { UDPReceiveBufferPool.shared.release(buffer) }
        // Bounded per event so one busy flow does not hold its queue; the source fires again while data is left.
        for _ in 0..<Self.batch {
            guard !closed, !drainingReplies else { return }
            let count = Darwin.recv(fd, buffer, UDPReceiveBufferPool.bufferSize, 0)
            if count < 0 {
                let err = errno
                if err == EINTR { continue }
                if err != EAGAIN { close(.aborted) } // ECONNRESET: the core went away
                break
            }
            if count == 0 { continue } // an empty message is not part of the format
            if count > UDPWire.maxMessage {
                counters.droppedToFlow += 1 // larger than any valid message: truncated or hostile
                continue
            }
            let message = UDPWire.decode(UnsafeRawBufferPointer(start: buffer, count: count))
            switch message {
            case let .datagram(datagram):
                if inputEnded { continue }
                lastActivity = now()
                counters.replies += 1
                if toFlow.count < maxQueued {
                    toFlow.append(datagram)
                    counters.peakToFlow = max(counters.peakToFlow, toFlow.count)
                } else { counters.droppedToFlow += 1 }
            case let .close(reason):
                if reason == .normal, flowWriting || !toFlow.isEmpty {
                    drainReplies()
                } else {
                    close(reason.flowCloseKind, tellCore: false)
                }
                return
            case nil:
                counters.droppedToFlow += 1
            }
        }
        writeToFlow()
    }

    // A normal close can follow a reply in the very same recv batch. The pump remains
    // registered (and revocable) until NE acknowledges the last write or the deadline wins.
    private func drainReplies() {
        drainingReplies = true
        cancelReadSource()
        cancelWriteSource()
        toCore.removeAll()
        queue.asyncAfter(deadline: .now() + 1) { [self] in
            guard !closed else { return }
            counters.drainTimeouts += 1
            close(.aborted, tellCore: false, cause: "drain-timeout")
        }
        writeToFlow()
    }

    private func writeToFlow() {
        guard !closed, !flowWriting, !inputEnded || drainingReplies else { return }
        guard !toFlow.isEmpty else {
            if drainingReplies { close(nil, tellCore: false) }
            return
        }
        let batch = toFlow.popBatch(maxCount: Self.batch)
        flowWriting = true
        flow.writeDatagrams(batch) { [weak self] error in
            guard let self else { return }
            queue.async { [self] in
                flowWriting = false
                guard !closed else { return }
                if inputEnded && !drainingReplies { return }
                if error != nil {
                    counters.writeFailures += 1
                    close(.aborted, cause: "write-error")
                } else {
                    writeToFlow()
                }
            }
        }
    }

    // MARK: closing and idle

    private func scheduleIdleCheck() {
        let due = lastActivity + idleTimeout
        queue.asyncAfter(deadline: .now() + max(0.01, due - now())) { [weak self] in
            guard let self, !closed, !drainingReplies else { return }
            if now() - lastActivity >= idleTimeout {
                close(nil, cause: "idle")
            } else {
                scheduleIdleCheck()
            }
        }
    }

    /// - Parameter tellCore: send the core a close message first (it does not notice a closed descriptor until it writes).
    private func close(_ kind: FlowCloseKind?, tellCore: Bool = true, cause: String? = nil) {
        guard !closed else { return }
        closed = true
        counters.lifetime = now() - started
        counters.lastActivityUptime = lastActivity
        counters.end = cause ?? kind.map { String(describing: $0) } ?? (inputEnded ? "eof" : "normal")
        report?(counters)
        if tellCore && !drainingReplies {
            UDPWire.abortMessage.withUnsafeBytes { _ = Darwin.send(fd, $0.baseAddress, $0.count, 0) }
        }
        flow.close(kind)
        cancelReadSource()
        cancelWriteSource()
        toCore.removeAll()
        toFlow.removeAll()
        closeFDIfPossible()
        let finish = onFinish
        onFinish = nil
        finish?()
    }

    private func cancelReadSource() {
        readSource?.cancel()
        readSource = nil
    }

    /// A suspended source only delivers its cancel handler after it is resumed.
    private func cancelWriteSource() {
        guard let source = writeSource else { return }
        writeSource = nil
        source.cancel()
        if writeSuspended {
            writeSuspended = false
            source.resume()
        }
    }

    private func sourceDidCancel() {
        activeSources -= 1
        closeFDIfPossible()
    }

    /// The descriptor is closed only after the sources watching it are gone, so a recycled fd number is never polled.
    private func closeFDIfPossible() {
        if closed, activeSources == 0, !fdClosed {
            fdClosed = true
            Darwin.close(fd)
        }
    }
}
