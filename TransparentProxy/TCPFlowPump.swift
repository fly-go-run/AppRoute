import Darwin
import Dispatch
import Foundation
import NetworkExtension

extension FlowCloseKind {
    /// What the app that opened the flow sees. `.timedOut` would also fit "unreachable" but reads as a hang.
    var flowCode: NEAppProxyFlowError.Code {
        switch self {
        case .refused: .refused
        case .hostUnreachable: .hostUnreachable
        case .aborted: .aborted
        }
    }

    var flowError: Error { NEAppProxyFlowError(flowCode) }
}

/// Thread-safe pool of 64 KiB raw buffers shared across active TCP pumps so idle flows retain 0 bytes
/// and `core -> flow` reads pass directly to `NEAppProxyTCPFlow.write` via zero-copy `Data(bytesNoCopy:)`.
private final class TCPPumpBufferPool: @unchecked Sendable {
    static let shared = TCPPumpBufferPool()
    static let bufferSize = 64 * 1024
    private static let maxCached = 64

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

/// Copies bytes both ways between an intercepted app flow and the core's Unix socket until both sides are done.
///
/// All state lives on a private serial queue (a queue, not a thread) so nothing blocks the provider's queue:
/// reads from the flow and from the fd are callback driven, with bounded in-flight pipelining (double buffering)
/// towards the flow and single-chunk backpressure towards the core.
/// Closing rules: flow EOF -> shutdown(SHUT_WR) on the fd; fd EOF -> closeWrite on the flow (once in-flight writes
/// finish); any error -> close both.
final class TCPFlowPump: @unchecked Sendable, LiveFlowHandle {
    private static let bufferSize = TCPPumpBufferPool.bufferSize
    private static let maxInFlightWrites = 2
    /// Serial queues for the pumps all target this concurrent queue, so busy flows run in parallel.
    private static let workers = DispatchQueue(label: "\(AppIdentifiers.macAppBundleID).pump", qos: .userInitiated, attributes: .concurrent)

    private let flow: NEAppProxyTCPFlow
    private let queue: DispatchQueue
    private let fd: Int32
    private var readSource: DispatchSourceRead?
    private var writeSource: DispatchSourceWrite?
    private var pendingWrite = Data()
    private var pendingOffset = 0
    private var inFlightWrites = 0     // core -> flow writes currently in flight (double-buffered, max 2)
    private var flowReadDone = false   // the app finished sending (EOF from readData)
    private var coreReadDone = false   // the core finished sending (EOF on the fd)
    private var flowWriteClosed = false
    private var readSuspended = false
    private var writeSuspended = false
    private var activeSources = 0      // dispatch sources whose cancel handler has not run yet; the fd outlives them
    private var closed = false
    private var fdClosed = false
    private var onFinish: (@Sendable () -> Void)?

    /// - Parameter onFinish: called once after everything is closed.
    init(flow: NEAppProxyTCPFlow, fd: Int32, onFinish: (@Sendable () -> Void)? = nil) {
        self.flow = flow
        self.fd = fd
        self.onFinish = onFinish
        queue = DispatchQueue(label: "\(AppIdentifiers.macAppBundleID).pump.flow", target: Self.workers)
    }

    /// Opens the flow and starts pumping. Returns immediately.
    func start() {
        queue.async { [self] in
            // `terminate` may have run between registration and start: the fd is gone (or going) then.
            guard !closed else { return }
            _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
            var one: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            flow.open(withLocalFlowEndpoint: nil) { [self] error in
                queue.async { [self] in
                    if let error {
                        abort(error)
                        return
                    }
                    guard !closed else { return }
                    startReadingCore()
                    readFromFlow()
                }
            }
        }
    }

    /// Ends the flow from outside (its app's policy changed): both sides are closed with the error for `kind`.
    func terminate(_ kind: FlowCloseKind) {
        queue.async { [self] in close(error: kind.flowError) }
    }

    // MARK: flow -> core

    private func readFromFlow() {
        guard !closed, !flowReadDone else { return }
        flow.readData { [self] data, error in
            queue.async { [self] in
                guard !closed else { return }
                if let error {
                    abort(error)
                } else if let data, !data.isEmpty {
                    write(data)
                } else {
                    flowReadDone = true
                    cancelWriteSource()
                    shutdown(fd, SHUT_WR)
                    finishIfDone()
                }
            }
        }
    }

    private func write(_ data: Data) {
        pendingWrite = data
        pendingOffset = 0
        flushPendingWrite()
    }

    private func flushPendingWrite() {
        while pendingOffset < pendingWrite.count {
            let written = pendingWrite.withUnsafeBytes { buffer in
                Darwin.write(fd, buffer.baseAddress! + pendingOffset, buffer.count - pendingOffset)
            }
            if written > 0 {
                pendingOffset += written
            } else {
                let err = errno
                if written < 0, err == EINTR {
                    continue
                } else if written < 0, err == EAGAIN {
                    waitUntilWritable()
                    return
                } else {
                    abort(posixError(err))
                    return
                }
            }
        }
        pendingWrite = Data()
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
            guard !closed else { return }
            if !writeSuspended {
                source.suspend()
                writeSuspended = true
            }
            flushPendingWrite()
        }
        source.setCancelHandler { [self] in sourceDidCancel() }
        activeSources += 1
        writeSource = source
        source.resume()
    }

    // MARK: core -> flow

    private func startReadingCore() {
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [self] in
            guard !closed, !readSuspended else { return }
            let ptr = TCPPumpBufferPool.shared.acquire()
            let count = Darwin.read(fd, ptr, Self.bufferSize)
            if count > 0 {
                let data = Data(bytesNoCopy: ptr, count: count, deallocator: .custom { raw, _ in
                    TCPPumpBufferPool.shared.release(raw)
                })
                inFlightWrites += 1
                if inFlightWrites >= Self.maxInFlightWrites {
                    source.suspend()
                    readSuspended = true
                }
                flow.write(data) { [self] error in
                    queue.async { [self] in
                        inFlightWrites -= 1
                        guard !closed else { return }
                        if let error {
                            abort(error)
                            return
                        }
                        if coreReadDone {
                            finishIfDone()
                        } else if readSuspended, inFlightWrites < Self.maxInFlightWrites {
                            readSuspended = false
                            readSource?.resume()
                        }
                    }
                }
            } else {
                let err = errno
                TCPPumpBufferPool.shared.release(ptr)
                if count == 0 {
                    coreReadDone = true
                    cancelReadSource()
                    finishIfDone()
                } else if err != EAGAIN && err != EINTR {
                    abort(posixError(err))
                }
            }
        }
        source.setCancelHandler { [self] in sourceDidCancel() }
        activeSources += 1
        readSource = source
        source.resume()
    }

    // MARK: closing

    private func finishIfDone() {
        guard coreReadDone, inFlightWrites == 0 else { return }
        if flowReadDone {
            close(error: nil)
        } else if !flowWriteClosed {
            flowWriteClosed = true
            flow.closeWriteWithError(nil)
            checkCoreReader()
        }
    }

    // EOF alone also occurs on a legitimate half-close. Like native_hangup in
    // the core, probe the Unix peer without writing any bytes. Keep uploads
    // alive as long as the peer can read, even if the app is currently idle.
    private func checkCoreReader() {
        guard !closed else { return }
        var byte: UInt8 = 0
        if Darwin.send(fd, &byte, 0, 0) < 0 {
            switch errno {
            case EPIPE, ECONNRESET, ENOTCONN:
                close(error: nil)
                return
            default:
                break
            }
        }
        // The peer can finish draining uploads later without another read event.
        queue.asyncAfter(deadline: .now() + .seconds(2)) { [weak self] in
            self?.checkCoreReader()
        }
    }

    private func abort(_ error: Error) {
        close(error: error)
    }

    private func close(error: Error?) {
        guard !closed else { return }
        closed = true
        flow.closeReadWithError(error)
        if !flowWriteClosed { flow.closeWriteWithError(error) }
        cancelReadSource()
        cancelWriteSource()
        pendingWrite = Data()
        closeFDIfPossible()
        let finish = onFinish
        onFinish = nil
        finish?()
    }

    /// A suspended source only delivers its cancel handler after it is resumed.
    private func cancelReadSource() {
        guard let source = readSource else { return }
        readSource = nil
        source.cancel()
        if readSuspended {
            readSuspended = false
            source.resume()
        }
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

    private func posixError(_ code: Int32) -> Error {
        NSError(domain: NSPOSIXErrorDomain, code: Int(code))
    }
}
