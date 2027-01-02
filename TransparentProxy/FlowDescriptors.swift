import Darwin
import Foundation
import os

enum FlowDescriptors {
    // Leave the hard limit and any higher inherited soft limit untouched.
    static func prepare() -> Int32? {
        var limits = rlimit()
        guard getrlimit(RLIMIT_NOFILE, &limits) == 0 else { return errno }
        let original = limits.rlim_cur
        var target = min(limits.rlim_max, 16_384)
        var failure: Int32?
        while target > original {
            limits.rlim_cur = target
            if setrlimit(RLIMIT_NOFILE, &limits) == 0 { return nil }
            failure = errno
            guard failure == EINVAL else { break }
            // A finite kernel ceiling can be lower than an unlimited hard limit.
            target /= 2
        }
        return failure
    }

    // Listing our own descriptors doesn't need a spare fd, even at EMFILE.
    static func count() -> Int? {
        let bytes = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, nil, 0)
        guard bytes > 0 else { return nil }
        let stride = MemoryLayout<proc_fdinfo>.stride
        let capacity = Int(bytes) / stride + 64
        return withUnsafeTemporaryAllocation(of: proc_fdinfo.self, capacity: capacity) { buffer in
            let used = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, buffer.baseAddress, Int32(clamping: capacity * stride))
            guard used > 0, Int(used) < capacity * stride else { return nil }
            return Int(used) / stride
        }
    }
}

/// Keep evidence in the unified log even when the diagnostic file cannot be reopened.
final class FlowDescriptorMonitor: Sendable {
    private let log: NetworkDiagnosticLog
    private let flows: CoreFlowTable
    private let logger = Logger(subsystem: AppIdentifiers.macAppBundleID, category: "descriptors")
    private let lastFailure = OSAllocatedUnfairLock(initialState: [String: DispatchTime]())

    init(log: NetworkDiagnosticLog, flows: CoreFlowTable) {
        self.log = log
        self.flows = flows
    }

    func failed(_ transport: CoreNetworkDiagnostic.Transport, error: Error) {
        let code = (error as? EmbeddedCore.OpenFailure)?.code ?? 0
        // Don't let repeated refusals flood the log or hide the first EMFILE.
        let key = "\(transport.rawValue)-\(code)"
        let now = DispatchTime.now()
        guard lastFailure.withLock({ times in
            if let last = times[key], now < last + .seconds(30) { return false }
            times[key] = now
            return true
        }) else { return }
        record(.open, transport: transport, code: code == 0 ? nil : code)
    }

    func record(_ reason: CoreNetworkDiagnostic.Descriptors.Reason,
                transport: CoreNetworkDiagnostic.Transport? = nil, code: Int32? = nil) {
        var limits = rlimit()
        let known = getrlimit(RLIMIT_NOFILE, &limits) == 0
        let snapshot = CoreNetworkDiagnostic.Descriptors(reason: reason, errorCode: code, open: FlowDescriptors.count(),
                                                        soft: known ? limits.rlim_cur : nil, hard: known ? limits.rlim_max : nil,
                                                        heldPorts: flows.heldPortCount, awaitingCoreEnd: flows.liveCount)
        let summary = "reason=\(reason.rawValue) transport=\(transport?.rawValue ?? "-") errno=\(code ?? 0) " +
            "open=\(snapshot.open ?? -1) soft=\(snapshot.soft ?? 0) hard=\(snapshot.hard ?? 0) " +
            "heldPorts=\(snapshot.heldPorts) awaitingCoreEnd=\(snapshot.awaitingCoreEnd)"
        if reason == .open || code != nil {
            logger.error("\(summary, privacy: .public)")
        } else {
            logger.notice("\(summary, privacy: .public)")
        }
        log.append(atMs: Int64(Date().timeIntervalSince1970 * 1000),
                   diagnostic: CoreNetworkDiagnostic(schema: 1, runID: 0, sequence: 0, generation: 0,
                                                     event: .descriptors, source: .transparentProxy,
                                                     transport: transport, descriptors: snapshot))
    }
}
