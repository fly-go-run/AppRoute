import Foundation

/// On-demand quality measurement through a proxy node (LR2, `GET /proxies/{node}/quality`):
/// multi-sample latency, jitter and loss, followed by a byte- and time-bounded download speed test.
struct NodeQuality: Codable, Equatable, Sendable {
    var attempts: Int
    var succeeded: Int
    /// Median delay of responding samples, in milliseconds; nil when none responded.
    var medianDelay: Int?
    var minDelay: Int?
    var maxDelay: Int?
    /// Mean absolute difference between consecutive responding samples, in milliseconds; nil with fewer than 2 responses.
    var jitter: Int?
    var downloadBytes: Int64?
    var downloadDurationMs: Int?
    var downloadBps: Int64?
    /// Unix milliseconds of the measurement.
    var measuredAt: Int64

    var measuredDate: Date { Date(timeIntervalSince1970: TimeInterval(measuredAt) / 1000) }

    var failedAttempts: Int { max(0, attempts - succeeded) }

    /// Probe loss percentage (0…100).
    var lossPercent: Int {
        guard attempts > 0 else { return 0 }
        return Int((Double(failedAttempts) / Double(attempts) * 100).rounded())
    }

    var lossText: String { "\(lossPercent)%" }

    var lossHelp: String {
        if failedAttempts == 0 { return String(localized: "\(attempts) 次探测均响应") }
        if succeeded == 0 { return String(localized: "\(attempts) 次探测均无响应") }
        return String(localized: "\(attempts) 次探测中 \(failedAttempts) 次无响应")
    }

    var medianDelayState: DelayState? {
        guard let medianDelay, medianDelay > 0 else { return nil }
        return .milliseconds(medianDelay)
    }

    var medianDelayHelp: String {
        if let minDelay, let maxDelay {
            return String(localized: "\(succeeded) 次响应中位数，范围 \(String(minDelay))–\(String(maxDelay)) ms")
        }
        return String(localized: "\(succeeded) 次响应中位数")
    }

    var jitterText: String? {
        guard let jitter else { return nil }
        return "\(jitter) ms"
    }

    /// Formatted download speed (`12.4 MB/s`, `512 KB/s`); nil when download did not transfer bytes.
    var downloadSpeedText: String? {
        guard let downloadBps, downloadBps > 0 else { return nil }
        return RateText.format(Double(downloadBps))
    }

    var downloadHelp: String {
        let base = String(localized: "经当前节点测得，含节点到测速站链路")
        guard let bytes = downloadBytes, bytes > 0, let ms = downloadDurationMs, ms > 0 else { return base }
        let size = ByteCountFormatter.string(fromByteCount: bytes, countStyle: .decimal)
        let seconds = String(format: "%.1f", Double(ms) / 1000)
        return String(localized: "\(base)\n已下载 \(size)，用时 \(seconds) 秒")
    }
}
