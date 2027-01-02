import AppKit
import Darwin
import Foundation
import Observation
import SwiftUI
import os

enum OverviewDNSStatus: Equatable, Sendable {
    case resolved, failed, timedOut

    var text: String {
        switch self {
        case .resolved: String(localized: "正常")
        case .failed: String(localized: "解析失败")
        case .timedOut: String(localized: "解析超时")
        }
    }

    static func check(isFixture: Bool) async -> Self {
        if isFixture { return .resolved }
        return await withCheckedContinuation { continuation in
            // Deliver whichever arrives first. getaddrinfo may finish after the UI deadline.
            let queue = DispatchQueue(label: "\(AppIdentifiers.macAppBundleID).dns-check")
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.setEventHandler {
                guard !timer.isCancelled else { return }
                timer.cancel()
                continuation.resume(returning: .timedOut)
            }
            timer.schedule(deadline: .now() + .seconds(5))
            timer.resume()
            DispatchQueue.global(qos: .utility).async {
                var addresses: UnsafeMutablePointer<addrinfo>?
                let code = getaddrinfo("captive.apple.com.", nil, nil, &addresses)
                let result: Self = code == 0 && addresses != nil ? .resolved : .failed
                if let addresses { freeaddrinfo(addresses) }
                queue.async {
                    guard !timer.isCancelled else { return }
                    timer.cancel()
                    continuation.resume(returning: result)
                }
            }
        }
    }
}

enum OverviewProbeExit: Equatable {
    case stopped, preparing, direct, blocked, node(String)

    init(isOn: Bool, isServing: Bool, mode: OutboundMode, groups: [GroupSnapshot]) {
        guard isOn else { self = .stopped; return }
        guard mode != .direct else { self = .direct; return }
        guard isServing, let group = groups.first(where: { $0.name == CoreDefaults.selectGroup && $0.availability == .available }),
              let node = group.currentNode else { self = .preparing; return }
        switch node {
        case "DIRECT": self = .direct
        case "REJECT", "REJECT-DROP": self = .blocked
        default: self = .node(node)
        }
    }

    /// The row's tooltip: which node the check measures.
    var nodeHelp: String {
        if case let .node(name) = self { return String(localized: "检查「节点选择」当前选中的节点：\(ProxyTypeLabel.displayName(name))") }
        return String(localized: "检查「节点选择」当前选中的节点")
    }

    var text: String {
        switch self {
        case .stopped: String(localized: "已停止")
        case .preparing: String(localized: "等待出口")
        case .direct: String(localized: "当前直连")
        case .blocked: String(localized: "当前拦截")
        case .node(let name): ProxyTypeLabel.displayName(name)
        }
    }
}

/// Signposts for 概览's sampling (OV1a): `log stream --predicate 'subsystem == "top.recodex.Rabbo" AND category == "Overview"' --signpost`.
/// `sampling start` and `sampling stop` bracket the task, `sample` marks every poll, `commit` times the publish. A hidden
/// page must show no `sample` at all. Names only.
enum OverviewSignpost {
    static let signposter = OSSignposter(subsystem: AppIdentifiers.macAppBundleID, category: "Overview")
}

/// The value snapshot 概览's traffic cards draw. The network card's rates follow a poll of the controller about once a second while
/// the page is on screen, the window is visible and the core serves; the 最近 1 分钟 list is the core's last completed minute, looked up
/// when the page is entered and when a new clock minute has begun, and kept here while the
/// page is away. Observation: a view redraws only for what it reads, and nothing here changes while the page is away, so a kept
/// page costs nothing hidden.
@MainActor @Observable
final class OverviewModel {
    private(set) var traffic = OverviewTraffic.warming

    @ObservationIgnored private var sampling = OverviewSampling()

    init() {
        // Design review: a minute of earlier traffic for the sparkline (flat when the sample is meant to be idle).
        if LaunchOptions.isFixture, LaunchOptions.fixture == "sample", LaunchOptions.overview != "unavailable" {
            let idle = LaunchOptions.overview == "idle"
            let history: [Double] = (0..<60).map { i in
                if idle { return 0 }
                let wave = 350_000.0 * sin(Double(i) / 6.0)
                let jitter = Double((i * 37) % 11) * 20_000.0
                return 500_000.0 + wave + jitter
            }
            sampling.tracker.seedHistory(history, endingAt: Date())
        }
    }

    static let interval: Duration = .seconds(1)

    /// What the flow log knows, read on every poll: the recent flows and their outcomes (for 已拦截) and the apps (for names and icons).
    typealias Source = (entries: [FlowIndex.Entry], updates: [UUID: FlowUpdate], apps: [AppIdentity])

    /// Polls until the calling task is cancelled.
    func sample(api: any ControllerAPI, isHidden: @MainActor () -> Bool = { false },
                waitUntilVisible: (@MainActor () async -> Void)? = nil,
                source: @escaping @MainActor () -> Source) async {
        await sampleLoop(api: api, isHidden: isHidden, waitUntilVisible: waitUntilVisible) { needsApps in
            let current = source()
            return (current.entries, current.updates, needsApps ? current.apps : [])
        }
    }

    /// Polls until the calling task is cancelled, reading `apps` lazily only when a newly sealed minute needs app attribution.
    func sample(api: any ControllerAPI, isHidden: @MainActor () -> Bool = { false },
                waitUntilVisible: (@MainActor () async -> Void)? = nil,
                recent: @escaping @MainActor () -> [FlowIndex.Entry],
                updates: @escaping @MainActor () -> [UUID: FlowUpdate],
                apps: @escaping @MainActor () -> [AppIdentity]) async {
        await sampleLoop(api: api, isHidden: isHidden, waitUntilVisible: waitUntilVisible) { needsApps in
            (recent(), updates(), needsApps ? apps() : [])
        }
    }

    private func sampleLoop(api: any ControllerAPI, isHidden: @MainActor () -> Bool,
                            waitUntilVisible: (@MainActor () async -> Void)?,
                            readSource: @MainActor (Bool) -> Source) async {
        let signposter = OverviewSignpost.signposter
        signposter.emitEvent("sampling start")
        defer { signposter.emitEvent("sampling stop") }
        resume()
        var wasHidden = false
        while !Task.isCancelled {
            if isHidden() {
                wasHidden = true
                if let waitUntilVisible {
                    await waitUntilVisible()
                } else {
                    try? await Task.sleep(for: Self.interval)
                }
                continue
            }
            if wasHidden {
                wasHidden = false
                resume()
            }
            let summary: TrafficSummaryResponse?
            do {
                summary = try await api.trafficSummary()
            } catch is CancellationError {
                return
            } catch {
                summary = nil
            }
            // The minute is asked for only when it is due (on entering, then once a clock minute), never every second.
            var fetch: MinuteFetch?
            if summary != nil, sampling.minute.isDue(now: Date()) {
                do {
                    fetch = try await api.trafficMinute().map(MinuteFetch.minute) ?? MinuteFetch.none
                } catch is CancellationError {
                    return
                } catch {
                    fetch = .failed
                }
            }
            let needsApps: Bool = {
                guard case let .minute(minute) = fetch else { return false }
                return sampling.minute.held.map { minute.to > $0 } ?? true
            }()
            signposter.emitEvent("sample")
            let state = signposter.beginInterval("commit")
            let current = readSource(needsApps)
            let baseline = ingest(summary: summary, minute: fetch, entries: current.entries, updates: current.updates,
                                  apps: current.apps, now: Date())
            signposter.endInterval("commit", state)
            // A poll that only set a baseline is followed soon, so a resumed page has a fresh rate within a moment.
            try? await Task.sleep(for: baseline ? Self.baselineFollowUp : Self.interval)
        }
    }

    static let baselineFollowUp: Duration = .milliseconds(300)

    /// The page or window came back: the rate counters start again, the list's minute and what is drawn stay.
    func resume() {
        sampling.resume()
    }

    /// Sampling is not running (stopped, starting, hidden for good): what was drawn is not true any more.
    func reset() {
        sampling.stop()
        if traffic != .warming { traffic = .warming }
    }

    /// One poll of the controller (`response`, nil when it did not answer) and, when one was due, the look at the core's minute
    /// (`minute`, nil when none was made). The list changes only when the core gives a minute it has not given before. Returns
    /// whether the poll only set a rate baseline.
    @discardableResult
    func ingest(response: ConnectionsResponse?, minute: MinuteFetch?, entries: [FlowIndex.Entry], updates: [UUID: FlowUpdate],
                apps: [AppIdentity], now: Date) -> Bool {
        guard let response else {
            return ingest(connections: [], totals: nil, connected: false, minute: minute, entries: entries, updates: updates, apps: apps, now: now)
        }
        let totals = response.uploadTotal.flatMap { up in response.downloadTotal.map { TrafficTracker.Totals(upload: up, download: $0) } }
        let connections = totals != nil ? [] : response.connections.map {
            TrafficTracker.Connection(id: $0.id, upload: $0.upload, download: $0.download, start: $0.startDate)
        }
        return ingest(connections: connections, totals: totals, connected: true, minute: minute, entries: entries, updates: updates, apps: apps, now: now)
    }

    /// Lightweight poll using `GET /traffic/summary` totals only.
    @discardableResult
    func ingest(summary: TrafficSummaryResponse?, minute: MinuteFetch?, entries: [FlowIndex.Entry], updates: [UUID: FlowUpdate],
                apps: [AppIdentity], now: Date) -> Bool {
        let totals = summary.map { TrafficTracker.Totals(upload: $0.uploadTotal, download: $0.downloadTotal) }
        return ingest(connections: [], totals: totals, connected: summary != nil, minute: minute, entries: entries, updates: updates, apps: apps, now: now)
    }

    private func ingest(connections: [TrafficTracker.Connection], totals: TrafficTracker.Totals?, connected: Bool,
                        minute: MinuteFetch?, entries: [FlowIndex.Entry], updates: [UUID: FlowUpdate],
                        apps: [AppIdentity], now: Date) -> Bool {
        let blocked = Self.blocked(entries: entries, updates: updates, now: now)
        if let minute {
            let known: [AppIdentity]
            if case .minute = minute { known = apps } else { known = [] }
            sampling.minute.record(minute, apps: MinuteApps(known: known), now: now)
        }
        guard connected else {
            sampling.tracker.restart()
            publish(OverviewTraffic(flow: .unavailable, up: 0, down: 0, history: traffic.history, blocked: blocked))
            return false
        }
        let output = sampling.tracker.ingest(connections: connections, totals: totals, at: now)
        let flow: OverviewTraffic.Flow = sampling.minute.isFailing ? .unavailable : sampling.minute.flow
        // A baseline after a resume keeps the figures already on screen until the next poll replaces them (a fraction of a
        // second), instead of emptying the network tile and refilling it: switching windows must not make it blink.
        let keep = output.isWarming && traffic.isMeasured
        publish(OverviewTraffic(flow: flow, up: keep ? traffic.up : output.up, down: keep ? traffic.down : output.down,
                                history: output.history, blocked: blocked, isMeasured: keep || !output.isWarming))
        return output.isWarming
    }

    /// Assigns only a change: Observation does not compare.
    private func publish(_ new: OverviewTraffic) {
        guard new != traffic else { return }
        // The first sample adds the 最近 1 分钟 card: it fades in and the cards below move down, instead of popping.
        if traffic.flow == .warming, new.flow != .warming, !NSWorkspace.shared.accessibilityDisplayShouldReduceMotion {
            withAnimation(.easeOut(duration: 0.25)) { traffic = new }
        } else {
            traffic = new
        }
    }

    /// The flows of the last minute that ended as 已拦截 (a policy, a rule or strict mode; a failure or a QUIC fallback is not one).
    /// Expects `entries` newest-first (`FlowStore.recent`), breaking as soon as entries leave the 60 s window.
    static func blocked(entries: [FlowIndex.Entry], updates: [UUID: FlowUpdate], now: Date) -> BlockedSummary? {
        var items: [BlockedSummary.Item] = []
        for entry in entries {
            if now.timeIntervalSince(entry.record.timestamp) > BlockedSummary.window { break }
            let outcome = FlowOutcome.make(record: entry.record, info: FlowCoreInfo(update: updates[entry.id], live: nil))
            guard outcome.isBlockedWord else { continue }
            items.append(.init(appKey: entry.app.key, appName: entry.app.name, at: entry.record.timestamp))
        }
        return BlockedSummary.make(items, now: now)
    }
}
