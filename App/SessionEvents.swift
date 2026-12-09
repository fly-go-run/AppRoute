import CoreWLAN
import Foundation
import Network
import Observation
import SystemConfiguration

/// The network the Mac is on, as 概览's network card names it.
struct NetworkInfo: Equatable, Sendable {
    var name: String
    var isWiFi: Bool
}

/// The event log the app shows (EV1, `docs/specs/EV1-event-log.md`): the extension's file, read when it changes, merged by time with
/// the app's own events (subscriptions, problems), and the network the 概览 network card names. The extension decides when a
/// network switched; the app only adds the name it read around that moment. Observation, so a hidden page is not redrawn by it;
/// the page reads it when shown.
@MainActor @Observable
final class SessionEvents {
    /// Everything of the last seven days, oldest first, with network names added.
    private(set) var records: [EventRecord] = []
    /// nil: no network, or not read yet (`hasReadNetwork` tells which).
    private(set) var network: NetworkInfo?
    /// The system has answered at least once, so a nil `network` means there really is none.
    private(set) var hasReadNetwork = false

    /// The moment the 今日 card judges "today" by. It moves when the day changes or the clock is set, so a value remembered from
    /// yesterday disappears at midnight instead of waiting for the next redraw.
    private(set) var now = Date()

    /// Called when the Mac joins a network other than the one it was last on (LR1: what was measured on the old one no longer holds).
    @ObservationIgnored var onDifferentNetwork: (() -> Void)?
    @ObservationIgnored private var watcher: NetworkWatcher?
    @ObservationIgnored nonisolated(unsafe) private var clockObservers: [NSObjectProtocol] = []
    @ObservationIgnored private var extensionRecords: [EventRecord] = []
    @ObservationIgnored private var appRecords: [EventRecord] = []
    @ObservationIgnored private var timeline = NetworkNameTimeline()
    @ObservationIgnored private var problemEvents = ProblemEventTracker()
    /// nil in a fixture run and before `start()`: nothing is written then.
    @ObservationIgnored private var appStore: EventFileStore?
    @ObservationIgnored private var extensionSignature: EventFileReader.Signature?
    @ObservationIgnored private var isReading = false
    @ObservationIgnored private var isSurfaceVisible = true
    @ObservationIgnored nonisolated(unsafe) private var pollTimer: Timer?

    /// How often the extension's file is looked at while a window or panel is visible (a stat; read only on change).
    static let pollInterval: TimeInterval = 3
    /// Slower cadence when no window or menu bar panel is visible.
    static let backgroundPollInterval: TimeInterval = 30

    init() {
        clockObservers = [Notification.Name.NSCalendarDayChanged, .NSSystemClockDidChange].map { name in
            NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.now = Date() }
            }
        }
    }

    deinit {
        clockObservers.forEach(NotificationCenter.default.removeObserver)
        pollTimer?.invalidate()
    }

    /// `~/Library/Application Support/AppRoute/events.jsonl`
    static func appEventsURL() -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
        return base.appendingPathComponent("AppRoute", isDirectory: true).appendingPathComponent("events.jsonl")
    }

    /// Not for a fixture run: it must neither read nor write the owner's files.
    func start() {
        guard watcher == nil else { return }
        watcher = NetworkWatcher { [weak self] info in
            Task { @MainActor in self?.networkChanged(info) }
        }
        let url = Self.appEventsURL()
        let store = EventFileStore(url: url, fileMode: 0o600, directoryMode: 0o700)
        store.start()
        appStore = store
        Task {
            appRecords = await Task.detached(priority: .utility) { EventFileReader.read(url) }.value + appRecords
            rebuild()
        }
        pollExtensionFile()
        schedulePollTimer()
    }

    /// Stretches the event-log stat timer while no window or panel is on screen and refreshes at once when one opens.
    func setSurfaceVisible(_ visible: Bool) {
        guard visible != isSurfaceVisible else { return }
        isSurfaceVisible = visible
        guard pollTimer != nil else { return }
        schedulePollTimer()
        if visible { pollExtensionFile() }
    }

    private func schedulePollTimer() {
        pollTimer?.invalidate()
        let interval = isSurfaceVisible ? Self.pollInterval : Self.backgroundPollInterval
        let timer = Timer(timeInterval: interval, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.pollExtensionFile() }
        }
        timer.tolerance = isSurfaceVisible ? 1.5 : 5
        RunLoop.main.add(timer, forMode: .common)
        pollTimer = timer
    }

    private func pollExtensionFile() {
        let signature = EventFileReader.signature(of: SharedPaths.eventLog)
        guard signature != extensionSignature, !isReading else { return }
        isReading = true
        Task {
            let list = await Task.detached(priority: .utility) { EventFileReader.read(SharedPaths.eventLog) }.value
            extensionSignature = signature
            extensionRecords = list
            isReading = false
            rebuild()
        }
    }

    private func rebuild(now: Date = Date()) {
        let merged = EventLogCodec.merged([extensionRecords, appRecords]).filter { now.timeIntervalSince($0.at) <= EventLogCodec.retention }
        let named = timeline.named(merged)
        if named != records { records = named }
    }

    /// An event of the app's own: kept in memory and in the app's file.
    func record(_ new: [EventRecord]) {
        guard !new.isEmpty else { return }
        for record in new { appStore?.append(record) }
        appRecords += new
        rebuild()
    }

    func networkChanged(_ info: NetworkInfo?, now: Date = Date()) {
        if network != info { network = info }
        if !hasReadNetwork { hasReadNetwork = true }
        let known = timeline
        let different = timeline.observe(info?.name, at: now)
        if timeline != known { rebuild() }
        if different { onDifferentNetwork?() }
    }

    func subscriptionsChanged(old: [String: SubscriptionState], new: [String: SubscriptionState], names: [String: String], now: Date = Date()) {
        record(SubscriptionChanges.events(old: old, new: new, names: names, now: now))
    }

    /// `loaded`: the problem list is complete (the configuration is read and the extension has answered).
    func problemsChanged(_ problems: [Problem], loaded: Bool, now: Date = Date()) {
        record(problemEvents.update(problems, loaded: loaded, now: now))
    }

    /// Design review (`--fixture sample`): a network and, unless quiet, several days of events as the mockup shows them.
    func seedSample(withEvents: Bool, now: Date = Date()) {
        network = NetworkInfo(name: "Office Wi-Fi", isWiFi: true)
        hasReadNetwork = true
        extensionRecords = []
        appRecords = []
        timeline = NetworkNameTimeline()
        guard withEvents else { records = []; return }
        func ago(_ minutes: Double) -> Date { now.addingTimeInterval(-minutes * 60) }
        func hours(_ hours: Double) -> Date { ago(hours * 60) }
        timeline.observe("Office Wi-Fi", at: ago(9))
        extensionRecords = [
            EventRecord(at: hours(98), kind: .network, text: "网络已切换", detail: "Wi-Fi\n保留 0 个连接", notable: true, key: "network:switched"),
            EventRecord(at: hours(97.9), kind: .started, text: "AppRoute 已启动", key: "run"),
            EventRecord(at: hours(75), kind: .wake, text: "已唤醒，连接已保留", detail: "休眠 8 小时 12 分钟\n网络未变\n保留 9 个连接", key: "wake"),
            EventRecord(at: hours(52), kind: .network, text: "网络接口已变化", detail: "Wi-Fi\n保留 14 个连接", key: "network:interfaces"),
            EventRecord(at: hours(30), kind: .coreFailed, text: "内核未能启动", detail: "第 12 行规则无效", notable: true, key: "core"),
            EventRecord(at: hours(29.9), kind: .coreRecovered, text: "内核已恢复", notable: true, key: "core"),
            EventRecord(at: hours(26), kind: .stopped, text: "AppRoute 已停止", detail: "系统", notable: true, key: "run"),
            EventRecord(at: hours(25.9), kind: .started, text: "AppRoute 已启动", key: "run"),
            EventRecord(at: hours(5), kind: .network, text: "网络中断 25 秒", notable: true, key: "network:outage"),
            EventRecord(at: hours(2), kind: .wake, text: "已唤醒，连接已保留", detail: "休眠 47 分钟\n网络未变\n保留 6 个连接", key: "wake"),
            EventRecord(at: ago(9), kind: .network, text: "网络已切换", detail: "Wi-Fi\n保留 2 个连接，关闭 5 个", notable: true, key: "network:switched"),
        ]
        appRecords = [
            EventRecord(at: hours(51), kind: .problem, text: "严格模式：Cursor 已断网", notable: true, key: "problem:strictBlocked"),
            EventRecord(at: hours(50.9), kind: .problem, text: "严格模式：Cursor 已恢复", key: "problem:strictBlocked"),
            EventRecord(at: hours(28), kind: .subscription, text: "订阅 SSIDWork 已更新", notable: true, key: SubscriptionChanges.failedKey("sample")),
            EventRecord(at: ago(17), kind: .subscription, text: "美国 04 已不在订阅中", notable: true, key: "gone:sample:美国 04"),
            EventRecord(at: ago(43), kind: .subscription, text: "订阅 SSIDWork 更新失败", notable: true,
                        key: SubscriptionChanges.failedKey("sample"), retry: "sample"),
        ]
        rebuild(now: now)
    }
}

/// Tells when the active network changes. `NWPathMonitor` needs no entitlement; the name is the Wi-Fi's SSID when the system
/// gives it (it needs Location access, which AppRoute does not ask for), else the interface's name as System Settings lists it.
private final class NetworkWatcher: @unchecked Sendable {
    private let monitor = NWPathMonitor()
    private let queue = DispatchQueue(label: "AppRoute.NetworkWatcher", qos: .utility)

    init(onChange: @escaping @Sendable (NetworkInfo?) -> Void) {
        monitor.pathUpdateHandler = { path in onChange(Self.info(for: path)) }
        monitor.start(queue: queue)
    }

    deinit { monitor.cancel() }

    private static func info(for path: NWPath) -> NetworkInfo? {
        guard path.status == .satisfied else { return nil }
        let interfaces = path.availableInterfaces.filter { $0.type != .loopback }
        guard let interface = interfaces.first(where: { $0.type == .wifi || $0.type == .wiredEthernet }) ?? interfaces.first else { return nil }
        if interface.type == .wifi {
            let ssid = CWWiFiClient.shared().interface(withName: interface.name)?.ssid()
            return NetworkInfo(name: ssid ?? localizedName(of: interface.name) ?? "Wi-Fi", isWiFi: true)
        }
        return NetworkInfo(name: localizedName(of: interface.name) ?? interface.name, isWiFi: false)
    }

    private static func localizedName(of bsdName: String) -> String? {
        guard let all = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] else { return nil }
        return all.first { SCNetworkInterfaceGetBSDName($0) as String? == bsdName }
            .flatMap { SCNetworkInterfaceGetLocalizedDisplayName($0) as String? }
    }
}
