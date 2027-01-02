import Foundation
import Combine
import Observation

/// State of the 节点与策略组 page: every policy group with its members, which one is current, and measured delays.
/// Talks to the core only through `ControllerAPI`, and only while the view asks it to (`poll`).
@MainActor
final class NodeStore: ObservableObject {
    @Published private(set) var groups: [GroupSnapshot] = []
    /// Groups and nodes an app can be set to use; kept after the proxy stops so the 应用 page can still list them.
    @Published private(set) var targets = ProxyTargets.empty
    /// Groups (by name) that currently resolve to DIRECT, e.g. 节点选择 after the owner picked DIRECT in it. A strict app
    /// pointing at one of them is cut off by the core (`FlowFailure.strictDirect`).
    @Published private(set) var directGroups: Set<String> = []
    @Published private(set) var hasLoaded = false
    /// Why the group could not be read (controller not reachable yet, wrong secret).
    @Published private(set) var loadError: String?
    /// Why the last switch or test failed.
    @Published private(set) var actionError: String?
    @Published private(set) var isTesting = false
    /// The second line of each chained node (C1) by node name, for the lists that show nodes outside a group.
    @Published private(set) var chainNotes: [String: ChainRules.Note] = [:]

    /// UX10: the groups the core last listed, as the list shows them while Rabbo is off (the profile's groups only).
    @Published private(set) var remembered: [GroupSnapshot] = []

    /// LR1: the line of each node's path as the core last measured it for this session (kept while the app runs, shown only while the
    /// core serves). A node without an entry has none.
    @Published private(set) var lines: [String: NodeLine] = [:]
    /// The nodes whose line is being measured by 检测 / 重新检测 now.
    @Published private(set) var tracingLines: Set<String> = []
    /// The nodes whose last 检测 / 重新检测 failed (the socket or the network refused).
    @Published private(set) var failedLines: Set<String> = []
    /// LR2: on-demand quality results kept for this session (cleared on network change, shown only while the core serves).
    @Published private(set) var qualities: [String: NodeQuality] = [:]
    /// The nodes whose quality check is running now.
    @Published private(set) var testingQualities: Set<String> = []
    /// The nodes whose last quality check failed to reach the core.
    @Published private(set) var failedQualities: Set<String> = []
    /// The exit's delay is measured again, while a surface shows it, once it is older than this; a failed one sooner, because the
    /// first try after a network change often comes before the network is ready.
    static let exitDelayMaxAge: TimeInterval = 300
    static let failedExitDelayMaxAge: TimeInterval = 60

    /// Bumped when the network changes; an answer asked for before is dropped.
    private var lineGeneration = 0
    private var refreshSequence = 0
    private var appliedSequence = 0
    // Fallback for a name change observed before the core reports a new path.
    private var crossedNetwork: [String: Date] = [:]

    /// The two values the kept pages 应用 and 规则 read; see `TargetState`.
    let targetState = TargetState()

    static let pollInterval: Duration = .seconds(3)
    private static let testConcurrency = 8
    /// Routers rate-limit ICMP: the core runs four traces at a time, so the app asks no more at once.
    private static let lineConcurrency = 4

    /// The profile's groups and chains (C1), which the page needs to describe chained nodes and to offer entries; set by the view
    /// from the stored configuration.
    private(set) var profile: RoutingProfile?

    private var rememberedModel = RememberedGroups()
    /// The nodes the stored configuration has (NF2), set by the view; nil until the configuration is read.
    private var knownNodes: KnownNodes?
    private let memory: RememberedGroupsStore?
    private let memoryQueue = DispatchQueue(label: "Rabbo.RememberedGroups", qos: .utility)
    private var response: ProxiesResponse?
    private var manual = ManualDelays()
    private var freshness = DelayFreshness(maxAge: DelayFreshness.macMaxAge)
    /// The nodes whose shown delay is outdated, by the time it was measured.
    private var outdated: [String: Date] = [:]
    /// The running measurement of the exit's delay (`refreshExitDelay`), and the last one asked for.
    private var exitDelayTask: Task<Void, Never>?
    private var exitDelayAsked: (node: String, at: Date)?
    /// Bumped on every switch so a poll that was already in flight cannot put the old selection back.
    private var selectionEpoch = 0
    private var pendingSwitches = 0
    private var switchTask: Task<Void, Never>?
    private var testPublishTask: Task<Void, Never>?

    /// - Parameters:
    ///   - memory: where the listed groups are kept between runs; nil keeps nothing (tests, fixtures).
    ///   - seed: groups to start from instead of the file (the sample fixture).
    init(memory: RememberedGroupsStore? = nil, seed: RememberedGroups? = nil, lines: [String: NodeLine] = [:],
         qualities: [String: NodeQuality] = [:]) {
        self.memory = memory
        self.lines = lines
        self.qualities = qualities
        rememberedModel = seed ?? memory?.load() ?? RememberedGroups()
        rebuildRemembered()
        targetState.store = self
    }

    /// Refreshes now and then every few seconds until the calling task is cancelled
    /// (the view's `.task` is cancelled when the view disappears or the proxy stops).
    /// `isHidden`: no request while true, the loop keeps waiting (`WindowVisibilityFlag`).
    /// `showsExitDelay`: the caller shows the exit's delay, so an old one is measured again (`refreshExitDelay`).
    func poll(api: any ControllerAPI, interval: Duration = NodeStore.pollInterval, showsExitDelay: @MainActor () -> Bool = { false },
              isHidden: @MainActor () -> Bool = { false }, waitUntilVisible: (@MainActor () async -> Void)? = nil) async {
        while !Task.isCancelled {
            if isHidden() {
                if let waitUntilVisible {
                    await waitUntilVisible()
                } else {
                    try? await Task.sleep(for: interval)
                }
                continue
            }
            await refresh(api: api)
            if !Task.isCancelled, showsExitDelay() { refreshExitDelay(api: api) }
            try? await Task.sleep(for: interval)
        }
    }

    /// Measures the node 节点选择 uses again when its delay is old or from another network. The core only measures automatic groups
    /// in use, so with a node chosen by hand nothing else renews it. One node, one request at a time, never awaited by the poll; the
    /// core keeps the result as the node's last sample, the next poll reads it, and the old figure stays until then.
    private func refreshExitDelay(api: any ControllerAPI, now: Date = Date()) {
        guard exitDelayTask == nil, !isTesting, loadError == nil, let response,
              let node = groups.first(where: { $0.name == CoreDefaults.selectGroup })?.currentNode,
              response.proxies[node]?.isTestable == true, !testingQualities.contains(node) else { return }
        var due = freshness
        if case .milliseconds = delay(of: node) { due.maxAge = Self.exitDelayMaxAge } else { due.maxAge = Self.failedExitDelayMaxAge }
        // A visible, manually selected exit may never get its first automatic group check.
        if let measuredAt = lastMeasuredAt(for: node), outdated[node] == nil, !due.isOutdated(measuredAt, now: now) { return }
        // A request the core never answered leaves the old sample: not asked again on every tick.
        if let asked = exitDelayAsked, asked.node == node, now.timeIntervalSince(asked.at) < Self.failedExitDelayMaxAge { return }
        exitDelayAsked = (node, now)
        let generation = lineGeneration
        exitDelayTask = Task { [weak self] in
            _ = try? await api.delay(of: node)
            guard let self else { return }
            exitDelayTask = nil
            if generation != lineGeneration, self.response?.probePath == response.probePath,
               self.response?.keepsNode(node, from: response) == true {
                crossedNetwork[node] = Date()
            }
        }
    }

    func refresh(api: any ControllerAPI) async {
        let epoch = selectionEpoch
        refreshSequence += 1
        let sequence = refreshSequence
        do {
            let fetched = try await api.proxies()
            guard epoch == selectionEpoch, pendingSwitches == 0, sequence > appliedSequence else { return }
            appliedSequence = sequence
            if let previous = response { reconcileMeasurements(previous, fetched) }
            manual.dropSuperseded(by: fetched, replacing: response)
            response = fetched
            if loadError != nil { loadError = nil }
            rebuild()
            remember()
        } catch is CancellationError {
            return
        } catch {
            guard sequence > appliedSequence else { return }
            if loadError != error.localizedDescription { loadError = error.localizedDescription }
        }
        if !hasLoaded { hasLoaded = true }
    }

    /// Inspect only nodes with cached measurements. A subscription can replace hundreds at once.
    private func reconcileMeasurements(_ previous: ProxiesResponse, _ current: ProxiesResponse) {
        if previous.probePath != current.probePath {
            crossedNetwork.removeAll()
            resetPath()
            return
        }
        func kept(_ name: String) -> Bool { current.keepsNode(name, from: previous) }
        if let asked = exitDelayAsked, !kept(asked.node) { exitDelayAsked = nil }
        if !lines.keys.allSatisfy(kept) { lines = lines.filter { kept($0.key) } }
        if !qualities.keys.allSatisfy(kept) { qualities = qualities.filter { kept($0.key) } }
        if !failedLines.allSatisfy(kept) { failedLines = failedLines.filter { kept($0) } }
        if !failedQualities.allSatisfy(kept) { failedQualities = failedQualities.filter { kept($0) } }
        if !crossedNetwork.isEmpty { crossedNetwork = crossedNetwork.filter { kept($0.key) } }
    }

    /// A stored configuration edit (NF2): the core is asked at once, so a deleted subscription's nodes leave the tiles without
    /// waiting for the next tick. Nothing to ask while the core does not serve; the remembered list follows `setKnownNodes`.
    func configurationEdited(serving: Bool, api: any ControllerAPI) async {
        guard serving else { return }
        await refresh(api: api)
    }

    /// Switches a selector group. The row updates at once; the PUTs are chained (across groups too) so they reach
    /// the core in the order the owner chose, and a later choice always wins. Polls are ignored while a switch is in flight.
    func switchTo(_ name: String, in group: String, api: any ControllerAPI) {
        guard let snapshot = groups.first(where: { $0.name == group }), snapshot.kind.isManual,
              name != snapshot.current else { return }
        actionError = nil
        selectionEpoch += 1
        let epoch = selectionEpoch
        pendingSwitches += 1
        response?.proxies[group]?.now = name
        rebuild()
        let previous = switchTask
        switchTask = Task {
            await previous?.value
            var failure: String?
            do {
                try await api.select(group: group, node: name)
            } catch {
                failure = String(localized: "切换失败：\(error.localizedDescription)")
            }
            pendingSwitches -= 1
            if let failure { actionError = failure } else if epoch == selectionEpoch { actionError = nil }
            // Only the last switch re-reads the core, so a failure reverts to what the core really uses.
            if epoch == selectionEpoch { await refresh(api: api) }
        }
    }

    /// Tests the members of one group that are nodes (not groups or DIRECT) with a bounded number of concurrent requests.
    func testMembers(of group: String, api: any ControllerAPI) async {
        await test(groups.first { $0.name == group }?.rows.filter(\.isTestable).map(\.name) ?? [], api: api)
    }

    /// Tests the named nodes the core lists (全部节点: the selection, or every node).
    func testNodes(_ names: [String], api: any ControllerAPI) async {
        await test(names.filter { response?.proxies[$0] != nil && !ProxyTypeLabel.isGroupOrBuiltin(response?.proxies[$0]?.type ?? "") }, api: api)
    }

    private func test(_ names: [String], api: any ControllerAPI) async {
        guard !isTesting, !names.isEmpty else { return }
        isTesting = true
        actionError = nil
        let generation = lineGeneration
        for name in names { manual.begin(name) }
        rebuild()
        await Bounded.forEach(names, limit: Self.testConcurrency) { [weak self] name in
            let result: DelayState
            do { result = try await api.delay(of: name).state } catch { result = .failed }
            await self?.record(result, for: name, generation: generation)
        }
        // The last result must be visible before the testing indicator disappears.
        testPublishTask?.cancel()
        testPublishTask = nil
        rebuild(updateTargets: false)
        isTesting = false
        if generation == lineGeneration { await askLines(of: names, api: api) }
    }

    /// After the delays, so they are never slower: the line of every node just tested, from the core's cache where it has one.
    /// A node that has no line (or whose measurement failed) is left as it is; nothing here reports an error.
    private func askLines(of names: [String], api: any ControllerAPI) async {
        let generation = lineGeneration
        let entries = response?.proxies
        await Bounded.forEach(names, limit: Self.lineConcurrency) { [weak self] name in
            guard let found = try? await api.line(of: name, refresh: false) else { return }
            await self?.recordLine(found, for: name, generation: generation, id: entries?[name]?.probeID)
        }
        guard generation == lineGeneration else { return }
        testPublishTask?.cancel()
        testPublishTask = nil
        rebuild(updateTargets: false)
    }

    /// A different network is a different path: what was measured on the old one is gone, and an answer the core was still
    /// working on for it is dropped when it arrives. Delays stay as outdated ones until they are measured again. The same network
    /// after a wake keeps everything (the caller decides which).
    func networkChanged(now: Date = Date()) {
        freshness.networkChangedAt = now
        resetPath()
        rebuild(updateTargets: false)
    }

    private func resetPath() {
        lineGeneration += 1
        exitDelayAsked = nil
        if !lines.isEmpty { lines = [:] }
        if !failedLines.isEmpty { failedLines = [] }
        if !tracingLines.isEmpty { tracingLines = [] }
        if !qualities.isEmpty { qualities = [:] }
        if !failedQualities.isEmpty { failedQualities = [] }
        if !testingQualities.isEmpty { testingQualities = [] }
    }

    private func recordLine(_ line: NodeLine, for name: String, generation: Int, id: UInt64?) {
        guard generation == lineGeneration, response?.proxies[name]?.probeID == id, lines[name] != line else { return }
        lines[name] = line
        // A burst of results needs one list update, like the delays.
        guard testPublishTask == nil else { return }
        testPublishTask = Task { [weak self] in
            do { try await Task.sleep(for: .milliseconds(100)) } catch { return }
            guard let self else { return }
            testPublishTask = nil
            rebuild(updateTargets: false)
        }
    }

    /// 检测 / 重新检测 in the inspector: measures the node's line again now.
    func detectLine(of name: String, api: any ControllerAPI) async {
        guard !tracingLines.contains(name) else { return }
        let generation = lineGeneration
        let id = response?.proxies[name]?.probeID
        tracingLines.insert(name)
        failedLines.remove(name)
        defer { if generation == lineGeneration { tracingLines.remove(name) } }
        do {
            let found = try await api.line(of: name, refresh: true)
            guard generation == lineGeneration, response?.proxies[name]?.probeID == id else { return }
            if let found {
                lines[name] = found
                rebuild(updateTargets: false)
            }
        } catch is CancellationError {
            return
        } catch {
            if generation == lineGeneration, response?.proxies[name]?.probeID == id { failedLines.insert(name) }
        }
    }

    /// The line of a node as measured this session; nil until it was.
    func line(of name: String) -> NodeLine? { lines[name] }

    /// 质量检测 / 重新检测 in the inspector: runs stability probes and bounded download speed through the node.
    func testQuality(of name: String, api: any ControllerAPI) async {
        guard !testingQualities.contains(name) else { return }
        let generation = lineGeneration
        let id = response?.proxies[name]?.probeID
        testingQualities.insert(name)
        failedQualities.remove(name)
        defer { if generation == lineGeneration { testingQualities.remove(name) } }
        do {
            let found = try await api.quality(of: name)
            guard generation == lineGeneration, response?.proxies[name]?.probeID == id else { return }
            if let found {
                qualities[name] = found
                if let state = found.medianDelayState {
                    manual.record(state, for: name, at: found.measuredDate)
                } else if found.attempts > 0, found.succeeded == 0 {
                    manual.record(.timeout, for: name, at: found.measuredDate)
                }
                rebuild(updateTargets: false)
            }
        } catch is CancellationError {
            return
        } catch {
            if generation == lineGeneration, response?.proxies[name]?.probeID == id { failedQualities.insert(name) }
        }
    }

    /// The quality result of a node as measured this session; nil until it was.
    func quality(of name: String) -> NodeQuality? { qualities[name] }

    func dismissActionError() { actionError = nil }

    private func record(_ state: DelayState, for name: String, generation: Int) {
        guard manual.states[name] == .testing else { return }
        if generation != lineGeneration {
            manual.remove(name)
            crossedNetwork[name] = Date()
        } else {
            manual.record(state, for: name)
        }
        // A burst of results needs one list update, not one full rebuild per node.
        guard testPublishTask == nil else { return }
        testPublishTask = Task { [weak self] in
            do { try await Task.sleep(for: .milliseconds(100)) } catch { return }
            guard let self else { return }
            testPublishTask = nil
            rebuild(updateTargets: false)
        }
    }

    func setProfile(_ profile: RoutingProfile?) {
        guard profile != self.profile else { return }
        self.profile = profile
        rebuild()
        rebuildRemembered()
    }

    func setKnownNodes(_ known: KnownNodes?) {
        guard known != knownNodes else { return }
        knownNodes = known
        rebuildRemembered()
    }

    /// Keeps what the core lists for the next time Rabbo is off. Written only when it differs from what is kept (a poll tick
    /// usually brings the same groups; delays are not part of it).
    private func remember() {
        let live = RememberedGroups(live: groups)
        guard !live.groups.isEmpty, live != rememberedModel else { return }
        rememberedModel = live
        rebuildRemembered()
        if let memory { memoryQueue.async { memory.save(live) } }
    }

    private func rebuildRemembered() {
        let shown = rememberedModel.snapshots(profile: profile, nodes: knownNodes)
        if remembered != shown { remembered = shown }
    }

    /// Chooses a member of a remembered select group while Rabbo is off: the row changes at once and the choice is kept with
    /// the groups. False when there was nothing to change; the caller then has nothing to hand to the next start either.
    func chooseRemembered(_ member: String, in group: String) -> Bool {
        guard let changed = rememberedModel.choosing(member, in: group) else { return false }
        rememberedModel = changed
        rebuildRemembered()
        if let memory { memoryQueue.async { memory.save(changed) } }
        return true
    }

    /// What the 链式代理 item needs for a row (`ChainRules.options`); nil when the row is not an imported node.
    func chainOptions(for name: String) -> ChainRules.Options? {
        guard let response, let profile else { return nil }
        return ChainRules.options(for: name, response: response, profile: profile)
    }

    /// The delay of a node as the lists show it (measured this session, else the core's last sample); unknown when the core
    /// does not list it.
    func delay(of name: String) -> DelayState { response?.delay(of: name, tested: manual.states) ?? .unknown }

    /// When the delay `delay(of:)` gives was measured, only while it is outdated.
    func delayOutdatedAt(of name: String) -> Date? { outdated[name] }

    /// Time for the same sample displayed by `delay`, never the time when the controller was polled.
    func lastMeasuredAt(for name: String) -> Date? { response?.measuredAt(of: name, manual: manual) }

    /// Whether the core says the named node can carry UDP; nil when it does not list the node (or the core is off).
    func supportsUDP(_ name: String) -> Bool? { response?.proxies[name]?.udp }

    /// How the 链式代理 texts name a node: as the rest of the app does, qualified only where two nodes would read alike.
    var chainLabels: ChainRules.NodeLabels { ChainRules.NodeLabels(names: response?.importedNodes().map(\.name) ?? []) }

    /// Whether the core lists a node or group with this name (an entry the profile names may be gone).
    func isListed(_ name: String) -> Bool { response?.proxies[name] != nil }

    private func rebuild(updateTargets: Bool = true) {
        let notes = response.flatMap { response in
            profile.map { ChainRules.notes(chains: $0.chains, groups: $0.groups, response: response) }
        } ?? [:]
        // Assign only what changed: a `@Published` write wakes every view that observes the store, hidden pages
        // included, and the 3 s poll usually brings the same answer.
        outdated = response?.outdatedDelays(manual: manual, freshness: freshness) ?? [:]
        for (name, cutoff) in crossedNetwork {
            guard let measured = lastMeasuredAt(for: name) else { continue }
            if measured <= cutoff { outdated[name] = measured } else { crossedNetwork[name] = nil }
        }
        var rebuilt = (response ?? ProxiesResponse(proxies: [:]))
            .policyGroups(tested: manual.states, outdated: outdated, notes: notes, profile: profile)
        if !lines.isEmpty || !qualities.isEmpty {
            for g in rebuilt.indices {
                for r in rebuilt[g].rows.indices {
                    let name = rebuilt[g].rows[r].name
                    rebuilt[g].rows[r].line = lines[name]?.tileWord
                    rebuilt[g].rows[r].downloadSpeed = qualities[name]?.downloadSpeedText
                }
            }
        }
        if groups != rebuilt { groups = rebuilt }
        if chainNotes != notes { chainNotes = notes }
        // A group left without nodes that another group has selected blocks that group's traffic; 规则 lists it (UX15).
        targetState.update(selected: Set(rebuilt.compactMap(\.current)))
        // Delays do not change target order, membership or which groups resolve to DIRECT.
        if updateTargets, let response {
            let newTargets = ProxyTargets(response)
            if targets != newTargets { targets = newTargets }
            let direct = response.groupsResolvingToDirect()
            if directGroups != direct { directGroups = direct }
            targetState.update(targets: newTargets, directGroups: direct)
        }
    }
}


/// `targets` and `directGroups` of `NodeStore` for the kept pages 应用 and 规则. They hang on `NodeStore` as an
/// `ObservableObject`, so every group, delay or error change redrew those pages although they were off screen (150-200 ms of
/// the connected transition, PERF5). Here Observation redraws only readers of these two values, and a hidden page reads the
/// current value without subscribing; it reads the tracked one again when it is shown.
@MainActor @Observable
final class TargetState {
    private(set) var targets = ProxyTargets.empty
    private(set) var directGroups: Set<String> = []
    /// What the listed groups currently have selected (member names, groups included).
    private(set) var selected: Set<String> = []
    @ObservationIgnored private var selectedNow: Set<String> = []
    @ObservationIgnored private var targetsNow = ProxyTargets.empty
    @ObservationIgnored private var directGroupsNow: Set<String> = []
    @ObservationIgnored fileprivate weak var store: NodeStore?

    func targets(visible: Bool) -> ProxyTargets { visible ? targets : targetsNow }
    func directGroups(visible: Bool) -> Set<String> { visible ? directGroups : directGroupsNow }
    func selected(visible: Bool) -> Set<String> { visible ? selected : selectedNow }

    fileprivate func update(selected new: Set<String>) {
        selectedNow = new
        if selected != new { selected = new }
    }

    /// Assigns only a change: Observation does not compare.
    fileprivate func update(targets new: ProxyTargets, directGroups direct: Set<String>) {
        targetsNow = new
        directGroupsNow = direct
        if targets != new { targets = new }
        if directGroups != direct { directGroups = direct }
    }

    func poll(api: any ControllerAPI, isHidden: @MainActor () -> Bool = { false },
              waitUntilVisible: (@MainActor () async -> Void)? = nil) async {
        await store?.poll(api: api, isHidden: isHidden, waitUntilVisible: waitUntilVisible)
    }
    func refresh(api: any ControllerAPI) async { await store?.refresh(api: api) }
}
