import Foundation

/// The `data` of every read command (AG1, 第 1 步约定), built from what the app already holds. A field is written here by name or it is
/// not in the output: servers, SNI, links, subscription addresses and the controller secret have no place to come from. Everything that
/// is not a fixed token goes through `AgentText.clean`.
enum AgentAnswers {
    // MARK: status

    struct Status {
        var isOn: Bool
        var phase: RunPhase
        /// What the extension last said; nil while it has not answered.
        var coreRunning: Bool?
        var coreStarting = false
        var coreError: String?
        var mode: OutboundMode
        var network: ExtensionNetworkState?
        var enhancedMode: Bool
        var exit: DefaultExit
        var problems: [Problem] = []
        var today: TrafficToday?
    }

    static func status(_ status: Status, names: AgentNames) -> AgentJSON {
        let core: String? = switch status.phase {
        case .stopped, .stopping: "stopped"
        case .starting, .reconnecting: "starting"
        case .running:
            if status.coreStarting { "starting" } else { status.coreRunning.map { $0 ? "running" : "failed" } }
        }
        let exit: (group: String?, node: String?) = switch status.exit {
        case let .builtin(name), let .node(name): (nil, name)
        case let .group(name, node): (name, node)
        case .unknown: (nil, nil)
        }
        return [
            "on": .bool(status.isOn),
            "core": .text(core),
            "coreError": .text(core == "failed" ? AgentText.clean(status.coreError) : nil),
            "mode": .string(status.mode.rawValue),
            "network": .text(status.network?.rawValue),
            "enhancedMode": .bool(status.enhancedMode),
            "exit": ["group": .text(exit.group.map(names.label)), "node": .text(exit.node.map(names.label))],
            "problems": .list(status.problems.map { problem in
                ["kind": .string(String(describing: problem.kind)), "text": .string(AgentText.clean(problem.text)),
                 "detail": .text(AgentText.clean(problem.help))]
            }),
            "today": status.today.map { ["day": .string($0.day), "proxyBytes": .number($0.proxy), "directBytes": .number($0.direct)] } ?? .null,
        ]
    }

    // MARK: nodes, groups, test

    struct Node {
        /// The name the core uses.
        var name: String
        var type: String
        /// The subscription or imported file; nil for the user's own node.
        var source: String?
        var delay: DelayState = .unknown
        var measuredAt: Date?
        var isOutdated = false
        var udp: Bool?
    }

    static func nodes(_ nodes: [Node], isLive: Bool, names: AgentNames) -> AgentJSON {
        let items: [AgentJSON] = nodes.map { node in
            let delay = delayFields(isLive ? node.delay : nil)
            let isMeasured = isLive && delay.word != "unknown"
            return [
                "name": .string(names.label(node.name)),
                "type": .string(AgentText.clean(node.type)),
                "source": .string(node.source.map(AgentText.clean(_:)) ?? "manual"),
                "delay": .text(delay.word),
                "delayMs": .number(delay.ms),
                "measuredAt": .date(isMeasured ? node.measuredAt : nil),
                "outdated": .flag(isMeasured ? node.isOutdated : nil),
                "udp": .flag(isLive ? node.udp : nil),
            ]
        }
        return live(isLive, items)
    }

    static func groups(_ groups: [GroupSnapshot], isLive: Bool, names: AgentNames) -> AgentJSON {
        live(isLive, groups.map { group in
            ["name": .string(names.label(group.name)), "type": .string(groupType(group.kind)),
             "now": .text(isLive && group.availability == .available ? group.current.map(names.label) : nil),
             "members": .strings(group.rows.map { names.label($0.name) })]
        })
    }

    /// `leaf`: the node a group leads to now; nil when a node was asked for.
    static func test(name: String, leaf: String?, isGroup: Bool, delay: DelayState, names: AgentNames) -> AgentJSON {
        let fields = delayFields(delay)
        var result: [AgentJSON.Member] = [.init(key: "name", value: .string(names.label(name)))]
        if isGroup { result.append(.init(key: "node", value: .text(leaf.map(names.label)))) }
        result.append(.init(key: "delay", value: .text(fields.word)))
        result.append(.init(key: "delayMs", value: .number(fields.ms)))
        return .object(result)
    }

    private static func live(_ isLive: Bool, _ items: [AgentJSON]) -> AgentJSON {
        ["live": .bool(isLive), "items": .array(items), "total": .number(items.count)]
    }

    private static func groupType(_ kind: PolicyGroupKind) -> String {
        switch kind {
        case .selector: "select"
        case .urlTest: "url-test"
        case .fallback: "fallback"
        }
    }

    /// A node the core cannot use, and one being measured right now, have no result: `unknown`.
    private static func delayFields(_ delay: DelayState?) -> (word: String?, ms: Int?) {
        switch delay {
        case nil: (nil, nil)
        case let .milliseconds(ms)?: ("ok", ms)
        case .timeout?: ("timeout", nil)
        case .failed?: ("failed", nil)
        case .unknown?, .testing?, .unsupported?: ("unknown", nil)
        }
    }

    // MARK: rules, subs, apps

    /// `custom` is the user's own lines and the imported ones after them, in match order; comments are not rules.
    static func rules(_ document: RulesDocument, mode: OutboundMode, providers: [String: RuleProvidersResponse.Provider],
                      errors: [String: String], profile: RoutingProfile?, names: AgentNames) -> AgentJSON {
        let imported = document.importedRules ?? []
        let custom = document.customRows.compactMap { row -> String? in
            switch row.entry {
            case let .rule(rule): rule.line
            case let .raw(text): text.trimmingCharacters(in: .whitespaces).hasPrefix("#") ? nil : text
            case .blank: nil
            }
        } + imported
        let sets = custom.compactMap(RulesDocument.ruleSet(in:)) + document.ruleSets
        let rows = RuleSetRow.make(sets: sets, profile: profile, providers: providers, errors: errors)
        return [
            "mode": .string(mode.rawValue),
            "custom": .list(custom.map { .string(AgentText.clean($0.trimmingCharacters(in: .whitespaces))) }),
            "ruleSets": .list(rows.map { row in
                ["name": .string(AgentText.clean(row.name)), "target": .string(names.label(row.target)),
                 "count": .number(row.ruleCount), "updatedAt": .date(providers[row.name]?.updatedAt), "error": .text(AgentText.clean(row.problem))]
            }),
        ]
    }

    static func subscriptions(_ subscriptions: [RoutingProfile.Subscription], states: [String: SubscriptionState],
                              host: (String) -> String?) -> AgentJSON {
        .list(subscriptions.map { subscription in
            let state = states[subscription.id]
            let failure = state.flatMap { $0.error == nil || $0.error == "duplicate-name" ? nil : SubscriptionFailure.text(kind: $0.error, reason: $0.reason) }
            func positive(_ value: Int64?) -> Int64? { value.flatMap { $0 > 0 ? $0 : nil } }
            return [
                "name": .string(AgentText.clean(subscription.name)),
                "host": .text(AgentText.clean(host(subscription.id))),
                "nodes": .number(state?.nodes),
                "usedBytes": .number(state?.used),
                // Servers write 0 for "no quota" and "does not expire": not a limit of nothing.
                "totalBytes": .number(positive(state?.total)),
                "expiresAt": .date(positive(state?.expire).map { Date(timeIntervalSince1970: TimeInterval($0)) }),
                "updatedAt": .date(positive(state?.updatedAt).map { Date(timeIntervalSince1970: TimeInterval($0) / 1000) }),
                "error": .text(failure),
            ]
        })
    }

    static func apps(_ policies: [AppPolicy], names: AgentNames) -> AgentJSON {
        .list(policies.map { policy in
            let (word, target): (String, String?) = switch policy.action {
            case .direct: ("direct", nil)
            case .block: ("block", nil)
            case let .proxy(target): ("proxy", target)
            }
            return [
                "name": .string(AgentText.clean(policy.displayName)),
                "id": .string(AgentText.clean(AgentApps.id(of: policy))),
                "policy": .string(word),
                "target": .text(target.map(names.label)),
                "strict": .bool(target != nil && policy.strict),
            ]
        })
    }

    // MARK: connections, log

    struct Connection {
        var entry: LiveConnectionEntry
        /// The flow the extension logged for it; nil when the log no longer holds it.
        var record: FlowRecord?
        var app: AppIdentity?
    }

    /// Each live connection with its flow, joined the way the 连接 page does it, newest first.
    static func join(_ connections: [LiveConnectionEntry], flows: [FlowIndex.Entry]) -> [Connection] {
        var byPort: [String: [FlowIndex.Entry]] = [:]
        for flow in flows { if let port = flow.record.coreSourcePort { byPort[String(port), default: []].append(flow) } }
        return connections.map { entry in
            let flow = byPort[entry.metadata.sourcePort]?.filter { LiveTraffic.agrees($0.record, entry.metadata) }
                .max { $0.record.timestamp < $1.record.timestamp }
            return Connection(entry: entry, record: flow?.record, app: flow?.app)
        }.sorted { ($0.entry.startDate ?? .distantPast) > ($1.entry.startDate ?? .distantPast) }
    }

    static func connections(_ connections: [Connection], host: String?, limit: Int, names: AgentNames) -> AgentJSON {
        func known(_ text: String) -> String? { text.isEmpty ? nil : AgentText.clean(text) }
        func hostName(_ connection: Connection) -> String? {
            known(connection.entry.metadata.host) ?? known(connection.record?.remoteHostname ?? "") ?? known(connection.entry.metadata.destinationIP)
        }
        return .list(connections.filter { connection in
            guard let host else { return true }
            return hostName(connection)?.localizedCaseInsensitiveContains(host) == true
        }.map { connection in
            let entry = connection.entry
            return [
                "id": .text(known(entry.id)),
                "app": .text(known(connection.app?.name ?? entry.metadata.process)),
                "host": .text(hostName(connection)),
                "port": .number(Int(entry.metadata.destinationPort)),
                "network": .text(known(entry.metadata.network) ?? connection.record?.proto),
                "rule": .text(known(entry.rulePayload.isEmpty ? entry.rule : "\(entry.rule),\(entry.rulePayload)")),
                "chain": .strings(chain(entry.chains.reversed(), names: names)),
                "up": .number(entry.upload),
                "down": .number(entry.download),
                "start": .date(entry.startDate),
            ]
        }, limit: limit)
    }

    /// Newest first.
    static func log(_ records: [EventRecord], limit: Int) -> AgentJSON {
        .list(records.sorted { $0.at > $1.at }.map { record in
            var members: [AgentJSON.Member] = [
                .init(key: "at", value: .date(record.at)), .init(key: "kind", value: .string(record.kind.rawValue)),
                .init(key: "text", value: .string(AgentText.clean(record.text))), .init(key: "detail", value: .text(AgentText.clean(record.detail))),
            ]
            if let change = AgentChangeAnswers.changeID(of: record) { members.append(.init(key: "change", value: .string(change))) }
            return .object(members)
        }, limit: limit)
    }

    // MARK: why

    static func why(_ target: AgentTarget, udp: Bool, app: String?, route: RoutePreviewResult, steps: [DiagnosisStep]?, names: AgentNames) -> AgentJSON {
        [
            "host": .string(AgentText.clean(target.host)),
            "port": .number(Int(target.port)),
            "network": .string(udp ? "udp" : "tcp"),
            "app": .text(app),
            "route": [
                "handling": .string(route.handling.rawValue),
                "reason": .text(AgentText.clean(route.reason)),
                "rule": .text(AgentText.clean(route.rule)),
                "payload": .text(AgentText.clean(route.rulePayload)),
                "chain": route.chain.map { .strings(chain($0, names: names)) } ?? .null,
                "outcome": .text(AgentText.clean(route.outcome)),
            ],
            "steps": .array((steps ?? []).map { step in
                ["step": .string(AgentText.clean(step.step)), "outcome": .string(AgentText.clean(step.outcome)),
                 "ms": .number(step.ms), "detail": .text(AgentText.clean(step.detail))]
            }),
            // A nil answer to a TCP question is not the UDP preview: nothing was learned about the destination.
            "verdict": .string((udp ? AgentVerdict.of(route: route, steps: nil) : AgentVerdict.of(route: route, steps: steps ?? [])).rawValue),
        ]
    }

    /// Outermost group first, without the fallback groups the app makes for itself (`X · 可回退`).
    private static func chain(_ chain: [String], names: AgentNames) -> [String] {
        ChainReading(chain: chain)?.hops.map { names.label($0.name) } ?? []
    }
}
