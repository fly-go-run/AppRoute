import SwiftUI

/// Command-line hooks for design review: `--fixture sample|none`, `--appearance light|dark`, `--page`, `--select`, `--show`, `--stopped`.
enum LaunchOptions {
    static let fixture = value(after: "--fixture")
    /// `--page overview|nodes|apps|connections|rules`: opens that page first (design review); without it the window opens on the page last shown, else 概览.
    static let page = value(after: "--page")
    /// `--select <name>`: selects the app or policy group with that name on the opened page, or on 连接 the newest flow to that host or from that app;
    /// with `--show menubar`, opens that group's node page in the panel (design review).
    static let select = value(after: "--select")
    /// `--show subscriptions|menubar|events|network-check|rules-generated|add-nodes|add-nodes-pasted|add-nodes-failed|add-nodes-tested|node-form-vless|node-form-hysteria2|node-form-vmess|node-form-tuic|node-form-anytls|node-form-edit|node-form-error|add-rule|add-app-path|path-from-process|add-rule-set|edit-rule-set|rule-sets|rule-sets-end|custom-rules|service-row|intranet|system-direct|local-network|settings|add-subscription|edit-subscription|import-preview|import-preview-expanded|import-preview-blocked|imported`: opens the menu bar panel, 概览's full event list, the settings window (fixture only), the 节点 page's 订阅… sheet, the 规则 page's generated-config sheet, add-rule sheet, 内网域名 sheet or a 内置直连 sheet, the add-subscription sheet, the Clash import preview of a sample file, or starts from the sample after that import (design review). `custom-rules` opens 规则 on 自定义规则; `rule-sets-end` (fixture only) on 规则集与内置, scrolled to the end of 内置规则集; `service-row` (on 概览, `--select <service>` or the first) presses that row of 常用分流 after two seconds.
    static let show = value(after: "--show")
    /// `--route-test <text>` (fixture only, on 规则's 分流策略): types that text into the route tester and tries it after a second, e.g.
    /// `not a host` for 域名或 IP 格式无效, or a host with `--stopped` (已停止) or `--core-down` (内核没有响应) (design review).
    static let routeTest = value(after: "--route-test")
    static var isFixture: Bool { fixture != nil }
    /// `--settings-tab general|tailscale|advanced` (with `--show settings`): the tab the settings window opens on (design review).
    static let settingsTab = value(after: "--settings-tab")

    /// `--mode global|direct` (with `--fixture sample`): the sample starts in that outbound mode (design review).
    static let mode = value(after: "--mode").flatMap(OutboundMode.init(rawValue:))

    /// `--stopped` (with `--fixture sample`): the sample starts with Rabbo switched off (design review).
    static let stopped = ProcessInfo.processInfo.arguments.contains("--stopped")

    /// `--overview idle|unavailable|quiet|bursty` (with `--fixture sample`, on 概览): the live connections stand still, the controller does not
    /// answer, there are no recent changes to list, or the apps' rates jump every second with one app arriving and one going quiet
    /// (design review). Without it the sample carries traffic and three changes.
    static let overview = value(after: "--overview")

    /// `--legacy-profile` (with `--fixture sample`): the sample profile is an older one, with the region url-test groups and service groups
    /// that list them (design review of what NF1 leaves untouched; the region groups are then under 策略组…).
    static let legacyProfile = ProcessInfo.processInfo.arguments.contains("--legacy-profile")

    /// `--single-source` (with `--fixture sample`): the sample has no subscriptions, so every node is the user's own and 节点 splits
    /// by region instead of by source (design review of UX13).
    static let singleSource = ProcessInfo.processInfo.arguments.contains("--single-source")

    /// `--showcase` (with `--fixture sample`): everyday data where everything works, for the screenshots on the website and in the README.
    /// The default sample shows every failure state for design review instead. Takes no value, so it goes last, before `--background`.
    static let showcase = ProcessInfo.processInfo.arguments.contains("--showcase")

    /// `--large-source` (with `--fixture sample`): the first subscription lists 16 nodes in four regions, so its section on 节点 has region
    /// sub-headers (design review of UX15).
    static let largeSource = ProcessInfo.processInfo.arguments.contains("--large-source")

    /// `--folded-sources <id>,<id>` (with `--fixture sample`): the source sections that start folded (a fixture run keeps its own fold
    /// state apart from the app's). `manual` is 手动添加.
    static let foldedSources = value(after: "--folded-sources").map { Set($0.split(separator: ",").map { $0 == "manual" ? NodeTileSections.manualSourceID : String($0) }) } ?? []

    /// `--one-subscription` (with `--fixture sample`): the first subscription is the only source, no node of the user's own, so 节点 shows one
    /// source section with the subscription's header (design review of UX15).
    static let oneSubscription = ProcessInfo.processInfo.arguments.contains("--one-subscription")

    /// `--core-down` (with `--fixture sample`): the sample reports that the core is not running (design review).
    static let coreDown = ProcessInfo.processInfo.arguments.contains("--core-down")

    /// `--preview <host[:port]>` (with `--fixture sample`, on 连接): opens the route preview for that destination as if 试算 was clicked
    /// (design review); `--preview-app <name>` picks the app, `--preview-udp` the protocol.
    static let preview = value(after: "--preview")
    static let previewApp = value(after: "--preview-app")
    static let previewUDP = ProcessInfo.processInfo.arguments.contains("--preview-udp")
    /// `--diagnose` (with `--preview`): also runs 诊断 for the opened preview (design review).
    static let diagnose = ProcessInfo.processInfo.arguments.contains("--diagnose")

    /// `--tailscale running|needs-login|expired|starting|off` (with `--fixture sample`): the state the sample shows the built-in Tailscale in
    /// (default running; off = the switch off), design review.
    static let tailscale = value(after: "--tailscale")

    /// `--tailscale-busy` (with `--fixture sample`): the Tailscale tab shows its working spinner, as while 登录 runs (design review).
    static let tailscaleBusy = ProcessInfo.processInfo.arguments.contains("--tailscale-busy")

    /// `--menubar-groups <name>,<name>` (with `--show menubar`): the groups the panel lists, as if chosen in Settings (kept in memory only).
    static let menuBarGroups = value(after: "--menubar-groups").map { $0.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) } }

    /// `--menubar-search <text>` (with `--show menubar --select <group>`): the node page opens with this search typed.
    static let menuBarSearch = value(after: "--menubar-search")

    /// `--menubar-rates wide` (with `--show menubar`): the sample core moves 12.4 MB/s down and 980 KB/s up, for the widest rate tile.
    static let menuBarRates = value(after: "--menubar-rates")

    /// `--menubar-testing` (with `--show menubar --select <group>`): the node page starts 测速 and the sample core never answers it,
    /// so the page stays in its testing state (design review).
    static let menuBarTesting = ProcessInfo.processInfo.arguments.contains("--menubar-testing")

    /// `--delays-outdated` (with `--fixture sample`): the sample core measured its delays hours ago (design review).
    static let delaysOutdated = ProcessInfo.processInfo.arguments.contains("--delays-outdated")

    /// `--problems one|several|vpn` (with `--fixture sample`): the menu bar panel shows synthetic problems; without it the sample has none (design review).
    static let problems = value(after: "--problems")

    /// `--core-preparing` (with `--fixture sample`): the sample reports that the core is still starting (design review).
    static let corePreparing = ProcessInfo.processInfo.arguments.contains("--core-preparing")

    /// `--snapshot <directory>` (with `--fixture`): a few seconds after launch every window and sheet is drawn into a PNG there, for
    /// reviewing a sheet when the window server will not hand out a window that sits off screen (`screencapture -l` fails then).
    static let snapshot = value(after: "--snapshot")

    /// `--background` (with `--fixture`): the app is never activated and its windows are placed beyond every screen, so a design
    /// review launch does not take the owner's focus (`ReviewBackground`); ignored without `--fixture`.
    static var background: Bool { isFixture && ProcessInfo.processInfo.arguments.contains("--background") }

    /// `--agent-socket <path>` (with `--fixture`): answers `rabbo` on that socket (AG1). Without it a fixture run listens nowhere.
    /// At most 103 bytes; the command line reaches it with `RABBO_SOCKET=<path>`.
    static let agentSocket = value(after: "--agent-socket")

    /// `--window-width <points>` (with `--fixture ... --background`): the main window is resized to that content width once, so a narrow window can be reviewed without dragging it (design review).
    static let windowWidth = value(after: "--window-width").flatMap(Double.init).map { CGFloat($0) }

    /// `--appearance light|dark` (with `--fixture`): that run's appearance, whatever the owner stored (`AppearanceChoice.atLaunch`).
    static let appearance = value(after: "--appearance")

    /// `--select-node <name>` (design review): selects that node on 全部节点 and shows its inspector.
    static let selectNode = value(after: "--select-node")

    private static func value(after flag: String) -> String? {
        let args = ProcessInfo.processInfo.arguments
        guard let index = args.firstIndex(of: flag), args.indices.contains(index + 1) else { return nil }
        return args[index + 1]
    }
}
