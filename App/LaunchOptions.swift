import SwiftUI

/// Command-line hooks for design review: `--fixture sample|none`, `--appearance light|dark`, `--page`, `--select`, `--show`, `--stopped`.
enum LaunchOptions {
    static let fixture = value(after: "--fixture")
    /// `--page overview|nodes|apps|connections|rules`: opens that page first (design review); without it the window opens on the page last shown, else 概览.
    static let page = value(after: "--page")
    /// `--select <name>`: selects the app or policy group with that name on the opened page, or on 连接 the newest flow to that host or from that app (design review).
    static let select = value(after: "--select")
    /// `--show subscriptions|menubar|events|network-check|rules-generated|add-nodes|add-nodes-pasted|add-nodes-failed|add-nodes-tested|node-form-vless|node-form-hysteria2|node-form-vmess|node-form-tuic|node-form-anytls|node-form-edit|node-form-error|add-rule|add-app-path|path-from-process|add-rule-set|edit-rule-set|rule-sets|intranet|system-direct|local-network|settings|add-subscription|import-preview|import-preview-expanded|import-preview-blocked|imported`: opens the menu bar panel, 概览's full event list, the settings window (fixture only), the 节点 page's 订阅… sheet, the 规则 page's generated-config sheet, add-rule sheet, 内网域名 sheet or a 内置直连 sheet, the add-subscription sheet, the Clash import preview of a sample file, or starts from the sample after that import (design review).
    static let show = value(after: "--show")
    static var isFixture: Bool { fixture != nil }
    /// `--settings-tab general|tailscale|advanced` (with `--show settings`): the tab the settings window opens on (design review).
    static let settingsTab = value(after: "--settings-tab")

    /// `--mode global|direct` (with `--fixture sample`): the sample starts in that outbound mode (design review).
    static let mode = value(after: "--mode").flatMap(OutboundMode.init(rawValue:))

    /// `--stopped` (with `--fixture sample`): the sample starts with AppRoute switched off (design review).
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
