import AppKit
import SwiftUI
import UniformTypeIdentifiers

/// Real app icons from the system, resolved once per app. The decision of which icon an app gets is `AppIdentity.Kind`.
@MainActor
enum AppIcons {
    private static var cache: [AppIdentity.Kind: NSImage] = [:]

    static func icon(for kind: AppIdentity.Kind) -> NSImage {
        if let cached = cache[kind] { return cached }
        let workspace = NSWorkspace.shared
        let icon: NSImage
        switch kind {
        case .bundle(let path):
            // A bundle that was deleted or moved would otherwise get a blank document icon.
            icon = FileManager.default.fileExists(atPath: path) ? workspace.icon(forFile: path) : workspace.icon(for: .applicationBundle)
        case .commandLine: icon = workspace.icon(forFile: "/System/Applications/Utilities/Terminal.app")
        case .systemTool: icon = workspace.icon(for: .unixExecutable)
        case .unknown: icon = workspace.icon(for: .applicationBundle)
        }
        cache[kind] = icon
        return icon
    }
}

struct AppIconView: View {
    let kind: AppIdentity.Kind
    let size: CGFloat

    var body: some View {
        Group {
            if case .unknown = kind {
                // No app to show an icon of: a plain symbol, not a generic app icon that looks like a real one.
                Image(systemName: "questionmark.app")
                    .resizable()
                    .scaledToFit()
                    .foregroundStyle(.secondary)
            } else {
                Image(nsImage: AppIcons.icon(for: kind))
                    .resizable()
                    .interpolation(.high)
            }
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}
