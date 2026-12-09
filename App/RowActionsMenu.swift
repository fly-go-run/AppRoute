import SwiftUI

/// The trailing ⋯ menu of a row, next to the same actions in the row's context menu: the visible way in for people
/// who do not right-click.
struct RowActionsMenu<Content: View>: View {
    let name: String
    @ViewBuilder let content: () -> Content

    var body: some View {
        Menu {
            content()
        } label: {
            Image(systemName: "ellipsis")
        }
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
        .accessibilityLabel("\(name) 的操作")
    }
}
