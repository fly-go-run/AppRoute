import SwiftUI

extension View {
    /// Keeps `visible` true while the window holding this view is on screen and not covered (`WindowVisibility`), for a page that
    /// polls only while it can be seen. A `--background` review window is placed off screen, which the system reports as not
    /// visible; it counts as visible there or a review would never see live data.
    ///
    /// `flag` is the same fact for the page's poll loops, set synchronously: see `WindowVisibilityFlag`.
    func trackingWindowVisibility(_ visible: Binding<Bool>, flag: WindowVisibilityFlag) -> some View {
        background(WindowVisibility {
            let shown = $0 || LaunchOptions.background
            flag.set(shown)
            visible.wrappedValue = shown
        })
    }
}
