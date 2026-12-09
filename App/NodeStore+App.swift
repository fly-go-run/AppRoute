import Foundation

extension NodeStore {
    /// The store the app runs with: the groups are kept in Application Support; a fixture keeps nothing, and the sample one starts
    /// with the groups of the sample core remembered, so `--stopped` shows the page as it looks while AppRoute is off.
    static func forApp() -> NodeStore {
        switch LaunchOptions.fixture {
        case nil: return NodeStore(memory: RememberedGroupsStore(fileURL: RememberedGroupsStore.defaultFileURL()))
        case "sample": return NodeStore(seed: SampleController.rememberedGroups(), lines: SampleController.sampleLines,
                                          qualities: SampleController.sampleQualities)
        default: return NodeStore()
        }
    }
}
