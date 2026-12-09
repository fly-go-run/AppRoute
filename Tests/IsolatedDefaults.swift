import Foundation
import XCTest

/// UserDefaults for tests: one fixed suite per test (`approute.tests.<Class>.<method>`), and no plist left in
/// ~/Library/Preferences afterwards.
///
/// No UUID names: cfprefsd keeps state for every new domain, and on 2026-11-24 thousands of one-off UUID domains
/// exhausted its directory handles and broke preferences machine-wide. `removePersistentDomain` only empties a domain
/// and leaves the plist, and cfprefsd writes that empty domain asynchronously (about 3 s later in tests), so deleting
/// the file at teardown gets it written back. Teardown therefore only empties the domain; once the test bundle has
/// finished, each file is deleted after its empty write has landed.
enum IsolatedDefaults {
    static let prefix = "approute.tests"

    fileprivate static let registry: Registry = {
        let registry = Registry()
        XCTestObservationCenter.shared.addTestObserver(registry)
        return registry
    }()

    /// `-[OverviewTests testX]` → `approute.tests.OverviewTests.testX`
    fileprivate static func baseName(for test: XCTestCase) -> String {
        prefix + "." + test.name.replacingOccurrences(of: "-[", with: "").replacingOccurrences(of: "]", with: "")
            .replacingOccurrences(of: " ", with: ".")
    }

    /// Deletes each domain's plist once it reads as an empty dictionary (or is gone); after 10 s, regardless.
    static func sweep(_ names: Set<String>) {
        let directory = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Preferences")
        var pending = names.map { directory.appendingPathComponent($0 + ".plist") }
        let deadline = Date().addingTimeInterval(10)
        while !pending.isEmpty {
            let overdue = Date() > deadline
            pending.removeAll { url in
                guard let data = try? Data(contentsOf: url) else { return true }
                let plist = try? PropertyListSerialization.propertyList(from: data, format: nil)
                guard overdue || (plist as? [String: Any])?.isEmpty == true else { return false }
                try? FileManager.default.removeItem(at: url)
                return true
            }
            if !pending.isEmpty { Thread.sleep(forTimeInterval: 0.05) }
        }
    }

    /// The suites used in this process; sweeps them when the test bundle finishes.
    fileprivate final class Registry: NSObject, XCTestObservation, @unchecked Sendable {
        private let lock = NSLock()
        private var used: Set<String> = []
        private var calls: [String: Int] = [:]

        /// The n-th suite taken in one test (n > 1) gets a `.n` suffix.
        func nextName(_ base: String) -> String {
            lock.lock(); defer { lock.unlock() }
            let n = calls[base, default: 0] + 1
            calls[base] = n
            let name = n == 1 ? base : "\(base).\(n)"
            used.insert(name)
            return name
        }

        func endTest(_ base: String) {
            lock.lock(); calls[base] = nil; lock.unlock()
        }

        func testBundleDidFinish(_ testBundle: Bundle) {
            lock.lock(); let names = used; used = []; lock.unlock()
            IsolatedDefaults.sweep(names)
        }
    }
}

extension XCTestCase {
    /// Empty UserDefaults for this test only, emptied again at teardown. Every call is another suite.
    func isolatedDefaults() -> UserDefaults {
        let base = IsolatedDefaults.baseName(for: self)
        let registry = IsolatedDefaults.registry
        let name = registry.nextName(base)
        let defaults = UserDefaults(suiteName: name)!
        defaults.removePersistentDomain(forName: name)   // left over from a run that crashed
        addTeardownBlock {
            UserDefaults().removePersistentDomain(forName: name)
            registry.endTest(base)
        }
        return defaults
    }
}
