import XCTest

@MainActor
final class ProblemNotificationsTests: XCTestCase {
    @MainActor private final class Recorder: ProblemNotificationPoster {
        var posted: [String] = []
        var removed: [String] = []
        var reconciled: [Set<String>] = []
        func post(_ problem: Problem) { posted.append(problem.id) }
        func remove(id: String) { removed.append(id) }
        func reconcile(keeping ids: Set<String>) { reconciled.append(ids) }
    }

    private final class MemoryHistory: ProblemNotificationHistory {
        var stored: [String: Date] = [:]
        func load() -> [String: Date] { stored }
        func save(_ postedAt: [String: Date]) { stored = postedAt }
    }

    private let start = Date(timeIntervalSince1970: 1_800_000_000)

    private func problem(_ id: String, notifies: Bool = true) -> Problem {
        Problem(id: id, kind: .needsLogin, text: id, notifies: notifies)
    }

    private func make(history: ProblemNotificationHistory = MemoryHistory()) -> (ProblemNotificationScheduler, Recorder) {
        let recorder = Recorder()
        return (ProblemNotificationScheduler(poster: recorder, history: history), recorder)
    }

    func testPostedOnceWhileTheProblemLasts() {
        let (scheduler, recorder) = make()
        for step in 0..<5 {
            scheduler.update(problems: [problem("a")], network: .online, lastNetworkChange: nil, now: start.addingTimeInterval(Double(step) * 10))
        }
        XCTAssertEqual(recorder.posted, ["a"])
        XCTAssertEqual(recorder.removed, [])
    }

    func testProblemsThatDoNotNotifyAreNeverPosted() {
        let (scheduler, recorder) = make()
        scheduler.update(problems: [problem("quiet", notifies: false)], network: .online, lastNetworkChange: nil, now: start)
        XCTAssertEqual(recorder.posted, [])
    }

    func testRemovedWhenItClears() {
        let (scheduler, recorder) = make()
        scheduler.update(problems: [problem("a"), problem("b")], network: .online, lastNetworkChange: nil, now: start)
        scheduler.update(problems: [problem("b")], network: .online, lastNetworkChange: nil, now: start.addingTimeInterval(10))
        XCTAssertEqual(recorder.posted, ["a", "b"])
        XCTAssertEqual(recorder.removed, ["a"])
        scheduler.update(problems: [], network: .online, lastNetworkChange: nil, now: start.addingTimeInterval(20))
        XCTAssertEqual(recorder.removed, ["a", "b"])
    }

    func testNotPostedAgainWithinThirtyMinutesButAfterwards() {
        let (scheduler, recorder) = make()
        scheduler.update(problems: [problem("a")], network: .online, lastNetworkChange: nil, now: start)
        scheduler.update(problems: [], network: .online, lastNetworkChange: nil, now: start.addingTimeInterval(60))
        scheduler.update(problems: [problem("a")], network: .online, lastNetworkChange: nil, now: start.addingTimeInterval(120))
        XCTAssertEqual(recorder.posted, ["a"], "back after two minutes: no second notification")
        scheduler.update(problems: [problem("a")], network: .online, lastNetworkChange: nil, now: start.addingTimeInterval(29 * 60))
        XCTAssertEqual(recorder.posted, ["a"], "the guard counts from the post")
        scheduler.update(problems: [], network: .online, lastNetworkChange: nil, now: start.addingTimeInterval(29 * 60 + 5))
        scheduler.update(problems: [problem("a")], network: .online, lastNetworkChange: nil, now: start.addingTimeInterval(31 * 60))
        XCTAssertEqual(recorder.posted, ["a", "a"])
    }

    func testQuietWhileAsleepOfflineOrJustAfterANetworkChange() {
        let (scheduler, recorder) = make()
        scheduler.update(problems: [problem("a")], network: .asleep, lastNetworkChange: nil, now: start)
        scheduler.update(problems: [problem("a")], network: .offline, lastNetworkChange: nil, now: start.addingTimeInterval(1))
        scheduler.update(problems: [problem("a")], network: .online, lastNetworkChange: start.addingTimeInterval(-5), now: start.addingTimeInterval(2))
        XCTAssertEqual(recorder.posted, [], "all three windows are quiet")
        scheduler.update(problems: [problem("a")], network: .online, lastNetworkChange: start.addingTimeInterval(-5), now: start.addingTimeInterval(14))
        XCTAssertEqual(recorder.posted, [], "19 s after the change")
        scheduler.update(problems: [problem("a")], network: .online, lastNetworkChange: start.addingTimeInterval(-5), now: start.addingTimeInterval(16))
        XCTAssertEqual(recorder.posted, ["a"], "a lasting problem is posted once the window has passed")
    }

    func testAClearedProblemIsTakenBackEvenInAQuietWindow() {
        let (scheduler, recorder) = make()
        scheduler.update(problems: [problem("a")], network: .online, lastNetworkChange: nil, now: start)
        scheduler.update(problems: [], network: .asleep, lastNetworkChange: nil, now: start.addingTimeInterval(5))
        XCTAssertEqual(recorder.removed, ["a"])
    }

    func testUnknownNetworkIsNotQuiet() {
        let (scheduler, recorder) = make()
        scheduler.update(problems: [problem("a")], network: nil, lastNetworkChange: nil, now: start)
        XCTAssertEqual(recorder.posted, ["a"])
    }

    // MARK: across launches

    func testALastingProblemIsNotPostedAgainByARestartedApp() {
        let history = MemoryHistory()
        let (first, firstPoster) = make(history: history)
        first.update(problems: [problem("a")], network: .online, lastNetworkChange: nil, now: start)
        XCTAssertEqual(firstPoster.posted, ["a"])
        // The app restarts ten minutes later: a new scheduler with the same history.
        let (second, secondPoster) = make(history: history)
        second.update(problems: [problem("a")], network: .online, lastNetworkChange: nil, now: start.addingTimeInterval(600))
        XCTAssertEqual(secondPoster.posted, [], "the 30 minute guard holds across launches")
        XCTAssertEqual(secondPoster.reconciled, [["a"]], "delivered notifications are checked against what applies now, not cleared")
        // It clears while the app runs: the earlier notification is taken back.
        second.update(problems: [], network: .online, lastNetworkChange: nil, now: start.addingTimeInterval(660))
        XCTAssertEqual(secondPoster.removed, ["a"])
        // After the guard a new run announces it again.
        let (third, thirdPoster) = make(history: history)
        third.update(problems: [problem("a")], network: .online, lastNetworkChange: nil, now: start.addingTimeInterval(31 * 60))
        XCTAssertEqual(thirdPoster.posted, ["a"])
    }

    func testNothingIsReconciledOrPostedWhileTheInputsAreStillLoading() {
        let history = MemoryHistory()
        history.stored = ["a": start.addingTimeInterval(-60)]
        let (scheduler, poster) = make(history: history)
        // Launch: nothing is known yet, so the list is empty.
        scheduler.update(problems: [], network: nil, lastNetworkChange: nil, now: start, inputsLoaded: false)
        XCTAssertEqual(poster.reconciled, [])
        XCTAssertEqual(poster.removed, [])
        // Loaded: the lasting problem is there, so its delivered notification stays and is not posted again.
        scheduler.update(problems: [problem("a")], network: .online, lastNetworkChange: nil, now: start.addingTimeInterval(5), inputsLoaded: true)
        XCTAssertEqual(poster.reconciled, [["a"]])
        XCTAssertEqual(poster.removed, [])
        XCTAssertEqual(poster.posted, [])
        XCTAssertEqual(history.stored["a"], start.addingTimeInterval(-60), "the guard time is untouched")
    }

    func testBannerIsShownUnlessTheOwnerIsLookingAtTheWindow() {
        XCTAssertTrue(ProblemNotificationDispatcher.showsBanner(appActive: false, mainWindowVisible: true))
        XCTAssertTrue(ProblemNotificationDispatcher.showsBanner(appActive: true, mainWindowVisible: false))
        XCTAssertTrue(ProblemNotificationDispatcher.showsBanner(appActive: false, mainWindowVisible: false))
        XCTAssertFalse(ProblemNotificationDispatcher.showsBanner(appActive: true, mainWindowVisible: true))
    }

    func testPostTimesAreSavedAndOldOnesDropped() {
        let history = MemoryHistory()
        let (scheduler, _) = make(history: history)
        scheduler.update(problems: [problem("a")], network: .online, lastNetworkChange: nil, now: start)
        XCTAssertEqual(history.stored, ["a": start])
        scheduler.update(problems: [problem("b")], network: .online, lastNetworkChange: nil, now: start.addingTimeInterval(40 * 60))
        XCTAssertEqual(history.stored, ["b": start.addingTimeInterval(40 * 60)])
    }

    func testUserDefaultsHistoryRoundTrips() {
        let suite = isolatedDefaults()
        let history = UserDefaultsNotificationHistory(defaults: suite, key: "k")
        XCTAssertEqual(history.load(), [:])
        history.save(["a": start])
        XCTAssertEqual(history.load(), ["a": start])
    }

    // MARK: dispatcher

    @MainActor private final class FakeClient: NotificationClient {
        var status = NotificationAuthorization.notDetermined
        var granted = true
        var added: [String] = []
        var removed: [String] = []
        var delivered: [String] = []
        var pendingPrompt: CheckedContinuation<Bool, Never>?
        func authorization() async -> NotificationAuthorization { status }
        func requestAuthorization() async -> Bool {
            await withCheckedContinuation { pendingPrompt = $0 }
        }
        func add(_ problem: Problem) async { added.append(problem.id) }
        func remove(id: String) { removed.append(id) }
        func deliveredIDs() async -> [String] { delivered }
    }

    private func settle() async { for _ in 0..<20 { await Task.yield() } }

    func testAProblemThatClearsWhileTheAuthorisationPromptIsOpenIsNotPosted() async {
        let client = FakeClient()
        let dispatcher = ProblemNotificationDispatcher(client: client)
        dispatcher.post(problem("a"))
        await settle()
        XCTAssertNotNil(client.pendingPrompt, "the prompt is open")
        dispatcher.remove(id: "a")
        client.pendingPrompt?.resume(returning: true)
        await settle()
        XCTAssertEqual(client.added, [], "the problem was gone when the answer came")
        XCTAssertEqual(client.removed, ["a"])
    }

    func testPostsAfterAuthorisationAndSkipsWhenDenied() async {
        let client = FakeClient()
        let dispatcher = ProblemNotificationDispatcher(client: client)
        dispatcher.post(problem("a"))
        await settle()
        client.pendingPrompt?.resume(returning: true)
        await settle()
        XCTAssertEqual(client.added, ["a"])
        client.status = .allowed
        dispatcher.post(problem("b"))
        await settle()
        XCTAssertEqual(client.added, ["a", "b"], "no second prompt once decided")
        let denied = FakeClient()
        denied.status = .denied
        let other = ProblemNotificationDispatcher(client: denied)
        other.post(problem("c"))
        await settle()
        XCTAssertEqual(denied.added, [])
        let refused = FakeClient()
        let third = ProblemNotificationDispatcher(client: refused)
        third.post(problem("d"))
        await settle()
        refused.pendingPrompt?.resume(returning: false)
        await settle()
        XCTAssertEqual(refused.added, [])
    }

    func testReconcileTakesBackOnlyWhatNoLongerApplies() async {
        let client = FakeClient()
        client.delivered = ["a", "gone"]
        ProblemNotificationDispatcher(client: client).reconcile(keeping: ["a"])
        await settle()
        XCTAssertEqual(client.removed, ["gone"])
    }
}
