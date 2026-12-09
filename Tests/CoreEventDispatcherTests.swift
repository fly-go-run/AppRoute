import Foundation
import Testing

@Suite("CoreEventDispatcher")
struct CoreEventDispatcherTests {
    private static let key = DispatchSpecificKey<Bool>()

    private final class Recorder: @unchecked Sendable {
        private let lock = NSLock()
        private var tokens: [UInt64] = []
        private var offQueue = 0
        func add(_ token: UInt64, onDispatcherQueue: Bool) {
            lock.lock(); defer { lock.unlock() }
            tokens.append(token)
            if !onDispatcherQueue { offQueue += 1 }
        }
        var snapshot: (tokens: [UInt64], offQueue: Int) {
            lock.lock(); defer { lock.unlock() }
            return (tokens, offQueue)
        }
    }

    private func dispatcher() -> CoreEventDispatcher {
        let dispatcher = CoreEventDispatcher(label: "test.core-events")
        dispatcher.queue.setSpecific(key: Self.key, value: true)
        return dispatcher
    }

    private func json(_ token: Int) -> String {
        #"{"token":\#(token),"port":\#(1024 + token % 4000),"at":1700000000000,"rule":"InUser","rulePayload":"com.apple.Safari","chain":["节点选择","自动选择","HK-01"],"upload":\#(token * 10),"download":\#(token * 100),"elapsedMs":42,"host":"example\#(token).com","dstIP":"93.184.216.34","closed":true}"#
    }

    @Test func handlerRunsOnTheDedicatedQueueNotTheCaller() {
        let dispatcher = dispatcher()
        let recorder = Recorder()
        let caller = ObjectIdentifier(Thread.current)
        dispatcher.setHandler { event in
            recorder.add(event.token, onDispatcherQueue: DispatchQueue.getSpecific(key: Self.key) == true && ObjectIdentifier(Thread.current) != caller)
        }
        json(1).withCString { dispatcher.deliver($0) }
        #expect(recorder.snapshot.tokens == [1])
        #expect(recorder.snapshot.offQueue == 0)
    }

    @Test func deliverReturnsOnlyAfterTheHandlerFinished() {
        let dispatcher = dispatcher()
        let finished = OSAtomicBox()
        dispatcher.setHandler { _ in
            Thread.sleep(forTimeInterval: 0.1)
            finished.set()
        }
        json(1).withCString { dispatcher.deliver($0) }
        #expect(finished.value)
    }

    @Test func eventsArriveInOrder() {
        let dispatcher = dispatcher()
        let recorder = Recorder()
        dispatcher.setHandler { recorder.add($0.token, onDispatcherQueue: true) }
        for token in 1...200 { json(token).withCString { dispatcher.deliver($0) } }
        #expect(recorder.snapshot.tokens == Array(1...200))
    }

    @Test func malformedAndNilEventsAreDroppedAndNoHandlerIsFine() {
        let dispatcher = dispatcher()
        let recorder = Recorder()
        dispatcher.deliver(nil)
        "{not json".withCString { dispatcher.deliver($0) }
        json(1).withCString { dispatcher.deliver($0) }  // no handler yet
        dispatcher.setHandler { recorder.add($0.token, onDispatcherQueue: true) }
        "{not json".withCString { dispatcher.deliver($0) }
        json(2).withCString { dispatcher.deliver($0) }
        #expect(recorder.snapshot.tokens == [2])
        dispatcher.setHandler(nil)
        #expect(!dispatcher.hasHandler)
        json(3).withCString { dispatcher.deliver($0) }
        #expect(recorder.snapshot.tokens == [2])
    }

    /// The crash: the callback is entered on a thread with a tiny stack. The handler here does real decode and encode work.
    @Test func smallStackCallerSurvivesRealisticEvents() {
        let dispatcher = dispatcher()
        let recorder = Recorder()
        dispatcher.setHandler { event in
            let update = event.flowUpdate(flowID: UUID())
            _ = try? JSONEncoder().encode(update)
            recorder.add(event.token, onDispatcherQueue: DispatchQueue.getSpecific(key: Self.key) == true)
        }
        let events = (1...300).map(json)
        let done = DispatchSemaphore(value: 0)
        let thread = Thread {
            for text in events { text.withCString { dispatcher.deliver($0) } }
            done.signal()
        }
        thread.stackSize = 64 * 1024
        thread.qualityOfService = .userInitiated
        thread.start()
        #expect(done.wait(timeout: .now() + 30) == .success)
        #expect(recorder.snapshot.tokens == Array(1...300))
        #expect(recorder.snapshot.offQueue == 0)
    }

    /// Stack bytes in use on the current thread, measured from the thread's stack base.
    private static func stackDepth() -> Int {
        var marker = 0
        return withUnsafeMutablePointer(to: &marker) { local in
            Int(bitPattern: pthread_get_stackaddr_np(pthread_self())) - Int(bitPattern: local)
        }
    }

    private final class DepthRecorder: @unchecked Sendable {
        private let lock = NSLock()
        private var depths: [Int] = []
        func add(_ depth: Int) { lock.lock(); depths.append(depth); lock.unlock() }
        var snapshot: [Int] { lock.lock(); defer { lock.unlock() }; return depths }
    }

    /// Reading the handler out of a generic lock added a reabstraction-thunk layer per event (swiftlang/swift#91348), so
    /// the handler's stack grew ~448 bytes per event and overflowed the dispatch thread's stack after ~1,200 events.
    @Test func handlerStackDepthDoesNotGrowWithEventCount() {
        let dispatcher = dispatcher()
        let recorder = DepthRecorder()
        dispatcher.setHandler { _ in recorder.add(Self.stackDepth()) }
        let text = json(1)
        for _ in 1...10_000 { text.withCString { dispatcher.deliver($0) } }
        let depths = recorder.snapshot
        #expect(depths.count == 10_000)
        // One thunk layer is hundreds of bytes; allow slack for the queue's thread changing between events.
        #expect((depths.max() ?? 0) - (depths.min() ?? 0) < 2048)
        #expect((depths.last ?? 0) - (depths.first ?? 0) < 2048)
    }

    @Test func smallStackCallerSurvivesManyEvents() {
        let dispatcher = dispatcher()
        let recorder = Recorder()
        dispatcher.setHandler { recorder.add($0.token, onDispatcherQueue: DispatchQueue.getSpecific(key: Self.key) == true) }
        let events = (1...5_000).map(json)
        let done = DispatchSemaphore(value: 0)
        let thread = Thread {
            for text in events { text.withCString { dispatcher.deliver($0) } }
            done.signal()
        }
        thread.stackSize = 64 * 1024
        thread.start()
        #expect(done.wait(timeout: .now() + 60) == .success)
        #expect(recorder.snapshot.tokens.count == 5_000)
        #expect(recorder.snapshot.offQueue == 0)
    }
}

private final class OSAtomicBox: @unchecked Sendable {
    private let lock = NSLock()
    private var flag = false
    func set() { lock.lock(); flag = true; lock.unlock() }
    var value: Bool { lock.lock(); defer { lock.unlock() }; return flag }
}
