import XCTest

/// Codex review round 1 of E0: a strict app's DNS is never forwarded, and fake IPs are still recognised after the switch
/// goes off.
final class StrictDNSTests: XCTestCase {
    private func q(_ name: String, _ type: UInt16 = DNSRecordType.a) -> DNSQuestion {
        DNSQuestion(name: name, type: type, qclass: 1)
    }

    private func decide(_ question: DNSQuestion?, fakes: Bool = true, supplemental: [String] = []) -> DNSQueryDecision.Action {
        DNSQueryDecision.decide(question: question, issuingFakes: fakes, access: .strict, ownProcess: false,
                                supplementalDomains: supplemental)
    }

    func testAStrictAppMayBeAnsweredLocally() {
        for type in [DNSRecordType.a, DNSRecordType.aaaa, DNSRecordType.https, DNSRecordType.svcb] {
            XCTAssertEqual(decide(q("github.com", type)), .fake, "type \(type)")
        }
    }

    func testAStrictAppIsRefusedWhateverWouldNeedForwarding() {
        // Routing paused or the core down: no fakes are issued.
        XCTAssertEqual(decide(q("github.com"), fakes: false), .refuse)
        XCTAssertEqual(decide(q("github.com", DNSRecordType.aaaa), fakes: false), .refuse)
        // Other query types (TXT, MX, PTR, SRV, ANY) and classes.
        for type: UInt16 in [2, 5, 6, 12, 15, 16, 33, 255] {
            XCTAssertEqual(decide(q("github.com", type)), .refuse, "type \(type)")
        }
        XCTAssertEqual(decide(DNSQuestion(name: "github.com", type: 1, qclass: 3)), .refuse)
        // The forward set: local names, supplemental domains, captive probes, encrypted-DNS discovery.
        for name in ["printer.local", "nas", "router.home.arpa", "ipv4only.arpa", "captive.apple.com", "_dns.resolver.arpa",
                     "git.corp.example.com"] {
            XCTAssertEqual(decide(q(name), supplemental: ["corp.example.com"]), .refuse, name)
        }
        // An unreadable query.
        XCTAssertEqual(decide(nil), .refuse)
        XCTAssertEqual(decide(nil, fakes: false), .refuse)
    }

    func testAStrictAppIsNeverGivenAForward() {
        let names = ["github.com", "x.local", "nas", "captive.apple.com", "_dns.resolver.arpa", "corp.example.com", "a.b.c.d"]
        for name in names {
            for type: UInt16 in [1, 2, 5, 12, 15, 16, 28, 33, 64, 65, 255] {
                for fakes in [true, false] {
                    XCTAssertNotEqual(decide(q(name, type), fakes: fakes, supplemental: ["corp.example.com"]), .forward,
                                      "\(name) type \(type) fakes \(fakes)")
                }
            }
        }
    }

    /// The core may have stopped between the decision and the answer: a fake that cannot be had is forwarded for an
    /// ordinary app and refused for a strict one.
    func testAFakeThatCannotBeHadIsRefusedForAStrictApp() {
        XCTAssertEqual(DNSQueryDecision.finalAction(.fake, access: .strict, fakeAnswerAvailable: false), .refuse)
        XCTAssertEqual(DNSQueryDecision.finalAction(.fake, access: .allowed, fakeAnswerAvailable: false), .forward)
        XCTAssertEqual(DNSQueryDecision.finalAction(.fake, access: .strict, fakeAnswerAvailable: true), .fake)
        XCTAssertEqual(DNSQueryDecision.finalAction(.refuse, access: .strict, fakeAnswerAvailable: false), .refuse)
        XCTAssertEqual(DNSQueryDecision.finalAction(.forward, access: .allowed, fakeAnswerAvailable: false), .forward)
    }

    func testOtherAccessesAreUnchanged() {
        func decide(_ access: DNSQueryDecision.Access, _ question: DNSQuestion, fakes: Bool = true) -> DNSQueryDecision.Action {
            DNSQueryDecision.decide(question: question, issuingFakes: fakes, access: access, ownProcess: false, supplementalDomains: [])
        }
        XCTAssertEqual(decide(.allowed, q("github.com", 16)), .forward)
        XCTAssertEqual(decide(.allowed, q("github.com"), fakes: false), .forward)
        XCTAssertEqual(decide(.blocked, q("github.com")), .refuse)
        XCTAssertEqual(decide(.unverified, q("github.com")), .refuse)
        XCTAssertEqual(DNSQueryDecision.decide(question: q("github.com"), issuingFakes: true, access: .strict, ownProcess: true,
                                               supplementalDomains: []), .forward, "the extension's own lookups")
    }
}

final class FakeIPMemoryTests: XCTestCase {
    private let on: [String: Any] = [CoreConfigurationKey.enhancedMode: true, CoreConfigurationKey.fakeIPRange: "198.18.0.1/16"]
    private let boot = "5F0D7C1E-1111-4222-8333-444455556666"
    private let nextBoot = "A1B2C3D4-1111-4222-8333-444455556666"

    func testSwitchOnIssuesAndRemembers() {
        let resolution = FakeIPResolution.resolve(providerConfiguration: on, remembered: nil, bootSession: boot)
        XCTAssertTrue(resolution.issuing)
        XCTAssertEqual(resolution.coreMode, 1)
        XCTAssertTrue(resolution.range?.contains("198.18.4.4") ?? false)
        XCTAssertEqual(resolution.remember, RememberedFakeIPRange(range: "198.18.0.1/16", bootSession: boot))
        XCTAssertFalse(resolution.forget)
    }

    func testSwitchOffWithNothingRememberedIsPlain() {
        for config in [nil, [:], [CoreConfigurationKey.enhancedMode: false]] as [[String: Any]?] {
            let resolution = FakeIPResolution.resolve(providerConfiguration: config, remembered: nil, bootSession: boot)
            XCTAssertEqual(resolution, FakeIPResolution(), "exactly the behaviour without E0")
            XCTAssertEqual(resolution.coreMode, 0)
            XCTAssertNil(resolution.range)
        }
    }

    /// on -> off -> restart: the range is still recognised, nothing new is issued.
    func testSwitchOffAfterOnStillRecognisesTheRange() throws {
        let remembered = try XCTUnwrap(FakeIPResolution.resolve(providerConfiguration: on, remembered: nil, bootSession: boot).remember)
        let resolution = FakeIPResolution.resolve(providerConfiguration: [CoreConfigurationKey.enhancedMode: false],
                                                  remembered: remembered, bootSession: boot)
        XCTAssertFalse(resolution.issuing, "no new fake answers")
        XCTAssertEqual(resolution.coreMode, 2, "the core keeps its pool: restore only")
        XCTAssertEqual(resolution.rangeText, "198.18.0.1/16")
        XCTAssertNil(resolution.remember)
        XCTAssertFalse(resolution.forget)
        XCTAssertTrue(resolution.range?.contains("198.18.9.9") ?? false)
        // The same again after another restart: kept, however often.
        XCTAssertEqual(FakeIPResolution.resolve(providerConfiguration: nil, remembered: remembered, bootSession: boot), resolution)
    }

    func testTheMemoryEndsAtTheNextReboot() {
        let old = RememberedFakeIPRange(range: "198.18.0.1/16", bootSession: boot)
        let resolution = FakeIPResolution.resolve(providerConfiguration: nil, remembered: old, bootSession: nextBoot)
        XCTAssertEqual(resolution, FakeIPResolution(forget: true))
        XCTAssertNil(resolution.range)
        XCTAssertEqual(FakeIPResolution.resolve(providerConfiguration: nil, remembered: RememberedFakeIPRange(range: "junk", bootSession: boot),
                                                bootSession: boot), FakeIPResolution(forget: true), "an unreadable record is dropped")
        // Turning the switch on after a reboot writes a fresh record.
        XCTAssertEqual(FakeIPResolution.resolve(providerConfiguration: on, remembered: old, bootSession: nextBoot).remember?.bootSession, nextBoot)
    }

    /// Setting the clock changes `kern.boottime` but not the boot session: the memory must survive it, or fake IPs still
    /// cached in apps would be handed to the system.
    func testAClockChangeInTheSameBootKeepsTheMemory() {
        let remembered = RememberedFakeIPRange(range: "198.18.0.1/16", bootSession: boot)
        // Whatever the clock says, the session is what is compared: same session, kept, any number of restarts.
        for _ in 0..<3 {
            let resolution = FakeIPResolution.resolve(providerConfiguration: nil, remembered: remembered, bootSession: boot)
            XCTAssertEqual(resolution.coreMode, 2)
            XCTAssertFalse(resolution.forget)
            XCTAssertNotNil(resolution.range)
        }
        // A new session is a reboot: dropped.
        XCTAssertEqual(FakeIPResolution.resolve(providerConfiguration: nil, remembered: remembered, bootSession: nextBoot),
                       FakeIPResolution(forget: true))
        // A file written before the session was recorded, or with an empty one, counts as a different boot.
        let legacy = Data(#"{"range":"198.18.0.1/16","bootTime":1700000000}"#.utf8)
        let decoded = try? JSONDecoder().decode(RememberedFakeIPRange.self, from: legacy)
        XCTAssertNotNil(decoded)
        XCTAssertEqual(FakeIPResolution.resolve(providerConfiguration: nil, remembered: decoded, bootSession: boot), FakeIPResolution(forget: true))
        XCTAssertEqual(FakeIPResolution.resolve(providerConfiguration: nil, remembered: RememberedFakeIPRange(range: "198.18.0.1/16", bootSession: ""),
                                                bootSession: boot), FakeIPResolution(forget: true))
        // The current session cannot be read: keep (a closed flow is the safe error).
        XCTAssertEqual(FakeIPResolution.resolve(providerConfiguration: nil, remembered: remembered, bootSession: "").coreMode, 2)
    }

    func testTheSwitchOnWinsOverAnOldRange() {
        let old = RememberedFakeIPRange(range: "100.64.0.1/16", bootSession: boot)
        let resolution = FakeIPResolution.resolve(providerConfiguration: on, remembered: old, bootSession: boot)
        XCTAssertTrue(resolution.range?.contains("198.18.0.9") ?? false)
        XCTAssertFalse(resolution.range?.contains("100.64.0.9") ?? true)
    }

    func testStoreRoundTripAndApply() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("fakeip-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = FakeIPRangeStore(directory: directory)
        XCTAssertNil(store.load())
        store.apply(FakeIPResolution.resolve(providerConfiguration: nil, remembered: nil, bootSession: boot))
        XCTAssertNil(store.load(), "off with nothing remembered writes nothing")
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.path))

        store.apply(FakeIPResolution.resolve(providerConfiguration: on, remembered: nil, bootSession: boot))
        XCTAssertEqual(store.load(), RememberedFakeIPRange(range: "198.18.0.1/16", bootSession: boot))
        // Off and restarted: kept.
        store.apply(FakeIPResolution.resolve(providerConfiguration: nil, remembered: store.load(), bootSession: boot))
        XCTAssertNotNil(store.load())
        // After a reboot: removed.
        store.apply(FakeIPResolution.resolve(providerConfiguration: nil, remembered: store.load(), bootSession: nextBoot))
        XCTAssertNil(store.load())
        XCTAssertFalse(SystemBoot.session.isEmpty)
    }

    /// The decisions for flows to the remembered range after the switch went off: a 直连 app, a paused non-strict app and
    /// plain UDP are never handed to the system.
    func testFlowsToTheRememberedRangeAreStillNeverHandedToTheSystem() throws {
        let remembered = RememberedFakeIPRange(range: "198.18.0.1/16", bootSession: boot)
        let resolution = FakeIPResolution.resolve(providerConfiguration: nil, remembered: remembered, bootSession: boot)
        let range = try XCTUnwrap(resolution.range)
        let destination = range.contains(octets: [198, 18, 3, 3])
        XCTAssertTrue(destination)

        let directApp = AppPolicy(match: .executable(path: "/usr/bin/curl"), displayName: "curl", action: .direct)
        let identity = CoreIdentity(executablePath: "/usr/bin/curl", bundleIdentifier: nil, signingIdentifier: "x")
        let direct = RoutingState(policies: [directApp], paused: false, coreRunning: true)
        let tcp = direct.decide(identity: identity, transport: .tcp, ownProcess: false, fakeIPDestination: destination)
        XCTAssertEqual(tcp.action, .core)
        XCTAssertTrue(tcp.directExit, "a 直连 app: core with the direct flag, which restores the domain")
        let directUDP = direct.decide(identity: identity, transport: .udp, ownProcess: false, fakeIPDestination: destination)
        XCTAssertEqual(directUDP.action, .core)
        XCTAssertTrue(directUDP.directExit, "a 直连 app's UDP to a fake IP: core with the direct flag")

        let paused = RoutingState(policies: [], paused: true, coreRunning: true)
        let other = CoreIdentity(executablePath: "/usr/bin/git", bundleIdentifier: nil, signingIdentifier: "y")
        let pausedTCP = paused.decide(identity: other, transport: .tcp, ownProcess: false, fakeIPDestination: destination)
        XCTAssertEqual(pausedTCP.action, .core)
        XCTAssertTrue(pausedTCP.directExit, "a paused non-strict app")
        let pausedUDP = paused.decide(identity: other, transport: .udp, ownProcess: false, fakeIPDestination: destination)
        XCTAssertEqual(pausedUDP, pausedTCP)
        let plainUDP = RoutingState(policies: [], paused: false, coreRunning: true)
            .decide(identity: other, transport: .udp, ownProcess: false, fakeIPDestination: destination)
        XCTAssertEqual(plainUDP.action, .core, "plain UDP to a fake IP: the core restores the domain")
        XCTAssertFalse(plainUDP.directExit)
    }
}
