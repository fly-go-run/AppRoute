import XCTest

final class NetworkChangeTests: XCTestCase {
    /// Wi-Fi (`en0`) as the primary by default. `route` is the interface both default routes use (the primary's when nil),
    /// `physical` the physical interfaces with an IPv4 address (the primary's own is filled in).
    private func fingerprint(satisfied: Bool = true, interface: String? = "en0", v4: Bool = true, address: [String] = ["192.168.1.20"],
                             v6: Bool = true, gateways: [String] = ["192.168.1.1"], dns: [String] = ["192.168.1.1"],
                             route: String? = nil, physical: [String: [String]] = [:]) -> NetworkFingerprint {
        var addresses = physical
        if let interface, !address.isEmpty, addresses[interface] == nil { addresses[interface] = address }
        let via = route ?? interface
        return NetworkFingerprint(satisfied: satisfied, primaryInterface: interface, hasIPv4: v4, ipv4Addresses: address, hasIPv6: v6,
                                  gateways: gateways, dnsServers: dns, routeIPv4: via, routeIPv6: v6 ? via : nil,
                                  physicalAddresses: addresses)
    }

    /// Wi-Fi plus a dock's Ethernet (`en6`); Wi-Fi stays the primary unless `primary` says otherwise.
    private func docked(primary: String = "en0", route: String? = nil) -> NetworkFingerprint {
        let physical = ["en0": ["192.168.1.20"], "en6": ["192.168.1.55"]]
        if primary == "en6" {
            return fingerprint(interface: "en6", address: ["192.168.1.55"], route: route, physical: physical)
        }
        return fingerprint(route: route, physical: physical)
    }

    /// A scheduler the test advances by hand.
    private final class Clock {
        private var now: TimeInterval = 0
        private var jobs: [(id: Int, due: TimeInterval, work: () -> Void)] = []
        private var nextID = 0

        func schedule(_ delay: TimeInterval, _ work: @escaping () -> Void) -> () -> Void {
            nextID += 1
            let id = nextID
            jobs.append((id, now + delay, work))
            return { [self] in jobs.removeAll { $0.id == id } }
        }

        func advance(_ seconds: TimeInterval) {
            now += seconds
            let due = jobs.filter { $0.due <= now }
            jobs.removeAll { $0.due <= now }
            for job in due { job.work() }
        }
    }

    private func makeCoordinator(_ clock: Clock, events: EventLog) -> NetworkChangeCoordinator {
        NetworkChangeCoordinator(debounce: 1, wakeGrace: 10, schedule: clock.schedule, apply: { events.list.append($0) })
    }

    private final class EventLog { var list: [NetworkEvent] = [] }

    /// A decider that has seen `fingerprint()` online.
    private func onlineDecider() -> NetworkChangeDecider {
        var decider = NetworkChangeDecider()
        _ = decider.settled(fingerprint())
        return decider
    }

    // MARK: how the network changed

    // The same network is not a change, whatever the order of its servers
    func testSameNetworkIsNotAChange() {
        var decider = NetworkChangeDecider()
        XCTAssertNil(decider.settled(fingerprint(dns: ["1.1.1.1", "8.8.8.8"])))
        XCTAssertNil(decider.settled(fingerprint(dns: ["8.8.8.8", "1.1.1.1"])))
    }

    // Another router, address or IPv4 availability is major, also together with a minor field
    func testMajorChanges() {
        let cases: [NetworkFingerprint] = [
            fingerprint(interface: "en1"),
            fingerprint(gateways: ["10.0.0.1"]),
            fingerprint(v4: false),
            fingerprint(address: ["192.168.1.21"]),
            fingerprint(address: ["192.168.1.21"], dns: ["10.0.0.1"]), // a DHCP renewal with a new address and DNS
            fingerprint(address: ["192.168.1.20", "192.168.1.30"]),
            fingerprint(v6: false), // losing IPv6 leaves IPv6 connections and sessions on a dead path
            fingerprint(v6: false, dns: ["10.0.0.1"]),
            fingerprint(interface: nil),
            fingerprint(interface: "en1", v6: false, dns: ["10.0.0.1"]),
            fingerprint(gateways: ["10.0.0.1"], dns: ["10.0.0.1"]),
        ]
        for changed in cases {
            var decider = onlineDecider()
            XCTAssertEqual(decider.settled(changed), .online(.major))
        }
    }

    // Only the DNS server list changing and/or IPv6 appearing is minor
    func testMinorChanges() {
        let cases: [(from: NetworkFingerprint, to: NetworkFingerprint)] = [
            (fingerprint(v6: false), fingerprint(v6: true)),
            (fingerprint(), fingerprint(dns: ["10.0.0.1"])),
            (fingerprint(v6: false), fingerprint(v6: true, dns: ["10.0.0.1", "8.8.8.8"])),
            (fingerprint(), fingerprint(dns: [])),
            (fingerprint(address: ["192.168.1.20", "192.168.1.30"]), fingerprint(address: ["192.168.1.30", "192.168.1.20"])), // order only
        ]
        for (from, to) in cases {
            var decider = NetworkChangeDecider()
            _ = decider.settled(from)
            if from == to {
                XCTAssertNil(decider.settled(to))
                continue
            }
            XCTAssertEqual(decider.settled(to), .online(.minor))
            XCTAssertNil(decider.settled(to)) // recorded: the same network again is nothing
        }
    }

    func testChangeDirectly() {
        XCTAssertEqual(fingerprint(v6: true).change(from: fingerprint(v6: false)), .minor)
        XCTAssertEqual(fingerprint(v6: false).change(from: fingerprint(v6: true)), .major)
        XCTAssertEqual(fingerprint(v6: true, dns: ["1.1.1.1"]).change(from: fingerprint(v6: false)), .minor)
        XCTAssertEqual(fingerprint(v6: false, dns: ["1.1.1.1"]).change(from: fingerprint(v6: true)), .major)
        XCTAssertEqual(fingerprint(address: ["10.0.0.5"], dns: ["1.1.1.1"]).change(from: fingerprint()), .major)
        XCTAssertEqual(fingerprint().change(from: fingerprint()), .same)
    }

    // A minor change moves the baseline: a later major one is compared with the new network
    func testMinorThenMajor() {
        var decider = onlineDecider()
        XCTAssertEqual(decider.settled(fingerprint(dns: ["10.0.0.1"])), .online(.minor))
        XCTAssertEqual(decider.settled(fingerprint(interface: "en1", dns: ["10.0.0.1"])), .online(.major))
        XCTAssertEqual(decider.settled(fingerprint(interface: "en1", v6: false, dns: ["10.0.0.1"])), .online(.major))
        XCTAssertEqual(decider.settled(fingerprint(interface: "en1", v6: true, dns: ["10.0.0.1"])), .online(.minor))
    }

    // Acceptance 3: a dock plugged in while Wi-Fi keeps its address is not another network
    func testDockPluggedInWhileWiFiStaysUp() {
        // Wi-Fi stays the primary, Ethernet appears.
        var decider = onlineDecider()
        XCTAssertEqual(decider.settled(docked()), .online(.interfaces))
        XCTAssertNil(decider.settled(docked()))
        // The system now prefers Ethernet; Wi-Fi still has its address.
        decider = onlineDecider()
        XCTAssertEqual(decider.settled(docked(primary: "en6")), .online(.interfaces))
        // A route moved to the dock without the primary changing.
        decider = onlineDecider()
        XCTAssertEqual(decider.settled(fingerprint(route: "en6", physical: ["en0": ["192.168.1.20"], "en6": ["192.168.1.55"]])), .online(.interfaces))
    }

    // Unplugging: the previous physical primary is gone, that is another network; a secondary interface going is not
    func testDockUnplugged() {
        var decider = NetworkChangeDecider()
        _ = decider.settled(docked(primary: "en6"))
        XCTAssertEqual(decider.settled(fingerprint()), .online(.major)) // Ethernet was the primary and is gone
        decider = NetworkChangeDecider()
        _ = decider.settled(docked())
        XCTAssertEqual(decider.settled(fingerprint()), .online(.interfaces)) // Wi-Fi was the primary and stays
    }

    // A VPN taking the default route changes the route, not the network; a tunnel that takes none changes nothing
    func testVPNTakesAndReleasesTheDefaultRoute() {
        var decider = onlineDecider()
        XCTAssertEqual(decider.settled(fingerprint(route: "utun4")), .online(.interfaces))
        XCTAssertEqual(decider.settled(fingerprint()), .online(.interfaces))
        // A utun interface with no default route is not in the fingerprint at all.
        XCTAssertNil(decider.settled(fingerprint()))
    }

    func testVirtualInterfacesAreNotPhysical() {
        for name in ["utun0", "utun12", "ipsec0", "awdl0", "llw0", "bridge100", "ap1", "lo0", "gif0", "stf0", "anpi0", "ppp0"] {
            XCTAssertTrue(NetworkFingerprint.isVirtualInterface(name), name)
        }
        for name in ["en0", "en1", "en6", "en10", "pdp_ip0", "apple"] {
            XCTAssertFalse(NetworkFingerprint.isVirtualInterface(name), name)
        }
    }

    // MARK: connectivity

    func testPathCallbacksAfterSleepWaitForWake() {
        let clock = Clock(), events = EventLog()
        let coordinator = makeCoordinator(clock, events: events)
        coordinator.pathChanged(fingerprint())
        coordinator.willSleep()
        coordinator.pathChanged(fingerprint(satisfied: false))
        clock.advance(2)
        let other = fingerprint(gateways: ["192.0.2.1"])
        coordinator.pathChanged(other)
        clock.advance(2)
        XCTAssertEqual(events.list, [.asleep])
        coordinator.didWake(current: other)
        coordinator.pathChanged(other)
        clock.advance(2)
        XCTAssertEqual(events.list, [.asleep, .online(.major)])
    }

    // Acceptance 1: sleep, wake on the same network, DNS changed, another router
    func testSleepAndWake() {
        var decider = onlineDecider()
        XCTAssertEqual(decider.willSleep(), .asleep)
        XCTAssertEqual(decider.didWake(current: fingerprint()), .online(.same))
        XCTAssertNil(decider.settled(fingerprint())) // the path update after the wake only confirms

        XCTAssertEqual(decider.willSleep(), .asleep)
        XCTAssertEqual(decider.didWake(current: fingerprint(dns: ["10.0.0.1"])), .online(.minor))

        XCTAssertEqual(decider.willSleep(), .asleep)
        XCTAssertEqual(decider.didWake(current: fingerprint(gateways: ["172.20.0.1"], dns: ["172.20.0.1"])), .online(.major))
    }

    // Acceptance 1: a wake with no usable network stays offline, then the same network is online + same
    func testWakeWithoutNetwork() {
        var decider = onlineDecider()
        XCTAssertEqual(decider.willSleep(), .asleep)
        XCTAssertEqual(decider.didWake(current: fingerprint(satisfied: false)), .offline)
        XCTAssertNil(decider.settled(fingerprint(satisfied: false))) // still the same outage
        XCTAssertEqual(decider.settled(fingerprint()), .online(.same))
        XCTAssertNil(decider.settled(fingerprint()))
    }

    // A wake that cannot tell the path yet is assumed to be online on the same network; the path decides later
    func testWakeWithUnknownPath() {
        var decider = onlineDecider()
        _ = decider.willSleep()
        XCTAssertEqual(decider.didWake(), .online(.same))
        XCTAssertEqual(decider.settled(fingerprint(gateways: ["172.20.0.1"])), .online(.major))
    }

    // The path reported at wake can still be the old one: the real one is compared with the state from before the sleep
    func testStalePathAtWakeThenTheRealOne() {
        var decider = onlineDecider()
        _ = decider.willSleep()
        // Stale: looks like the old network. The core was told "same".
        XCTAssertEqual(decider.didWake(current: fingerprint()), .online(.same))
        // The real one is another network: major, measured against the state before the sleep.
        XCTAssertEqual(decider.settled(fingerprint(address: ["172.20.0.9"], gateways: ["172.20.0.1"])), .online(.major))

        // A stale path that differs only in DNS, then the real path (same as before the sleep): nothing more to tell.
        decider = onlineDecider()
        _ = decider.willSleep()
        XCTAssertEqual(decider.didWake(current: fingerprint(dns: ["10.0.0.1"])), .online(.minor))
        XCTAssertNil(decider.settled(fingerprint()))
    }

    // After the grace period an ordinary update is compared with the latest state again
    func testWakeGraceEnds() {
        var decider = onlineDecider()
        _ = decider.willSleep()
        _ = decider.didWake(current: fingerprint(dns: ["10.0.0.1"]))
        decider.endWakeGrace()
        XCTAssertEqual(decider.settled(fingerprint(dns: ["10.0.0.2"])), .online(.minor))
    }

    // Acceptance 2: an outage on the same network is online + same, another network is major
    func testOutage() {
        var decider = onlineDecider()
        XCTAssertEqual(decider.settled(fingerprint(satisfied: false)), .offline)
        XCTAssertNil(decider.settled(fingerprint(satisfied: false))) // reported once
        XCTAssertEqual(decider.settled(fingerprint()), .online(.same)) // the core keeps its connections
        XCTAssertNil(decider.settled(fingerprint()))

        XCTAssertEqual(decider.settled(fingerprint(satisfied: false)), .offline)
        XCTAssertEqual(decider.settled(fingerprint(gateways: ["172.20.0.1"], dns: ["172.20.0.1"])), .online(.major))
    }

    // Back from an outage with only DNS different is minor, and the baseline is the state before the outage
    func testOutageThenDNSChange() {
        var decider = onlineDecider()
        XCTAssertEqual(decider.settled(fingerprint(satisfied: false)), .offline)
        XCTAssertEqual(decider.settled(fingerprint(dns: ["10.0.0.1"])), .online(.minor))
        XCTAssertEqual(decider.willSleep(), .asleep)
        XCTAssertEqual(decider.didWake(current: fingerprint(dns: ["10.0.0.1"])), .online(.same))
    }

    func testEventsForTheCore() {
        XCTAssertEqual([NetworkConnectivity.online, .offline, .asleep].map(\.rawValue), [0, 1, 2])
        XCTAssertEqual([NetworkChange.same, .minor, .interfaces, .major].map(\.rawValue), [0, 1, 2, 3])
        XCTAssertEqual(NetworkEvent.online(.major), NetworkEvent(connectivity: .online, change: .major))
    }

    // MARK: coordinator and debounce

    // Through the coordinator: a DNS-only update is delivered as minor
    func testCoordinatorDeliversMinor() {
        let clock = Clock(), events = EventLog()
        let coordinator = makeCoordinator(clock, events: events)
        coordinator.pathChanged(fingerprint())
        clock.advance(1)
        coordinator.pathChanged(fingerprint(dns: ["10.0.0.1"]))
        clock.advance(1)
        XCTAssertEqual(events.list, [.online(.minor)])
    }

    // The first update counts at once: an extension that starts without a network tells the core before the debounce
    func testFirstUpdateIsImmediate() {
        let clock = Clock(), events = EventLog()
        let coordinator = makeCoordinator(clock, events: events)
        coordinator.pathChanged(fingerprint(satisfied: false))
        XCTAssertEqual(events.list, [.offline])
        XCTAssertEqual(coordinator.connectivity, .offline)
    }

    // Updates inside the debounce interval collapse into the last one
    func testDebounceCollapses() {
        let clock = Clock(), events = EventLog()
        let coordinator = makeCoordinator(clock, events: events)
        coordinator.pathChanged(fingerprint())
        clock.advance(1)
        coordinator.pathChanged(fingerprint(interface: "en1"))
        clock.advance(0.5)
        coordinator.pathChanged(fingerprint(interface: "en2"))
        clock.advance(0.9)
        XCTAssertTrue(events.list.isEmpty)
        clock.advance(0.2)
        XCTAssertEqual(events.list, [.online(.major)])
    }

    // A flap under the debounce that ends where it started does nothing
    func testFlapIsIgnored() {
        let clock = Clock(), events = EventLog()
        let coordinator = makeCoordinator(clock, events: events)
        coordinator.pathChanged(fingerprint())
        clock.advance(1)
        coordinator.pathChanged(fingerprint(satisfied: false))
        clock.advance(0.4)
        coordinator.pathChanged(fingerprint(interface: "en1"))
        clock.advance(0.4)
        coordinator.pathChanged(fingerprint())
        clock.advance(2)
        XCTAssertTrue(events.list.isEmpty)
    }

    // Acceptance 2: an outage of 3 s on the same network keeps the connections (online + same), another network is major
    func testShortOutageAndOfficeToCafe() {
        let clock = Clock(), events = EventLog()
        let coordinator = makeCoordinator(clock, events: events)
        coordinator.pathChanged(fingerprint())
        clock.advance(1)
        coordinator.pathChanged(fingerprint(satisfied: false))
        clock.advance(1)
        clock.advance(2)
        coordinator.pathChanged(fingerprint())
        clock.advance(1)
        XCTAssertEqual(events.list, [.offline, .online(.same)])

        coordinator.willSleep()
        coordinator.didWake()
        coordinator.pathChanged(fingerprint(gateways: ["172.20.0.1"], dns: ["172.20.0.1"]))
        clock.advance(1)
        XCTAssertEqual(events.list, [.offline, .online(.same), .asleep, .online(.same), .online(.major)])
    }

    // An unsatisfied path, then a wake, then no further path callback: offline, not online
    func testWakeReEvaluatesTheCurrentPath() {
        let clock = Clock(), events = EventLog()
        let coordinator = makeCoordinator(clock, events: events)
        coordinator.pathChanged(fingerprint())
        clock.advance(1)
        coordinator.pathChanged(fingerprint(satisfied: false)) // still debouncing when the Mac sleeps and wakes
        coordinator.didWake(current: fingerprint(satisfied: false))
        clock.advance(5)
        XCTAssertEqual(events.list, [.offline])
        // The network returns later: online on the same network, and the same path is not reported again.
        coordinator.pathChanged(fingerprint())
        clock.advance(1)
        XCTAssertEqual(events.list, [.offline, .online(.same)])
    }

    // A pending path update does not outlive a sleep
    func testSleepCancelsPending() {
        let clock = Clock(), events = EventLog()
        let coordinator = makeCoordinator(clock, events: events)
        coordinator.pathChanged(fingerprint())
        clock.advance(1)
        coordinator.pathChanged(fingerprint(interface: "en1"))
        coordinator.willSleep()
        clock.advance(2)
        XCTAssertEqual(events.list, [.asleep])
    }

    // The wake grace ends by itself
    func testWakeGraceEndsByTheClock() {
        let clock = Clock(), events = EventLog()
        let coordinator = makeCoordinator(clock, events: events)
        coordinator.pathChanged(fingerprint())
        clock.advance(1)
        coordinator.willSleep()
        coordinator.didWake(current: fingerprint(dns: ["10.0.0.1"]))
        clock.advance(11)
        coordinator.pathChanged(fingerprint(dns: ["10.0.0.2"]))
        clock.advance(1)
        XCTAssertEqual(events.list, [.asleep, .online(.minor), .online(.minor)])
    }
}

final class NetworkConnectivityRelayTests: XCTestCase {
    // Acceptance 4: a core that starts while the Mac is offline or asleep is told before its providers run, and a restart or
    // retry tells it again
    func testStartReceivesTheRememberedConnectivity() {
        let relay = NetworkConnectivityRelay()
        var told: [NetworkConnectivity] = []
        relay.replay { told.append($0) }
        XCTAssertEqual(told, [.online]) // nothing reported yet

        _ = relay.send(.offline) { _ in "kept 0 connections" }
        relay.replay { told.append($0) }
        _ = relay.send(.asleep) { _ in nil }
        relay.replay { told.append($0) } // restart
        relay.replay { told.append($0) } // retry
        _ = relay.send(.online(.same)) { _ in nil }
        relay.replay { told.append($0) }
        XCTAssertEqual(told, [.online, .offline, .asleep, .asleep, .online])
        XCTAssertEqual(relay.current, .online)
    }

    func testSendReturnsTheCoresSummary() {
        let relay = NetworkConnectivityRelay()
        XCTAssertEqual(relay.send(.online(.major)) { _ in "kept 3 connections" }, "kept 3 connections")
    }
}

final class NetworkStatusReportTests: XCTestCase {
    // Acceptance 10 (Swift side): the core's network state reaches the extension's runtime status; an unknown value is dropped
    func testNetworkStateReachesTheStatus() throws {
        for state in ["online", "offline", "asleep", "checking", "noInternet", "needsLogin"] {
            let report = try JSONDecoder().decode(CoreStatusReport.self, from: Data(#"{"running":true,"network":"\#(state)"}"#.utf8))
            XCTAssertEqual(report.network?.rawValue, state)
            XCTAssertEqual(ProviderMessageHandler.status(of: RoutingState(), core: report).network?.rawValue, state)
        }
        let unknown = try JSONDecoder().decode(CoreStatusReport.self, from: Data(#"{"running":true,"network":"somethingNew"}"#.utf8))
        XCTAssertNil(unknown.network)
        let absent = try JSONDecoder().decode(CoreStatusReport.self, from: Data(#"{"running":true}"#.utf8))
        XCTAssertNil(absent.network)
        XCTAssertNil(ProviderMessageHandler.status(of: RoutingState(), core: nil).network)
    }

    /// PL2 M4: the Rust core's levels. Offline and asleep are 1; a DNS-only change while online raises none.
    func testRustCoreLevels() {
        XCTAssertEqual(NetworkEvent.offline.coreChange(wasOnline: true), 1)
        XCTAssertEqual(NetworkEvent.asleep.coreChange(wasOnline: true), 1)
        XCTAssertEqual(NetworkEvent.online(.same).coreChange(wasOnline: false), 0)
        XCTAssertNil(NetworkEvent.online(.minor).coreChange(wasOnline: true))
        XCTAssertEqual(NetworkEvent.online(.minor).coreChange(wasOnline: false), 0)
        for wasOnline in [true, false] {
            XCTAssertEqual(NetworkEvent.online(.interfaces).coreChange(wasOnline: wasOnline), 2)
            XCTAssertEqual(NetworkEvent.online(.major).coreChange(wasOnline: wasOnline), 3)
        }
    }
}
