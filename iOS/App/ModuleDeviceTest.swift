#if APPROUTE_MODULE_DEVICE_TEST
import SwiftUI
import Network
import NetworkExtension
import Darwin

// Dedicated signed development build. The regular application and extension do not compile this path.
@main
struct DeviceTestMain {
    @MainActor static func main() {
        if CommandLine.arguments.contains("-ModuleDeviceCheck") { ModuleDeviceTestApp.main() }
        else { AppRouteiOSApp.main() }
    }
}

struct ModuleDeviceTestApp: App {
    var body: some Scene {
        WindowGroup {
            DeviceTestView()
        }
    }
}

private struct DeviceTestView: View {
    @State private var log = ""
    @State private var started = false
    var body: some View {
        ScrollView { Text(log).font(.body.monospaced()).padding() }
            .task {
                guard !started else { return }
                started = true
                await test()
            }
    }

    private func mark(_ message: String) {
        log += message + "\n"
        print("APPROUTE-CHECK \(message)")
        if let url = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first {
            try? log.write(to: url.appendingPathComponent("module-test-result.txt"), atomically: true, encoding: .utf8)
        }
    }

    private func ip() async throws -> String {
        try await Task.detached {
            var hint = addrinfo()
            hint.ai_family = AF_INET
            var result: UnsafeMutablePointer<addrinfo>?
            guard getaddrinfo("www.apple.com","443",&hint,&result) == 0, let first = result else { throw URLError(.cannotFindHost) }
            defer { freeaddrinfo(first) }
            var addr = first.pointee.ai_addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
            var text = [CChar](repeating: 0, count: 64)
            guard inet_ntop(AF_INET, &addr, &text, 64) != nil else { throw URLError(.badURL) }
            return String(decoding: text.prefix { $0 != 0 }.map { UInt8(bitPattern:$0) },as: UTF8.self)
        }.value
    }

    private func wait(_ manager: NETunnelProviderManager, _ status: NEVPNStatus) async throws {
        for _ in 0..<80 {
            if manager.connection.status == status { return }
            try await Task.sleep(for: .milliseconds(250))
        }
        throw URLError(.timedOut)
    }

    private func test() async {
        mark("begin")
        let manager: NETunnelProviderManager
        let created: Bool
        do {
            let all = try await NETunnelProviderManager.loadAllFromPreferences()
            if let current = all.first(where: { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Bundle.main.bundleIdentifier! + ".PacketTunnel" }) {
                manager = current
                created = false
            } else {
                manager = NETunnelProviderManager()
                let proto = NETunnelProviderProtocol()
                proto.serverAddress = "AppRoute module check"
                proto.providerBundleIdentifier = Bundle.main.bundleIdentifier! + ".PacketTunnel"
                manager.protocolConfiguration = proto
                manager.localizedDescription = "AppRoute module check"
                created = true
            }
        } catch { mark("profile unavailable"); return }
        let active = manager.connection.status == .connected
        let enabled = manager.isEnabled
        let demand = manager.isOnDemandEnabled
        guard created || [.connected,.disconnected,.invalid].contains(manager.connection.status) else {mark("profile busy");return}
        mark("profile created=\(created) active=\(active) enabled=\(enabled) demand=\(demand)")
        var changed = false
        var requested = false
        do {
            let address = try await ip()
            if created || !enabled || demand {
                manager.isOnDemandEnabled = false
                manager.isEnabled = true
                try await manager.saveToPreferences()
                changed = true
                try await manager.loadFromPreferences()
            }
            if active {
                manager.connection.stopVPNTunnel()
                try await wait(manager,.disconnected)
            }
            let text = """
            [Rule]
            IP-CIDR,\(address)/32,DIRECT,no-resolve
            DOMAIN,www.apple.com,DIRECT
            [AppRoute]
            network-hosts = www.apple.com
            [Script]
            check = type=generic, script-path=inline:client
            dom = type=generic,engine=webview,script-path=inline:dom
            [Script Source]
            client = $httpClient.get('https://www.apple.com/library/test/success.html',(e,r,b)=>$done({content:e || String(r.status)+':'+b.includes('Success')}))
            dom = (async()=>{let d=new DOMParser().parseFromString('<b>DOM</b>','text/html');let r=await fetch('https://www.apple.com/library/test/success.html');$done({content:d.body.textContent+':'+r.status})})()
            """
            var source = RouteModule(enabled:true,text:text)
            source.approvedHTTPDigest = source.httpDigest
            let projection = ModuleProjection(modules:[source],rules:"MATCH,REJECT",profile:RoutingProfile(),urls:[:],localSources:[:])
            guard let payload = projection.payload, let web = projection.http.first else { throw URLError(.cannotParseResponse) }
            let token = UUID().uuidString
            try manager.connection.startVPNTunnel(options:["checkIP":address as NSString, "checkRules":projection.rules as NSString,
                "checkPayload":payload as NSString, "checkToken":token as NSString])
            requested = true
            try await wait(manager,.connected)
            mark("VPN connected")
            if let session = manager.connection as? NETunnelProviderSession {
                try session.sendProviderMessage(Data("module-check-active".utf8)) { data in
                    let ok = data == Data("scoped".utf8)
                    Task { @MainActor in mark("scoped options \(ok)") }
                }
            }
            try await Task.sleep(for:.milliseconds(500))
            let client = ControllerClient(port:19192,secret:token)
            let panels = try await client.modulePanels()
            mark("panels \(panels.count)")
            guard panels.count == 2 else {throw URLError(.badServerResponse)}
            let test = await DeviceHTTPSProbe().check(address)
            mark("TUN TLS \(test)")
            if let session = manager.connection as? NETunnelProviderSession {
                try session.sendProviderMessage(Data("module-device-proof".utf8)) { result in
                    let value = result == Data("yes".utf8)
                    Task { @MainActor in mark("TUN rule \(value)") }
                }
            }
            _ = try await client.modulePanels(run: 0)
            for _ in 0..<55 {
                try await Task.sleep(for:.milliseconds(200))
                let results = try await client.modulePanels()
                if let item=results.first, item.updated > 0 {
                    mark("callback \(item.failed ? "failed" : item.content)")
                    break
                }
            }
            let job = web.jobs[1]
            let key = job.webKey(hosts:web.networkHosts)
            guard key == panels[1].webKey else { throw URLError(.badServerResponse) }
            let output = try await ModuleWebView().run(job,id:1,key:key,stored:[:],trigger:"button",send:client.moduleWeb)
            mark("WebView \(output.content)")
        } catch { mark("failure \((error as NSError).domain) \((error as NSError).code)") }
        if requested {
            manager.connection.stopVPNTunnel()
            try? await wait(manager,.disconnected)
        }
        do {
            if changed {
                if created { try await manager.removeFromPreferences() }
                else {
                    manager.isOnDemandEnabled = demand
                    manager.isEnabled = enabled
                    try await manager.saveToPreferences()
                    try await manager.loadFromPreferences()
                }
            }
            if active && manager.connection.status == .disconnected {
                try manager.connection.startVPNTunnel()
                try await wait(manager,.connected)
            }
            mark("restored status \(manager.connection.status.rawValue)")
        } catch { mark("restore failed") }
    }
}

// A public GET using the exact IPv4 selected for the scoped test route, with normal TLS verification.
@MainActor private final class DeviceHTTPSProbe {
    private var finished: CheckedContinuation<Bool,Never>?
    private var socket: NWConnection?
    func check(_ ip:String) async -> Bool {
        await withCheckedContinuation { continuation in
            finished = continuation
            let tls = NWProtocolTLS.Options()
            sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions,"www.apple.com")
            let connection = NWConnection(host:NWEndpoint.Host(ip),port:443,using:NWParameters(tls:tls))
            socket = connection
            connection.stateUpdateHandler = { [weak self] state in
                Task { @MainActor in
                    switch state {
                    case .ready:
                        let data = Data("GET /library/test/success.html HTTP/1.1\r\nHost: www.apple.com\r\nConnection: close\r\n\r\n".utf8)
                        connection.send(content:data,completion:.idempotent)
                        connection.receive(minimumIncompleteLength:12,maximumLength:4096) { bytes,_,_,_ in
                            let ok = bytes.map { String(decoding:$0,as:UTF8.self).hasPrefix("HTTP/1.1 200") } ?? false
                            Task { @MainActor in self?.finish(ok) }
                        }
                    case .failed: self?.finish(false)
                    default: break
                    }
                }
            }
            connection.start(queue:.main)
            Task { try? await Task.sleep(for:.seconds(10)); finish(false) }
        }
    }
    func finish(_ ok:Bool) {
        socket?.stateUpdateHandler=nil
        socket?.cancel()
        socket=nil
        finished?.resume(returning:ok)
        finished=nil
    }
}
#endif
