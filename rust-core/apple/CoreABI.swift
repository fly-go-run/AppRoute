import Foundation

/// The option structs of approute_rust.h (ABI1, docs/specs/ABI1-single-c-contract.md),
/// filled in with their C strings borrowed for one call. Shared by the Mac and iPhone hosts.
enum CoreABI {
    /// The tailnet a core dials through: the Tailscale backend's generation and callbacks.
    struct Tailnet {
        var id: UInt64
        var dial: ArTailnetDial
        /// nil: the host answers MagicDNS itself (Mac).
        var dns: ArTailnetDns?
    }

    /// One app's identity for a native flow.
    struct Identity {
        var process: String
        var path: String
        var user: String
    }

    /// `sources` (RustSources.open): the core reads, downloads and refreshes the subscriptions and rule sets the
    /// configuration names in its directory, which is then also `home`.
    static func start(_ json: String, desktop: Bool = false, home: String? = nil, sources: OpaquePointer? = nil,
                      tailnet: Tailnet? = nil, lineProbe: ArLineProbe? = nil) -> OpaquePointer? {
        withCStrings([home]) { strings in
            var options = coreOptions(tailnet)
            options.flags = desktop ? AR_CORE_DESKTOP : 0
            options.home = strings[0]
            options.sources = sources
            options.line_probe = lineProbe
            return ar_core_start(json, &options)
        }
    }

    /// nil tailnet: the core drops its tailnet, as a plain apply.
    static func apply(_ core: OpaquePointer, _ json: String, tailnet: Tailnet?) -> Bool {
        var options = coreOptions(tailnet)
        return ar_core_apply(core, json, &options) == 0
    }

    static func openTCP(_ core: OpaquePointer, host: String, port: UInt16, mode: UInt32, identity: Identity,
                        token: UInt64 = 0, sourcePort: UInt16 = 0, hintIP: String? = nil,
                        openErrno: UnsafeMutablePointer<Int32>? = nil) -> Int32 {
        withFlow(mode: mode, identity: identity, token: token, sourcePort: sourcePort,
                 hintHost: nil, hintIP: hintIP, hintPort: 0, openErrno: openErrno) { ar_core_open_tcp(core, host, port, $0) }
    }

    static func openUDP(_ core: OpaquePointer, mode: UInt32, identity: Identity, token: UInt64 = 0,
                        sourcePort: UInt16 = 0, hintHost: String? = nil, hintIP: String? = nil,
                        hintPort: UInt16 = 0, openErrno: UnsafeMutablePointer<Int32>? = nil) -> Int32 {
        withFlow(mode: mode, identity: identity, token: token, sourcePort: sourcePort,
                 hintHost: hintHost, hintIP: hintIP, hintPort: hintPort, openErrno: openErrno) { ar_core_open_udp(core, $0) }
    }

    private static func coreOptions(_ tailnet: Tailnet?) -> ArCoreOptions {
        var options = ArCoreOptions()
        options.struct_size = UInt32(MemoryLayout<ArCoreOptions>.size)
        if let tailnet {
            options.tailnet = tailnet.id
            options.tailnet_dial = tailnet.dial
            options.tailnet_dns = tailnet.dns
        }
        return options
    }

    private static func withFlow(mode: UInt32, identity: Identity, token: UInt64, sourcePort: UInt16,
                                 hintHost: String?, hintIP: String?, hintPort: UInt16, openErrno: UnsafeMutablePointer<Int32>?,
                                 _ body: (UnsafePointer<ArFlowOptions>) -> Int32) -> Int32 {
        withCStrings([identity.process, identity.path, identity.user, hintHost, hintIP]) { strings in
            var options = ArFlowOptions()
            options.struct_size = UInt32(MemoryLayout<ArFlowOptions>.size)
            options.mode = mode
            options.process = strings[0]
            options.path = strings[1]
            options.user = strings[2]
            options.token = token
            options.hint_host = strings[3]
            options.hint_ip = strings[4]
            options.source_port = sourcePort
            options.hint_port = hintPort
            options.open_errno = openErrno
            return body(&options)
        }
    }

    /// Each string as a C string valid only inside body; nil stays NULL.
    private static func withCStrings<R>(_ values: [String?], _ body: ([UnsafePointer<CChar>?]) -> R) -> R {
        func step(_ index: Int, _ done: [UnsafePointer<CChar>?]) -> R {
            guard index < values.count else { return body(done) }
            guard let value = values[index] else { return step(index + 1, done + [nil]) }
            return value.withCString { step(index + 1, done + [$0]) }
        }
        return step(0, [])
    }
}
