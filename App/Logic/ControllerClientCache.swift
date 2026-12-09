import Foundation
import os

/// One `ControllerClient` per port and secret. Every client owns an ephemeral `URLSession` that is never invalidated, so
/// building a client per poll (the 规则 page polls every 3 s) leaked a session each time (~33 KB, never returned).
final class ControllerClientCache: Sendable {
    private let make: @Sendable (Int, String) -> ControllerClient
    private let current = OSAllocatedUnfairLock<(port: Int, secret: String, client: ControllerClient)?>(initialState: nil)

    init(make: @escaping @Sendable (Int, String) -> ControllerClient = { ControllerClient(port: $0, secret: $1) }) {
        self.make = make
    }

    func client(port: Int, secret: String) -> ControllerClient {
        current.withLock { entry in
            if let entry, entry.port == port, entry.secret == secret { return entry.client }
            let client = make(port, secret)
            entry = (port, secret, client)
            return client
        }
    }
}
