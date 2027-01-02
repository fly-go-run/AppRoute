import Foundation
import Security

/// Runs `/bin/sh` as root once the owner has typed the password (AG1, 第 1.1 步). The app asks for the right itself: a prompt for an
/// AppleScript says that Apple could not check the script for malware, also when a notarized app started it.
enum AdministratorShell {
    private typealias Execute = @convention(c) (
        AuthorizationRef, UnsafePointer<CChar>, AuthorizationFlags, UnsafePointer<UnsafeMutablePointer<CChar>?>,
        UnsafeMutablePointer<UnsafeMutablePointer<FILE>?>?) -> OSStatus

    /// What the script printed. Throws `CancellationError` when the owner declined.
    static func run(_ arguments: [String]) async throws -> String {
        try await withCheckedThrowingContinuation { continuation in
            // Waits for the owner: on a thread of its own.
            DispatchQueue.global(qos: .userInitiated).async { continuation.resume(with: Result { try perform(arguments) }) }
        }
    }

    private static func perform(_ arguments: [String]) throws -> String {
        // Deprecated and hidden from Swift, but the only way for an app without a privileged helper to do one thing as root.
        guard let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "AuthorizationExecuteWithPrivileges") else { throw failure(errAuthorizationToolExecuteFailure) }
        let execute = unsafeBitCast(symbol, to: Execute.self)
        var created: AuthorizationRef?
        try check(AuthorizationCreate(nil, nil, [], &created))
        guard let authorization = created else { throw failure(errAuthorizationInternal) }
        // The right ends with this one command.
        defer { AuthorizationFree(authorization, [.destroyRights]) }
        try check(kAuthorizationRightExecute.withCString { name in
            var item = AuthorizationItem(name: name, valueLength: 0, value: nil, flags: 0)
            return withUnsafeMutablePointer(to: &item) { pointer in
                var rights = AuthorizationRights(count: 1, items: pointer)
                return AuthorizationCopyRights(authorization, &rights, nil, [.interactionAllowed, .extendRights, .preAuthorize], nil)
            }
        })
        var argv: [UnsafeMutablePointer<CChar>?] = arguments.map { strdup($0) } + [nil]
        defer { argv.forEach { free($0) } }
        var pipe: UnsafeMutablePointer<FILE>?
        try check(execute(authorization, "/bin/sh", [], &argv, &pipe))
        guard let pipe else { return "" }
        defer { fclose(pipe) }
        var output = Data()
        var buffer = [UInt8](repeating: 0, count: 1024)
        while case let count = fread(&buffer, 1, buffer.count, pipe), count > 0 { output.append(contentsOf: buffer[..<count]) }
        return String(decoding: output, as: UTF8.self)
    }

    private static func check(_ status: OSStatus) throws {
        if status == errAuthorizationCanceled { throw CancellationError() }
        if status != errAuthorizationSuccess { throw failure(status) }
    }

    private static func failure(_ status: OSStatus) -> Error { AgentLinks.Failure.system(String(localized: "无法取得管理员权限（\(status)）")) }
}
