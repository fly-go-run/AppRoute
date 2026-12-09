import Darwin
import Foundation

/// Who may read the extension's log files (`flows.jsonl`, its rotated copy, `core-crash.log`): they hold hostnames and
/// app names, so not every local user. The extension runs as root; the owner's app runs as an admin user, so the group
/// is `admin` (gid 80) and the mode 0640. A non-admin Mac user would not be able to read the log and would need another
/// delivery path (e.g. a mach service) -- AppRoute is used by its owner on an admin account for now.
enum LogFileAccess {
    static let mode: mode_t = 0o640
    static let adminGroup: gid_t = 80

    /// Sets mode and group on an existing file; a missing file or a failed chown (not root) is left as it is. Safe to
    /// call repeatedly, also on files an earlier version created as 0644.
    static func restrict(_ url: URL, group: gid_t = adminGroup) {
        let path = url.path
        guard chmod(path, mode) == 0 else { return }
        // -1 keeps the owner.
        _ = chown(path, uid_t.max, group)
    }

    /// Every file the extension writes under the log directory, for the start-up pass over files older versions created.
    static func restrictAll() {
        for url in [SharedPaths.flowLog, SharedPaths.rotatedFlowLog, SharedPaths.eventLog, SharedPaths.networkDiagnosticLog, SharedPaths.dnsNetworkDiagnosticLog, SharedPaths.coreCrashLog,
                    SharedPaths.coreCrashLog.appendingPathExtension("seen")] {
            restrict(url)
        }
    }
}
