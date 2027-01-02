import Darwin
import Foundation

/// Which program ran `rabbo` (AG1, 记录): the nearest parent that is no shell. For the owner to read, nothing depends on it.
enum AgentCaller {
    private static let shells: Set<String> = ["sh", "bash", "zsh", "dash", "fish", "tcsh", "csh", "ksh", "env", "login", "sudo", "xargs", "timeout", "rabbo"]

    static func name(ofPeer fd: Int32) -> String? {
        var pid: pid_t = 0
        var size = socklen_t(MemoryLayout<pid_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &size) == 0, pid > 0 else { return nil }
        return name(above: pid)
    }

    static func name(above pid: pid_t) -> String? {
        var current = parent(of: pid)
        for _ in 0..<8 {
            guard let id = current, id > 1 else { return nil }
            if let name = path(of: id).flatMap(name(path:)), !shells.contains(name) { return name }
            current = parent(of: id)
        }
        return nil
    }

    /// An installer that keeps versions side by side ends its path in a number: `…/claude/versions/2.1.87`.
    static func name(path: String) -> String? {
        path.split(separator: "/").reversed().first { part in
            part.contains(where: \.isLetter) && !["versions", "bin", "current", "MacOS", "Contents"].contains(part)
        }.map { $0.hasSuffix(".app") ? String($0.dropLast(4)) : String($0) }
    }

    private static func parent(of pid: pid_t) -> pid_t? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        return proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size ? pid_t(info.pbi_ppid) : nil
    }

    private static func path(of pid: pid_t) -> String? {
        var buffer = [CChar](repeating: 0, count: 4096)
        return proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 ? String(cString: buffer) : nil
    }
}
