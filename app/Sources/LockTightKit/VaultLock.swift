import Foundation

/// The process that holds an open vault's keys. It is known by its number and its start time,
/// because macOS gives the number of a process that ended to a new one.
public struct VaultProcess: Equatable, Sendable {
    /// What is known about a process. Only `ended` means that the keys are out of memory.
    public enum State: Equatable, Sendable {
        case running
        case ended
        /// macOS did not answer, so nobody can say.
        case unknown
    }

    struct Start: Equatable, Sendable {
        let seconds: Int
        let microseconds: Int32
    }

    enum Lookup: Equatable, Sendable {
        case found(Start)
        case none
        case failed
    }

    public let pid: Int32
    /// Nil if macOS did not say when it was asked first.
    private let started: Start?
    private let look: @Sendable (Int32) -> Lookup

    /// Nil when no such process runs. While macOS does not say, the process counts as there.
    public init?(pid: Int32) {
        self.init(pid: pid, look: { VaultProcess.lookup($0) })
    }

    init?(pid: Int32, look: @escaping @Sendable (Int32) -> Lookup) {
        guard pid > 0 else { return nil }
        switch look(pid) {
        case .found(let s): started = s
        case .none: return nil
        case .failed: started = nil
        }
        self.pid = pid
        self.look = look
    }

    public static func == (a: VaultProcess, b: VaultProcess) -> Bool { a.pid == b.pid && a.started == b.started }

    static func lookup(_ pid: Int32) -> Lookup {
        var name: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        guard sysctl(&name, 4, &info, &size, nil, 0) == 0 else { return errno == ESRCH ? .none : .failed }
        // One that ended and waits for its parent (a zombie) has no memory left.
        guard size > 0, info.kp_proc.p_pid == pid, Int32(info.kp_proc.p_stat) != SZOMB else { return .none }
        return .found(Start(seconds: info.kp_proc.p_un.__p_starttime.tv_sec,
                            microseconds: info.kp_proc.p_un.__p_starttime.tv_usec))
    }

    public var state: State {
        switch look(pid) {
        case .failed: return .unknown
        case .none: return .ended
        case .found(let s):
            // Without its start time, a process with this number may be another one, or not.
            guard let started else { return .unknown }
            return s == started ? .running : .ended
        }
    }

    /// Blocks until the process has certainly ended, at most `limit` seconds. False if it still
    /// runs, or if macOS does not say.
    public func waitForEnd(_ limit: TimeInterval) -> Bool {
        let until = Date().addingTimeInterval(limit)
        while state != .ended {
            if Date() >= until { return false }
            usleep(50_000)
        }
        return true
    }
}

/// Locking for the moment before the Mac sleeps. macOS waits with sleeping while this blocks.
public enum VaultLock {
    /// Ask the process to lock, whatever it is doing, and wait until it has ended. Only then are the
    /// vault's keys out of memory: an answer from it is not enough. False if it still runs, or if
    /// nobody can say.
    public static func atOnce(socketPath: String?, process: VaultProcess, within limit: TimeInterval) -> Bool {
        let asked = socketPath.flatMap { ControlClient(socketPath: $0).ask(.unmount(now: true)) }
        return withExtendedLifetime(asked) { process.waitForEnd(limit) }
    }
}

/// The volume in Finder. It is separate from the process: macOS can go on listing an empty volume
/// after the process, and the keys with it, are gone.
public enum VaultVolume {
    /// Whether macOS lists a LockTight volume at `path`; nil if it does not say. Reads the list of
    /// mounts only, so a volume without a server cannot make it hang.
    public static func isListed(at path: String) -> Bool? {
        let want = URL(fileURLWithPath: path)
        let real = want.deletingLastPathComponent().resolvingSymlinksInPath().appendingPathComponent(want.lastPathComponent).path
        var room = getfsstat(nil, 0, MNT_NOWAIT)
        guard room > 0 else { return nil }
        while true {
            room += 8
            var list = Array(repeating: statfs(), count: Int(room))
            let got = getfsstat(&list, room * Int32(MemoryLayout<statfs>.stride), MNT_NOWAIT)
            guard got > 0 else { return nil }
            if got == room { room *= 2; continue }
            return list.prefix(Int(got)).contains { (m: statfs) -> Bool in
                let on = text(m.f_mntonname), from = text(m.f_mntfromname)
                return (on == real || on == path || on == "/private" + path)
                    && text(m.f_fstypename) == "nfs"
                    && (from.hasPrefix("LockTight:/") || from.hasPrefix("127.0.0.1:/"))
            }
        }
    }

    private static func text<T>(_ field: T) -> String {
        withUnsafeBytes(of: field) { bytes in String(decoding: bytes.prefix(while: { $0 != 0 }), as: UTF8.self) }
    }
}
